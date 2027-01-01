//! The relay, driven by a small DERP client over in-memory connections.
//! Official clients are run against it in the server's Docker tests.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustscale_types::NodeKey;
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

use crate::relay::MAX_CONNECTIONS_PER_KEY;
use crate::relay::looks_like_disco_for_tests as looks_like_disco;
use crate::testing::{Client, Frame};
use crate::{Admission, AdmitAll, PeerGone, Relay, RelayError, RelayKey, async_trait, frame};

/// A client and the relay's side of its connection.
struct TestClient {
    client: Client<DuplexStream>,
    /// How the relay's side of the connection ended.
    served: JoinHandle<RelayError>,
}

impl std::ops::Deref for TestClient {
    type Target = Client<DuplexStream>;
    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

impl std::ops::DerefMut for TestClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.client
    }
}

impl TestClient {
    /// Open a connection with room for `pipe` bytes each way and read
    /// the relay's key from its first frame.
    async fn dial_through(relay: &Arc<Relay>, pipe: usize) -> (Self, NodeKey) {
        let (io, server_io) = tokio::io::duplex(pipe);
        let relay = Arc::clone(relay);
        let served =
            tokio::spawn(async move { relay.serve(server_io, std::future::pending()).await });
        let (client, relay_key) = Client::dial(io, RelayKey::generate().unwrap())
            .await
            .unwrap();
        (Self { client, served }, relay_key)
    }

    /// Room for a few full packets, so tests choose when a client is
    /// slow.
    async fn dial(relay: &Arc<Relay>) -> (Self, NodeKey) {
        Self::dial_through(relay, 256 << 10).await
    }

    /// Connect with a fresh key and finish the handshake.
    async fn connect(relay: &Arc<Relay>) -> Self {
        Self::connect_as(relay, RelayKey::generate().unwrap()).await
    }

    async fn connect_as(relay: &Arc<Relay>, key: RelayKey) -> Self {
        let (mut client, relay_key) = Self::dial(relay).await;
        client.key = key.clone();
        client.send_info(&relay_key, &key).await;
        let (kind, body) = client.read_raw().await.unwrap();
        assert_eq!(kind, frame::SERVER_INFO);
        // Sealed by the relay for this client.
        let info = client.key.open_from(&relay_key, &body).unwrap();
        let info: serde_json::Value = serde_json::from_slice(&info).unwrap();
        assert_eq!(info["version"], 2);
        client
    }

    /// Close the client's end and wait for the relay's side to end.
    async fn hang_up(self) -> RelayError {
        drop(self.client);
        self.served.await.unwrap()
    }

    /// How the relay ended the connection.
    async fn ended(self) -> RelayError {
        self.served.await.unwrap()
    }
}

fn relay() -> Arc<Relay> {
    Relay::new(RelayKey::generate().unwrap(), Arc::new(AdmitAll))
}

/// A packet that looks like a disco message: the magic, a key, a nonce.
fn disco(tail: u8) -> Vec<u8> {
    let mut packet = b"TS\xf0\x9f\x92\xac".to_vec();
    packet.extend_from_slice(&[tail; 32 + 24]);
    assert!(looks_like_disco(&packet));
    packet
}

#[tokio::test]
async fn packets_pass_between_clients_with_the_senders_key() {
    let relay = relay();
    let mut a = TestClient::connect(&relay).await;
    let mut b = TestClient::connect(&relay).await;
    assert!(relay.is_connected(&a.node_key()) && relay.is_connected(&b.node_key()));

    a.send(&b.node_key(), b"hello b").await;
    assert_eq!(
        b.recv().await,
        Frame::Packet {
            from: a.node_key(),
            data: b"hello b".to_vec()
        }
    );
    // The largest packet allowed, the other way.
    let big = vec![0xab; crate::MAX_PACKET_SIZE];
    b.send(&a.node_key(), &big).await;
    assert_eq!(
        a.recv().await,
        Frame::Packet {
            from: b.node_key(),
            data: big
        }
    );
    // A client can write to itself, as clients do to test their relay.
    let own = a.node_key();
    a.send(&own, b"echo").await;
    assert_eq!(
        a.recv().await,
        Frame::Packet {
            from: own,
            data: b"echo".to_vec()
        }
    );
    let stats = relay.stats();
    assert_eq!((stats.clients, stats.accepted, stats.refused), (2, 2, 0));
    assert_eq!(stats.packets_relayed, 3);
}

/// Naming a key is not enough: without a box only its holder can seal,
/// anyone could receive another node's packets.
#[tokio::test]
async fn a_client_that_cannot_prove_its_key_gets_nothing() {
    let relay = relay();
    let mut victim = TestClient::connect(&relay).await;

    // The victim's key, proven with the impostor's own.
    let (mut impostor, relay_key) = TestClient::dial(&relay).await;
    let own = impostor.key.clone();
    impostor.key = victim.key.clone();
    impostor.send_info(&relay_key, &own).await;
    assert!(impostor.read_raw().await.is_err(), "the relay hangs up");
    assert!(matches!(impostor.ended().await, RelayError::NotProven));

    // The victim still gets its packets.
    let mut sender = TestClient::connect(&relay).await;
    sender.send(&victim.node_key(), b"for the victim").await;
    assert!(matches!(victim.recv().await, Frame::Packet { .. }));
    assert_eq!(relay.stats().refused, 1);

    // A box that was altered on the way, and no box at all.
    let (mut altered, relay_key) = TestClient::dial(&relay).await;
    let mut body = altered.key.public().to_vec();
    let mut sealed = altered.key.seal_to(&relay_key, b"{}").unwrap();
    *sealed.last_mut().unwrap() ^= 1;
    body.extend(sealed);
    altered.write_raw(frame::CLIENT_INFO, &body).await;
    assert!(matches!(altered.ended().await, RelayError::NotProven));

    // A frame that claims more than a client has to say: refused on its
    // header, before any of it is read into memory.
    let (mut long, _) = TestClient::dial(&relay).await;
    let len = u32::try_from(crate::relay::MAX_CLIENT_INFO + 1).unwrap();
    let mut header = vec![frame::CLIENT_INFO];
    header.extend_from_slice(&len.to_be_bytes());
    long.io.write_all(&header).await.unwrap();
    assert!(matches!(long.ended().await, RelayError::Protocol(_)));

    let (mut short, _) = TestClient::dial(&relay).await;
    let key = short.key.public();
    short.write_raw(frame::CLIENT_INFO, &key).await;
    assert!(matches!(short.ended().await, RelayError::Protocol(_)));

    // A key of low order, for which a box proves nothing.
    let (mut low, _) = TestClient::dial(&relay).await;
    let mut body = [0u8; 32].to_vec();
    body.extend_from_slice(&[0u8; 24 + 16 + 2]);
    low.write_raw(frame::CLIENT_INFO, &body).await;
    assert!(matches!(low.ended().await, RelayError::NotProven));

    // Anything but the client info first.
    let (mut eager, _) = TestClient::dial(&relay).await;
    eager.write_raw(frame::SEND_PACKET, &[0u8; 40]).await;
    assert!(matches!(eager.ended().await, RelayError::Protocol(_)));
    assert_eq!(relay.stats().clients, 2);
}

#[derive(Debug, Default)]
struct OnlyThese(Mutex<HashSet<NodeKey>>);

#[async_trait]
impl Admission for OnlyThese {
    async fn admits(&self, key: &NodeKey) -> bool {
        self.0.lock().unwrap().contains(key)
    }
}

#[tokio::test]
async fn only_admitted_keys_are_served() {
    let admitted = Arc::new(OnlyThese::default());
    let relay = Relay::new(RelayKey::generate().unwrap(), admitted.clone());
    let member = RelayKey::generate().unwrap();
    let member_key = NodeKey::from_bytes(member.public());
    admitted.0.lock().unwrap().insert(member_key);
    let mut member = TestClient::connect_as(&relay, member).await;

    // A stranger proves its key, and is still turned away before it can
    // send or be sent anything.
    let (mut stranger, relay_key) = TestClient::dial(&relay).await;
    let key = stranger.key.clone();
    let stranger_key = stranger.node_key();
    stranger.send_info(&relay_key, &key).await;
    assert!(stranger.read_raw().await.is_err(), "the relay hangs up");
    assert!(!relay.is_connected(&stranger_key));
    assert!(
        matches!(stranger.ended().await, RelayError::NotAdmitted(refused) if refused == stranger_key)
    );
    member.send(&stranger_key, &disco(1)).await;
    assert_eq!(
        member.recv().await,
        Frame::PeerGone(stranger_key, PeerGone::NotHere)
    );

    // The same key once the server knows it.
    admitted.0.lock().unwrap().insert(stranger_key);
    let mut welcome = TestClient::connect_as(&relay, key).await;
    member.send(&stranger_key, b"now you are here").await;
    assert!(matches!(welcome.recv().await, Frame::Packet { .. }));
    assert_eq!(relay.stats().refused, 1);
}

/// Admission is not only asked at the door: a key the server stops
/// admitting loses the connection it has.
#[tokio::test(start_paused = true)]
async fn a_connected_client_is_dropped_once_its_key_is_no_longer_admitted() {
    let admitted = Arc::new(OnlyThese::default());
    let relay = Relay::new(RelayKey::generate().unwrap(), admitted.clone());
    let (leaver, stayer) = (RelayKey::generate().unwrap(), RelayKey::generate().unwrap());
    let leaver_key = NodeKey::from_bytes(leaver.public());
    let stayer_key = NodeKey::from_bytes(stayer.public());
    admitted.0.lock().unwrap().extend([leaver_key, stayer_key]);
    let mut leaver = TestClient::connect_as(&relay, leaver).await;
    let mut stayer = TestClient::connect_as(&relay, stayer).await;
    leaver.send(&stayer_key, b"hello").await;
    assert!(matches!(stayer.recv().await, Frame::Packet { .. }));

    // Still admitted at the first check.
    tokio::time::sleep(crate::ADMISSION_RECHECK + Duration::from_secs(1)).await;
    assert!(relay.is_connected(&leaver_key));

    let removed = tokio::time::Instant::now();
    admitted.0.lock().unwrap().remove(&leaver_key);
    assert!(matches!(leaver.ended().await, RelayError::NotAdmitted(key) if key == leaver_key));
    assert!(removed.elapsed() <= crate::ADMISSION_RECHECK);
    assert!(!relay.is_connected(&leaver_key));
    // The peer it wrote to hears that it left, and stays.
    loop {
        match stayer.recv().await {
            Frame::KeepAlive => {}
            frame => {
                assert_eq!(frame, Frame::PeerGone(leaver_key, PeerGone::Disconnected));
                break;
            }
        }
    }
    assert!(relay.is_connected(&stayer_key));
}

#[tokio::test(start_paused = true)]
async fn a_sender_looking_for_an_absent_peer_is_told_a_few_times() {
    let relay = relay();
    let mut a = TestClient::connect(&relay).await;
    let absent = NodeKey::from_bytes([9; 32]);

    // Data for a peer that is not here is dropped silently.
    a.send(&absent, b"wireguard data").await;
    a.settle().await;

    // Disco is answered, three times at once and then once a second.
    for i in 0..10 {
        a.send(&absent, &disco(i)).await;
    }
    for _ in 0..3 {
        assert_eq!(a.recv().await, Frame::PeerGone(absent, PeerGone::NotHere));
    }
    a.settle().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    a.send(&absent, &disco(0)).await;
    a.send(&absent, &disco(0)).await;
    assert_eq!(a.recv().await, Frame::PeerGone(absent, PeerGone::NotHere));
    a.settle().await;
    assert_eq!(relay.stats().packets_unknown_peer, 13);
}

#[tokio::test]
async fn peers_a_client_wrote_to_are_told_when_it_leaves() {
    let relay = relay();
    let mut a = TestClient::connect(&relay).await;
    let mut b = TestClient::connect(&relay).await;
    let mut bystander = TestClient::connect(&relay).await;
    let a_key = a.node_key();

    a.send(&b.node_key(), b"hi").await;
    assert!(matches!(b.recv().await, Frame::Packet { .. }));
    assert!(matches!(a.hang_up().await, RelayError::Io(_)));

    assert_eq!(
        b.recv().await,
        Frame::PeerGone(a_key, PeerGone::Disconnected)
    );
    assert!(!relay.is_connected(&a_key));
    // Nobody else hears of it.
    bystander.settle().await;
}

#[tokio::test]
async fn a_second_connection_with_the_same_key_takes_over() {
    let relay = relay();
    let key = RelayKey::generate().unwrap();
    let node_key = NodeKey::from_bytes(key.public());
    let mut old = TestClient::connect_as(&relay, key.clone()).await;
    let mut peer = TestClient::connect(&relay).await;
    old.send(&peer.node_key(), b"from the old one").await;
    assert!(matches!(peer.recv().await, Frame::Packet { .. }));

    let mut new = TestClient::connect_as(&relay, key).await;
    peer.send(&node_key, b"who gets this?").await;
    assert_eq!(
        new.recv().await,
        Frame::Packet {
            from: peer.node_key(),
            data: b"who gets this?".to_vec()
        }
    );
    assert_eq!(relay.stats().clients, 2);

    // The old connection ending takes nothing from the new one, and the
    // key has not left.
    old.hang_up().await;
    assert!(relay.is_connected(&node_key));
    peer.send(&node_key, b"still there?").await;
    assert!(matches!(new.recv().await, Frame::Packet { .. }));
    peer.settle().await;

    new.hang_up().await;
    assert!(!relay.is_connected(&node_key));
}

#[tokio::test]
async fn a_key_holds_only_a_few_connections_and_the_oldest_makes_room() {
    let relay = relay();
    let key = RelayKey::generate().unwrap();
    let node_key = NodeKey::from_bytes(key.public());
    let mut connections = Vec::new();
    for _ in 0..=MAX_CONNECTIONS_PER_KEY {
        connections.push(TestClient::connect_as(&relay, key.clone()).await);
    }

    // The first one was closed by the relay to make room.
    let oldest = connections.remove(0);
    assert!(matches!(oldest.ended().await, RelayError::Protocol(_)));
    // The others are still served, and the newest gets the packets.
    let mut peer = TestClient::connect(&relay).await;
    peer.send(&node_key, b"hello").await;
    let mut newest = connections.pop().unwrap();
    assert!(matches!(newest.recv().await, Frame::Packet { .. }));
    for mut other in connections {
        other.settle().await;
    }
}

#[tokio::test]
async fn an_older_connection_gets_the_keys_packets_again_when_the_newer_one_ends() {
    let relay = relay();
    let key = RelayKey::generate().unwrap();
    let node_key = NodeKey::from_bytes(key.public());
    let mut old = TestClient::connect_as(&relay, key.clone()).await;
    let mut peer = TestClient::connect(&relay).await;

    let mut new = TestClient::connect_as(&relay, key).await;
    new.send(&peer.node_key(), b"from the new one").await;
    assert!(matches!(peer.recv().await, Frame::Packet { .. }));
    new.hang_up().await;

    // The key is still connected, so the peer is not told it left, and
    // its packets reach the connection that remains.
    assert!(relay.is_connected(&node_key));
    peer.send(&node_key, &disco(1)).await;
    assert_eq!(
        old.recv().await,
        Frame::Packet {
            from: peer.node_key(),
            data: disco(1)
        }
    );
    peer.settle().await;

    old.hang_up().await;
    assert!(!relay.is_connected(&node_key));
}

#[tokio::test(start_paused = true)]
async fn idle_clients_get_keep_alives_and_pings_get_pongs() {
    let relay = relay();
    let mut a = TestClient::connect(&relay).await;
    a.write_raw(frame::PING, &[1, 2, 3, 4, 5, 6, 7, 8]).await;
    assert_eq!(a.recv().await, Frame::Pong([1, 2, 3, 4, 5, 6, 7, 8]));

    let connected = tokio::time::Instant::now();
    assert_eq!(a.recv().await, Frame::KeepAlive);
    assert_eq!(a.recv().await, Frame::KeepAlive);
    assert_eq!(connected.elapsed(), 2 * crate::KEEP_ALIVE);
}

/// A connection that never says who it is does not stay open.
#[tokio::test(start_paused = true)]
async fn a_silent_connection_is_dropped() {
    let relay = relay();
    let (silent, _) = TestClient::dial(&relay).await;
    let started = tokio::time::Instant::now();
    let TestClient { client, served } = silent;
    assert!(matches!(
        served.await.unwrap(),
        RelayError::HandshakeTimeout
    ));
    assert_eq!(started.elapsed(), Duration::from_secs(10));
    drop(client);
    assert_eq!(relay.stats().refused, 1);
}

/// A client that stops reading loses its connection; its senders are
/// never held up, and other clients keep getting their packets.
#[tokio::test(start_paused = true)]
async fn a_client_that_does_not_read_is_dropped_without_stalling_others() {
    let relay = relay();
    let stuck = TestClient::connect(&relay).await;
    let stuck_key = stuck.node_key();
    let mut sender = TestClient::connect(&relay).await;
    let mut reader = TestClient::connect(&relay).await;

    // Far more than the connection and the queue hold.
    let packet = vec![0u8; crate::MAX_PACKET_SIZE];
    for _ in 0..100 {
        sender.send(&stuck_key, &packet).await;
    }
    // The sender got all of that out, and its other packets arrive.
    sender.send(&reader.node_key(), b"unaffected").await;
    assert!(matches!(reader.recv().await, Frame::Packet { .. }));

    assert!(matches!(
        stuck.served.await.unwrap(),
        RelayError::WriteTimeout
    ));
    assert!(!relay.is_connected(&stuck_key));
    sender.send(&stuck_key, &disco(1)).await;
    assert_eq!(
        sender.recv().await,
        Frame::PeerGone(stuck_key, PeerGone::NotHere)
    );
}

#[tokio::test]
async fn frames_outside_the_protocol_end_the_connection_or_are_skipped() {
    let relay = relay();
    let mut peer = TestClient::connect(&relay).await;

    // A frame type from the future is skipped.
    let mut a = TestClient::connect(&relay).await;
    a.write_raw(0x7f, &[0u8; 500]).await;
    a.write_raw(frame::NOTE_PREFERRED, &[1]).await;
    a.send(&peer.node_key(), b"after the unknown frame").await;
    assert!(matches!(peer.recv().await, Frame::Packet { .. }));

    // What relays of one region ask of each other is refused: there is
    // no mesh, and no key that would let a client in as a mesh peer.
    for kind in [frame::WATCH_CONNS, frame::CLOSE_PEER, frame::FORWARD_PACKET] {
        let mut meddler = TestClient::connect(&relay).await;
        let mut body = peer.node_key().as_bytes().to_vec();
        body.extend_from_slice(peer.node_key().as_bytes());
        let body = match kind {
            frame::WATCH_CONNS => &body[..0],
            frame::CLOSE_PEER => &body[..32],
            _ => &body[..],
        };
        meddler.write_raw(kind, body).await;
        assert!(
            matches!(meddler.ended().await, RelayError::Protocol(_)),
            "frame {kind:#x}"
        );
    }
    assert!(relay.is_connected(&peer.node_key()));

    // A packet over the limit, announced in the header alone.
    let mut big = TestClient::connect(&relay).await;
    let len = u32::try_from(32 + crate::MAX_PACKET_SIZE + 1).unwrap();
    let mut header = vec![frame::SEND_PACKET];
    header.extend_from_slice(&len.to_be_bytes());
    big.io.write_all(&header).await.unwrap();
    assert!(matches!(big.ended().await, RelayError::Protocol(_)));

    let mut short = TestClient::connect(&relay).await;
    short.write_raw(frame::SEND_PACKET, &[0u8; 31]).await;
    assert!(matches!(short.ended().await, RelayError::Protocol(_)));

    let mut ping = TestClient::connect(&relay).await;
    ping.write_raw(frame::PING, &[0u8; 7]).await;
    assert!(matches!(ping.ended().await, RelayError::Protocol(_)));

    // Nothing of that reached the peer.
    peer.settle().await;
}

/// The queue of a client keeps the newest packets, and disco messages
/// are not pushed out by data.
#[tokio::test]
async fn a_full_queue_drops_its_oldest_packets_and_keeps_disco_apart() {
    let relay = relay();
    // A small pipe that the relay cannot write the backlog into.
    let (mut slow, relay_key) = TestClient::dial_through(&relay, 64).await;
    let key = slow.key.clone();
    slow.send_info(&relay_key, &key).await;
    assert_eq!(slow.read_raw().await.unwrap().0, frame::SERVER_INFO);

    let mut sender = TestClient::connect(&relay).await;
    // The first packet is taken by the writer, which then waits on the
    // pipe; what follows stays in the queue.
    sender.send(&slow.node_key(), &[0u8; 200]).await;
    sender.settle().await;
    tokio::task::yield_now().await;
    sender.send(&slow.node_key(), &disco(7)).await;
    for i in 0..100u8 {
        sender.send(&slow.node_key(), &[i; 200]).await;
    }
    sender.settle().await;

    let mut data = Vec::new();
    let mut saw_disco = false;
    // 1 in flight, the disco message, and a queue of 32.
    for _ in 0..34 {
        match slow.recv().await {
            Frame::Packet { data: d, .. } if d == disco(7) => saw_disco = true,
            Frame::Packet { data: d, .. } => data.push(d[0]),
            other => panic!("{other:?}"),
        }
    }
    assert!(saw_disco, "the disco message outlived the flood");
    let newest: Vec<u8> = (68..100).collect();
    assert_eq!(data[1..], newest[..]);
    assert_eq!(data[0], 0);
}

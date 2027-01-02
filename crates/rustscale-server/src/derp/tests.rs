//! The relay as the server serves it: over a real socket, through the
//! HTTP upgrade, for the nodes of the tailnet. What official clients
//! make of it is checked in `tests/official_clients/`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustscale_core::{RegisterInput, RegisterOutcome, Tailnet};
use rustscale_derp_server::testing::{Client, Frame};
use rustscale_derp_server::{PeerGone, Relay, RelayKey, stun};
use rustscale_noise::ControlKey;
use rustscale_types::{Actor, MachineKey, Node, NodeKey};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::config::Config;
use crate::places::Places;
use crate::{AppState, build_tailnet, router};

struct Server {
    addr: SocketAddr,
    stun: SocketAddr,
    tailnet: Tailnet,
    relay: Arc<Relay>,
    handshakes: Arc<Places>,
    _dir: tempfile::TempDir,
}

/// A UDP port on this machine nothing is bound to right now.
fn free_udp_port() -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().port()
}

/// A server with the relay enabled and `extra` in its `[derp.server]`.
async fn server(extra: &str) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let stun: SocketAddr = ([127, 0, 0, 1], free_udp_port()).into();
    let config = Config::from_toml(&format!(
        "server_url = \"https://ts.example.com\"\n\
         [store]\nbackend = \"memory\"\n\
         [derp.server]\nenabled = true\nstun_listen_addr = \"{stun}\"\n\
         private_key_path = {:?}\n{extra}\n",
        dir.path().join("derp.key"),
    ))
    .unwrap();
    let tailnet = build_tailnet(&config).await.unwrap();
    let relay = super::start(&config, &tailnet, &crate::Background::detached())
        .await
        .unwrap()
        .unwrap();
    let state = AppState::new(
        tailnet.clone(),
        Arc::new(ControlKey::generate().unwrap()),
        &config.server_url,
    )
    .with_relay(Some(Arc::clone(&relay)))
    // With a proxy elsewhere, what connects from here is a client.
    .with_trusted_proxies(vec!["192.0.2.1/32".parse().unwrap()]);
    let handshakes = Arc::clone(&state.relay_handshakes);
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        addr,
        stun,
        tailnet,
        relay,
        handshakes,
        _dir: dir,
    }
}

impl Server {
    async fn request(&self, method: &str, path: &str, upgrade: &str) -> hyper::Response<Incoming> {
        let stream = TcpStream::connect(self.addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
        tokio::spawn(conn.with_upgrades());
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "ts.example.com");
        if !upgrade.is_empty() {
            req = req
                .header("upgrade", upgrade)
                .header("connection", "Upgrade");
        }
        sender
            .send_request(req.body(Empty::<Bytes>::new()).unwrap())
            .await
            .unwrap()
    }

    /// Ask for `/derp` as a Tailscale client does and hand back the
    /// connection once it speaks DERP.
    async fn upgrade(&self) -> TokioIo<hyper::upgrade::Upgraded> {
        let res = self.request("GET", "/derp", "DERP").await;
        assert_eq!(res.status(), 101);
        assert_eq!(res.headers()["upgrade"], "DERP");
        assert_eq!(res.headers()["derp-version"], "2");
        assert_eq!(
            res.headers()["derp-public-key"],
            self.relay.public_key_hex().as_str()
        );
        TokioIo::new(hyper::upgrade::on(res).await.unwrap())
    }

    /// Connect to the relay as the holder of `key`; an error if the
    /// relay turns it away.
    async fn connect(&self, key: &RelayKey) -> std::io::Result<Client<impl Io>> {
        Client::connect(self.upgrade().await, key.clone()).await
    }

    /// Register a node that holds `key`, with a fresh pre-auth key.
    async fn register(&self, machine: u8, key: &RelayKey) -> Node {
        let store = &self.tailnet.plugins().store;
        let users = store.list_users().await.unwrap();
        let user = match users.into_iter().find(|u| u.name == "alice") {
            Some(user) => user,
            None => self
                .tailnet
                .create_user(Actor::Admin, "alice", Default::default())
                .await
                .unwrap(),
        };
        let (auth_key, _) = crate::create_test_key(
            &**store,
            Some(user.id),
            rustscale_types::Actor::Admin,
            Default::default(),
        )
        .await
        .unwrap();
        let outcome = self
            .tailnet
            .register(RegisterInput {
                machine_key: MachineKey::from_bytes([machine; 32]),
                node_key: NodeKey::from_bytes(key.public()),
                hostname: format!("node{machine}"),
                hostinfo: None,
                auth_key: Some(auth_key),
                expiry: None,
                followup: None,
            })
            .await
            .unwrap();
        match outcome {
            RegisterOutcome::Authorized { node, .. } => *node,
            other => panic!("{other:?}"),
        }
    }
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Io for T {}

#[tokio::test]
async fn nodes_of_the_tailnet_relay_packets_through_the_server() {
    let server = server("").await;
    let (a_key, b_key) = (RelayKey::generate().unwrap(), RelayKey::generate().unwrap());
    server.register(1, &a_key).await;
    server.register(2, &b_key).await;

    let mut a = server.connect(&a_key).await.unwrap();
    let mut b = server.connect(&b_key).await.unwrap();
    a.send(&b.node_key(), b"through the embedded relay").await;
    assert_eq!(
        b.recv().await,
        Frame::Packet {
            from: a.node_key(),
            data: b"through the embedded relay".to_vec()
        }
    );
    b.send(&a.node_key(), b"and back").await;
    assert!(matches!(a.recv().await, Frame::Packet { .. }));
    assert_eq!(server.relay.stats().clients, 2);
}

/// The relay is for the server's own nodes: a key the server never
/// registered, one whose node was deleted, and one that has expired are
/// all turned away, although each proves it holds its key.
#[tokio::test]
async fn only_current_nodes_of_the_tailnet_may_use_the_relay() {
    let server = server("").await;
    let store = &server.tailnet.plugins().store;
    let member_key = RelayKey::generate().unwrap();
    server.register(1, &member_key).await;
    let mut member = server.connect(&member_key).await.unwrap();

    let stranger = RelayKey::generate().unwrap();
    assert!(server.connect(&stranger).await.is_err());
    let stranger_key = NodeKey::from_bytes(stranger.public());
    assert!(!server.relay.is_connected(&stranger_key));

    // The same key once it is a node's.
    let node = server.register(2, &stranger).await;
    let joined = server.connect(&stranger).await.unwrap();
    assert!(server.relay.is_connected(&stranger_key));
    drop(joined);

    // Its login runs out.
    let mut expired = node.clone();
    expired.key_expiry = Some(SystemTime::now() - Duration::from_secs(1));
    store.update_node(expired).await.unwrap();
    assert!(server.connect(&stranger).await.is_err());
    // And is renewed, and then the node is deleted.
    store.update_node(node.clone()).await.unwrap();
    assert!(server.connect(&stranger).await.is_ok());
    assert!(
        server
            .tailnet
            .delete_node(Actor::Admin, node.id)
            .await
            .unwrap()
    );
    assert!(server.connect(&stranger).await.is_err());

    // A node cannot take another node's place: naming the member's key
    // without holding it.
    let (mut impostor, relay_key) = Client::dial(server.upgrade().await, member_key.clone())
        .await
        .unwrap();
    impostor.send_info(&relay_key, &stranger).await;
    assert!(impostor.read_raw().await.is_err());

    // The member was never disturbed.
    member.send(&stranger_key, &disco()).await;
    assert_eq!(
        member.recv().await,
        Frame::PeerGone(stranger_key, PeerGone::NotHere)
    );
    assert_eq!(server.relay.stats().refused, 4);
}

/// A device that waits for approval is not part of the tailnet, and the
/// relay is not for it either, until it is approved.
#[tokio::test]
async fn a_device_that_waits_for_approval_may_not_use_the_relay() {
    let server = server("").await;
    let key = RelayKey::generate().unwrap();
    let node = server.register(1, &key).await;
    assert!(server.connect(&key).await.is_ok());

    let approval = async |approved| {
        let changed = server
            .tailnet
            .set_node_approval(Actor::Admin, node.id, approved)
            .await;
        assert_eq!(changed.unwrap().unwrap().approved, approved);
    };
    approval(false).await;
    assert!(server.connect(&key).await.is_err());
    assert!(
        !server
            .relay
            .is_connected(&NodeKey::from_bytes(key.public()))
    );
    approval(true).await;
    assert!(server.connect(&key).await.is_ok());
}

fn disco() -> Vec<u8> {
    let mut packet = b"TS\xf0\x9f\x92\xac".to_vec();
    packet.extend_from_slice(&[0; 32 + 24]);
    packet
}

#[tokio::test]
async fn an_open_relay_has_to_be_asked_for() {
    let open = server("verify_clients = false").await;
    let anyone = RelayKey::generate().unwrap();
    assert!(open.connect(&anyone).await.is_ok());
}

#[tokio::test]
async fn the_relay_endpoints_answer_as_clients_expect() {
    let server = server("").await;

    // No upgrade, and an upgrade the relay does not speak.
    assert_eq!(server.request("GET", "/derp", "").await.status(), 426);
    assert_eq!(
        server.request("GET", "/derp", "websocket").await.status(),
        501
    );
    assert_eq!(
        server
            .request("GET", "/derp", "tailscale-control-protocol")
            .await
            .status(),
        426
    );

    // What clients without UDP time instead of a STUN exchange.
    for path in ["/derp/probe", "/derp/latency-check"] {
        for method in ["GET", "HEAD"] {
            let res = server.request(method, path, "").await;
            assert_eq!(res.status(), 200, "{method} {path}");
            assert_eq!(res.headers()["access-control-allow-origin"], "*");
            assert!(
                res.into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
        }
    }

    // STUN answers on the configured port with the asker's address.
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = stun_request(&[5; 12]);
    client.send_to(&request, server.stun).await.unwrap();
    let mut buf = [0u8; 64];
    let (len, _) = client.recv_from(&mut buf).await.unwrap();
    let port = u16::from_be_bytes([buf[26], buf[27]]) ^ 0x2112;
    assert_eq!(len, 32);
    assert_eq!(port, client.local_addr().unwrap().port());
    assert_eq!(stun::parse_binding_request(&request), Ok([5; 12]));
}

/// A STUN binding request as Tailscale clients send it.
fn stun_request(tx_id: &[u8; 12]) -> Vec<u8> {
    let mut b = vec![0x00, 0x01, 0x00, 20, 0x21, 0x12, 0xa4, 0x42];
    b.extend_from_slice(tx_id);
    b.extend_from_slice(&[0x80, 0x22, 0x00, 0x08]);
    b.extend_from_slice(b"tailnode");
    // The fingerprint: CRC-32 of the above, XORed with "STUN". The CRC
    // is computed bitwise here, apart from the server's own code.
    let mut crc = u32::MAX;
    for byte in &b {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    b.extend_from_slice(&[0x80, 0x28, 0x00, 0x04]);
    b.extend_from_slice(&(!crc ^ 0x5354_554e).to_be_bytes());
    b
}

#[tokio::test]
async fn a_server_without_the_relay_has_no_relay_endpoints() {
    let config = Config::from_toml(
        "server_url = \"https://ts.example.com\"\n[derp]\nurls = []\n[store]\nbackend = \"memory\"",
    )
    .unwrap();
    let tailnet = build_tailnet(&config).await.unwrap();
    assert!(
        super::start(&config, &tailnet, &crate::Background::detached())
            .await
            .unwrap()
            .is_none()
    );
    let state = AppState::new(
        tailnet.clone(),
        Arc::new(ControlKey::generate().unwrap()),
        &config.server_url,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router(state)).await.unwrap() });
    let server = Server {
        addr,
        stun: addr,
        tailnet,
        relay: Relay::new(
            RelayKey::generate().unwrap(),
            Arc::new(rustscale_derp_server::AdmitAll),
        ),
        handshakes: super::limit_handshakes(),
        _dir: tempfile::tempdir().unwrap(),
    };
    for path in ["/derp", "/derp/probe", "/derp/latency-check"] {
        assert_eq!(server.request("GET", path, "DERP").await.status(), 404);
    }
    // And no relay in what nodes are told.
    assert!(server.tailnet.derp_map().await.unwrap().regions.is_empty());
}

/// Nodes are told about the relay with the host and port they already
/// reach the server at.
#[tokio::test]
async fn the_relay_is_announced_to_nodes_at_the_servers_address() {
    let server = server("ipv4 = \"203.0.113.9\"\nregion_code = \"home\"").await;
    let map = server.tailnet.derp_map().await.unwrap();
    assert_eq!(map.regions.len(), 1, "no fetched relays next to its own");
    let region = &map.regions[0];
    assert_eq!((region.id, region.code.as_str()), (999, "home"));
    let node = &region.nodes[0];
    assert_eq!(node.name, "999a");
    assert_eq!(node.host_name, "ts.example.com");
    assert_eq!(node.derp_port, 443);
    assert_eq!(node.stun_port, Some(server.stun.port()));
    assert_eq!(node.ipv4, Some("203.0.113.9".parse().unwrap()));
    assert!(!node.stun_only);
}

/// Clients that connect and prove nothing keep nobody else out: the
/// oldest of them is closed for a new one. A node that has proven its key
/// is connected for good and has no place to lose.
#[tokio::test]
async fn relay_connections_that_prove_nothing_are_limited_by_address() {
    let server = server("").await;
    let here = Some(server.addr.ip().into());
    let taken = async |wanted: usize| {
        let taken = async {
            while server.handshakes.taken() != wanted {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), taken)
            .await
            .unwrap();
    };
    let first = RelayKey::generate().unwrap();
    server.register(1, &first).await;
    let _first = server.connect(&first).await.unwrap();
    taken(0).await;

    let mut silent = server.upgrade().await;
    let held: Vec<_> = (1..super::MAX_HANDSHAKES_PER_SOURCE)
        .map(|_| server.handshakes.take(here))
        .collect();
    taken(super::MAX_HANDSHAKES_PER_SOURCE).await;

    // Another node gets in, and the one that said nothing is closed well
    // before its time to prove its key is over.
    let second = RelayKey::generate().unwrap();
    server.register(2, &second).await;
    let _second = server.connect(&second).await.unwrap();
    let mut rest = Vec::new();
    let closed = silent.read_to_end(&mut rest);
    let closed = tokio::time::timeout(Duration::from_secs(5), closed).await;
    assert!(closed.is_ok(), "the silent connection is still open");
    taken(held.len()).await;
    assert!(
        server
            .relay
            .is_connected(&NodeKey::from_bytes(first.public()))
    );
    assert!(
        server
            .relay
            .is_connected(&NodeKey::from_bytes(second.public()))
    );
}

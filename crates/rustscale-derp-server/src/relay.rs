//! The relay itself: clients connect, prove which node key they hold, and
//! send packets addressed to other node keys, which the relay hands to
//! those clients if they are connected. Packets are WireGuard or disco
//! messages the relay cannot read.
//!
//! Ported from Tailscale's `derp` and `derp/derpserver` packages
//! (BSD-3-Clause, Copyright (c) Tailscale Inc & AUTHORS), without the
//! parts that join several relays into one region.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use rustscale_types::NodeKey;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::sync::Notify;
use tokio::time::{Instant, timeout};

use crate::key::{NONCE_LEN, RelayKey, TAG_LEN};
use crate::{Admission, frame};

/// Largest packet a client may send through the relay.
pub const MAX_PACKET_SIZE: usize = 64 << 10;
/// The server sends a keep-alive this often, so that both ends notice a
/// dead connection.
pub const KEEP_ALIVE: Duration = Duration::from_secs(60);
/// The protocol version announced to clients: received packets start
/// with the sender's key.
pub const PROTOCOL_VERSION: u32 = 2;

/// How long a new connection has to prove its key.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long writing one frame to a client may take before the client is
/// dropped: a client that does not read must not hold packets for the
/// others.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// How often a connected client's key is checked again, so that a node
/// that was removed or whose login ran out does not keep its connection.
pub const ADMISSION_RECHECK: Duration = Duration::from_secs(60);
/// Packets waiting for one client, per kind. When more arrive the oldest
/// is dropped: the freshest packets are worth most to WireGuard.
const QUEUE_DEPTH: usize = 32;
/// Notices waiting for one client (peer gone, pong).
const NOTICE_DEPTH: usize = 64;
/// Largest client info frame read from a client nobody knows yet. The
/// frame is read into memory before the client has proven anything, so
/// the limit is what any number of idle connections can each make the
/// server hold. Clients send about a hundred bytes; Tailscale's relay
/// allows 256 KiB.
pub(crate) const MAX_CLIENT_INFO: usize = 4 << 10;
/// How many connections one key may hold at a time. Two cover a client
/// that reconnects before its old connection has died; a few more leave
/// room for machines that share a key by mistake.
pub(crate) const MAX_CONNECTIONS_PER_KEY: usize = 4;
/// Largest frame of a kind this server does not know that is skipped
/// rather than ending the connection.
const MAX_UNKNOWN_FRAME: usize = MAX_PACKET_SIZE + frame::KEY_LEN;
/// Peers a client is remembered to have sent to, so they can be told
/// when it leaves. Past this the notice is skipped; peers then find out
/// when their own packets get "not here" back.
const MAX_REMEMBERED_PEERS: usize = 4096;
/// "Not here" answers sent to one client: this many at once, then one a
/// second.
const NOT_HERE_BURST: u32 = 3;

/// Start of every disco message, the packets clients use to find each
/// other. They get a queue of their own so that a flood of data cannot
/// keep two nodes from finding a direct path.
const DISCO_MAGIC: &[u8] = b"TS\xf0\x9f\x92\xac";

fn looks_like_disco(packet: &[u8]) -> bool {
    packet.len() >= DISCO_MAGIC.len() + frame::KEY_LEN + NONCE_LEN
        && packet.starts_with(DISCO_MAGIC)
}

#[cfg(test)]
pub(crate) fn looks_like_disco_for_tests(packet: &[u8]) -> bool {
    looks_like_disco(packet)
}

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("connection: {0}")]
    Io(#[from] std::io::Error),
    #[error("the client did not finish the handshake in time")]
    HandshakeTimeout,
    #[error("the client had not finished the handshake when its place was needed")]
    GivenUp,
    #[error("the client did not read for {WRITE_TIMEOUT:?}")]
    WriteTimeout,
    #[error("protocol: {0}")]
    Protocol(&'static str),
    #[error("the client's key is not a valid public key")]
    InvalidKey,
    #[error("the client did not prove it holds the key it named")]
    NotProven,
    #[error("{0} may not use this relay")]
    NotAdmitted(NodeKey),
    #[error("sealing the server info: {0}")]
    Seal(String),
}

/// What a client says about itself in its first frame. Only clients of a
/// relay mesh send a `meshKey`; this server has no mesh and gives nobody
/// its privileges, so the field is not even read.
#[derive(Debug, Default, Deserialize)]
struct ClientInfo {
    #[serde(default)]
    #[allow(dead_code)]
    version: u32,
}

#[derive(Debug, Serialize)]
struct ServerInfo {
    version: u32,
}

/// Why a peer cannot be reached, as told to a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerGone {
    /// The peer was connected and has left.
    Disconnected = 0x00,
    /// The relay has no connection from the peer.
    NotHere = 0x01,
}

#[derive(Debug)]
struct Packet {
    from: NodeKey,
    data: Bytes,
}

#[derive(Debug)]
enum Notice {
    PeerGone(NodeKey, PeerGone),
    Pong([u8; 8]),
}

#[derive(Debug, Default)]
struct Queues {
    packets: VecDeque<Packet>,
    disco: VecDeque<Packet>,
    notices: VecDeque<Notice>,
    closed: bool,
}

impl Queues {
    fn is_empty(&self) -> bool {
        self.packets.is_empty() && self.disco.is_empty() && self.notices.is_empty()
    }
}

/// One connection, as the rest of the server sees it: a place to leave
/// things for its writer.
#[derive(Debug)]
struct Client {
    conn: u64,
    key: NodeKey,
    queues: Mutex<Queues>,
    wake: Notify,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing is left half-changed under these locks, so the data of a
    // panicked holder is still good.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Client {
    /// Queue a packet, dropping the oldest of its kind if the queue is
    /// full. Never waits: one slow client must not stall its senders.
    fn deliver(&self, packet: Packet) -> bool {
        let mut queues = lock(&self.queues);
        if queues.closed {
            return false;
        }
        let queue = match looks_like_disco(&packet.data) {
            true => &mut queues.disco,
            false => &mut queues.packets,
        };
        if queue.len() >= QUEUE_DEPTH {
            queue.pop_front();
        }
        queue.push_back(packet);
        drop(queues);
        self.wake.notify_one();
        true
    }

    fn notify(&self, notice: Notice) {
        let mut queues = lock(&self.queues);
        if queues.closed || queues.notices.len() >= NOTICE_DEPTH {
            return;
        }
        queues.notices.push_back(notice);
        drop(queues);
        self.wake.notify_one();
    }

    fn close(&self) {
        let mut queues = lock(&self.queues);
        *queues = Queues {
            closed: true,
            ..Queues::default()
        };
        drop(queues);
        self.wake.notify_one();
    }
}

/// Counts of what the relay has done since it started.
#[derive(Debug, Default)]
struct Counters {
    accepted: AtomicU64,
    refused: AtomicU64,
    packets_relayed: AtomicU64,
    packets_unknown_peer: AtomicU64,
}

/// A snapshot of the relay's state, for logs and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Node keys with a connection right now.
    pub clients: usize,
    /// Connections that got through the handshake.
    pub accepted: u64,
    /// Connections that did not: no proof of the key, or a key the
    /// server does not admit.
    pub refused: u64,
    /// Packets handed to their destination's queue.
    pub packets_relayed: u64,
    /// Packets for a key with no connection.
    pub packets_unknown_peer: u64,
}

/// A DERP relay. Cheap to share: hand each accepted connection to
/// [`Relay::serve`].
#[derive(Debug)]
pub struct Relay {
    key: RelayKey,
    admission: Arc<dyn Admission>,
    /// The connections of each key, oldest first. The last one is the
    /// one packets for the key go to.
    clients: Mutex<HashMap<NodeKey, Vec<Arc<Client>>>>,
    next_conn: AtomicU64,
    counters: Counters,
}

impl Relay {
    pub fn new(key: RelayKey, admission: Arc<dyn Admission>) -> Arc<Self> {
        Arc::new(Self {
            key,
            admission,
            clients: Mutex::default(),
            next_conn: AtomicU64::new(1),
            counters: Counters::default(),
        })
    }

    /// The relay's public key as hex, for the `Derp-Public-Key` header of
    /// the HTTP upgrade response.
    pub fn public_key_hex(&self) -> String {
        self.key.public_hex()
    }

    pub fn stats(&self) -> Stats {
        Stats {
            clients: lock(&self.clients).len(),
            accepted: self.counters.accepted.load(Ordering::Relaxed),
            refused: self.counters.refused.load(Ordering::Relaxed),
            packets_relayed: self.counters.packets_relayed.load(Ordering::Relaxed),
            packets_unknown_peer: self.counters.packets_unknown_peer.load(Ordering::Relaxed),
        }
    }

    /// Whether `key` has a connection right now.
    pub fn is_connected(&self, key: &NodeKey) -> bool {
        lock(&self.clients).contains_key(key)
    }

    /// Serve one client on `io`, a connection already upgraded to DERP,
    /// until it ends. The error says why it ended; a client hanging up is
    /// an error like any other.
    ///
    /// `given_up` ends the connection if it completes before the client
    /// has proven its key and is admitted. It is dropped then, or when the
    /// client has failed to: whoever bounds the connections of clients
    /// nobody knows yet counts this one until then.
    pub async fn serve<S>(
        self: &Arc<Self>,
        io: S,
        given_up: impl Future<Output = ()> + Send + Unpin,
    ) -> RelayError
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(io);
        // Frames are read in pieces of at most a packet; a small buffer
        // is enough to gather headers.
        let mut reader = BufReader::with_capacity(1 << 10, reader);
        let mut writer = BufWriter::with_capacity(16 << 10, writer);

        let handshake = timeout(HANDSHAKE_TIMEOUT, self.handshake(&mut reader, &mut writer));
        let mut given_up = given_up;
        let proven = tokio::select! {
            biased;
            proven = handshake => proven,
            () = &mut given_up => Ok(Err(RelayError::GivenUp)),
        };
        let key = match proven {
            Ok(Ok(key)) => key,
            Ok(Err(e)) => {
                self.counters.refused.fetch_add(1, Ordering::Relaxed);
                return e;
            }
            Err(_) => {
                self.counters.refused.fetch_add(1, Ordering::Relaxed);
                return RelayError::HandshakeTimeout;
            }
        };
        drop(given_up);
        self.counters.accepted.fetch_add(1, Ordering::Relaxed);

        let client = Arc::new(Client {
            conn: self.next_conn.fetch_add(1, Ordering::Relaxed),
            key,
            queues: Mutex::default(),
            wake: Notify::new(),
        });
        // A second connection with the same key takes over. The older one
        // is left to end by itself rather than closed: two machines that
        // share a key would otherwise throw each other out forever, each
        // reconnecting as soon as it is dropped. It is kept, so that it
        // gets the key's packets again if the newer one ends first.
        // Only so many are kept, or one key could hold connections
        // without end: past that, the oldest is closed.
        let displaced = {
            let mut clients = lock(&self.clients);
            let connections = clients.entry(key).or_default();
            connections.push(Arc::clone(&client));
            (connections.len() > MAX_CONNECTIONS_PER_KEY).then(|| connections.remove(0))
        };
        if let Some(oldest) = displaced {
            oldest.close();
        }

        let mut sent_to = HashSet::new();
        let error = tokio::select! {
            e = self.read_frames(&client, &mut reader, &mut sent_to) => e,
            e = write_frames(&client, &mut writer) => e,
            e = self.until_no_longer_admitted(key) => e,
        };
        self.unregister(&client, &sent_to);
        error
    }

    /// Ask every [`ADMISSION_RECHECK`] whether `key` may still use the
    /// relay, and return once it may not.
    async fn until_no_longer_admitted(&self, key: NodeKey) -> RelayError {
        loop {
            tokio::time::sleep(ADMISSION_RECHECK).await;
            if !self.admission.admits(&key).await {
                return RelayError::NotAdmitted(key);
            }
        }
    }

    /// Send the server's key, read the client's key and its proof, check
    /// the key may use this relay, and confirm.
    async fn handshake<R, W>(&self, reader: &mut R, writer: &mut W) -> Result<NodeKey, RelayError>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut hello = Vec::with_capacity(frame::MAGIC.len() + frame::KEY_LEN);
        hello.extend_from_slice(frame::MAGIC);
        hello.extend_from_slice(&self.key.public());
        frame::write(writer, frame::SERVER_KEY, &hello).await?;
        writer.flush().await?;

        let (kind, len) = frame::read_header(reader).await?;
        if kind != frame::CLIENT_INFO {
            return Err(RelayError::Protocol("expected the client info frame"));
        }
        if len < frame::KEY_LEN + NONCE_LEN + TAG_LEN {
            return Err(RelayError::Protocol("short client info frame"));
        }
        // Nothing is known about the client yet, so it gets little memory.
        if len > MAX_CLIENT_INFO {
            return Err(RelayError::Protocol("long client info frame"));
        }
        let mut key = [0u8; frame::KEY_LEN];
        reader.read_exact(&mut key).await?;
        let key = NodeKey::from_bytes(key);
        let mut sealed = vec![0u8; len - frame::KEY_LEN];
        reader.read_exact(&mut sealed).await?;
        // Only the holder of the private key can seal a box that opens
        // with the public one and the server's: this is the proof of the
        // key.
        let Some(info) = self.key.open_from(&key, &sealed) else {
            return Err(RelayError::NotProven);
        };
        let _info: ClientInfo = serde_json::from_slice(&info)
            .map_err(|_| RelayError::Protocol("client info is not JSON"))?;

        if !self.admission.admits(&key).await {
            return Err(RelayError::NotAdmitted(key));
        }

        let info = serde_json::to_vec(&ServerInfo {
            version: PROTOCOL_VERSION,
        })
        .map_err(|e| RelayError::Seal(e.to_string()))?;
        let sealed = self.key.seal_to(&key, &info).map_err(|e| match e {
            crate::KeyError::InvalidPeer => RelayError::InvalidKey,
            other => RelayError::Seal(other.to_string()),
        })?;
        frame::write(writer, frame::SERVER_INFO, &sealed).await?;
        writer.flush().await?;
        Ok(key)
    }

    async fn read_frames<R>(
        &self,
        client: &Client,
        reader: &mut R,
        sent_to: &mut HashSet<NodeKey>,
    ) -> RelayError
    where
        R: AsyncRead + Unpin,
    {
        let mut not_here = NotHereLimit::new();
        loop {
            match self
                .read_frame(client, reader, sent_to, &mut not_here)
                .await
            {
                Ok(()) => {}
                Err(e) => return e,
            }
        }
    }

    async fn read_frame<R>(
        &self,
        client: &Client,
        reader: &mut R,
        sent_to: &mut HashSet<NodeKey>,
        not_here: &mut NotHereLimit,
    ) -> Result<(), RelayError>
    where
        R: AsyncRead + Unpin,
    {
        let (kind, len) = frame::read_header(reader).await?;
        match kind {
            frame::SEND_PACKET => {
                if len < frame::KEY_LEN {
                    return Err(RelayError::Protocol("short send packet frame"));
                }
                if len - frame::KEY_LEN > MAX_PACKET_SIZE {
                    return Err(RelayError::Protocol("packet over the size limit"));
                }
                let mut to = [0u8; frame::KEY_LEN];
                reader.read_exact(&mut to).await?;
                let to = NodeKey::from_bytes(to);
                let mut data = vec![0u8; len - frame::KEY_LEN];
                reader.read_exact(&mut data).await?;
                self.relay(client, to, data.into(), sent_to, not_here);
            }
            frame::PING => {
                // Room for the protocol to grow, but not much.
                if !(8..=1000).contains(&len) {
                    return Err(RelayError::Protocol("ping of a wrong size"));
                }
                let mut body = [0u8; 8];
                reader.read_exact(&mut body).await?;
                frame::skip(reader, len - 8).await?;
                client.notify(Notice::Pong(body));
            }
            frame::NOTE_PREFERRED => {
                // Whether this relay is the client's home; nothing here
                // depends on it.
                if len != 1 {
                    return Err(RelayError::Protocol("note preferred of a wrong size"));
                }
                frame::skip(reader, len).await?;
            }
            // What only the relays of one region may ask of each other.
            // There are none here, so nobody may.
            frame::WATCH_CONNS | frame::CLOSE_PEER | frame::FORWARD_PACKET => {
                return Err(RelayError::Protocol(
                    "the client asked for what only a mesh peer may",
                ));
            }
            _ => {
                if len > MAX_UNKNOWN_FRAME {
                    return Err(RelayError::Protocol("unknown frame over the size limit"));
                }
                frame::skip(reader, len).await?;
            }
        }
        Ok(())
    }

    /// Hand a packet from `client` to the connection of `to`, if any.
    fn relay(
        &self,
        client: &Client,
        to: NodeKey,
        data: Bytes,
        sent_to: &mut HashSet<NodeKey>,
        not_here: &mut NotHereLimit,
    ) {
        let destination = active(&lock(&self.clients), &to);
        let disco = looks_like_disco(&data);
        let delivered = destination.is_some_and(|destination| {
            destination.deliver(Packet {
                from: client.key,
                data,
            })
        });
        if delivered {
            self.counters
                .packets_relayed
                .fetch_add(1, Ordering::Relaxed);
            if sent_to.len() < MAX_REMEMBERED_PEERS {
                sent_to.insert(to);
            }
            return;
        }
        self.counters
            .packets_unknown_peer
            .fetch_add(1, Ordering::Relaxed);
        // The sender is told only when it was trying to find the peer,
        // and not for every packet.
        if disco && not_here.allow() {
            client.notify(Notice::PeerGone(to, PeerGone::NotHere));
        }
    }

    fn unregister(&self, client: &Arc<Client>, sent_to: &HashSet<NodeKey>) {
        client.close();
        let peers: Vec<Arc<Client>> = {
            let mut clients = lock(&self.clients);
            // While another connection with this key remains, the key is
            // still here and nobody is told it left.
            let Some(connections) = clients.get_mut(&client.key) else {
                return;
            };
            connections.retain(|other| other.conn != client.conn);
            if !connections.is_empty() {
                return;
            }
            clients.remove(&client.key);
            sent_to
                .iter()
                .filter_map(|peer| active(&clients, peer))
                .collect()
        };
        // Peers that heard from this client can forget the way back.
        for peer in peers {
            peer.notify(Notice::PeerGone(client.key, PeerGone::Disconnected));
        }
    }
}

/// The connection that packets for `key` go to: its most recent one.
fn active(clients: &HashMap<NodeKey, Vec<Arc<Client>>>, key: &NodeKey) -> Option<Arc<Client>> {
    clients
        .get(key)
        .and_then(|connections| connections.last().cloned())
}

/// Write what is queued for `client` until the connection fails or the
/// client is closed.
async fn write_frames<W>(client: &Client, writer: &mut W) -> RelayError
where
    W: AsyncWrite + Unpin,
{
    let mut keep_alive = Instant::now() + KEEP_ALIVE;
    loop {
        let batch = {
            let mut queues = lock(&client.queues);
            if queues.closed {
                return RelayError::Protocol("connection closed by the server");
            }
            std::mem::take(&mut *queues)
        };
        let written = if batch.is_empty() {
            tokio::select! {
                () = client.wake.notified() => continue,
                () = tokio::time::sleep_until(keep_alive) => {
                    keep_alive = Instant::now() + KEEP_ALIVE;
                    in_time(async {
                        frame::write(writer, frame::KEEP_ALIVE, &[]).await?;
                        writer.flush().await
                    })
                    .await
                }
            }
        } else {
            write_batch(writer, batch).await
        };
        if let Err(e) = written {
            return e;
        }
    }
}

/// Run one write, giving up after [`WRITE_TIMEOUT`].
async fn in_time(write: impl Future<Output = std::io::Result<()>>) -> Result<(), RelayError> {
    match timeout(WRITE_TIMEOUT, write).await {
        Ok(written) => Ok(written?),
        Err(_) => Err(RelayError::WriteTimeout),
    }
}

async fn write_batch<W>(writer: &mut W, batch: Queues) -> Result<(), RelayError>
where
    W: AsyncWrite + Unpin,
{
    for notice in batch.notices {
        match notice {
            Notice::Pong(body) => in_time(frame::write(writer, frame::PONG, &body)).await?,
            Notice::PeerGone(peer, reason) => {
                let mut body = [0u8; frame::KEY_LEN + 1];
                body[..frame::KEY_LEN].copy_from_slice(peer.as_bytes());
                body[frame::KEY_LEN] = reason as u8;
                in_time(frame::write(writer, frame::PEER_GONE, &body)).await?;
            }
        }
    }
    // Disco first: it is small, and it is how the nodes stop needing the
    // relay.
    for packet in batch.disco.into_iter().chain(batch.packets) {
        in_time(async {
            let len = frame::KEY_LEN + packet.data.len();
            frame::write_header(writer, frame::RECV_PACKET, len).await?;
            writer.write_all(packet.from.as_bytes()).await?;
            writer.write_all(&packet.data).await
        })
        .await?;
    }
    in_time(writer.flush()).await
}

/// A token bucket for "not here" answers to one client.
#[derive(Debug)]
struct NotHereLimit {
    tokens: u32,
    refilled: Instant,
}

impl NotHereLimit {
    fn new() -> Self {
        Self {
            tokens: NOT_HERE_BURST,
            refilled: Instant::now(),
        }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        let earned = now.duration_since(self.refilled).as_secs();
        if earned > 0 {
            let earned = u32::try_from(earned).unwrap_or(NOT_HERE_BURST);
            self.tokens = self.tokens.saturating_add(earned).min(NOT_HERE_BURST);
            self.refilled = now;
        }
        match self.tokens {
            0 => false,
            _ => {
                self.tokens -= 1;
                true
            }
        }
    }
}

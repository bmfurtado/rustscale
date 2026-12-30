//! A minimal DERP client, for tests of the relay and of servers that
//! embed it. It speaks the protocol over any connection that is already
//! past the HTTP upgrade.

use rustscale_types::NodeKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{PeerGone, RelayKey, frame};

/// What a client reads from the relay.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    Packet { from: NodeKey, data: Vec<u8> },
    PeerGone(NodeKey, PeerGone),
    Pong([u8; 8]),
    KeepAlive,
    Other(u8),
}

/// Frame types a test may want to write by hand.
pub mod kind {
    pub use crate::frame::{
        CLIENT_INFO, CLOSE_PEER, FORWARD_PACKET, NOTE_PREFERRED, PING, SEND_PACKET, SERVER_INFO,
        SERVER_KEY, WATCH_CONNS,
    };
}

#[derive(Debug)]
pub struct Client<S> {
    /// The key pair the client connects as; its public half is the node
    /// key.
    pub key: RelayKey,
    pub io: S,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub fn node_key(&self) -> NodeKey {
        NodeKey::from_bytes(self.key.public())
    }

    /// Read the relay's first frame, which holds its key.
    pub async fn dial(io: S, key: RelayKey) -> std::io::Result<(Self, NodeKey)> {
        let mut client = Self { key, io };
        let (kind, body) = client.read_raw().await?;
        if kind != frame::SERVER_KEY || body.len() < 40 || body[..8] != frame::MAGIC[..] {
            return Err(std::io::Error::other("not a DERP server key frame"));
        }
        let mut relay_key = [0u8; 32];
        relay_key.copy_from_slice(&body[8..40]);
        Ok((client, NodeKey::from_bytes(relay_key)))
    }

    /// Name this client's key and prove it with a box sealed by
    /// `proof_key`, which is the same key for an honest client.
    pub async fn send_info(&mut self, relay_key: &NodeKey, proof_key: &RelayKey) {
        let mut body = self.key.public().to_vec();
        body.extend(
            proof_key
                .seal_to(relay_key, br#"{"version":2,"CanAckPings":true}"#)
                .expect("sealing the client info"),
        );
        self.write_raw(frame::CLIENT_INFO, &body).await;
    }

    /// The whole handshake. An error means the relay turned the client
    /// away.
    pub async fn connect(io: S, key: RelayKey) -> std::io::Result<Self> {
        let (mut client, relay_key) = Self::dial(io, key).await?;
        let key = client.key.clone();
        client.send_info(&relay_key, &key).await;
        let (kind, body) = client.read_raw().await?;
        // Sealed by the relay for this client.
        let info = client.key.open_from(&relay_key, &body);
        match (kind, info) {
            (frame::SERVER_INFO, Some(_)) => Ok(client),
            _ => Err(std::io::Error::other("not a DERP server info frame")),
        }
    }

    pub async fn write_raw(&mut self, kind: u8, body: &[u8]) {
        // A relay that has hung up shows when the test reads.
        let _ = frame::write(&mut self.io, kind, body).await;
        let _ = self.io.flush().await;
    }

    pub async fn read_raw(&mut self) -> std::io::Result<(u8, Vec<u8>)> {
        let (kind, len) = frame::read_header(&mut self.io).await?;
        let mut body = vec![0u8; len.min(1 << 20)];
        self.io.read_exact(&mut body).await?;
        Ok((kind, body))
    }

    pub async fn send(&mut self, to: &NodeKey, data: &[u8]) {
        let mut body = to.as_bytes().to_vec();
        body.extend_from_slice(data);
        self.write_raw(frame::SEND_PACKET, &body).await;
    }

    /// The next frame.
    ///
    /// # Panics
    /// If the relay hung up or sent a frame that is not well formed.
    pub async fn recv(&mut self) -> Frame {
        let (kind, body) = self.read_raw().await.expect("the relay hung up");
        let key = |body: &[u8]| {
            let mut key = [0u8; 32];
            key.copy_from_slice(&body[..32]);
            NodeKey::from_bytes(key)
        };
        match kind {
            frame::RECV_PACKET => Frame::Packet {
                from: key(&body),
                data: body[32..].to_vec(),
            },
            frame::PEER_GONE => {
                assert_eq!(body.len(), 33);
                let reason = match body[32] {
                    0 => PeerGone::Disconnected,
                    1 => PeerGone::NotHere,
                    other => panic!("peer gone reason {other}"),
                };
                Frame::PeerGone(key(&body), reason)
            }
            frame::PONG => Frame::Pong(body.try_into().expect("8 bytes of pong")),
            frame::KEEP_ALIVE => Frame::KeepAlive,
            other => Frame::Other(other),
        }
    }

    /// Ping and wait for the pong: once it arrives the relay has handled
    /// everything this client sent before, and nothing else was waiting
    /// for the client.
    pub async fn settle(&mut self) {
        self.write_raw(frame::PING, b"settled!").await;
        assert_eq!(self.recv().await, Frame::Pong(*b"settled!"));
    }
}

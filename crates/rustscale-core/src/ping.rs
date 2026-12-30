//! Requests the server sends to one connected node.
//!
//! A map stream is the only way the server reaches a client, so a
//! request to a node travels as a `PingRequest` in a map response of
//! its own, and the client answers by calling the URL the request
//! names. This module only hands a request to the node's open streams;
//! whoever sends one waits for the answer itself.

use std::collections::HashMap;
use std::sync::Mutex;

use rustscale_types::NodeId;
use tokio::sync::mpsc;

/// How many requests wait for one stream to take them. A stream takes
/// one as soon as it is free to write, so more than a few waiting means
/// the client has stopped reading.
const WAITING_PER_STREAM: usize = 8;

/// A request for a node to call the server back: `tailcfg.PingRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ping {
    /// Where the client sends its answer. It has to be new for every
    /// request: a client answers a URL once and skips one it has seen.
    pub url: String,
    /// Whether the client answers over its Noise connection to this
    /// server, where the server knows which machine is speaking, rather
    /// than over plain HTTPS.
    pub url_is_noise: bool,
    /// What is asked. Empty asks only for a `HEAD` request to `url`;
    /// `c2n` asks the client to run `payload` as an HTTP request and
    /// `POST` the response to `url`, which it only does over Noise.
    pub types: String,
    /// The HTTP request of a `c2n` ping, as written on the wire.
    pub payload: Vec<u8>,
    /// Whether the client notes the request in its log.
    pub log: bool,
}

/// The open map streams, each with the requests it has yet to send.
#[derive(Debug, Default)]
pub(crate) struct Streams {
    open: Mutex<Open>,
}

#[derive(Debug, Default)]
struct Open {
    /// Numbers the streams, so that one closing removes only itself.
    opened: u64,
    by_node: HashMap<NodeId, Vec<(u64, mpsc::Sender<Ping>)>>,
}

impl Streams {
    fn open(&self) -> std::sync::MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Note a stream of `node` as open. The requests sent to the node
    /// while it is open arrive on the returned inbox.
    pub(crate) fn add(&self, node: NodeId) -> Inbox {
        let (tx, rx) = mpsc::channel(WAITING_PER_STREAM);
        let mut open = self.open();
        open.opened += 1;
        let stream = open.opened;
        open.by_node.entry(node).or_default().push((stream, tx));
        Inbox { stream, pings: rx }
    }

    pub(crate) fn remove(&self, node: NodeId, inbox: &Inbox) {
        let mut open = self.open();
        if let Some(streams) = open.by_node.get_mut(&node) {
            streams.retain(|(stream, _)| *stream != inbox.stream);
            if streams.is_empty() {
                open.by_node.remove(&node);
            }
        }
    }

    /// Hand `ping` to every open stream of `node`. Whether any took it.
    pub(crate) fn send(&self, node: NodeId, ping: &Ping) -> bool {
        let open = self.open();
        let Some(streams) = open.by_node.get(&node) else {
            return false;
        };
        let mut taken = false;
        for (_, stream) in streams {
            taken |= stream.try_send(ping.clone()).is_ok();
        }
        taken
    }
}

/// The requests one map stream has yet to send.
#[derive(Debug)]
pub(crate) struct Inbox {
    stream: u64,
    pings: mpsc::Receiver<Ping>,
}

impl Inbox {
    pub(crate) async fn next(&mut self) -> Ping {
        match self.pings.recv().await {
            Some(ping) => ping,
            // The stream was removed while it still waits; nothing more
            // comes.
            None => std::future::pending().await,
        }
    }
}

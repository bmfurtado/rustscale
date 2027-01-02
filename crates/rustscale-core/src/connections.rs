//! Which nodes have a map stream open, and when the others last had.

use std::collections::{BTreeSet, HashMap};
use std::sync::MutexGuard;
use std::time::SystemTime;

use rustscale_types::{Node, NodeId, UserId};

use crate::{CoreResult, Ping, Tailnet, ping, within};

/// The map streams of one node.
#[derive(Debug, Default)]
pub(crate) struct Streams {
    open: usize,
    /// When the last one ended. Ahead of what the store holds while that
    /// is being written, and of what was read from the store before.
    ended: Option<SystemTime>,
}

/// Whether a node is connected, and if not since when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Presence {
    pub online: bool,
    /// When a node that is not connected last was; `None` if it never
    /// was, and for one that is connected, which is seen now.
    pub last_seen: Option<SystemTime>,
}

impl Presence {
    pub const ONLINE: Self = Self {
        online: true,
        last_seen: None,
    };

    /// When the node was last connected, which is `now` while it is.
    pub fn seen_by(self, now: SystemTime) -> Option<SystemTime> {
        if self.online {
            Some(now)
        } else {
            self.last_seen
        }
    }
}

/// Keeps a node marked online; dropping it marks the stream closed.
#[derive(Debug)]
pub struct Connection {
    tailnet: Tailnet,
    node: NodeId,
    pings: ping::Inbox,
}

impl Connection {
    /// The next request to send the node on this stream; see
    /// [`Tailnet::send_ping`]. Waits until there is one, and loses none
    /// when it is dropped before that.
    pub async fn next_ping(&mut self) -> Ping {
        self.pings.next().await
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.tailnet.inner.pings.remove(self.node, &self.pings);
        self.tailnet.disconnect(self.node);
    }
}

impl Tailnet {
    fn connections(&self) -> MutexGuard<'_, HashMap<NodeId, Streams>> {
        let connections = self.inner.connections.lock();
        connections.unwrap_or_else(|e| e.into_inner())
    }

    /// Mark a node connected for as long as the returned guard lives.
    pub fn connect(&self, node: NodeId) -> Connection {
        self.connections().entry(node).or_default().open += 1;
        self.health().connected(node);
        self.stop_inactivity_timeout(node);
        let pings = self.inner.pings.add(node);
        self.notify_changed();
        Connection {
            tailnet: self.clone(),
            node,
            pings,
        }
    }

    /// Send a connected node a request to call the server back. It goes
    /// out on every map stream the node has open, at once and in a map
    /// response of its own. Returns false, and sends nothing later, when
    /// the node has no open stream or its streams have stopped taking
    /// requests. The answer is the caller's to wait for, at the URL the
    /// request names.
    pub fn send_ping(&self, node: NodeId, ping: Ping) -> bool {
        self.inner.pings.send(node, &ping)
    }

    pub fn is_online(&self, node: NodeId) -> bool {
        self.connections().get(&node).is_some_and(|s| s.open > 0)
    }

    /// Whether `node` is connected, and if not when it last was. Right
    /// also for a node read from the store a while ago.
    pub fn presence(&self, node: &Node) -> Presence {
        self.presences()(node)
    }

    /// [`presence`](Self::presence), for asking about many nodes: none
    /// connects or disconnects for as long as the answer is held.
    pub(crate) fn presences(&self) -> impl Fn(&Node) -> Presence {
        let connections = self.connections();
        move |node| match connections.get(&node.id) {
            Some(streams) if streams.open > 0 => Presence::ONLINE,
            streams => Presence {
                online: false,
                last_seen: streams.and_then(|s| s.ended).max(node.last_seen),
            },
        }
    }

    /// How many nodes have a map stream open.
    pub fn connected_nodes(&self) -> usize {
        self.connections().values().filter(|s| s.open > 0).count()
    }

    fn disconnect(&self, node: NodeId) {
        let now_offline = {
            let mut connections = self.connections();
            let streams = connections.entry(node).or_default();
            streams.open = streams.open.saturating_sub(1);
            (streams.open == 0).then(|| {
                let now = SystemTime::now();
                streams.ended = Some(now);
                now
            })
        };
        if let Some(at) = now_offline {
            {
                // Checked under the lock `connect` starts the session
                // under, so a node that connected in the meantime keeps
                // the session it has or is about to get.
                let mut health = self.health();
                if !self.is_online(node) {
                    health.disconnected(node);
                }
            }
            self.start_inactivity_timeout(node, self.inner.config.ephemeral_inactivity_timeout);
            let tailnet = self.clone();
            tokio::spawn(async move {
                if let Err(e) = tailnet.mark_nodes_seen(&[node], at).await {
                    tracing::warn!(node = node.0, error = %e, "noting when a node was last seen");
                }
            });
        }
        self.notify_changed();
    }

    /// Write down that the nodes connected now are. When a node
    /// disconnects that is written at once; this is for a server that
    /// stops with nodes connected, whether it is asked to or not.
    pub async fn note_connected_nodes(&self) -> CoreResult<()> {
        let connected: Vec<NodeId> = {
            let connections = self.connections();
            let open = connections.iter().filter(|(_, s)| s.open > 0);
            open.map(|(id, _)| *id).collect()
        };
        if connected.is_empty() {
            return Ok(());
        }
        self.mark_nodes_seen(&connected, SystemTime::now()).await
    }

    /// Write down that `nodes` were connected at `at`, and with them the
    /// users they belong to. No generation is bumped: whoever needs the
    /// time asks [`Self::presence`].
    async fn mark_nodes_seen(&self, nodes: &[NodeId], at: SystemTime) -> CoreResult<()> {
        let snapshot = self.snapshot().await?;
        let nodes: BTreeSet<NodeId> = nodes.iter().copied().collect();
        let users: BTreeSet<UserId> = (snapshot.nodes.iter().chain(&snapshot.waiting))
            .filter(|node| nodes.contains(&node.id))
            .filter_map(Node::person)
            .collect();
        let (nodes, users) = (Vec::from_iter(nodes), Vec::from_iter(users));
        within(&self.ctx(), async {
            Ok(self.store().mark_seen(&nodes, &users, at).await?)
        })
        .await
    }

    /// Forget the nodes that are neither connected nor among `nodes`, all
    /// there are.
    pub(crate) fn forget_deleted<'a>(&self, nodes: impl Iterator<Item = &'a Node>) {
        let stored: BTreeSet<NodeId> = nodes.map(|node| node.id).collect();
        let mut connections = self.connections();
        connections.retain(|id, streams| streams.open > 0 || stored.contains(id));
    }
}

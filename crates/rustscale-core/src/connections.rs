//! Which nodes have a map stream open.

use rustscale_types::NodeId;

use crate::{Ping, Tailnet, ping};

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
    /// Mark a node connected for as long as the returned guard lives.
    pub fn connect(&self, node: NodeId) -> Connection {
        *self
            .inner
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(node)
            .or_default() += 1;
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
        self.online()(node)
    }

    /// [`is_online`](Self::is_online), for asking about many nodes: none
    /// connects or disconnects for as long as the answer is held.
    pub(crate) fn online(&self) -> impl Fn(NodeId) -> bool {
        let connections = self.inner.connections.lock();
        let connections = connections.unwrap_or_else(|e| e.into_inner());
        move |node| connections.get(&node).is_some_and(|n| *n > 0)
    }

    /// How many nodes have a map stream open.
    pub fn connected_nodes(&self) -> usize {
        self.inner
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn disconnect(&self, node: NodeId) {
        let now_offline = {
            let mut conns = self
                .inner
                .connections
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let count = conns.entry(node).or_default();
            *count = count.saturating_sub(1);
            let offline = *count == 0;
            if offline {
                conns.remove(&node);
            }
            offline
        };
        if now_offline {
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
        }
        self.notify_changed();
    }
}

//! Ephemeral nodes are removed once they have been without a map stream
//! for a while.

use std::collections::HashMap;
use std::time::Duration;

use rustscale_plugin_api::PluginResult;
use rustscale_types::{Node, NodeId};

use crate::{CoreConfig, CoreError, CoreResult, Tailnet, within};

/// The running inactivity timeouts, one per node at most.
#[derive(Debug, Default)]
pub(crate) struct Inactive {
    /// Numbers the timeouts, so that one that has run out can tell
    /// whether it is still the node's current one.
    started: u64,
    timeouts: HashMap<NodeId, (u64, tokio::task::AbortHandle)>,
}

impl Tailnet {
    /// Start the inactivity timeout of every stored ephemeral node that
    /// has no map stream. Called once at startup: a node that was
    /// connected when the server stopped and never comes back would
    /// otherwise be kept for ever.
    pub async fn remove_inactive_ephemeral_nodes(&self) -> CoreResult<()> {
        // A client that was connected needs a moment to notice and dial
        // again, as one that has just registered does to connect.
        let timeout = self
            .inner
            .config
            .ephemeral_inactivity_timeout
            .max(CoreConfig::EPHEMERAL_FIRST_CONNECTION_GRACE);
        for node in self.store().list_nodes().await? {
            if node.ephemeral && !self.is_online(node.id) {
                self.start_inactivity_timeout(node.id, timeout);
            }
        }
        Ok(())
    }

    /// Remove `node` once `timeout` has passed, if it is ephemeral and
    /// has not opened a map stream by then. Replaces a timeout already
    /// running for the node.
    pub(crate) fn start_inactivity_timeout(&self, node: NodeId, timeout: Duration) {
        let mut inactive = self
            .inner
            .inactive
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Checked under the lock `connect` stops the timeout under, so a
        // node that connected in the meantime is left without one.
        if self.is_online(node) {
            return;
        }
        inactive.started += 1;
        let number = inactive.started;
        let tailnet = self.clone();
        let task = tokio::spawn(async move {
            // Most nodes are not ephemeral, and those need no timer. A
            // node that could not be read is given the whole timeout:
            // whether it is ephemeral is looked at again before it is
            // removed.
            let ephemeral = may_be_ephemeral(node, tailnet.store().get_node(node).await);
            if ephemeral {
                tokio::time::sleep(timeout).await;
            }
            // From here on a new map stream no longer stops this task
            // halfway. The removal looks once more whether the node has
            // a stream, but a stream that opens after that look still
            // loses the node, and is told so like any stream of a
            // deleted node: to that client the timeout ended just before
            // it came back.
            if !tailnet.inactivity_timeout_ended(node, number) || !ephemeral {
                return;
            }
            // Nothing else would remove the node later, so an attempt
            // abandoned for taking too long is made again.
            loop {
                match tailnet.remove_if_ephemeral(node).await {
                    Err(CoreError::TimedOut) => {}
                    Err(e) => {
                        tracing::warn!(node = node.0, error = %e, "removing ephemeral node");
                        break;
                    }
                    Ok(()) => break,
                }
            }
        });
        if let Some((_, replaced)) = inactive
            .timeouts
            .insert(node, (number, task.abort_handle()))
        {
            replaced.abort();
        }
    }

    pub(crate) fn stop_inactivity_timeout(&self, node: NodeId) {
        let stopped = self
            .inner
            .inactive
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .timeouts
            .remove(&node);
        if let Some((_, task)) = stopped {
            task.abort();
        }
    }

    /// Forget the timeout numbered `number`, which has run out. Returns
    /// whether it was still the node's current one.
    fn inactivity_timeout_ended(&self, node: NodeId, number: u64) -> bool {
        let mut inactive = self
            .inner
            .inactive
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match inactive.timeouts.get(&node) {
            Some((current, _)) if *current == number => {
                inactive.timeouts.remove(&node);
                true
            }
            _ => false,
        }
    }

    /// Remove `node` if it is ephemeral and has no map stream.
    pub(crate) async fn remove_if_ephemeral(&self, node: NodeId) -> CoreResult<()> {
        let removed = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            if let Some(n) = tx.get_node(node).await?
                && n.ephemeral
                && !self.is_online(node)
            {
                tx.delete_node(node).await?;
                return Ok(Some(tx));
            }
            Ok(None)
        })
        .await?;
        let Some(tx) = removed else {
            return Ok(());
        };
        self.save(tx, async move {
            tracing::info!(
                node = node.0,
                "ephemeral node removed after its inactivity timeout"
            );
        })
        .await
    }
}

/// Whether a node that has lost its last map stream needs an inactivity
/// timeout, going by what the store said of it. A node that could not
/// be read might be ephemeral, so it gets one.
pub(crate) fn may_be_ephemeral(node: NodeId, read: PluginResult<Option<Node>>) -> bool {
    match read {
        Ok(found) => found.is_some_and(|n| n.ephemeral),
        Err(e) => {
            tracing::warn!(node = node.0, error = %e, "reading a disconnected node");
            true
        }
    }
}

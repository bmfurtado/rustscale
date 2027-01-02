//! Peers as they are written to clients, shared by all map streams.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use rustscale_core::{NetMap, Presence, key_expired};
use rustscale_types::{IpNet, Node, NodeId};

use super::{routes_of, ts_node};
use crate::tailcfg;

/// Each node as its peers were last told of it.
///
/// Most nodes look the same to all their peers, and most changes are to
/// one node. So a peer is written once per change, not once for every
/// device that sees it, and two maps that hold the same peer hold the
/// same [`Arc`], which tells them apart from a changed one at a glance.
///
/// This only saves work. A peer that some devices see differently, as
/// when a policy gives them other routes, is written again for them.
#[derive(Debug)]
pub(crate) struct WrittenPeers {
    written: RwLock<HashMap<NodeId, Written>>,
    /// Counts the changes that have map streams build new maps.
    changes: tokio::sync::watch::Receiver<u64>,
    /// The change after which peers no map holds were last looked for,
    /// or one before it.
    swept: AtomicU64,
}

/// A peer as it was written, with all that it was written from.
#[derive(Debug)]
struct Written {
    node: Arc<Node>,
    presence: Presence,
    expired: bool,
    routes: Vec<IpNet>,
    capabilities: BTreeMap<String, Vec<serde_json::Value>>,
    peer: Arc<tailcfg::Node>,
}

/// What one map says of a peer.
struct Seen<'a> {
    node: &'a Arc<Node>,
    presence: Presence,
    expired: bool,
    routes: &'a [IpNet],
    capabilities: Option<&'a BTreeMap<String, Vec<serde_json::Value>>>,
}

impl Seen<'_> {
    /// Whether `written` says all of this, as far as can be told without
    /// reading the node itself.
    fn is_around(&self, written: &Written) -> bool {
        self.presence == written.presence
            && self.expired == written.expired
            && self.routes == written.routes
            && match self.capabilities {
                Some(capabilities) => *capabilities == written.capabilities,
                None => written.capabilities.is_empty(),
            }
    }

    fn write(&self, netmap: &NetMap, now: SystemTime) -> Written {
        let mut peer = ts_node(
            Node::clone(self.node),
            netmap.fqdn(self.node),
            self.routes,
            self.routes,
            self.presence,
            now,
        );
        let capabilities = self.capabilities.cloned().unwrap_or_default();
        peer.cap_map.clone_from(&capabilities);
        Written {
            node: Arc::clone(self.node),
            presence: self.presence,
            expired: self.expired,
            routes: self.routes.to_vec(),
            capabilities,
            peer: Arc::new(peer),
        }
    }
}

impl WrittenPeers {
    /// For the maps of a tailnet whose changes `changes` counts.
    pub(crate) fn new(changes: tokio::sync::watch::Receiver<u64>) -> Self {
        Self {
            written: RwLock::default(),
            changes,
            swept: AtomicU64::new(0),
        }
    }

    /// The peers in `netmap` as clients are sent them, sorted by id.
    pub(super) fn of(&self, netmap: &NetMap, now: SystemTime) -> Vec<Arc<tailcfg::Node>> {
        let seen: Vec<Seen<'_>> = netmap
            .peers
            .iter()
            .map(|(node, presence)| Seen {
                node,
                presence: *presence,
                expired: key_expired(node, now),
                routes: routes_of(netmap, node.id),
                capabilities: netmap.peer_capabilities.get(&node.id),
            })
            .collect();

        // Poisoned or not, every entry is whole: each is put in place by
        // a single assignment.
        let written = self.written.read().unwrap_or_else(|e| e.into_inner());
        let found: Vec<Option<Arc<tailcfg::Node>>> = seen
            .iter()
            .map(|seen| {
                let written = written.get(&seen.node.id)?;
                (Arc::ptr_eq(seen.node, &written.node) && seen.is_around(written))
                    .then(|| Arc::clone(&written.peer))
            })
            .collect();
        // A peer that no map holds any more is of no use: nodes that
        // were deleted do not pile up here. They are looked for by the
        // first map built after each change, not by every stream's: the
        // table is the whole tailnet's, and most maps hold a part of it.
        // One that a stream still held then goes after the next change.
        let unused = |written: &Written| Arc::strong_count(&written.peer) == 1;
        let change = *self.changes.borrow();
        let some_unused =
            self.swept.swap(change, Ordering::Relaxed) != change && written.values().any(unused);
        drop(written);

        let mut peers: Vec<Arc<tailcfg::Node>> = if found.iter().all(Option::is_some) {
            if some_unused {
                let mut written = self.written.write().unwrap_or_else(|e| e.into_inner());
                written.retain(|_, written| !unused(written));
            }
            found.into_iter().flatten().collect()
        } else {
            let mut written = self.written.write().unwrap_or_else(|e| e.into_inner());
            let peers = seen
                .iter()
                .zip(found)
                .map(|(seen, found)| {
                    found.unwrap_or_else(|| Self::write(&mut written, seen, netmap, now))
                })
                .collect();
            written.retain(|_, written| !unused(written));
            peers
        };
        peers.sort_by_key(|peer| peer.id);
        peers
    }

    /// `seen` as written, by another stream if one got here first.
    fn write(
        written: &mut HashMap<NodeId, Written>,
        seen: &Seen<'_>,
        netmap: &NetMap,
        now: SystemTime,
    ) -> Arc<tailcfg::Node> {
        // After the tailnet is read in full every node is a new one,
        // also the ones that did not change.
        if let Some(written) = written.get_mut(&seen.node.id)
            && seen.is_around(written)
            && (Arc::ptr_eq(seen.node, &written.node) || *seen.node == written.node)
        {
            written.node = Arc::clone(seen.node);
            return Arc::clone(&written.peer);
        }
        let new = seen.write(netmap, now);
        let peer = Arc::clone(&new.peer);
        written.insert(seen.node.id, new);
        peer
    }
}

#[cfg(test)]
impl WrittenPeers {
    pub(super) fn len(&self) -> usize {
        self.written.read().unwrap().len()
    }
}

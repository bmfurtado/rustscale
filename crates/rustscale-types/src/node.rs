//! Users and nodes: the core records of a tailnet.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::{MachineKey, NodeKey};

/// Stable numeric id of a user, assigned by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UserId(pub u64);

/// Stable numeric id of a node, assigned by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeId(pub u64);

/// A person (or service identity) that owns nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    /// Unique login name, e.g. `alice` or `alice@example.com`.
    pub name: String,
}

/// A device registered on the tailnet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    pub user: UserId,
    pub hostname: String,
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// ACL tags such as `tag:server`. A tagged node is owned by its tags,
    /// not by `user`, for policy purposes.
    pub tags: BTreeSet<String>,
}

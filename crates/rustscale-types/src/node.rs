//! Users, nodes and pre-auth keys: the records of a tailnet.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::{DiscoKey, MachineKey, NodeKey};

/// Stable numeric id of a user, assigned by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UserId(pub u64);

/// Stable numeric id of a node, assigned by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeId(pub u64);

/// Stable numeric id of a pre-auth key, assigned by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AuthKeyId(pub u64);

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
    /// The name the device reports for itself, reduced to a DNS label.
    /// Several nodes may share one.
    pub hostname: String,
    /// The DNS label this node is known by: its name in MagicDNS is
    /// `<given_name>.<base domain>`. Unique among all nodes. Follows
    /// `hostname`, with a numeric suffix when another node has the name.
    pub given_name: String,
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub disco_key: Option<DiscoKey>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// ACL tags such as `tag:server`. A tagged node is owned by its tags,
    /// not by `user`, for policy purposes.
    pub tags: BTreeSet<String>,
    /// Addresses where the client may be reachable, as it reported them.
    pub endpoints: Vec<SocketAddr>,
    /// The client's `Hostinfo`, kept verbatim and passed to peers.
    pub hostinfo: Option<serde_json::Value>,
    /// Deleted when it goes offline, instead of being kept.
    pub ephemeral: bool,
    pub created_at: SystemTime,
    /// When the node key expires; `None` means it never does.
    pub key_expiry: Option<SystemTime>,
}

/// A pre-auth key as stored. The secret part is only ever kept hashed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthKey {
    pub id: AuthKeyId,
    /// Public, unique lookup part of the key (not secret).
    pub prefix: String,
    /// SHA-256 of the secret part.
    pub secret_hash: [u8; 32],
    pub user: UserId,
    pub reusable: bool,
    pub ephemeral: bool,
    pub used: bool,
    pub tags: BTreeSet<String>,
    pub created_at: SystemTime,
    pub expires_at: Option<SystemTime>,
}

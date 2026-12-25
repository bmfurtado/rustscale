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
    /// Login name, e.g. `alice` or `alice@example.com`. Unique among
    /// local users; users from an identity provider may share a name and
    /// are told apart by `provider_id`.
    pub name: String,
    /// Identity at an external provider: the OIDC issuer, a `/`, and the
    /// subject. `None` for a user created locally. This, never the name
    /// or email, decides which user a login belongs to.
    pub provider_id: Option<String>,
    pub display_name: Option<String>,
    /// Email as last reported by the provider, kept only if verified
    /// (or if the provider is configured not to require that).
    pub email: Option<String>,
    pub profile_pic_url: Option<String>,
}

impl User {
    /// A locally created user with only a name.
    pub fn local(id: UserId, name: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            provider_id: None,
            display_name: None,
            email: None,
            profile_pic_url: None,
        }
    }

    /// The account this user is known by: to peers (`tailscale whois`,
    /// `Tailscale-User-Login`), in listings and in the access policy, all
    /// of which decide things on it. For a user from an identity provider
    /// it is the email the provider vouched for, else the provider id;
    /// never [`name`](Self::name), which they chose at the provider and
    /// which may equal a local user's or another provider user's.
    pub fn login_name(&self) -> &str {
        self.email
            .as_deref()
            .or(self.provider_id.as_deref())
            .unwrap_or(&self.name)
    }
}

/// What an identity provider says about a user at login. Stored on the
/// user and refreshed every time they log in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfile {
    /// See [`User::provider_id`].
    pub provider_id: String,
    pub name: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub profile_pic_url: Option<String>,
}

/// A device registered on the tailnet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    pub user: UserId,
    pub hostname: String,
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

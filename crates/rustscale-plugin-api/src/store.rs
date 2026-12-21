use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use rustscale_types::{MachineKey, Node, NodeId, NodeKey, User, UserId};

use crate::{PluginResult, async_trait};

/// Fields needed to create a node; the store assigns the id.
#[derive(Debug, Clone)]
pub struct NewNode {
    pub user: UserId,
    pub hostname: String,
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub tags: BTreeSet<String>,
}

/// Persistent tailnet state. Implementations: in-memory (tests), SQLite,
/// Postgres. The core is the only caller; front ends go through the core.
#[async_trait]
pub trait Store: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    /// Fails with [`crate::PluginError::Conflict`] if the name is taken.
    async fn create_user(&self, name: &str) -> PluginResult<User>;
    async fn get_user(&self, id: UserId) -> PluginResult<Option<User>>;
    async fn list_users(&self) -> PluginResult<Vec<User>>;

    /// Fails with [`crate::PluginError::Conflict`] if the machine key is
    /// already registered.
    async fn create_node(&self, node: NewNode) -> PluginResult<Node>;
    async fn update_node(&self, node: Node) -> PluginResult<()>;
    async fn get_node(&self, id: NodeId) -> PluginResult<Option<Node>>;
    async fn node_by_machine_key(&self, key: &MachineKey) -> PluginResult<Option<Node>>;
    async fn list_nodes(&self) -> PluginResult<Vec<Node>>;
    /// Returns whether a node was deleted.
    async fn delete_node(&self, id: NodeId) -> PluginResult<bool>;
}

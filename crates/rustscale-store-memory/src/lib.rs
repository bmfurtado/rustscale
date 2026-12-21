//! An in-memory [`Store`]. State is lost on restart; meant for tests and
//! for the conformance harness.

use std::collections::BTreeMap;
use std::sync::Mutex;

use rustscale_plugin_api::{NewNode, PluginError, PluginResult, Store, async_trait};
use rustscale_types::{MachineKey, Node, NodeId, User, UserId};

#[derive(Debug, Default)]
struct State {
    next_user: u64,
    next_node: u64,
    users: BTreeMap<UserId, User>,
    nodes: BTreeMap<NodeId, Node>,
}

#[derive(Debug, Default)]
pub struct MemoryStore {
    // A std Mutex is fine: no lock is held across an await point.
    state: Mutex<State>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A panic while holding the lock cannot leave State half-updated in a
        // way later calls would misread, so recover from poisoning.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl Store for MemoryStore {
    fn name(&self) -> &'static str {
        "memory"
    }

    async fn create_user(&self, name: &str) -> PluginResult<User> {
        let mut s = self.lock();
        if s.users.values().any(|u| u.name == name) {
            return Err(PluginError::Conflict(format!("user {name:?} exists")));
        }
        s.next_user += 1;
        let user = User {
            id: UserId(s.next_user),
            name: name.to_owned(),
        };
        s.users.insert(user.id, user.clone());
        Ok(user)
    }

    async fn get_user(&self, id: UserId) -> PluginResult<Option<User>> {
        Ok(self.lock().users.get(&id).cloned())
    }

    async fn list_users(&self) -> PluginResult<Vec<User>> {
        Ok(self.lock().users.values().cloned().collect())
    }

    async fn create_node(&self, new: NewNode) -> PluginResult<Node> {
        let mut s = self.lock();
        if !s.users.contains_key(&new.user) {
            return Err(PluginError::NotFound(format!("user {}", new.user.0)));
        }
        if s.nodes.values().any(|n| n.machine_key == new.machine_key) {
            return Err(PluginError::Conflict(format!(
                "{} already registered",
                new.machine_key
            )));
        }
        s.next_node += 1;
        let node = Node {
            id: NodeId(s.next_node),
            user: new.user,
            hostname: new.hostname,
            machine_key: new.machine_key,
            node_key: new.node_key,
            ipv4: new.ipv4,
            ipv6: new.ipv6,
            tags: new.tags,
        };
        s.nodes.insert(node.id, node.clone());
        Ok(node)
    }

    async fn update_node(&self, node: Node) -> PluginResult<()> {
        let mut s = self.lock();
        match s.nodes.get_mut(&node.id) {
            Some(slot) => {
                *slot = node;
                Ok(())
            }
            None => Err(PluginError::NotFound(format!("node {}", node.id.0))),
        }
    }

    async fn get_node(&self, id: NodeId) -> PluginResult<Option<Node>> {
        Ok(self.lock().nodes.get(&id).cloned())
    }

    async fn node_by_machine_key(&self, key: &MachineKey) -> PluginResult<Option<Node>> {
        Ok(self
            .lock()
            .nodes
            .values()
            .find(|n| &n.machine_key == key)
            .cloned())
    }

    async fn list_nodes(&self) -> PluginResult<Vec<Node>> {
        Ok(self.lock().nodes.values().cloned().collect())
    }

    async fn delete_node(&self, id: NodeId) -> PluginResult<bool> {
        Ok(self.lock().nodes.remove(&id).is_some())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use rustscale_types::NodeKey;

    use super::*;

    fn new_node(user: UserId, byte: u8) -> NewNode {
        NewNode {
            user,
            hostname: format!("host{byte}"),
            machine_key: MachineKey::from_bytes([byte; 32]),
            node_key: NodeKey::from_bytes([byte; 32]),
            ipv4: None,
            ipv6: None,
            tags: BTreeSet::new(),
        }
    }

    #[tokio::test]
    async fn users_get_sequential_ids_and_unique_names() {
        let store = MemoryStore::new();
        let alice = store.create_user("alice").await.unwrap();
        let bob = store.create_user("bob").await.unwrap();
        assert_eq!((alice.id, bob.id), (UserId(1), UserId(2)));
        assert!(matches!(
            store.create_user("alice").await,
            Err(PluginError::Conflict(_))
        ));
        assert_eq!(store.list_users().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn node_lifecycle() {
        let store = MemoryStore::new();
        let alice = store.create_user("alice").await.unwrap();
        let mut node = store.create_node(new_node(alice.id, 1)).await.unwrap();

        let found = store
            .node_by_machine_key(&MachineKey::from_bytes([1; 32]))
            .await
            .unwrap();
        assert_eq!(found.as_ref(), Some(&node));

        node.hostname = "renamed".into();
        store.update_node(node.clone()).await.unwrap();
        assert_eq!(
            store.get_node(node.id).await.unwrap().unwrap().hostname,
            "renamed"
        );

        assert!(store.delete_node(node.id).await.unwrap());
        assert!(!store.delete_node(node.id).await.unwrap());
        assert!(store.list_nodes().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn node_creation_validates_user_and_machine_key() {
        let store = MemoryStore::new();
        assert!(matches!(
            store.create_node(new_node(UserId(42), 1)).await,
            Err(PluginError::NotFound(_))
        ));
        let alice = store.create_user("alice").await.unwrap();
        store.create_node(new_node(alice.id, 1)).await.unwrap();
        assert!(matches!(
            store.create_node(new_node(alice.id, 1)).await,
            Err(PluginError::Conflict(_))
        ));
    }
}

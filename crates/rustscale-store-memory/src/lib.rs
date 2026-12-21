//! An in-memory [`Store`]. State is lost on restart; meant for tests and
//! for the conformance harness.

use std::collections::BTreeMap;
use std::sync::Mutex;

use rustscale_plugin_api::{NewAuthKey, NewNode, PluginError, PluginResult, Store, async_trait};
use rustscale_types::{AuthKey, AuthKeyId, MachineKey, Node, NodeId, NodeKey, User, UserId};

#[derive(Debug, Default)]
struct State {
    next_user: u64,
    next_node: u64,
    next_key: u64,
    users: BTreeMap<UserId, User>,
    nodes: BTreeMap<NodeId, Node>,
    auth_keys: BTreeMap<AuthKeyId, AuthKey>,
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
        // Every mutation below is a single insert or field write, so a panic
        // while locked cannot leave State half-updated: recover from poison.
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

    async fn user_by_name(&self, name: &str) -> PluginResult<Option<User>> {
        Ok(self.lock().users.values().find(|u| u.name == name).cloned())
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
            disco_key: new.disco_key,
            ipv4: new.ipv4,
            ipv6: new.ipv6,
            tags: new.tags,
            endpoints: new.endpoints,
            hostinfo: new.hostinfo,
            ephemeral: new.ephemeral,
            created_at: new.created_at,
            key_expiry: new.key_expiry,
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

    async fn node_by_node_key(&self, key: &NodeKey) -> PluginResult<Option<Node>> {
        Ok(self
            .lock()
            .nodes
            .values()
            .find(|n| &n.node_key == key)
            .cloned())
    }

    async fn list_nodes(&self) -> PluginResult<Vec<Node>> {
        Ok(self.lock().nodes.values().cloned().collect())
    }

    async fn delete_node(&self, id: NodeId) -> PluginResult<bool> {
        Ok(self.lock().nodes.remove(&id).is_some())
    }

    async fn create_auth_key(&self, new: NewAuthKey) -> PluginResult<AuthKey> {
        let mut s = self.lock();
        if !s.users.contains_key(&new.user) {
            return Err(PluginError::NotFound(format!("user {}", new.user.0)));
        }
        if s.auth_keys.values().any(|k| k.prefix == new.prefix) {
            return Err(PluginError::Conflict("auth key prefix exists".into()));
        }
        s.next_key += 1;
        let key = AuthKey {
            id: AuthKeyId(s.next_key),
            prefix: new.prefix,
            secret_hash: new.secret_hash,
            user: new.user,
            reusable: new.reusable,
            ephemeral: new.ephemeral,
            used: false,
            tags: new.tags,
            created_at: new.created_at,
            expires_at: new.expires_at,
        };
        s.auth_keys.insert(key.id, key.clone());
        Ok(key)
    }

    async fn auth_key_by_prefix(&self, prefix: &str) -> PluginResult<Option<AuthKey>> {
        Ok(self
            .lock()
            .auth_keys
            .values()
            .find(|k| k.prefix == prefix)
            .cloned())
    }

    async fn list_auth_keys(&self) -> PluginResult<Vec<AuthKey>> {
        Ok(self.lock().auth_keys.values().cloned().collect())
    }

    async fn mark_auth_key_used(&self, id: AuthKeyId) -> PluginResult<bool> {
        let mut s = self.lock();
        let key = s
            .auth_keys
            .get_mut(&id)
            .ok_or_else(|| PluginError::NotFound(format!("auth key {}", id.0)))?;
        Ok(!std::mem::replace(&mut key.used, true))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::SystemTime;

    use super::*;

    fn new_node(user: UserId, byte: u8) -> NewNode {
        NewNode {
            user,
            hostname: format!("host{byte}"),
            machine_key: MachineKey::from_bytes([byte; 32]),
            node_key: NodeKey::from_bytes([byte; 32]),
            disco_key: None,
            ipv4: None,
            ipv6: None,
            tags: BTreeSet::new(),
            endpoints: vec![],
            hostinfo: None,
            ephemeral: false,
            created_at: SystemTime::UNIX_EPOCH,
            key_expiry: None,
        }
    }

    fn new_key(user: UserId, prefix: &str) -> NewAuthKey {
        NewAuthKey {
            prefix: prefix.into(),
            secret_hash: [0; 32],
            user,
            reusable: false,
            ephemeral: false,
            tags: BTreeSet::new(),
            created_at: SystemTime::UNIX_EPOCH,
            expires_at: None,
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
        assert_eq!(store.user_by_name("bob").await.unwrap(), Some(bob));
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
        let found = store
            .node_by_node_key(&NodeKey::from_bytes([1; 32]))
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

    #[tokio::test]
    async fn auth_key_can_be_marked_used_only_once() {
        let store = MemoryStore::new();
        let alice = store.create_user("alice").await.unwrap();
        let key = store
            .create_auth_key(new_key(alice.id, "abc"))
            .await
            .unwrap();
        assert!(matches!(
            store.create_auth_key(new_key(alice.id, "abc")).await,
            Err(PluginError::Conflict(_))
        ));
        assert_eq!(
            store.auth_key_by_prefix("abc").await.unwrap().map(|k| k.id),
            Some(key.id)
        );
        assert!(store.mark_auth_key_used(key.id).await.unwrap());
        assert!(!store.mark_auth_key_used(key.id).await.unwrap());
        assert!(store.auth_key_by_prefix("abc").await.unwrap().unwrap().used);
    }
}

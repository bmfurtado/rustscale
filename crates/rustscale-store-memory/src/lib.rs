//! An in-memory [`Store`]. State is lost on restart; meant for tests and
//! for the conformance harness.

use std::collections::BTreeMap;
use std::sync::Mutex;

use rustscale_plugin_api::{NewAuthKey, NewNode, PluginError, PluginResult, Store, async_trait};
use rustscale_types::{
    AuthKey, AuthKeyId, MachineKey, Node, NodeId, NodeKey, ProviderIdentity, User, UserId,
    UserProfile,
};

#[derive(Debug, Default)]
struct State {
    next_user: u64,
    next_node: u64,
    next_key: u64,
    users: BTreeMap<UserId, User>,
    nodes: BTreeMap<NodeId, Node>,
    auth_keys: BTreeMap<AuthKeyId, AuthKey>,
    policy: Option<String>,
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
        if s.users
            .values()
            .any(|u| u.provider.is_none() && u.name == name)
        {
            return Err(PluginError::Conflict(format!("user {name:?} exists")));
        }
        s.next_user += 1;
        let user = User::local(UserId(s.next_user), name);
        s.users.insert(user.id, user.clone());
        Ok(user)
    }

    async fn get_user(&self, id: UserId) -> PluginResult<Option<User>> {
        Ok(self.lock().users.get(&id).cloned())
    }

    async fn user_by_name(&self, name: &str) -> PluginResult<Option<User>> {
        let s = self.lock();
        let mut named = s.users.values().filter(|u| u.name == name);
        if let Some(local) = named.clone().find(|u| u.provider.is_none()) {
            return Ok(Some(local.clone()));
        }
        match (named.next(), named.next()) {
            (first, None) => Ok(first.cloned()),
            _ => Err(PluginError::Conflict(format!(
                "several users are named {name:?}"
            ))),
        }
    }

    async fn user_by_provider_identity(
        &self,
        identity: &ProviderIdentity,
    ) -> PluginResult<Option<User>> {
        let s = self.lock();
        let found = s
            .users
            .values()
            .find(|u| u.provider.as_ref() == Some(identity));
        Ok(found.cloned())
    }

    async fn upsert_provider_user(&self, profile: UserProfile) -> PluginResult<User> {
        let mut s = self.lock();
        let existing = s
            .users
            .values()
            .find(|u| u.provider.as_ref() == Some(&profile.identity))
            .map(|u| u.id);
        let id = existing.unwrap_or_else(|| {
            s.next_user += 1;
            UserId(s.next_user)
        });
        let user = User {
            id,
            name: profile.name,
            provider: Some(profile.identity),
            display_name: profile.display_name,
            email: profile.email,
            profile_pic_url: profile.profile_pic_url,
        };
        s.users.insert(id, user.clone());
        Ok(user)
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

    async fn policy(&self) -> PluginResult<Option<String>> {
        Ok(self.lock().policy.clone())
    }

    async fn set_policy(&self, text: Option<&str>) -> PluginResult<()> {
        self.lock().policy = text.map(str::to_owned);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustscale_plugin_api::testing::store as suite;

    use super::*;

    #[tokio::test]
    async fn policy_text_is_kept_verbatim() {
        suite::policy_text_is_kept_verbatim(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn users_get_sequential_ids_and_unique_names() {
        suite::users_get_sequential_ids_and_unique_names(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn provider_users_are_matched_only_by_issuer_and_subject() {
        suite::provider_users_are_matched_only_by_issuer_and_subject(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn provider_user_profile_is_refreshed_on_login() {
        suite::provider_user_profile_is_refreshed_on_login(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn names_shared_by_provider_users_are_ambiguous() {
        suite::names_shared_by_provider_users_are_ambiguous(&MemoryStore::new()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_first_logins_share_one_user() {
        suite::concurrent_first_logins_share_one_user(Arc::new(MemoryStore::new())).await;
    }

    #[tokio::test]
    async fn node_lifecycle() {
        suite::node_lifecycle(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn node_fields_round_trip() {
        suite::node_fields_round_trip(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn node_creation_validates_user_and_machine_key() {
        suite::node_creation_validates_user_and_machine_key(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn node_ids_are_never_reused() {
        suite::node_ids_are_never_reused(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn auth_key_lifecycle() {
        suite::auth_key_lifecycle(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn auth_key_can_be_marked_used_only_once() {
        suite::auth_key_can_be_marked_used_only_once(&MemoryStore::new()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_use_of_a_key_has_one_winner() {
        suite::concurrent_use_of_a_key_has_one_winner(Arc::new(MemoryStore::new())).await;
    }
}

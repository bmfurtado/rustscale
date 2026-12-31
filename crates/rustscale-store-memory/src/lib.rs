//! An in-memory [`Store`]. State is lost on restart; meant for tests and
//! for the conformance harness.
//!
//! A transaction works on a copy of the state and swaps it in on commit.
//! One gate serialises transactions with each other and with every other
//! call, so the copy cannot go stale.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use rustscale_plugin_api::{
    LocalProfile, NewAuthKey, NewNode, NewOAuthClient, NewWebSession, PluginError, PluginResult,
    SshCheckProof, Store, Transaction, WebSession, WebSessionId, async_trait,
};
use rustscale_types::{
    Actor, ApiToken, AuthKey, AuthKeyId, MachineKey, Node, NodeId, NodeKey, OAuthClient,
    OAuthClientId, PersonalToken, ProviderIdentity, Role, TailnetSettings, User, UserId,
    UserProfile,
};

#[derive(Debug, Default, Clone)]
struct State {
    next_user: u64,
    next_node: u64,
    next_key: u64,
    next_client: u64,
    users: BTreeMap<UserId, User>,
    nodes: BTreeMap<NodeId, Node>,
    auth_keys: BTreeMap<AuthKeyId, AuthKey>,
    oauth_clients: BTreeMap<OAuthClientId, OAuthClient>,
    api_tokens: BTreeMap<String, ApiToken>,
    personal_tokens: BTreeMap<String, PersonalToken>,
    ssh_check_proofs: BTreeMap<(NodeId, NodeId), SshCheckProof>,
    next_web_session: u64,
    web_sessions: BTreeMap<WebSessionId, WebSession>,
    policy: Option<String>,
    policy_version: u64,
    settings: TailnetSettings,
    generation: u64,
}

type Gate = tokio::sync::Mutex<()>;

const PROVIDER_PROFILES: &str = "a user from an identity provider is described by the provider";
const LOCAL_LOGIN: &str = "nobody logs in as a local user";
const PROVIDER_NAMES: &str = "a user from an identity provider is named by the provider";

#[derive(Debug, Default)]
pub struct MemoryStore {
    /// The committed state, or for a transaction its working copy.
    // A std Mutex is fine: it is never held across an await point.
    state: Arc<Mutex<State>>,
    /// Held by the open transaction for its lifetime, and by every other
    /// call for its duration.
    gate: Arc<Gate>,
    /// Set when this value is a transaction.
    tx: Option<OpenTransaction>,
}

#[derive(Debug)]
struct OpenTransaction {
    /// Where the working copy goes on commit.
    committed: Arc<Mutex<State>>,
    _gate: tokio::sync::OwnedMutexGuard<()>,
}

/// The state, locked, with the gate held if the caller is not the open
/// transaction.
struct Locked<'a> {
    state: MutexGuard<'a, State>,
    _gate: Option<tokio::sync::MutexGuard<'a, ()>>,
}

impl std::ops::Deref for Locked<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        &self.state
    }
}

impl std::ops::DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

fn lock_state(state: &Mutex<State>) -> MutexGuard<'_, State> {
    // Every mutation is a single insert or field write, so a panic while
    // locked cannot leave State half-updated: recover from poison.
    state.lock().unwrap_or_else(|e| e.into_inner())
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    async fn lock(&self) -> Locked<'_> {
        let gate = match self.tx {
            Some(_) => None,
            None => Some(self.gate.lock().await),
        };
        Locked {
            state: lock_state(&self.state),
            _gate: gate,
        }
    }
}

#[async_trait]
impl Store for MemoryStore {
    fn name(&self) -> &'static str {
        "memory"
    }

    async fn begin(&self) -> PluginResult<Box<dyn Transaction>> {
        if self.tx.is_some() {
            return Err(PluginError::Invalid("transactions do not nest".into()));
        }
        let gate = Arc::clone(&self.gate).lock_owned().await;
        let copy = lock_state(&self.state).clone();
        Ok(Box::new(MemoryStore {
            state: Arc::new(Mutex::new(copy)),
            gate: Arc::clone(&self.gate),
            tx: Some(OpenTransaction {
                committed: Arc::clone(&self.state),
                _gate: gate,
            }),
        }))
    }

    async fn create_user(&self, name: &str) -> PluginResult<User> {
        let mut s = self.lock().await;
        if s.users
            .values()
            .any(|u| u.provider.is_local() && u.name == name)
        {
            return Err(PluginError::Conflict(format!("user {name:?} exists")));
        }
        s.next_user += 1;
        let user = User {
            created_at: Some(SystemTime::now()),
            ..User::local(UserId(s.next_user), name)
        };
        s.users.insert(user.id, user.clone());
        Ok(user)
    }

    async fn get_user(&self, id: UserId) -> PluginResult<Option<User>> {
        Ok(self.lock().await.users.get(&id).cloned())
    }

    async fn user_by_name(&self, name: &str) -> PluginResult<Option<User>> {
        let s = self.lock().await;
        let mut named = s.users.values().filter(|u| u.name == name);
        if let Some(local) = named.clone().find(|u| u.provider.is_local()) {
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
        let s = self.lock().await;
        let found = s.users.values().find(|u| u.provider == *identity);
        Ok(found.cloned())
    }

    async fn upsert_provider_user(&self, profile: UserProfile) -> PluginResult<User> {
        if profile.identity.is_local() {
            return Err(PluginError::Invalid(LOCAL_LOGIN.into()));
        }
        let mut s = self.lock().await;
        let existing = s
            .users
            .values()
            .find(|u| u.provider == profile.identity)
            .map(|u| u.id);
        let (role, created_at) = existing.map_or_else(
            || (Role::Member, Some(SystemTime::now())),
            |id| (s.users[&id].role, s.users[&id].created_at),
        );
        let id = existing.unwrap_or_else(|| {
            s.next_user += 1;
            UserId(s.next_user)
        });
        let user = User {
            id,
            name: profile.name,
            provider: profile.identity,
            display_name: profile.display_name,
            email: profile.email,
            profile_pic_url: profile.profile_pic_url,
            role,
            created_at,
        };
        s.users.insert(id, user.clone());
        Ok(user)
    }

    async fn list_users(&self) -> PluginResult<Vec<User>> {
        Ok(self.lock().await.users.values().cloned().collect())
    }

    async fn set_user_role(&self, id: UserId, role: Role) -> PluginResult<()> {
        let mut s = self.lock().await;
        match s.users.get_mut(&id) {
            Some(user) => user.role = role,
            None => return Err(PluginError::NotFound(format!("user {}", id.0))),
        }
        if !role.opens_console() {
            s.web_sessions.retain(|_, session| session.user != id);
        }
        if !role.has_personal_tokens() {
            s.personal_tokens.retain(|_, token| token.user != id);
        }
        Ok(())
    }

    async fn rename_user(&self, id: UserId, name: &str) -> PluginResult<User> {
        let mut s = self.lock().await;
        let taken = s
            .users
            .values()
            .any(|u| u.id != id && u.provider.is_local() && u.name == name);
        let user = s
            .users
            .get_mut(&id)
            .ok_or_else(|| PluginError::NotFound(format!("user {}", id.0)))?;
        if !user.described_by_administrator() {
            return Err(PluginError::Invalid(PROVIDER_NAMES.into()));
        }
        if taken {
            return Err(PluginError::Conflict(format!("user {name:?} exists")));
        }
        name.clone_into(&mut user.name);
        Ok(user.clone())
    }

    async fn set_user_profile(&self, id: UserId, profile: LocalProfile) -> PluginResult<User> {
        let mut s = self.lock().await;
        let user = s
            .users
            .get_mut(&id)
            .ok_or_else(|| PluginError::NotFound(format!("user {}", id.0)))?;
        if !user.described_by_administrator() {
            return Err(PluginError::Invalid(PROVIDER_PROFILES.into()));
        }
        user.display_name = profile.display_name;
        user.email = profile.email;
        user.profile_pic_url = profile.profile_pic_url;
        Ok(user.clone())
    }

    async fn delete_user(&self, id: UserId) -> PluginResult<bool> {
        let mut s = self.lock().await;
        if s.nodes.values().any(|n| n.user == Some(id))
            || s.auth_keys
                .values()
                .any(|k| k.user == Some(id) || k.created_by == Actor::User(id))
        {
            return Err(PluginError::Conflict(format!(
                "user {} still has nodes or pre-auth keys",
                id.0
            )));
        }
        s.web_sessions.retain(|_, session| session.user != id);
        s.personal_tokens.retain(|_, token| token.user != id);
        Ok(s.users.remove(&id).is_some())
    }

    async fn create_node(&self, new: NewNode) -> PluginResult<Node> {
        let mut s = self.lock().await;
        check_owner("node", new.user, &new.tags, &s.users)?;
        if s.nodes.values().any(|n| n.given_name == new.given_name) {
            return Err(name_taken(&new.given_name));
        }
        if s.nodes
            .values()
            .any(|n| shares_address(n, new.ipv4, new.ipv6))
        {
            return Err(address_taken());
        }
        s.next_node += 1;
        let node = Node {
            id: NodeId(s.next_node),
            user: new.user,
            hostname: new.hostname,
            given_name: new.given_name,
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
            paused_key_expiry: None,
            approved_routes: new.approved_routes,
            approved: new.approved,
            name_chosen: false,
            tags_given: false,
            cap_version: None,
        };
        s.nodes.insert(node.id, node.clone());
        Ok(node)
    }

    async fn update_node(&self, node: Node) -> PluginResult<()> {
        let mut s = self.lock().await;
        if s.nodes.contains_key(&node.id) {
            check_owner("node", node.user, &node.tags, &s.users)?;
        }
        let taken = |n: &Node| n.id != node.id && n.given_name == node.given_name;
        if s.nodes.contains_key(&node.id) && s.nodes.values().any(taken) {
            return Err(name_taken(&node.given_name));
        }
        let clash = |n: &Node| n.id != node.id && shares_address(n, node.ipv4, node.ipv6);
        if s.nodes.contains_key(&node.id) && s.nodes.values().any(clash) {
            return Err(address_taken());
        }
        match s.nodes.get_mut(&node.id) {
            Some(slot) => {
                *slot = node;
                Ok(())
            }
            None => Err(PluginError::NotFound(format!("node {}", node.id.0))),
        }
    }

    async fn get_node(&self, id: NodeId) -> PluginResult<Option<Node>> {
        Ok(self.lock().await.nodes.get(&id).cloned())
    }

    async fn nodes_by_machine_key(&self, key: &MachineKey) -> PluginResult<Vec<Node>> {
        let mut nodes: Vec<Node> = self
            .lock()
            .await
            .nodes
            .values()
            .filter(|n| &n.machine_key == key)
            .cloned()
            .collect();
        nodes.sort_by_key(|n| n.id);
        Ok(nodes)
    }

    async fn node_by_node_key(&self, key: &NodeKey) -> PluginResult<Option<Node>> {
        Ok(self
            .lock()
            .await
            .nodes
            .values()
            .find(|n| &n.node_key == key)
            .cloned())
    }

    async fn list_nodes(&self) -> PluginResult<Vec<Node>> {
        Ok(self.lock().await.nodes.values().cloned().collect())
    }

    async fn delete_node(&self, id: NodeId) -> PluginResult<bool> {
        let mut s = self.lock().await;
        s.ssh_check_proofs
            .retain(|(source, destination), _| *source != id && *destination != id);
        Ok(s.nodes.remove(&id).is_some())
    }

    async fn create_auth_key(&self, new: NewAuthKey) -> PluginResult<AuthKey> {
        let mut s = self.lock().await;
        check_owner("pre-auth key", new.user, &new.tags, &s.users)?;
        match new.created_by {
            Actor::User(creator) if !s.users.contains_key(&creator) => {
                return Err(PluginError::NotFound(format!("user {}", creator.0)));
            }
            Actor::OAuthClient(creator) if !s.oauth_clients.contains_key(&creator) => {
                return Err(PluginError::NotFound(format!("OAuth client {}", creator.0)));
            }
            _ => {}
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
            created_by: new.created_by,
            preapproved: new.preapproved,
            reusable: new.reusable,
            ephemeral: new.ephemeral,
            used: false,
            tags: new.tags,
            created_at: new.created_at,
            expires_at: new.expires_at,
            description: new.description,
        };
        s.auth_keys.insert(key.id, key.clone());
        Ok(key)
    }

    async fn auth_key_by_prefix(&self, prefix: &str) -> PluginResult<Option<AuthKey>> {
        Ok(self
            .lock()
            .await
            .auth_keys
            .values()
            .find(|k| k.prefix == prefix)
            .cloned())
    }

    async fn list_auth_keys(&self) -> PluginResult<Vec<AuthKey>> {
        Ok(self.lock().await.auth_keys.values().cloned().collect())
    }

    async fn mark_auth_key_used(&self, id: AuthKeyId) -> PluginResult<bool> {
        let mut s = self.lock().await;
        let key = s
            .auth_keys
            .get_mut(&id)
            .ok_or_else(|| PluginError::NotFound(format!("auth key {}", id.0)))?;
        Ok(!std::mem::replace(&mut key.used, true))
    }

    async fn set_auth_key_expiry(
        &self,
        id: AuthKeyId,
        expires_at: SystemTime,
    ) -> PluginResult<bool> {
        let mut s = self.lock().await;
        let key = s.auth_keys.get_mut(&id);
        Ok(key.map(|key| key.expires_at = Some(expires_at)).is_some())
    }

    async fn delete_auth_key(&self, id: AuthKeyId) -> PluginResult<bool> {
        Ok(self.lock().await.auth_keys.remove(&id).is_some())
    }

    async fn create_oauth_client(&self, new: NewOAuthClient) -> PluginResult<OAuthClient> {
        let mut s = self.lock().await;
        if s.oauth_clients
            .values()
            .any(|c| c.client_id == new.client_id)
        {
            return Err(PluginError::Conflict("OAuth client id exists".into()));
        }
        s.next_client += 1;
        let client = OAuthClient {
            id: OAuthClientId(s.next_client),
            client_id: new.client_id,
            secret_hash: new.secret_hash,
            scopes: new.scopes,
            tags: new.tags,
            description: new.description,
            created_at: new.created_at,
        };
        s.oauth_clients.insert(client.id, client.clone());
        Ok(client)
    }

    async fn get_oauth_client(&self, id: OAuthClientId) -> PluginResult<Option<OAuthClient>> {
        Ok(self.lock().await.oauth_clients.get(&id).cloned())
    }

    async fn oauth_client_by_client_id(
        &self,
        client_id: &str,
    ) -> PluginResult<Option<OAuthClient>> {
        let s = self.lock().await;
        let mut clients = s.oauth_clients.values();
        Ok(clients.find(|c| c.client_id == client_id).cloned())
    }

    async fn list_oauth_clients(&self) -> PluginResult<Vec<OAuthClient>> {
        Ok(self.lock().await.oauth_clients.values().cloned().collect())
    }

    async fn delete_oauth_client(&self, id: OAuthClientId) -> PluginResult<bool> {
        let mut s = self.lock().await;
        s.api_tokens.retain(|_, token| token.client != id);
        s.auth_keys
            .retain(|_, key| key.created_by != Actor::OAuthClient(id));
        Ok(s.oauth_clients.remove(&id).is_some())
    }

    async fn create_api_token(&self, token: ApiToken) -> PluginResult<()> {
        let mut s = self.lock().await;
        if !s.oauth_clients.contains_key(&token.client) {
            return Err(PluginError::NotFound(format!(
                "OAuth client {}",
                token.client.0
            )));
        }
        if s.api_tokens.contains_key(&token.prefix) {
            return Err(PluginError::Conflict("access token prefix exists".into()));
        }
        s.api_tokens.insert(token.prefix.clone(), token);
        Ok(())
    }

    async fn api_token_by_prefix(&self, prefix: &str) -> PluginResult<Option<ApiToken>> {
        Ok(self.lock().await.api_tokens.get(prefix).cloned())
    }

    async fn delete_api_tokens_expired_by(&self, at: SystemTime) -> PluginResult<u64> {
        let mut s = self.lock().await;
        let before = s.api_tokens.len();
        s.api_tokens.retain(|_, token| token.expires_at > at);
        Ok((before - s.api_tokens.len()) as u64)
    }

    async fn create_personal_token(&self, token: PersonalToken) -> PluginResult<()> {
        let mut s = self.lock().await;
        if !s.users.contains_key(&token.user) {
            return Err(PluginError::NotFound(format!("user {}", token.user.0)));
        }
        if s.personal_tokens.contains_key(&token.prefix) {
            return Err(PluginError::Conflict("access token prefix exists".into()));
        }
        s.personal_tokens.insert(token.prefix.clone(), token);
        Ok(())
    }

    async fn personal_token_by_prefix(&self, prefix: &str) -> PluginResult<Option<PersonalToken>> {
        Ok(self.lock().await.personal_tokens.get(prefix).cloned())
    }

    async fn list_personal_tokens(&self) -> PluginResult<Vec<PersonalToken>> {
        let mut tokens: Vec<_> = self
            .lock()
            .await
            .personal_tokens
            .values()
            .cloned()
            .collect();
        tokens.sort_by_key(|token| token.created_at);
        Ok(tokens)
    }

    async fn delete_personal_token(&self, prefix: &str) -> PluginResult<bool> {
        Ok(self.lock().await.personal_tokens.remove(prefix).is_some())
    }

    async fn put_ssh_check_proof(&self, proof: SshCheckProof) -> PluginResult<()> {
        let mut s = self.lock().await;
        for node in [proof.source, proof.destination] {
            if !s.nodes.contains_key(&node) {
                return Err(PluginError::NotFound(format!("node {}", node.0)));
            }
        }
        s.ssh_check_proofs
            .insert((proof.source, proof.destination), proof);
        Ok(())
    }

    async fn ssh_check_proofs(&self, source: NodeId) -> PluginResult<Vec<SshCheckProof>> {
        let s = self.lock().await;
        let from = s.ssh_check_proofs.values().filter(|p| p.source == source);
        Ok(from.cloned().collect())
    }

    async fn delete_ssh_check_proofs_before(&self, at: SystemTime) -> PluginResult<u64> {
        let mut s = self.lock().await;
        let before = s.ssh_check_proofs.len();
        s.ssh_check_proofs.retain(|_, proof| proof.at >= at);
        Ok((before - s.ssh_check_proofs.len()) as u64)
    }

    async fn create_web_session(&self, new: NewWebSession) -> PluginResult<WebSession> {
        let mut s = self.lock().await;
        if !s.users.contains_key(&new.user) {
            return Err(PluginError::NotFound(format!("user {}", new.user.0)));
        }
        let taken = |session: &WebSession| session.token_hash == new.token_hash;
        if s.web_sessions.values().any(taken) {
            return Err(PluginError::Conflict("session token in use".into()));
        }
        s.next_web_session += 1;
        let session = WebSession {
            id: WebSessionId(s.next_web_session),
            user: new.user,
            token_hash: new.token_hash,
            created_at: new.created_at,
            expires_at: new.expires_at,
            last_seen: new.created_at,
        };
        s.web_sessions.insert(session.id, session.clone());
        Ok(session)
    }

    async fn web_session_by_token_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> PluginResult<Option<WebSession>> {
        let s = self.lock().await;
        // Looked up by the hash of a secret, as an index would: what a
        // comparison's timing tells is about the hash, not the token.
        let found = |session: &&WebSession| &session.token_hash == token_hash;
        Ok(s.web_sessions.values().find(found).cloned())
    }

    async fn list_web_sessions(&self) -> PluginResult<Vec<WebSession>> {
        Ok(self.lock().await.web_sessions.values().cloned().collect())
    }

    async fn touch_web_session(&self, id: WebSessionId, at: SystemTime) -> PluginResult<bool> {
        let mut s = self.lock().await;
        let session = s.web_sessions.get_mut(&id);
        Ok(session.map(|session| session.last_seen = at).is_some())
    }

    async fn delete_web_session(&self, id: WebSessionId) -> PluginResult<bool> {
        Ok(self.lock().await.web_sessions.remove(&id).is_some())
    }

    async fn delete_web_sessions_expiring_by(&self, at: SystemTime) -> PluginResult<u64> {
        let mut s = self.lock().await;
        let before = s.web_sessions.len();
        s.web_sessions.retain(|_, session| session.expires_at > at);
        Ok((before - s.web_sessions.len()) as u64)
    }

    async fn policy(&self) -> PluginResult<Option<String>> {
        Ok(self.lock().await.policy.clone())
    }

    async fn set_policy(&self, text: Option<&str>) -> PluginResult<()> {
        let mut s = self.lock().await;
        s.policy = text.map(str::to_owned);
        s.policy_version += 1;
        Ok(())
    }

    async fn policy_version(&self) -> PluginResult<u64> {
        Ok(self.lock().await.policy_version)
    }

    async fn tailnet_settings(&self) -> PluginResult<TailnetSettings> {
        Ok(self.lock().await.settings.clone())
    }

    async fn set_tailnet_settings(&self, settings: &TailnetSettings) -> PluginResult<()> {
        self.lock().await.settings = settings.clone();
        Ok(())
    }

    async fn generation(&self) -> PluginResult<u64> {
        Ok(self.lock().await.generation)
    }

    async fn bump_generation(&self) -> PluginResult<u64> {
        let mut s = self.lock().await;
        s.generation += 1;
        Ok(s.generation)
    }
}

#[async_trait]
impl Transaction for MemoryStore {
    async fn commit(mut self: Box<Self>) -> PluginResult<()> {
        let Some(tx) = self.tx.take() else {
            return Err(PluginError::Invalid("not a transaction".into()));
        };
        let changed = std::mem::take(&mut *lock_state(&self.state));
        *lock_state(&tx.committed) = changed;
        Ok(())
    }
}

/// What is wrong with whom a node or a pre-auth key is to belong to:
/// a user who does not exist, or neither a user nor tags.
fn check_owner(
    what: &str,
    user: Option<UserId>,
    tags: &BTreeSet<String>,
    users: &BTreeMap<UserId, User>,
) -> PluginResult<()> {
    match user {
        Some(user) if !users.contains_key(&user) => {
            Err(PluginError::NotFound(format!("user {}", user.0)))
        }
        None if tags.is_empty() => Err(PluginError::Invalid(format!(
            "a {what} without tags needs a user"
        ))),
        _ => Ok(()),
    }
}

fn name_taken(name: &str) -> PluginError {
    PluginError::Conflict(format!("another node is named {name:?}"))
}

fn shares_address(node: &Node, ipv4: Option<Ipv4Addr>, ipv6: Option<Ipv6Addr>) -> bool {
    (ipv4.is_some() && node.ipv4 == ipv4) || (ipv6.is_some() && node.ipv6 == ipv6)
}

fn address_taken() -> PluginError {
    PluginError::Conflict("another node has one of these addresses".into())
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
    async fn policy_version_counts_every_change() {
        suite::policy_version_counts_every_change(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn tailnet_settings_are_kept() {
        suite::tailnet_settings_are_kept(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn generation_only_goes_up() {
        suite::generation_only_goes_up(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn versions_follow_their_transaction() {
        suite::versions_follow_their_transaction(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn users_get_sequential_ids_and_unique_names() {
        suite::users_get_sequential_ids_and_unique_names(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn local_users_are_given_a_profile() {
        suite::local_users_are_given_a_profile(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn users_are_renamed_and_deleted() {
        suite::users_are_renamed_and_deleted(&MemoryStore::new()).await;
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
    async fn roles_are_set_by_hand_and_survive_logins() {
        suite::roles_are_set_by_hand_and_survive_logins(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn auth_keys_record_who_created_them() {
        suite::auth_keys_record_who_created_them(&MemoryStore::new()).await;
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
    async fn node_creation_validates_user_and_name() {
        suite::node_creation_validates_user_and_name(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn tagged_nodes_and_keys_need_no_user() {
        suite::tagged_nodes_and_keys_need_no_user(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn personal_tokens_are_found_by_prefix_and_go_with_their_user() {
        suite::personal_tokens_are_found_by_prefix_and_go_with_their_user(&MemoryStore::new())
            .await;
    }

    #[tokio::test]
    async fn oauth_clients_take_their_tokens_and_keys_with_them() {
        suite::oauth_clients_take_their_tokens_and_keys_with_them(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn a_machine_can_hold_several_nodes() {
        suite::a_machine_can_hold_several_nodes(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn addresses_are_unique() {
        suite::addresses_are_unique(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn given_names_are_unique() {
        suite::given_names_are_unique(&MemoryStore::new()).await;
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
    async fn auth_keys_are_expired_and_deleted() {
        suite::auth_keys_are_expired_and_deleted(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn web_sessions_are_found_by_token_and_go_with_their_user() {
        suite::web_sessions_are_found_by_token_and_go_with_their_user(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn ssh_check_proofs_are_kept_per_pair_and_go_with_their_nodes() {
        suite::ssh_check_proofs_are_kept_per_pair_and_go_with_their_nodes(&MemoryStore::new())
            .await;
    }

    #[tokio::test]
    async fn auth_key_can_be_marked_used_only_once() {
        suite::auth_key_can_be_marked_used_only_once(&MemoryStore::new()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_use_of_a_key_has_one_winner() {
        suite::concurrent_use_of_a_key_has_one_winner(Arc::new(MemoryStore::new())).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn transaction_commits_everything_together() {
        suite::transaction_commits_everything_together(Arc::new(MemoryStore::new())).await;
    }

    #[tokio::test]
    async fn dropped_transaction_changes_nothing() {
        suite::dropped_transaction_changes_nothing(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn failed_call_leaves_the_transaction_usable() {
        suite::failed_call_leaves_the_transaction_usable(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn transactions_do_not_nest() {
        suite::transactions_do_not_nest(&MemoryStore::new()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn abandoned_calls_leave_no_trace() {
        suite::abandoned_calls_leave_no_trace(&MemoryStore::new()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_transactions_run_one_at_a_time() {
        suite::concurrent_transactions_run_one_at_a_time(Arc::new(MemoryStore::new())).await;
    }
}

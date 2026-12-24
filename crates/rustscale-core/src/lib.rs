//! The core: owns tailnet state and calls plugins through their traits.
//!
//! Front ends (the Noise control protocol, the admin API) call into
//! [`Tailnet`]; it decides registrations, allocates addresses, tracks which
//! nodes are connected, and builds each node's [`NetMap`]. Every change bumps
//! a generation counter that map streams subscribe to.

mod ipalloc;
mod netmap;

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use ipnet::{Ipv4Net, Ipv6Net};
use rustscale_plugin_api::{
    AuthDecision, AuthProvider, DerpSource, ExitNodeProvider, NewNode, PluginError, PluginResult,
    PolicyEngine, PostureProvider, RegistrationRequest, Store, TagRequest, TailnetView,
};
use rustscale_types::{DerpMap, DiscoKey, MachineKey, Node, NodeId, NodeKey, User, UserId};
use tokio::sync::watch;

pub use netmap::NetMap;

/// The plugins a running server uses, chosen from config at startup.
#[derive(Debug, Clone)]
pub struct Plugins {
    pub store: Arc<dyn Store>,
    /// Asked in order; the first answer other than `NotHandled` wins.
    pub auth: Vec<Arc<dyn AuthProvider>>,
    pub policy: Option<Arc<dyn PolicyEngine>>,
    pub exit_nodes: Vec<Arc<dyn ExitNodeProvider>>,
    pub posture: Vec<Arc<dyn PostureProvider>>,
    /// Merged in order; later sources override earlier regions with the same id.
    pub derp: Vec<Arc<dyn DerpSource>>,
}

impl Plugins {
    /// A plugin set with only a store; everything else empty.
    pub fn with_store(store: Arc<dyn Store>) -> Self {
        Self {
            store,
            auth: Vec::new(),
            policy: None,
            exit_nodes: Vec::new(),
            posture: Vec::new(),
            derp: Vec::new(),
        }
    }
}

/// Settings the core needs from the server configuration.
#[derive(Debug, Clone)]
pub struct CoreConfig {
    pub ipv4_prefix: Ipv4Net,
    pub ipv6_prefix: Ipv6Net,
    /// Domain under which node names live, e.g. `ts.example.com`.
    pub base_domain: String,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            ipv4_prefix: "100.64.0.0/10".parse().expect("valid"),
            ipv6_prefix: "fd7a:115c:a1e0::/48".parse().expect("valid"),
            base_domain: "rustscale.internal".into(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error(transparent)]
    Plugin(#[from] PluginError),
    #[error("address space exhausted")]
    AddressesExhausted,
}

pub type CoreResult<T> = Result<T, CoreError>;

/// A client's registration attempt, as decoded by the front end. The
/// machine key must come from the authenticated Noise session.
#[derive(Debug, Clone)]
pub struct RegisterInput {
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub old_node_key: Option<NodeKey>,
    pub hostname: String,
    pub hostinfo: Option<serde_json::Value>,
    pub auth_key: Option<String>,
    /// Requested key expiry. A time in the past is a logout.
    pub expiry: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RegisterOutcome {
    Authorized { node: Box<Node>, user: User },
    Interactive { url: String },
    Denied { reason: String },
    LoggedOut,
}

#[derive(Debug)]
struct Inner {
    config: CoreConfig,
    /// Serialises registrations so address allocation cannot race.
    register_lock: tokio::sync::Mutex<()>,
    /// Serialises policy changes so the store and the engine agree.
    policy_lock: tokio::sync::Mutex<()>,
    changes: watch::Sender<u64>,
    /// Open map streams per node.
    connections: Mutex<HashMap<NodeId, usize>>,
}

#[derive(Debug, Clone)]
pub struct Tailnet {
    plugins: Plugins,
    inner: Arc<Inner>,
}

impl Tailnet {
    pub fn new(plugins: Plugins) -> Self {
        Self::with_config(plugins, CoreConfig::default())
    }

    pub fn with_config(plugins: Plugins, config: CoreConfig) -> Self {
        let (changes, _) = watch::channel(0);
        Self {
            plugins,
            inner: Arc::new(Inner {
                config,
                register_lock: tokio::sync::Mutex::new(()),
                policy_lock: tokio::sync::Mutex::new(()),
                changes,
                connections: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn plugins(&self) -> &Plugins {
        &self.plugins
    }

    pub fn config(&self) -> &CoreConfig {
        &self.inner.config
    }

    fn store(&self) -> &dyn Store {
        &*self.plugins.store
    }

    /// Wake every map stream so it recomputes its netmap.
    pub fn notify_changed(&self) {
        self.inner.changes.send_modify(|g| *g += 1);
    }

    /// Changes to the tailnet; the value is a generation counter.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.changes.subscribe()
    }

    fn policy_engine(&self) -> PluginResult<&dyn PolicyEngine> {
        self.plugins
            .policy
            .as_deref()
            .ok_or_else(|| PluginError::Invalid("this server has no policy engine".into()))
    }

    /// Put the stored policy into effect. Call once before serving.
    ///
    /// Fails if the stored policy cannot be loaded: serving without it
    /// would quietly replace the admin's rules with the engine's default.
    pub async fn load_policy(&self) -> CoreResult<()> {
        let _guard = self.inner.policy_lock.lock().await;
        let Some(text) = self.store().policy().await? else {
            return Ok(());
        };
        self.policy_engine()?.set_policy(Some(&text))?;
        Ok(())
    }

    /// The policy text as it was set, if any.
    pub async fn policy(&self) -> CoreResult<Option<String>> {
        Ok(self.store().policy().await?)
    }

    /// Check policy text without changing anything.
    pub fn check_policy(&self, text: &str) -> CoreResult<()> {
        Ok(self.policy_engine()?.check_policy(text)?)
    }

    /// Replace the policy, or remove it with `None`. An invalid policy is
    /// refused and the current one stays in effect.
    pub async fn set_policy(&self, text: Option<&str>) -> CoreResult<()> {
        let engine = self.policy_engine()?;
        let _guard = self.inner.policy_lock.lock().await;
        if let Some(text) = text {
            engine.check_policy(text)?;
        }
        // Store first: if that fails the engine keeps enforcing what the
        // store still holds.
        self.store().set_policy(text).await?;
        engine.set_policy(text)?;
        tracing::info!(set = text.is_some(), "policy changed");
        self.notify_changed();
        Ok(())
    }

    /// Whether the policy lets `tags` be given to a node of `user`.
    /// `by_admin` says a server administrator is asking. Without a policy
    /// engine nothing restricts tags.
    pub async fn check_tags(
        &self,
        user: UserId,
        by_admin: bool,
        tags: &BTreeSet<String>,
    ) -> CoreResult<()> {
        let Some(engine) = &self.plugins.policy else {
            return Ok(());
        };
        if tags.is_empty() {
            return Ok(());
        }
        let users = self.store().list_users().await?;
        let nodes = self.store().list_nodes().await?;
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
        };
        Ok(engine.check_tags(
            view,
            TagRequest {
                user,
                by_admin,
                tags,
            },
        )?)
    }

    /// Run the authentication chain for a registration attempt.
    ///
    /// Returns `Denied` if no provider handles the request, so a server with
    /// no auth providers configured accepts nobody.
    pub async fn authenticate(&self, request: &RegistrationRequest) -> PluginResult<AuthDecision> {
        for provider in &self.plugins.auth {
            let decision = provider.authenticate(request).await?;
            if decision != AuthDecision::NotHandled {
                tracing::debug!(provider = provider.name(), ?decision, "auth decision");
                return Ok(decision);
            }
        }
        Ok(AuthDecision::Denied {
            reason: "no authentication method accepted this request".into(),
        })
    }

    /// Handle a registration request.
    pub async fn register(&self, input: RegisterInput) -> CoreResult<RegisterOutcome> {
        let store = self.store();

        if input.expiry.is_some_and(|t| t <= SystemTime::now()) {
            return self.logout(&input).await;
        }

        let existing = store.node_by_machine_key(&input.machine_key).await?;

        // A known machine presenting its current (or just-rotated) node key
        // without new credentials is re-attaching, not registering.
        if input.auth_key.is_none()
            && let Some(mut node) = existing.clone()
            && (node.node_key == input.node_key || input.old_node_key == Some(node.node_key))
        {
            node.node_key = input.node_key;
            if input.hostinfo.is_some() {
                node.hostinfo = input.hostinfo;
            }
            store.update_node(node.clone()).await?;
            self.notify_changed();
            let user = self.user_of(&node).await?;
            return Ok(RegisterOutcome::Authorized {
                node: Box::new(node),
                user,
            });
        }

        let request = RegistrationRequest {
            machine_key: input.machine_key,
            node_key: input.node_key,
            hostname: input.hostname.clone(),
            auth_key: input.auth_key.clone(),
        };
        let grant = match self.authenticate(&request).await? {
            AuthDecision::Authorized(grant) => grant,
            AuthDecision::Interactive { url } => return Ok(RegisterOutcome::Interactive { url }),
            AuthDecision::Denied { reason } => return Ok(RegisterOutcome::Denied { reason }),
            AuthDecision::NotHandled => unreachable!("authenticate never returns NotHandled"),
        };
        // The policy may have changed since the credential was issued.
        match self
            .check_tags(grant.user, grant.tags_set_by_admin, &grant.tags)
            .await
        {
            Ok(()) => {}
            Err(CoreError::Plugin(PluginError::Invalid(reason))) => {
                return Ok(RegisterOutcome::Denied { reason });
            }
            Err(e) => return Err(e),
        }

        let _guard = self.inner.register_lock.lock().await;
        let hostname = sanitize_hostname(&input.hostname);
        let node = match store.node_by_machine_key(&input.machine_key).await? {
            Some(mut node) => {
                node.user = grant.user;
                node.tags = grant.tags;
                node.ephemeral = grant.ephemeral;
                node.node_key = input.node_key;
                node.hostname = hostname;
                node.hostinfo = input.hostinfo;
                store.update_node(node.clone()).await?;
                node
            }
            None => {
                let taken = store.list_nodes().await?;
                let ipv4 = ipalloc::next_v4(self.inner.config.ipv4_prefix, &taken)
                    .ok_or(CoreError::AddressesExhausted)?;
                let ipv6 = ipalloc::next_v6(self.inner.config.ipv6_prefix, &taken)
                    .ok_or(CoreError::AddressesExhausted)?;
                store
                    .create_node(NewNode {
                        user: grant.user,
                        hostname,
                        machine_key: input.machine_key,
                        node_key: input.node_key,
                        disco_key: None,
                        ipv4: Some(ipv4),
                        ipv6: Some(ipv6),
                        tags: grant.tags,
                        endpoints: Vec::new(),
                        hostinfo: input.hostinfo,
                        ephemeral: grant.ephemeral,
                        created_at: SystemTime::now(),
                        key_expiry: None,
                    })
                    .await?
            }
        };
        drop(_guard);
        tracing::info!(node = node.id.0, hostname = %node.hostname, "node registered");
        self.notify_changed();
        let user = self.user_of(&node).await?;
        Ok(RegisterOutcome::Authorized {
            node: Box::new(node),
            user,
        })
    }

    async fn logout(&self, input: &RegisterInput) -> CoreResult<RegisterOutcome> {
        if let Some(node) = self.store().node_by_node_key(&input.node_key).await?
            && node.machine_key == input.machine_key
        {
            self.store().delete_node(node.id).await?;
            tracing::info!(node = node.id.0, "node logged out");
            self.notify_changed();
        }
        Ok(RegisterOutcome::LoggedOut)
    }

    async fn user_of(&self, node: &Node) -> CoreResult<User> {
        self.store()
            .get_user(node.user)
            .await?
            .ok_or_else(|| PluginError::NotFound(format!("user {}", node.user.0)).into())
    }

    /// The node a map request is for, if `node_key` belongs to the machine
    /// that authenticated the session.
    pub async fn node_for_session(
        &self,
        machine_key: &MachineKey,
        node_key: &NodeKey,
    ) -> CoreResult<Option<Node>> {
        Ok(self
            .store()
            .node_by_node_key(node_key)
            .await?
            .filter(|n| &n.machine_key == machine_key))
    }

    /// Record what a client reported in a map request. Notifies peers only
    /// if something they would see changed.
    pub async fn update_endpoints(
        &self,
        node: NodeId,
        disco_key: Option<DiscoKey>,
        endpoints: Vec<SocketAddr>,
        hostinfo: Option<serde_json::Value>,
    ) -> CoreResult<()> {
        let Some(mut current) = self.store().get_node(node).await? else {
            return Ok(());
        };
        let before = current.clone();
        if disco_key.is_some() {
            current.disco_key = disco_key;
        }
        current.endpoints = endpoints;
        if hostinfo.is_some() {
            current.hostinfo = hostinfo;
        }
        if current != before {
            self.store().update_node(current).await?;
            self.notify_changed();
        }
        Ok(())
    }

    /// Remove a node. Its open map stream, if any, is told the node is
    /// gone. Returns whether the node existed.
    pub async fn delete_node(&self, node: NodeId) -> CoreResult<bool> {
        let deleted = self.store().delete_node(node).await?;
        if deleted {
            tracing::info!(node = node.0, "node deleted");
            self.notify_changed();
        }
        Ok(deleted)
    }

    /// Mark a node connected for as long as the returned guard lives.
    pub fn connect(&self, node: NodeId) -> Connection {
        *self
            .inner
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(node)
            .or_default() += 1;
        self.notify_changed();
        Connection {
            tailnet: self.clone(),
            node,
        }
    }

    pub fn is_online(&self, node: NodeId) -> bool {
        self.inner
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&node)
            .is_some_and(|n| *n > 0)
    }

    fn disconnect(&self, node: NodeId) {
        let now_offline = {
            let mut conns = self
                .inner
                .connections
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let count = conns.entry(node).or_default();
            *count = count.saturating_sub(1);
            let offline = *count == 0;
            if offline {
                conns.remove(&node);
            }
            offline
        };
        if now_offline {
            let tailnet = self.clone();
            tokio::spawn(async move {
                if let Err(e) = tailnet.remove_if_ephemeral(node).await {
                    tracing::warn!(node = node.0, error = %e, "removing ephemeral node");
                }
                tailnet.notify_changed();
            });
        } else {
            self.notify_changed();
        }
    }

    // TODO(#11): Headscale waits for an inactivity timeout before removing
    // ephemeral nodes; this removes them as soon as their last stream ends.
    async fn remove_if_ephemeral(&self, node: NodeId) -> CoreResult<()> {
        if self.is_online(node) {
            return Ok(());
        }
        if let Some(n) = self.store().get_node(node).await?
            && n.ephemeral
        {
            self.store().delete_node(node).await?;
            tracing::info!(node = node.0, "ephemeral node removed");
        }
        Ok(())
    }

    /// The DERP map sent to clients, merged from all configured sources.
    pub async fn derp_map(&self) -> PluginResult<DerpMap> {
        let mut maps = Vec::with_capacity(self.plugins.derp.len());
        for source in &self.plugins.derp {
            maps.push(source.derp_map().await?);
        }
        Ok(DerpMap::merge(maps))
    }

    /// Everything node `id` should currently be told, or `None` if the
    /// node no longer exists.
    pub async fn netmap(&self, id: NodeId) -> CoreResult<Option<NetMap>> {
        netmap::build(self, id).await
    }
}

/// Keeps a node marked online; dropping it marks the stream closed.
#[derive(Debug)]
pub struct Connection {
    tailnet: Tailnet,
    node: NodeId,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.tailnet.disconnect(self.node);
    }
}

/// Lowercase DNS label: letters, digits and hyphens, at most 63 characters.
fn sanitize_hostname(raw: &str) -> String {
    let label: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let label = label.trim_matches('-');
    let label: String = label.chars().take(63).collect();
    if label.is_empty() {
        "node".into()
    } else {
        label
    }
}

#[cfg(test)]
mod tests;

//! The core: owns tailnet state and calls plugins through their traits.
//!
//! Front ends (the Noise control protocol, the admin API) call into
//! [`Tailnet`]; it decides registrations, allocates addresses, tracks which
//! nodes are connected, and builds each node's [`NetMap`]. Every change bumps
//! a generation counter that map streams subscribe to.

pub mod dns;
mod ipalloc;
mod netmap;
mod pending;

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use ipnet::{Ipv4Net, Ipv6Net};
use rustscale_plugin_api::{
    AuthDecision, AuthProvider, Ctx, DerpSource, ExitNodeProvider, Grant, Identity,
    InteractiveAuth, NewNode, PluginError, PluginResult, PolicyEngine, PostureProvider,
    RegistrationId, RegistrationRequest, RequestId, StateCtx, Store, Transaction,
};
use rustscale_types::{
    AuthKeyId, DerpMap, DiscoKey, MachineKey, Node, NodeId, NodeKey, User, UserId,
};
use tokio::sync::watch;

pub use dns::{DnsConfig, DnsRecord, DnsSettings, Resolver};
pub use netmap::NetMap;
pub use pending::PendingRegistration;
use pending::{Pending, Wait};

/// The plugins a running server uses, chosen from config at startup.
#[derive(Debug, Clone)]
pub struct Plugins {
    pub store: Arc<dyn Store>,
    /// Asked in order; the first answer other than `NotHandled` wins.
    pub auth: Vec<Arc<dyn AuthProvider>>,
    /// Where users log in when a client registers without a credential.
    /// Without one, such registrations wait for an administrator.
    pub interactive: Option<Arc<dyn InteractiveAuth>>,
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
            interactive: None,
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
    /// How long the key of a node admitted by an interactive login stays
    /// valid, unless the login itself says. `None` means it never
    /// expires. Nodes admitted by a pre-auth key do not expire.
    pub node_expiry: Option<Duration>,
    /// Whether clients are told to resolve node names themselves (MagicDNS).
    pub magic_dns: bool,
    /// Nameservers, search domains and records clients are sent.
    pub dns: DnsSettings,
    /// Whether clients may upload their logs to Tailscale's log server.
    /// Clients do so unless the control server tells them not to.
    pub client_log_upload: bool,
    /// How long an operation may take from its start to the point where
    /// it commits. One that takes longer is abandoned, which undoes what
    /// it wrote, so that a stuck operation cannot keep the store's
    /// transaction open and stall every other.
    pub operation_timeout: Duration,
}

impl CoreConfig {
    /// What Tailscale's own service uses. Headscale's `node.expiry`
    /// defaults to no expiry.
    pub const DEFAULT_NODE_EXPIRY: Duration = Duration::from_secs(180 * 24 * 60 * 60);
    pub const DEFAULT_OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            ipv4_prefix: "100.64.0.0/10".parse().expect("valid"),
            ipv6_prefix: "fd7a:115c:a1e0::/48".parse().expect("valid"),
            base_domain: "rustscale.internal".into(),
            node_expiry: Some(Self::DEFAULT_NODE_EXPIRY),
            magic_dns: true,
            dns: DnsSettings::default(),
            client_log_upload: false,
            operation_timeout: Self::DEFAULT_OPERATION_TIMEOUT,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error(transparent)]
    Plugin(#[from] PluginError),
    #[error("address space exhausted")]
    AddressesExhausted,
    #[error("no registration is waiting under that id; it may have expired or been completed")]
    NoSuchRegistration,
    #[error("that node key belongs to another machine")]
    NodeKeyInUse,
    /// Nothing the operation wrote to the store is kept. A login that
    /// was waiting on it is over, as after any failed completion: the
    /// client asks again and is handed a new login URL.
    #[error("the operation took too long and was abandoned; what it stored was undone")]
    TimedOut,
}

pub type CoreResult<T> = Result<T, CoreError>;

/// Whether `node_key` is the key of a node on a machine other than
/// `machine_key`.
async fn node_key_in_use(
    store: &dyn Store,
    node_key: &NodeKey,
    machine_key: &MachineKey,
) -> CoreResult<bool> {
    let holder = store.node_by_node_key(node_key).await?;
    Ok(holder.is_some_and(|node| &node.machine_key != machine_key))
}

async fn user_of(store: &dyn Store, node: &Node) -> CoreResult<User> {
    store
        .get_user(node.user)
        .await?
        .ok_or_else(|| PluginError::NotFound(format!("user {}", node.user.0)).into())
}

/// Run the steps of an operation up to its commit, giving up at the
/// deadline of `ctx`. Giving up drops `work` and with it the transaction
/// it holds, which undoes what it wrote.
///
/// The commit itself is kept out of `work`: abandoned halfway, nobody
/// would know whether it happened.
async fn within<T>(ctx: &Ctx, work: impl Future<Output = CoreResult<T>>) -> CoreResult<T> {
    match ctx.deadline() {
        Some(deadline) => tokio::time::timeout_at(deadline.into(), work)
            .await
            .unwrap_or(Err(CoreError::TimedOut)),
        None => work.await,
    }
}

/// Commit a transaction that changed something clients can see, having
/// moved the tailnet to its next generation in it.
async fn commit_change(tx: Box<dyn Transaction>) -> CoreResult<()> {
    tx.bump_generation().await?;
    tx.commit().await?;
    Ok(())
}

/// How the steps of a registration ended.
enum Registered {
    /// A node was stored; committing makes it so.
    Node {
        node: Box<Node>,
        user: User,
        /// A known machine came back, rather than one being admitted.
        reattached: bool,
    },
    /// Nothing is to be kept.
    Refused(RegisterOutcome),
    /// No credential was offered and no provider spoke up: the client is
    /// to wait for someone to log in or approve it.
    NeedsLogin,
}

/// A client's registration attempt, as decoded by the front end. The
/// machine key must come from the authenticated Noise session.
#[derive(Debug, Clone)]
pub struct RegisterInput {
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub hostname: String,
    pub hostinfo: Option<serde_json::Value>,
    pub auth_key: Option<String>,
    /// Requested key expiry. A time in the past is a logout.
    pub expiry: Option<SystemTime>,
    /// The pending registration the client is waiting on, from the login
    /// URL it was given.
    pub followup: Option<RegistrationId>,
}

/// What lets a pending registration through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    /// The user logged in at the identity provider.
    Login(Identity),
    /// An administrator assigned the node to this user.
    Admin(UserId),
}

#[derive(Debug, Clone, PartialEq)]
pub enum RegisterOutcome {
    Authorized {
        node: Box<Node>,
        user: User,
    },
    Interactive {
        url: String,
    },
    /// Nobody vouched for the client yet: it must send the user to the
    /// front end's login page for this registration and ask again with
    /// [`RegisterInput::followup`].
    Pending {
        registration: RegistrationId,
    },
    Denied {
        reason: String,
    },
    LoggedOut,
}

#[derive(Debug)]
struct Inner {
    config: CoreConfig,
    /// The version of the stored policy the engine was last given, or
    /// `None` before the first. Guards the hand-over, so the engine never
    /// goes back to an older policy than it has.
    engine_policy: std::sync::Mutex<Option<u64>>,
    /// The users and nodes as of the latest generation read. Held while
    /// it is being replaced, so streams woken together read it once.
    snapshot: tokio::sync::Mutex<Option<Arc<Snapshot>>>,
    changes: watch::Sender<u64>,
    /// How many operations have started; numbers their contexts.
    requests: AtomicU64,
    /// Open map streams per node.
    connections: Mutex<HashMap<NodeId, usize>>,
    pending: Pending,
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
                engine_policy: std::sync::Mutex::new(None),
                snapshot: tokio::sync::Mutex::new(None),
                changes,
                requests: AtomicU64::new(0),
                connections: Mutex::new(HashMap::new()),
                pending: Pending::default(),
            }),
        }
    }

    pub fn plugins(&self) -> &Plugins {
        &self.plugins
    }

    /// The context of a new operation, starting now. Every plugin call
    /// made for that operation is given this same context. Its deadline
    /// is when the operation is abandoned if it has not got to its
    /// commit; see [`CoreConfig::operation_timeout`].
    pub fn ctx(&self) -> Ctx {
        let id = RequestId(self.inner.requests.fetch_add(1, Ordering::Relaxed) + 1);
        let ctx = Ctx::start(id);
        // By the runtime's clock, which is the one the deadline is kept by.
        let now = tokio::time::Instant::now().into_std();
        match now.checked_add(self.inner.config.operation_timeout) {
            Some(deadline) => ctx.until(deadline),
            None => ctx,
        }
    }

    pub fn config(&self) -> &CoreConfig {
        &self.inner.config
    }

    fn store(&self) -> &dyn Store {
        &*self.plugins.store
    }

    /// Names no node is given, because an extra DNS record has them.
    fn reserved_names(&self) -> Vec<String> {
        let config = &self.inner.config;
        dns::reserved_names(&config.dns.extra_records, &config.base_domain)
    }

    /// Wake every map stream so it recomputes its netmap.
    pub fn notify_changed(&self) {
        self.inner.changes.send_modify(|g| *g += 1);
    }

    /// Wakes for map streams. The value counts wakes; it is not the
    /// generation the store keeps, because a node going online or
    /// offline wakes streams too and is not stored.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.changes.subscribe()
    }

    /// Run the authentication chain for a registration attempt.
    ///
    /// Returns `Denied` if no provider handles the request, so a server with
    /// no auth providers configured accepts nobody.
    ///
    /// Whatever a provider writes, such as spending a single-use key,
    /// takes effect only if the chain authorizes the request.
    pub async fn authenticate(&self, request: &RegistrationRequest) -> CoreResult<AuthDecision> {
        let ctx = self.ctx();
        let (tx, decision) = within(&ctx, async {
            let tx = self.store().begin().await?;
            self.follow_stored_policy(&ctx, &*tx).await?;
            let decision = self.ask_providers(&ctx, &*tx, request).await?;
            Ok((tx, decision))
        })
        .await?;
        let decision = decision.unwrap_or_else(|| AuthDecision::Denied {
            reason: "no authentication method accepted this request".into(),
        });
        if matches!(decision, AuthDecision::Authorized(_)) {
            tx.commit().await?;
        }
        Ok(decision)
    }

    /// The first answer in the chain, or `None` if no provider handles
    /// the request.
    async fn ask_providers(
        &self,
        ctx: &Ctx,
        store: &dyn Store,
        request: &RegistrationRequest,
    ) -> PluginResult<Option<AuthDecision>> {
        let state = StateCtx::new(ctx, store, self.plugins.policy.as_deref());
        for provider in &self.plugins.auth {
            let decision = provider.authenticate(&state, request).await?;
            if decision != AuthDecision::NotHandled {
                tracing::debug!(provider = provider.name(), ?decision, "auth decision");
                return Ok(Some(decision));
            }
        }
        Ok(None)
    }

    /// Handle a registration request.
    pub async fn register(&self, input: RegisterInput) -> CoreResult<RegisterOutcome> {
        let store = self.store();

        if input.expiry.is_some_and(|t| t <= SystemTime::now()) {
            return self.logout(&input).await;
        }

        // A client that was sent to log in asks again and is kept waiting
        // until someone completes the registration. If it is gone
        // (expired, or the server restarted) the request is treated as a
        // new one, which hands the client a fresh login URL.
        if let Some(id) = &input.followup
            && let Some(outcome) = self.await_pending(id, &input).await
        {
            return Ok(outcome);
        }

        // The operation starts here, after the wait above, which can last
        // minutes: a key or credential that expired while the client
        // waited must be judged by the time now, not the time it asked.
        let ctx = self.ctx();

        // The rest is one transaction: what a provider writes while it
        // authenticates, such as spending a single-use key, takes effect
        // with the node being stored or not at all. Every outcome that
        // does not commit leaves the store as it was. While it is open
        // no other writer runs, so nothing read is stale by the time it
        // is written back.
        let (tx, registered) = within(&ctx, async {
            let tx = store.begin().await?;
            let registered = self.register_in(&ctx, &*tx, &input).await?;
            Ok((tx, registered))
        })
        .await?;
        match registered {
            Registered::Node {
                node,
                user,
                reattached,
            } => {
                commit_change(tx).await?;
                if reattached {
                    self.notify_changed();
                } else {
                    self.announce(&node);
                }
                Ok(RegisterOutcome::Authorized { node, user })
            }
            Registered::Refused(outcome) => Ok(outcome),
            Registered::NeedsLogin => {
                drop(tx);
                Ok(match self.inner.pending.insert(&input)? {
                    Some(registration) => RegisterOutcome::Pending { registration },
                    None => RegisterOutcome::Denied {
                        reason: "too many logins are in progress; try again later".into(),
                    },
                })
            }
        }
    }

    /// The steps of a registration, in the transaction `state`.
    async fn register_in(
        &self,
        ctx: &Ctx,
        state: &dyn Store,
        input: &RegisterInput,
    ) -> CoreResult<Registered> {
        let refused = |reason: String| Ok(Registered::Refused(RegisterOutcome::Denied { reason }));
        self.follow_stored_policy(ctx, state).await?;

        // A node key identifies one node to its peers. A machine asking
        // with another machine's key is refused outright rather than
        // offered a login.
        if node_key_in_use(state, &input.node_key, &input.machine_key).await? {
            return refused(CoreError::NodeKeyInUse.to_string());
        }

        // A known machine presenting its current node key without new
        // credentials is re-attaching, not registering. Once its key has
        // expired it has to authenticate again, and so it does under a
        // new node key, whether or not it names the one it had: that is
        // how `tailscale up --force-reauth` arrives, and what it asks
        // for is a new login.
        if input.auth_key.is_none()
            && let Some(mut node) = state.node_by_machine_key(&input.machine_key).await?
            && node.node_key == input.node_key
            && !key_expired(&node, ctx.now())
        {
            if input.hostinfo.is_some() {
                node.hostinfo.clone_from(&input.hostinfo);
            }
            state.update_node(node.clone()).await?;
            let user = user_of(state, &node).await?;
            self.inner.pending.remove_machine(&input.machine_key);
            return Ok(Registered::Node {
                node: Box::new(node),
                user,
                reattached: true,
            });
        }

        let request = RegistrationRequest {
            machine_key: input.machine_key,
            node_key: input.node_key,
            hostname: input.hostname.clone(),
            auth_key: input.auth_key.clone(),
        };
        let grant = match self.ask_providers(ctx, state, &request).await? {
            Some(AuthDecision::Authorized(grant)) => grant,
            Some(AuthDecision::Interactive { url }) => {
                return Ok(Registered::Refused(RegisterOutcome::Interactive { url }));
            }
            Some(AuthDecision::Denied { reason }) => return refused(reason),
            // A credential nobody recognises is an error the user should
            // see, not a reason to offer a login.
            Some(AuthDecision::NotHandled) | None if input.auth_key.is_some() => {
                return refused("no authentication method accepted this request".into());
            }
            Some(AuthDecision::NotHandled) | None => return Ok(Registered::NeedsLogin),
        };
        // The policy may have changed since the credential was issued.
        // Refusing here undoes what the provider wrote: a single-use key
        // is not used up.
        match self.check_tags_in(ctx, &grant.tags) {
            Ok(()) => {}
            Err(CoreError::Plugin(PluginError::Invalid(reason))) => return refused(reason),
            Err(e) => return Err(e),
        }

        // Nodes admitted by a credential do not expire: a pre-auth key is
        // for machines nobody is there to log in again.
        let node = self
            .admit(
                ctx,
                state,
                input.machine_key,
                input.node_key,
                &input.hostname,
                input.hostinfo.clone(),
                grant,
                None,
            )
            .await?;
        let user = user_of(state, &node).await?;
        Ok(Registered::Node {
            node: Box::new(node),
            user,
            reattached: false,
        })
    }

    /// Wait for the pending registration `id` to be completed. `None` if
    /// there is none for this machine, or it ended without a result.
    async fn await_pending(
        &self,
        id: &RegistrationId,
        input: &RegisterInput,
    ) -> Option<RegisterOutcome> {
        let Wait { mut done, deadline } =
            self.inner
                .pending
                .wait(id, &input.machine_key, input.node_key)?;
        tokio::time::timeout_at(deadline, done.wait_for(Option::is_some))
            .await
            .ok()?
            .ok()?
            .clone()
    }

    /// The registration waiting under `id`, for showing the user which
    /// device they are about to add.
    pub fn pending_registration(&self, id: &RegistrationId) -> Option<PendingRegistration> {
        self.inner.pending.get(id)
    }

    /// Admit the node of a pending registration and release the client
    /// waiting on it. Each registration can be completed once.
    pub async fn complete_registration(
        &self,
        id: &RegistrationId,
        approval: Approval,
    ) -> CoreResult<(Node, User)> {
        let ctx = self.ctx();
        // In the transaction every admission runs in: a machine admitted
        // some other way since it asked has had its registration removed,
        // and none can be admitted between here and the commit below.
        let (tx, node, user, done) = within(&ctx, async {
            let tx = self.store().begin().await?;
            let state: &dyn Store = &*tx;
            // Taken out first, so two completions cannot both admit a node.
            // If admitting fails the waiting client finds the registration
            // gone and is handed a new login URL.
            let (pending, done) = self
                .inner
                .pending
                .take(id)
                .ok_or(CoreError::NoSuchRegistration)?;
            let now = ctx.now();
            // A lifetime too long to be a point in time is no expiry.
            let default_expiry = self
                .inner
                .config
                .node_expiry
                .and_then(|d| now.checked_add(d));
            let (user, key_expiry) = match approval {
                Approval::Login(identity) => {
                    let user = state.upsert_provider_user(identity.profile).await?;
                    (user.id, identity.key_expiry.or(default_expiry))
                }
                Approval::Admin(user) => {
                    if state.get_user(user).await?.is_none() {
                        return Err(PluginError::NotFound(format!("user {}", user.0)).into());
                    }
                    (user, default_expiry)
                }
            };
            let node = self
                .admit(
                    &ctx,
                    state,
                    pending.machine_key,
                    pending.node_key,
                    &pending.hostname,
                    None,
                    Grant::user(user),
                    key_expiry,
                )
                .await?;
            let user = user_of(state, &node).await?;
            Ok((tx, node, user, done))
        })
        .await?;
        commit_change(tx).await?;
        self.announce(&node);
        let _ = done.send(Some(RegisterOutcome::Authorized {
            node: Box::new(node.clone()),
            user: user.clone(),
        }));
        Ok((node, user))
    }

    /// Tell everyone about a node just admitted.
    fn announce(&self, node: &Node) {
        tracing::info!(node = node.id.0, name = %node.given_name, "node registered");
        self.notify_changed();
    }

    /// Create the node for a machine, or hand an existing machine's node
    /// to the granted user, keeping its id and addresses. `store` is the
    /// caller's transaction.
    #[allow(clippy::too_many_arguments)]
    async fn admit(
        &self,
        ctx: &Ctx,
        store: &dyn Store,
        machine_key: MachineKey,
        node_key: NodeKey,
        hostname: &str,
        hostinfo: Option<serde_json::Value>,
        grant: Grant,
        key_expiry: Option<SystemTime>,
    ) -> CoreResult<Node> {
        // Checked again here, in the transaction: a waiting registration
        // can change its node key until the moment it is completed.
        if node_key_in_use(store, &node_key, &machine_key).await? {
            return Err(CoreError::NodeKeyInUse);
        }
        let hostname = dns::sanitize_hostname(hostname);
        let taken = store.list_nodes().await?;
        let node = match store.node_by_machine_key(&machine_key).await? {
            Some(mut node) => {
                // TODO(#26): Headscale creates a second node when the
                // login is for a different user than the node's owner.
                node.given_name =
                    dns::given_name_for(&hostname, Some(&node), &taken, &self.reserved_names());
                // A login that brings no tags, for the user the node
                // has and under the node key it has, is the same device
                // coming back (a container restarting with its key,
                // say): tags it was given since, by an administrator
                // for one, stay. With a new node key it is a fresh
                // login, and an untagged one makes the node its user's
                // again, as on Headscale and on Tailscale's own service.
                // A login for another user never inherits the tags, and
                // tags the policy no longer defines are not kept: like
                // tags a key brings, they are judged at every login.
                let same_device_again =
                    grant.tags.is_empty() && node.node_key == node_key && node.user == grant.user;
                if same_device_again && !node.tags.is_empty() {
                    // Judged by the policy the store holds now, which
                    // not every caller has handed the engine yet.
                    self.follow_stored_policy(ctx, store).await?;
                }
                let keeps_tags = same_device_again
                    && match self.check_tags_in(ctx, &node.tags) {
                        Ok(()) => true,
                        Err(CoreError::Plugin(PluginError::Invalid(_))) => false,
                        Err(e) => return Err(e),
                    };
                node.user = grant.user;
                if !keeps_tags {
                    node.tags = grant.tags;
                }
                node.ephemeral = grant.ephemeral;
                node.node_key = node_key;
                node.hostname = hostname;
                if hostinfo.is_some() {
                    node.hostinfo = hostinfo;
                }
                // A tagged node belongs to its tags, not to a login
                // that could run out.
                node.key_expiry = if node.tags.is_empty() {
                    key_expiry
                } else {
                    None
                };
                store.update_node(node.clone()).await?;
                node
            }
            None => {
                let ipv4 = ipalloc::next_v4(self.inner.config.ipv4_prefix, &taken)
                    .ok_or(CoreError::AddressesExhausted)?;
                let ipv6 = ipalloc::next_v6(self.inner.config.ipv6_prefix, &taken)
                    .ok_or(CoreError::AddressesExhausted)?;
                store
                    .create_node(NewNode {
                        user: grant.user,
                        given_name: dns::given_name_for(
                            &hostname,
                            None,
                            &taken,
                            &self.reserved_names(),
                        ),
                        hostname,
                        machine_key,
                        node_key,
                        disco_key: None,
                        ipv4: Some(ipv4),
                        ipv6: Some(ipv6),
                        tags: grant.tags,
                        endpoints: Vec::new(),
                        hostinfo,
                        ephemeral: grant.ephemeral,
                        created_at: ctx.now(),
                        key_expiry,
                    })
                    .await?
            }
        };
        // Whatever this machine asked for before is settled: a login URL
        // it was given earlier must not move the node afterwards. Done
        // while the transaction is still open, so no completion can slip
        // in between; if the commit then fails, the client asks again and
        // is handed a new login URL.
        self.inner.pending.remove_machine(&machine_key);
        Ok(node)
    }

    /// Log out the node the request names, if it is this machine's.
    ///
    /// The node is kept with its key expired, so that it has its name and
    /// addresses back when someone logs in on the machine again; until
    /// then it is cut off like any node whose key ran out. An ephemeral
    /// node is removed instead. A tagged node is left as it is: it
    /// belongs to its tags and its key does not expire, so there is no
    /// login to end; the client forgets its key all the same.
    async fn logout(&self, input: &RegisterInput) -> CoreResult<RegisterOutcome> {
        let ctx = self.ctx();
        let changed = within(&ctx, async {
            let tx = self.store().begin().await?;
            let Some(mut node) = tx
                .node_by_node_key(&input.node_key)
                .await?
                .filter(|node| node.machine_key == input.machine_key)
            else {
                return Ok(None);
            };
            if node.ephemeral {
                tx.delete_node(node.id).await?;
            } else if node.tags.is_empty() && !key_expired(&node, ctx.now()) {
                node.key_expiry = Some(ctx.now());
                tx.update_node(node.clone()).await?;
            } else {
                return Ok(None);
            }
            Ok(Some((tx, node.id)))
        })
        .await?;
        if let Some((tx, node)) = changed {
            commit_change(tx).await?;
            tracing::info!(node = node.0, "node logged out");
            self.notify_changed();
        }
        Ok(RegisterOutcome::LoggedOut)
    }

    /// Set when the key of `node` expires: a time that has passed cuts
    /// the node off until someone logs in on it again, `None` lets the
    /// key live for good. Returns the node as it now is, or `None` if
    /// there is no such node.
    pub async fn set_node_expiry(
        &self,
        node: NodeId,
        key_expiry: Option<SystemTime>,
    ) -> CoreResult<Option<Node>> {
        let found = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let Some(mut node) = tx.get_node(node).await? else {
                return Ok(None);
            };
            node.key_expiry = key_expiry;
            tx.update_node(node.clone()).await?;
            Ok(Some((tx, node)))
        })
        .await?;
        let Some((tx, node)) = found else {
            return Ok(None);
        };
        commit_change(tx).await?;
        tracing::info!(node = node.id.0, expiry = ?node.key_expiry, "node key expiry set");
        self.notify_changed();
        Ok(Some(node))
    }

    /// Create a local user. A new user can change what others are
    /// known by (see [`User::login_name`]), so nodes are told.
    pub async fn create_user(&self, name: &str) -> CoreResult<User> {
        let (tx, user) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let user = tx.create_user(name).await?;
            Ok((tx, user))
        })
        .await?;
        commit_change(tx).await?;
        self.notify_changed();
        Ok(user)
    }

    /// Give a local user another name. Nodes are told: the name is what
    /// peers know the user's nodes by.
    ///
    /// A policy that names the user by the old name no longer matches
    /// them, as on Headscale: it is the administrator's to update.
    pub async fn rename_user(&self, id: UserId, name: &str) -> CoreResult<User> {
        let (tx, user) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let user = tx.rename_user(id, name).await?;
            Ok((tx, user))
        })
        .await?;
        commit_change(tx).await?;
        tracing::info!(user = id.0, name = %user.name, "user renamed");
        self.notify_changed();
        Ok(user)
    }

    /// Remove a user and their pre-auth keys. Returns whether the user
    /// existed. Fails with [`PluginError::Conflict`] while the user has
    /// nodes, which have to be deleted first.
    // TODO(#53): a tagged node still belongs to a user here, so unlike
    // on Headscale it keeps its user from being deleted.
    pub async fn delete_user(&self, id: UserId) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            if tx.get_user(id).await?.is_none() {
                return Ok(None);
            }
            let nodes = tx.list_nodes().await?;
            let owned = nodes.iter().filter(|n| n.user == id).count();
            if owned > 0 {
                return Err(PluginError::Conflict(format!(
                    "user {} still has {owned} node(s); delete them first",
                    id.0
                ))
                .into());
            }
            let mut keys = 0;
            for key in tx.list_auth_keys().await? {
                if key.user == id {
                    tx.delete_auth_key(key.id).await?;
                    keys += 1;
                }
            }
            tx.delete_user(id).await?;
            Ok(Some((tx, keys)))
        })
        .await?;
        let Some((tx, keys)) = deleted else {
            return Ok(false);
        };
        // Other users can be known by another name once this one is gone
        // (see [`User::login_name`]), so nodes are told.
        commit_change(tx).await?;
        tracing::info!(user = id.0, keys, "user deleted with their pre-auth keys");
        self.notify_changed();
        Ok(true)
    }

    /// Stop a pre-auth key from registering nodes, from now on. The key
    /// stays, and so do the nodes it registered. A key that expired
    /// earlier keeps that time. Returns whether there is such a key.
    pub async fn expire_auth_key(&self, id: AuthKeyId) -> CoreResult<bool> {
        let ctx = self.ctx();
        let expired = within(&ctx, async {
            let tx = self.store().begin().await?;
            let keys = tx.list_auth_keys().await?;
            let Some(key) = keys.iter().find(|key| key.id == id) else {
                return Ok(None);
            };
            if key.expires_at.is_some_and(|at| at <= ctx.now()) {
                return Ok(Some(None));
            }
            tx.set_auth_key_expiry(id, ctx.now()).await?;
            Ok(Some(Some(tx)))
        })
        .await?;
        let Some(expired) = expired else {
            return Ok(false);
        };
        if let Some(tx) = expired {
            // Nothing a client can see: the generation stays.
            tx.commit().await?;
            tracing::info!(key = id.0, "pre-auth key expired by an administrator");
        }
        Ok(true)
    }

    /// Remove a pre-auth key. The nodes it registered stay. Returns
    /// whether the key existed.
    pub async fn delete_auth_key(&self, id: AuthKeyId) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            Ok(tx.delete_auth_key(id).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = deleted else {
            return Ok(false);
        };
        tx.commit().await?;
        tracing::info!(key = id.0, "pre-auth key deleted");
        Ok(true)
    }

    /// What `user` is known by to peers and in listings; see
    /// [`User::login_name`].
    pub async fn login_name(&self, user: &User) -> CoreResult<String> {
        let everyone = self.store().list_users().await?;
        Ok(user.login_name(&everyone).into_owned())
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
    /// if something they would see changed. A node whose device was given
    /// a new hostname is renamed to match.
    pub async fn update_endpoints(
        &self,
        node: NodeId,
        disco_key: Option<DiscoKey>,
        endpoints: Vec<SocketAddr>,
        hostinfo: Option<serde_json::Value>,
    ) -> CoreResult<()> {
        // One transaction from reading the node to writing it back:
        // clients send map requests that overlap, and one working from an
        // older copy would otherwise undo a rename made by the other.
        // Names are chosen in it too, so two nodes cannot pick one at
        // once.
        let changed = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let Some(mut current) = tx.get_node(node).await? else {
                return Ok(None);
            };
            let before = current.clone();
            if disco_key.is_some() {
                current.disco_key = disco_key;
            }
            current.endpoints = endpoints;
            if hostinfo.is_some() {
                current.hostinfo = hostinfo;
            }
            let reported = current
                .hostinfo
                .as_ref()
                .and_then(|h| h.get("Hostname"))
                .and_then(|h| h.as_str())
                .filter(|h| !h.is_empty())
                .map(dns::sanitize_hostname);
            if let Some(hostname) = reported
                && hostname != current.hostname
            {
                let taken = tx.list_nodes().await?;
                current.given_name =
                    dns::given_name_for(&hostname, Some(&current), &taken, &self.reserved_names());
                current.hostname = hostname;
                tracing::info!(node = node.0, name = %current.given_name, "node renamed");
            }
            if current == before {
                return Ok(None);
            }
            tx.update_node(current).await?;
            Ok(Some(tx))
        })
        .await?;
        if let Some(tx) = changed {
            commit_change(tx).await?;
            self.notify_changed();
        }
        Ok(())
    }

    /// Remove a node. Its open map stream, if any, is told the node is
    /// gone. Returns whether the node existed.
    pub async fn delete_node(&self, node: NodeId) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            Ok(tx.delete_node(node).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = deleted else {
            return Ok(false);
        };
        commit_change(tx).await?;
        tracing::info!(node = node.0, "node deleted");
        self.notify_changed();
        Ok(true)
    }

    /// Give a node the name an administrator chose, in place of the one
    /// derived from its hostname. Returns `None` if there is no such
    /// node.
    ///
    /// The name is taken exactly or refused: with
    /// [`PluginError::Invalid`] if it is not a name the DNS can carry,
    /// with [`PluginError::Conflict`] if another node or an extra DNS
    /// record has it. From then
    /// on the name stays when the device changes its hostname.
    pub async fn rename_node(&self, id: NodeId, name: &str) -> CoreResult<Option<Node>> {
        dns::check_given_name(name, &self.inner.config.base_domain)
            .map_err(PluginError::Invalid)?;
        let renamed = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let Some(mut node) = tx.get_node(id).await? else {
                return Ok(None);
            };
            if node.given_name == name {
                return Ok(Some((None, node)));
            }
            // A node sharing a record's name would be sent part of
            // what was meant for the record.
            if self.reserved_names().iter().any(|r| r == name) {
                return Err(PluginError::Conflict(format!(
                    "{name:?} is the name of an extra DNS record"
                ))
                .into());
            }
            let taken = tx.list_nodes().await?;
            if taken.iter().any(|n| n.id != id && n.given_name == name) {
                return Err(
                    PluginError::Conflict(format!("another node is named {name:?}")).into(),
                );
            }
            name.clone_into(&mut node.given_name);
            tx.update_node(node.clone()).await?;
            Ok(Some((Some(tx), node)))
        })
        .await?;
        let Some((tx, node)) = renamed else {
            return Ok(None);
        };
        if let Some(tx) = tx {
            commit_change(tx).await?;
            tracing::info!(node = id.0, name = %node.given_name, "node renamed by an administrator");
            self.notify_changed();
        }
        Ok(Some(node))
    }

    /// Replace a node's tags with `tags`, which makes it a tagged node:
    /// one the policy treats as owned by its tags rather than its user.
    /// Returns `None` if there is no such node.
    ///
    /// The tags last until the node logs in anew: a login with a new
    /// node key carries its own tags, or none, and those replace these.
    ///
    /// Fails with [`PluginError::Invalid`] if `tags` is empty, since
    /// tags are not taken off a node this way, as on Headscale; if one
    /// of them is not of the form `tag:name`; or if the policy in force
    /// does not define one of them.
    pub async fn set_node_tags(
        &self,
        id: NodeId,
        tags: BTreeSet<String>,
    ) -> CoreResult<Option<Node>> {
        if tags.is_empty() {
            return Err(PluginError::Invalid(
                "a node's tags cannot all be removed: name at least one tag".into(),
            )
            .into());
        }
        if let Some(tag) = tags.iter().find(|tag| !is_tag(tag)) {
            return Err(
                PluginError::Invalid(format!("tag {tag:?} must look like tag:name")).into(),
            );
        }
        let ctx = self.ctx();
        let tagged = within(&ctx, async {
            let tx = self.store().begin().await?;
            let Some(mut node) = tx.get_node(id).await? else {
                return Ok(None);
            };
            // Judged by the policy the store holds now, in the
            // transaction that writes the tags.
            self.follow_stored_policy(&ctx, &*tx).await?;
            self.check_tags_in(&ctx, &tags)?;
            // A tagged node belongs to its tags and its key does not
            // expire. A key that has already run out stays so: the
            // device logs in again before it is let back in.
            let expires = node.key_expiry.is_some() && !key_expired(&node, ctx.now());
            if node.tags == tags && !expires {
                return Ok(Some((None, node)));
            }
            node.tags = tags;
            if expires {
                node.key_expiry = None;
            }
            tx.update_node(node.clone()).await?;
            Ok(Some((Some(tx), node)))
        })
        .await?;
        let Some((tx, node)) = tagged else {
            return Ok(None);
        };
        if let Some(tx) = tx {
            commit_change(tx).await?;
            tracing::info!(node = id.0, tags = ?node.tags, "node tags set by an administrator");
            self.notify_changed();
        }
        Ok(Some(node))
    }

    /// Give every node that lacks an IPv4 or an IPv6 address the next
    /// free one, as a node gets when it registers. Addresses nodes
    /// already have are left alone. Returns one line per address given.
    pub async fn backfill_addresses(&self) -> CoreResult<Vec<String>> {
        let config = &self.inner.config;
        let (tx, changes) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let mut nodes = tx.list_nodes().await?;
            let mut changes = Vec::new();
            for at in 0..nodes.len() {
                let (id, hostname) = (nodes[at].id.0, nodes[at].hostname.clone());
                let before = changes.len();
                if nodes[at].ipv4.is_none() {
                    let ip = ipalloc::next_v4(config.ipv4_prefix, &nodes)
                        .ok_or(CoreError::AddressesExhausted)?;
                    nodes[at].ipv4 = Some(ip);
                    changes.push(format!("assigned IPv4 {ip} to node {id} ({hostname})"));
                }
                if nodes[at].ipv6.is_none() {
                    let ip = ipalloc::next_v6(config.ipv6_prefix, &nodes)
                        .ok_or(CoreError::AddressesExhausted)?;
                    nodes[at].ipv6 = Some(ip);
                    changes.push(format!("assigned IPv6 {ip} to node {id} ({hostname})"));
                }
                if changes.len() > before {
                    tx.update_node(nodes[at].clone()).await?;
                }
            }
            Ok((tx, changes))
        })
        .await?;
        if !changes.is_empty() {
            commit_change(tx).await?;
            tracing::info!(addresses = changes.len(), "addresses backfilled");
            self.notify_changed();
        }
        Ok(changes)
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
                // Nothing else would remove the node later, so an attempt
                // abandoned for taking too long is made again.
                loop {
                    match tailnet.remove_if_ephemeral(node).await {
                        Err(CoreError::TimedOut) => {}
                        Err(e) => {
                            tracing::warn!(node = node.0, error = %e, "removing ephemeral node");
                            break;
                        }
                        Ok(()) => break,
                    }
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
        let removed = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            if let Some(n) = tx.get_node(node).await?
                && n.ephemeral
            {
                tx.delete_node(node).await?;
                return Ok(Some(tx));
            }
            Ok(None)
        })
        .await?;
        if let Some(tx) = removed {
            commit_change(tx).await?;
            tracing::info!(node = node.0, "ephemeral node removed");
        }
        Ok(())
    }

    /// The DERP map sent to clients, merged from all configured sources.
    pub async fn derp_map(&self) -> PluginResult<DerpMap> {
        self.derp_map_in(&self.ctx()).await
    }

    pub(crate) async fn derp_map_in(&self, ctx: &Ctx) -> PluginResult<DerpMap> {
        let mut maps = Vec::with_capacity(self.plugins.derp.len());
        for source in &self.plugins.derp {
            maps.push(source.derp_map(ctx).await?);
        }
        Ok(DerpMap::merge(maps))
    }

    fn policy_engine(&self) -> PluginResult<&dyn PolicyEngine> {
        self.plugins
            .policy
            .as_deref()
            .ok_or_else(|| PluginError::Invalid("this server has no policy engine".into()))
    }

    /// Hands the stored policy to the policy engine. Call once at startup,
    /// before serving. Fails if the stored policy is not one the engine
    /// accepts, so a server never runs more open than its policy says.
    pub async fn load_policy(&self) -> CoreResult<()> {
        let ctx = self.ctx();
        within(&ctx, async {
            let tx = self.store().begin().await?;
            if self.plugins.policy.is_none() && tx.policy().await?.is_some() {
                return Err(PluginError::Invalid(
                    "a policy is stored but this server has no policy engine to enforce it".into(),
                )
                .into());
            }
            Ok(self.follow_stored_policy(&ctx, &*tx).await?)
        })
        .await
    }

    /// Give the engine the stored policy unless it already has that
    /// version. `store` is the caller's transaction.
    ///
    /// A policy change commits and then hands the engine the new policy,
    /// and another operation can begin in between. Each operation that
    /// judges by the policy calls this first, and no policy change can
    /// commit while its transaction is open, so the whole operation is
    /// judged by the one policy the store holds.
    async fn follow_stored_policy(&self, ctx: &Ctx, store: &dyn Store) -> PluginResult<()> {
        let Some(engine) = &self.plugins.policy else {
            return Ok(());
        };
        let version = store.policy_version().await?;
        if *self.engine_policy() == Some(version) {
            return Ok(());
        }
        let stored = store.policy().await?;
        self.give_engine(ctx, &**engine, version, stored.as_deref())
    }

    /// Hand the engine version `version` of the stored policy, unless it
    /// has that one or a newer one.
    fn give_engine(
        &self,
        ctx: &Ctx,
        engine: &dyn PolicyEngine,
        version: u64,
        policy: Option<&str>,
    ) -> PluginResult<()> {
        let mut given = self.engine_policy();
        if given.is_none_or(|have| have < version) {
            engine.set_policy(ctx, policy)?;
            *given = Some(version);
        }
        Ok(())
    }

    fn engine_policy(&self) -> std::sync::MutexGuard<'_, Option<u64>> {
        self.inner
            .engine_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The policy file in force, as it was submitted.
    pub async fn policy(&self) -> CoreResult<Option<String>> {
        Ok(self.store().policy().await?)
    }

    /// Whether `text` would be accepted by [`Tailnet::set_policy`].
    pub fn check_policy(&self, text: &str) -> CoreResult<()> {
        Ok(self.policy_engine()?.check(&self.ctx(), text)?)
    }

    /// Whether the policy in force lets a node carry `tags`. Without a
    /// policy engine nothing restricts tags.
    pub fn check_tags(&self, tags: &BTreeSet<String>) -> CoreResult<()> {
        self.check_tags_in(&self.ctx(), tags)
    }

    fn check_tags_in(&self, ctx: &Ctx, tags: &BTreeSet<String>) -> CoreResult<()> {
        match &self.plugins.policy {
            Some(engine) => Ok(engine.check_tags(ctx, tags)?),
            None => Ok(()),
        }
    }

    /// Replaces the policy and has every connected node told what it now
    /// may reach. A policy the engine refuses changes nothing.
    pub async fn set_policy(&self, text: &str) -> CoreResult<()> {
        let engine = self.policy_engine()?;
        let ctx = self.ctx();
        engine.check(&ctx, text)?;
        // Stored first: if that fails the engine keeps enforcing what the
        // store still holds. Of two changes at once, the engine ends up
        // with the one the store kept, whichever reaches it last.
        let (tx, version) = within(&ctx, async {
            let tx = self.store().begin().await?;
            tx.set_policy(Some(text)).await?;
            let version = tx.policy_version().await?;
            Ok((tx, version))
        })
        .await?;
        commit_change(tx).await?;
        self.give_engine(&ctx, engine, version, Some(text))?;
        self.notify_changed();
        tracing::info!(bytes = text.len(), version, "policy replaced");
        Ok(())
    }

    /// The users and nodes of the tailnet's current generation.
    ///
    /// Read once per generation, in one transaction, and shared by every
    /// netmap built until the generation moves: all nodes are told about
    /// the same tailnet. A write that does not move the generation is
    /// not seen here, so every change a client can see has to move it.
    pub(crate) async fn snapshot(&self) -> CoreResult<Arc<Snapshot>> {
        // Not under the operation deadline: this only reads, so it can
        // hold nobody up for long, and a map stream that waits out a busy
        // store is better than one that is closed, which would mark its
        // node offline.
        let mut latest = self.inner.snapshot.lock().await;
        let store = self.store();
        if let Some(snapshot) = &*latest
            && snapshot.generation == store.generation().await?
        {
            return Ok(Arc::clone(snapshot));
        }
        // Not committed: the transaction is only there so that the
        // generation, the nodes and the users are of one moment.
        let tx = store.begin().await?;
        let snapshot = Arc::new(Snapshot {
            generation: tx.generation().await?,
            nodes: tx.list_nodes().await?,
            users: tx.list_users().await?,
        });
        drop(tx);
        *latest = Some(Arc::clone(&snapshot));
        Ok(snapshot)
    }

    /// Everything node `id` should currently be told, or `None` if the
    /// node no longer exists.
    pub async fn netmap(&self, id: NodeId) -> CoreResult<Option<NetMap>> {
        netmap::build(self, id).await
    }
}

/// The users and nodes of the tailnet as of one generation.
#[derive(Debug)]
pub(crate) struct Snapshot {
    pub(crate) generation: u64,
    pub(crate) nodes: Vec<Node>,
    pub(crate) users: Vec<User>,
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

/// Whether `tag` has the form of an ACL tag, `tag:name`.
pub fn is_tag(tag: &str) -> bool {
    tag.strip_prefix("tag:")
        .is_some_and(|name| !name.is_empty())
}

/// Whether the node's key has expired, so that it has to log in again
/// and peers must stop talking to it.
pub fn key_expired(node: &Node, now: SystemTime) -> bool {
    node.key_expiry.is_some_and(|t| t <= now)
}

#[cfg(test)]
mod tests;

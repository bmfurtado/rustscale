use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustscale_plugin_api::testing::policy_engine::{Differs, Permissive};
use rustscale_plugin_api::{
    AuthDecision, Grant, Identity, LocalProfile, NewWebSession, RegistrationId,
    RegistrationRequest, RouterRoutes, StateCtx, StaticDerpSource, StoreOps, TagGiver,
    TailnetPolicy, TailnetView, WebSession, async_trait,
};
use rustscale_store_memory::MemoryStore;
use rustscale_types::{
    Actor, DerpMap, DerpRegion, MachineKey, Node, NodeKey, ProviderIdentity, Role, User, UserId,
    UserProfile,
};

use super::*;

mod addresses;
mod approval;
mod console;
mod credentials;
mod dns_settings;
mod ephemeral;
mod expiry;
mod logins;
mod names;
mod netmaps;
mod operations;
mod permissions;
mod pings;
mod policy;
mod presence;
mod reads;
mod registration;
mod relays;
mod routes;
mod saving;
mod snapshots;
mod tags;
mod updates;
mod users;
mod zones;

/// Authorizes requests carrying a specific key for a user.
#[derive(Debug)]
struct KeyAuth {
    key: &'static str,
    grant: Grant,
}

#[async_trait]
impl AuthProvider for KeyAuth {
    fn name(&self) -> &'static str {
        "test-key"
    }

    async fn authenticate(
        &self,
        _: &StateCtx<'_>,
        r: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        Ok(match r.auth_key.as_deref() {
            Some(k) if k == self.key => AuthDecision::Authorized(self.grant.clone()),
            _ => AuthDecision::NotHandled,
        })
    }
}

fn request(auth_key: Option<&str>) -> RegistrationRequest {
    RegistrationRequest {
        machine_key: MachineKey::from_bytes([1; 32]),
        node_key: NodeKey::from_bytes([2; 32]),
        hostname: "laptop".into(),
        auth_key: auth_key.map(str::to_owned),
    }
}

fn input(machine: u8, node: u8, auth_key: Option<&str>) -> RegisterInput {
    RegisterInput {
        machine_key: MachineKey::from_bytes([machine; 32]),
        node_key: NodeKey::from_bytes([node; 32]),
        hostname: format!("Host {machine}!"),
        hostinfo: None,
        auth_key: auth_key.map(str::to_owned),
        expiry: None,
        followup: None,
    }
}

fn pending(outcome: RegisterOutcome) -> RegistrationId {
    match outcome {
        RegisterOutcome::Pending { registration } => registration,
        other => panic!("expected a pending registration, got {other:?}"),
    }
}

fn followup(machine: u8, node: u8, id: &RegistrationId) -> RegisterInput {
    RegisterInput {
        followup: Some(id.clone()),
        ..input(machine, node, None)
    }
}

fn identity(sub: &str, name: &str) -> Identity {
    Identity {
        profile: UserProfile {
            identity: ProviderIdentity::new("https://idp.example", sub),
            name: name.into(),
            display_name: None,
            email: Some(format!("{name}@example.com")),
            profile_pic_url: None,
        },
        key_expiry: None,
        role: None,
        email_unknown: false,
    }
}

/// A tailnet for a test: a store, and what the test needs besides it.
struct Setup {
    plugins: Plugins,
    config: CoreConfig,
}

impl Setup {
    /// A tailnet on a new store.
    fn new() -> Self {
        Self::on(Arc::new(MemoryStore::new()))
    }

    fn on(store: Arc<dyn Store>) -> Self {
        Self {
            plugins: Plugins::with_store(store),
            config: CoreConfig::default(),
        }
    }

    /// A tailnet on a new store with one user, alice.
    async fn with_alice() -> (Self, UserId) {
        let setup = Self::new();
        let alice = setup.plugins.store.create_user("alice").await.unwrap();
        (setup, alice.id)
    }

    /// Nodes that register with `key` get `grant`.
    fn key(self, key: &'static str, grant: Grant) -> Self {
        self.auth(Arc::new(KeyAuth { key, grant }))
    }

    fn auth(mut self, provider: Arc<dyn AuthProvider>) -> Self {
        self.plugins.auth.push(provider);
        self
    }

    fn policy(mut self, engine: Arc<dyn PolicyEngine>) -> Self {
        self.plugins.policy = Some(engine);
        self
    }

    fn config(mut self, config: CoreConfig) -> Self {
        self.config = config;
        self
    }

    fn build(self) -> Tailnet {
        Tailnet::with_config(self.plugins, self.config)
    }
}

async fn tailnet_with_user(grant: impl FnOnce(UserId) -> Grant) -> (Tailnet, UserId) {
    let (setup, user) = Setup::with_alice().await;
    (setup.key("good", grant(user)).build(), user)
}

fn authorized(outcome: RegisterOutcome) -> Node {
    match outcome {
        RegisterOutcome::Authorized { node, .. } => *node,
        other => panic!("expected authorization, got {other:?}"),
    }
}

/// Logs in on machine `machine` under node key `key` as the provider
/// user `sub`.
async fn log_in(net: &Tailnet, machine: u8, key: u8, sub: &str) -> Node {
    let id = pending(net.register(input(machine, key, None)).await.unwrap());
    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity(sub, sub)))
        .await
        .unwrap();
    node
}

fn asking_for(tags: &[&str], machine: u8, node: u8, auth_key: Option<&str>) -> RegisterInput {
    RegisterInput {
        hostinfo: Some(serde_json::json!({ "RequestTags": tags })),
        ..input(machine, node, auth_key)
    }
}

fn refusal(outcome: RegisterOutcome) -> String {
    match outcome {
        RegisterOutcome::Denied { reason } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The peers `observer` is told about whose key has expired. Every peer
/// it is told about must be one or the other: expired and offline, or
/// neither.
async fn expired_peers_of(net: &Tailnet, observer: NodeId) -> Vec<NodeId> {
    let netmap = net.netmap(observer).await.unwrap().unwrap();
    assert_eq!(netmap.peers.len(), 1, "{:?}", netmap.peers);
    let now = SystemTime::now();
    let mut expired = Vec::new();
    for (peer, presence) in &netmap.peers {
        if crate::key_expired(peer, now) {
            assert!(!presence.online, "an expired peer is shown online");
            expired.push(peer.id);
        }
    }
    expired
}

/// A registration from `machine` whose device calls itself `hostname`.
fn named(machine: u8, hostname: &str) -> RegisterInput {
    RegisterInput {
        hostname: hostname.into(),
        ..input(machine, machine, Some("good"))
    }
}

const INACTIVITY: Duration = CoreConfig::DEFAULT_EPHEMERAL_INACTIVITY_TIMEOUT;

/// The answer of a test engine that shows no node to another.
#[derive(Debug)]
struct Isolated;

impl TailnetPolicy for Isolated {
    fn visible_peers(&self, _: NodeId) -> Vec<NodeId> {
        Vec::new()
    }
    fn filter_for(&self, _: NodeId) -> Vec<rustscale_types::FilterRule> {
        Vec::new()
    }
}

/// A policy engine with a two-word language: `open` lets everyone see
/// everyone, `closed` isolates every node and knows no tags, anything
/// else is refused.
#[derive(Debug, Default)]
struct WordPolicy {
    closed: Mutex<bool>,
    /// Whether the SSH rule holds connections for a check instead of
    /// letting them in: the policy `checking`.
    checking: Mutex<bool>,
    /// How often it was asked what its policy means.
    asked: Mutex<usize>,
    /// A tailnet that loses its zone `lisbon` right after the next check.
    loses_lisbon: Mutex<Option<Tailnet>>,
}

/// What a [`WordPolicy`] that is not closed means for a tailnet.
#[derive(Debug)]
struct Open {
    nodes: Vec<Node>,
    checking: bool,
}

impl TailnetPolicy for Open {
    fn visible_peers(&self, node: NodeId) -> Vec<NodeId> {
        let ids = self.nodes.iter().map(|n| n.id);
        ids.filter(|id| *id != node).collect()
    }

    fn filter_for(&self, _: NodeId) -> Vec<rustscale_types::FilterRule> {
        Vec::new()
    }

    /// Every other node may log in as root; while `checking`, after a
    /// check.
    fn ssh_rules_for(&self, node: NodeId) -> Vec<rustscale_types::SshRule> {
        vec![rustscale_types::SshRule {
            principals: self
                .nodes
                .iter()
                .filter(|n| n.id != node)
                .filter_map(|n| n.ipv4.map(std::net::IpAddr::V4))
                .collect(),
            ssh_users: [("root".to_owned(), "root".to_owned())].into(),
            action: match self.checking {
                true => rustscale_types::SshAction::Check,
                false => rustscale_types::SshAction::Accept,
            },
            check_period: None,
            accept_env: Vec::new(),
        }]
    }
}

impl PolicyEngine for WordPolicy {
    fn name(&self) -> &'static str {
        "test-word"
    }

    fn check(&self, _: &Ctx, view: Option<TailnetView<'_>>, text: &str) -> PluginResult<()> {
        let judged = match text {
            "open" | "closed" | "checking" => Ok(()),
            // Open too, for a tailnet that has the zone.
            "lisbon" if view.is_none_or(|view| view.zones.contains("lisbon")) => Ok(()),
            other => Err(PluginError::Invalid(format!("unknown word {other:?}"))),
        };
        let net = self.loses_lisbon.lock().unwrap().take();
        if let Some(net) = net {
            let deleted = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(net.delete_zone(Actor::Admin, "lisbon"))
            });
            assert!(deleted.join().unwrap().unwrap());
        }
        judged
    }

    fn set_policy(&self, ctx: &Ctx, text: Option<&str>) -> PluginResult<()> {
        if let Some(text) = text {
            self.check(ctx, None, text)?;
        }
        *self.closed.lock().unwrap() = text == Some("closed");
        *self.checking.lock().unwrap() = text == Some("checking");
        Ok(())
    }

    fn check_tags(
        &self,
        _: &Ctx,
        users: &[User],
        by: TagGiver<'_>,
        tags: &BTreeSet<String>,
    ) -> PluginResult<()> {
        // `tag:notyours` is nobody's to give; while the policy is
        // `closed` no tag is defined at all.
        if let (Some(tag), TagGiver::User(_)) = (tags.get("tag:notyours"), by) {
            return Err(rustscale_plugin_api::tags_not_permitted([tag]));
        }
        // `tag:opsonly` is given only by the user called `ops`.
        if let (Some(tag), TagGiver::User(id)) = (tags.get("tag:opsonly"), by)
            && !users.iter().any(|user| user.id == id && user.name == "ops")
        {
            return Err(rustscale_plugin_api::tags_not_permitted([tag]));
        }
        // Tags own nothing but themselves and `tag:owned`.
        if let TagGiver::Holding(held) = by {
            let beyond: Vec<&String> = tags
                .iter()
                .filter(|tag| !held.contains(*tag) && *tag != "tag:owned")
                .collect();
            if !beyond.is_empty() {
                return Err(rustscale_plugin_api::tags_not_permitted(beyond));
            }
        }
        match tags.first() {
            Some(tag) if *self.closed.lock().unwrap() => {
                Err(PluginError::Invalid(format!("{tag} is not defined")))
            }
            _ => Ok(()),
        }
    }
    fn evaluate(&self, _: &Ctx, view: TailnetView<'_>) -> PluginResult<Arc<dyn TailnetPolicy>> {
        *self.asked.lock().unwrap() += 1;
        if *self.closed.lock().unwrap() {
            return Ok(Arc::new(Isolated));
        }
        Ok(Arc::new(Open {
            nodes: view.nodes.to_vec(),
            checking: *self.checking.lock().unwrap(),
        }))
    }
}

async fn tailnet_with_policy_engine(store: Arc<MemoryStore>) -> Tailnet {
    let user = store.create_user("alice").await.unwrap();
    Setup::on(store)
        .key("good", Grant::user(user.id))
        .policy(Arc::new(WordPolicy::default()))
        .build()
}

/// Spends the single-use key `one` in the store, as a pre-auth key
/// provider does, and grants `user` the tag `tag:ci`.
#[derive(Debug)]
struct Spender {
    user: UserId,
}

#[async_trait]
impl AuthProvider for Spender {
    fn name(&self) -> &'static str {
        "test-spender"
    }

    async fn authenticate(
        &self,
        ctx: &StateCtx<'_>,
        request: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        if request.auth_key.as_deref() != Some("k") {
            return Ok(AuthDecision::NotHandled);
        }
        let key = ctx.store().auth_key_by_prefix("one").await?.unwrap();
        if !ctx
            .store()
            .mark_auth_key_used(key.id, SystemTime::now())
            .await?
        {
            return Ok(AuthDecision::Denied {
                reason: "already used".into(),
            });
        }
        Ok(AuthDecision::Authorized(Grant {
            tags: BTreeSet::from(["tag:ci".to_owned()]),
            ..Grant::user(self.user)
        }))
    }
}

/// A tailnet over `store` whose only credential is the single-use key
/// of [`Spender`], granted to `user` (who may not exist).
async fn tailnet_with_single_use_key(store: Arc<dyn Store>, user: Option<UserId>) -> Tailnet {
    let alice = store.create_user("alice").await.unwrap().id;
    store
        .create_auth_key(rustscale_plugin_api::NewAuthKey {
            prefix: "one".into(),
            secret_hash: [0; 32],
            user: Some(alice),
            created_by: Actor::Admin,
            reusable: false,
            ephemeral: false,
            tags: BTreeSet::new(),
            created_at: SystemTime::UNIX_EPOCH,
            expires_at: None,
            preapproved: false,
            description: String::new(),
            zone: None,
        })
        .await
        .unwrap();
    Setup::on(store)
        .auth(Arc::new(Spender {
            user: user.unwrap_or(alice),
        }))
        .policy(Arc::new(WordPolicy::default()))
        .build()
}

async fn key_is_used(net: &Tailnet) -> bool {
    let store = &net.plugins().store;
    store
        .auth_key_by_prefix("one")
        .await
        .unwrap()
        .unwrap()
        .used_at
        .is_some()
}

fn both_stores() -> [Arc<dyn Store>; 2] {
    [
        Arc::new(MemoryStore::new()),
        Arc::new(rustscale_store_sqlite::SqliteStore::temporary().unwrap()),
    ]
}

fn nets(routes: &[&str]) -> Vec<IpNet> {
    routes.iter().map(|r| r.parse().unwrap()).collect()
}

/// Have `node` report that it offers `routes`, as a client does in a map
/// request.
async fn advertise(net: &Tailnet, node: NodeId, routes: &[&str]) {
    let hostinfo = serde_json::json!({"RoutableIPs": routes});
    net.update_endpoints(node, None, Vec::new(), Some(hostinfo), 0)
        .await
        .unwrap();
}

/// The routes `viewer` is told `of` serves.
async fn routes_seen(net: &Tailnet, viewer: NodeId, of: NodeId) -> Vec<IpNet> {
    let map = net.netmap(viewer).await.unwrap().unwrap();
    map.routes.get(&of).cloned().unwrap_or_default()
}

/// Approves, for tagged nodes only, the advertised routes inside
/// `10.0.0.0/8`, and the exit routes while its policy is `exits`.
#[derive(Debug, Default)]
struct RouteApprover {
    exits: Mutex<bool>,
}

impl Differs for RouteApprover {
    fn set_policy(&self, policy: Option<&str>) {
        *self.exits.lock().unwrap() = policy == Some("exits");
    }
    fn auto_approved_routes(&self, tailnet: TailnetView<'_>, node: NodeId) -> Vec<IpNet> {
        let node = tailnet.nodes.iter().find(|n| n.id == node).unwrap();
        let ten: IpNet = "10.0.0.0/8".parse().unwrap();
        let exits = *self.exits.lock().unwrap();
        node.advertised_routes()
            .into_iter()
            .filter(|_| !node.tags.is_empty())
            .filter(|route| match route.prefix_len() {
                0 => exits,
                _ => ten.contains(route),
            })
            .collect()
    }
    fn evaluate(&self, _: TailnetView<'_>) -> Arc<dyn TailnetPolicy> {
        Arc::new(Isolated)
    }
}

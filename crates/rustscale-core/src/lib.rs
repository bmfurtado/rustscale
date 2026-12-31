//! The core: owns tailnet state and calls plugins through their traits.
//!
//! Front ends (the Noise control protocol, the admin API) call into
//! [`Tailnet`]; it decides registrations, allocates addresses, tracks which
//! nodes are connected, and builds each node's [`NetMap`]. Every change bumps
//! a generation counter that map streams subscribe to.

mod c2n;
mod certificates;
mod client_versions;
pub mod dns;
mod health;
mod ipalloc;
mod netmap;
mod pending;
mod ping;
mod routes;
mod ssh_check;
mod web_session;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rustscale_plugin_api::{
    AllowAll, AuthDecision, AuthProvider, Ctx, DerpSource, DnsPropagation, DnsProvider,
    ExitNodeProvider, Grant, Identity, InteractiveAuth, LocalProfile, NewNode, PluginError,
    PluginResult, PolicyEngine, PostureProvider, RegistrationId, RegistrationRequest, RequestId,
    RouterRoutes, StateCtx, Store, TagGiver, TailnetPolicy, TailnetView, Transaction,
    tags_not_permitted,
};
use rustscale_types::{
    Actor, AuthKeyId, DerpMap, DiscoKey, MachineKey, Node, NodeId, NodeKey, Role, User, UserId,
    check_hostinfo,
};
use tokio::sync::watch;

pub use c2n::{
    ANSWER_PATH as C2N_ANSWER_PATH, ClientUpdate, MAX_ANSWER_BYTES as MAX_C2N_ANSWER_BYTES,
    UPDATE_WINDOW as CLIENT_UPDATE_WINDOW, clean_client_text, client_version,
};
pub use certificates::{ACME_CHALLENGE_PREFIX, CertificateSettings, ChallengeError};
pub use client_versions::NewestClients;
pub use dns::{DOMAIN_RULES, DnsConfig, DnsRecord, DnsSettings, is_domain};
pub use ipalloc::IpAllocation;
pub use netmap::NetMap;
pub use pending::PendingRegistration;
use pending::{Pending, Wait};
pub use ping::Ping;
pub use rustscale_types::{DnsChoices, Resolver};
use ssh_check::SshChecks;
pub use ssh_check::{
    DEFAULT_CHECK_PERIOD, PendingSshCheck, SshCheckAnswer, SshCheckDecision, SshCheckRefusal,
    SshConnection,
};
pub use web_session::ConsoleSignIn;

/// The plugins a running server uses, chosen from config at startup.
#[derive(Debug, Clone)]
pub struct Plugins {
    pub store: Arc<dyn Store>,
    /// Asked in order; the first answer other than `NotHandled` wins.
    pub auth: Vec<Arc<dyn AuthProvider>>,
    /// Where users log in when a client registers without a credential.
    /// Without any, such registrations wait for an administrator; with
    /// several, the user chooses. No two may have the same name or vouch
    /// for the same identities.
    pub interactive: Vec<Arc<dyn InteractiveAuth>>,
    pub policy: Option<Arc<dyn PolicyEngine>>,
    pub exit_nodes: Vec<Arc<dyn ExitNodeProvider>>,
    pub posture: Vec<Arc<dyn PostureProvider>>,
    /// Merged in order; later sources override earlier regions with the same id.
    pub derp: Vec<Arc<dyn DerpSource>>,
    /// Writes the DNS records that prove a node holds its name to a
    /// certificate authority. Without one, nodes get no certificates.
    pub dns: Option<Arc<dyn DnsProvider>>,
    /// Looks at the public DNS: whether a node's name is in use there
    /// already, and when a record `dns` wrote can be seen. Without one,
    /// nodes get no certificates.
    pub dns_propagation: Option<Arc<dyn DnsPropagation>>,
}

impl Plugins {
    /// A plugin set with only a store; everything else empty.
    pub fn with_store(store: Arc<dyn Store>) -> Self {
        Self {
            store,
            auth: Vec::new(),
            interactive: Vec::new(),
            policy: None,
            exit_nodes: Vec::new(),
            posture: Vec::new(),
            derp: Vec::new(),
            dns: None,
            dns_propagation: None,
        }
    }
}

/// Settings the core needs from the server configuration.
#[derive(Debug, Clone)]
pub struct CoreConfig {
    /// The URL clients reach this server at, as they are given it to
    /// log in. A request to a client names it as where to answer.
    pub server_url: String,
    pub ipv4_prefix: Ipv4Net,
    pub ipv6_prefix: Ipv6Net,
    /// How a new node's addresses are chosen from the prefixes. The
    /// server's own default is [`IpAllocation::Random`]; here it is the
    /// one whose outcome is known beforehand.
    pub ip_allocation: IpAllocation,
    /// Domain under which node names live, e.g. `ts.example.com`.
    pub base_domain: String,
    /// How long the key of a node that belongs to a user stays valid
    /// from the moment someone logs in on it or it joins with a pre-auth
    /// key, unless the login itself says. `None` means it never expires.
    /// A tagged node belongs to its tags, not to a person who could log
    /// in again, and its key does not expire.
    pub node_expiry: Option<Duration>,
    /// The DNS settings the configuration file fixes. Those it leaves
    /// open are changed with [`Tailnet::change_dns`] and kept in the
    /// store.
    pub dns: DnsChoices,
    /// The records clients answer themselves when the server starts;
    /// [`Tailnet::set_extra_records`] replaces them while it runs.
    pub extra_records: Vec<DnsRecord>,
    /// Whether clients may upload their logs to Tailscale's log server.
    /// Clients do so unless the control server tells them not to.
    pub client_log_upload: bool,
    /// Whether nodes may send files to each other (Taildrop).
    pub taildrop: bool,
    /// What a client takes for its own setting to update itself when its
    /// user has chosen neither way.
    pub auto_update: bool,
    /// How long an operation may take from its start to the point where
    /// it commits. One that takes longer is abandoned, which undoes what
    /// it wrote, so that a stuck operation cannot keep the store's
    /// transaction open and stall every other.
    pub operation_timeout: Duration,
    /// How long an ephemeral node may stay without a map stream before
    /// it is removed. A node that reconnects in that time is kept, with
    /// its addresses.
    pub ephemeral_inactivity_timeout: Duration,
    /// Set to let nodes get certificates for their names. It takes
    /// MagicDNS and a DNS provider among the plugins as well.
    pub certificates: Option<CertificateSettings>,
    /// How long a sign-in to the admin console lasts.
    pub web_session_lifetime: Duration,
    /// How long a console session may go unused before it ends. `None`
    /// lets it run for its whole lifetime.
    pub web_session_idle_timeout: Option<Duration>,
}

impl CoreConfig {
    /// What Tailscale's admin console uses.
    pub const DEFAULT_WEB_SESSION_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);
    /// What Tailscale's own service uses. Headscale's `node.expiry`
    /// defaults to no expiry.
    pub const DEFAULT_NODE_EXPIRY: Duration = Duration::from_secs(180 * 24 * 60 * 60);
    pub const DEFAULT_OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
    /// The least time an ephemeral node has to open its first map
    /// stream after it registers, however short the inactivity timeout:
    /// a client asks for its map in a request of its own, after the one
    /// that registered it.
    pub const EPHEMERAL_FIRST_CONNECTION_GRACE: Duration = Duration::from_secs(60);
    /// What Headscale's example configuration sets.
    pub const DEFAULT_EPHEMERAL_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            ipv4_prefix: "100.64.0.0/10".parse().expect("valid"),
            ipv6_prefix: "fd7a:115c:a1e0::/48".parse().expect("valid"),
            ip_allocation: IpAllocation::Sequential,
            base_domain: "rustscale.internal".into(),
            node_expiry: Some(Self::DEFAULT_NODE_EXPIRY),
            dns: DnsChoices::default(),
            extra_records: Vec::new(),
            client_log_upload: false,
            taildrop: true,
            auto_update: false,
            operation_timeout: Self::DEFAULT_OPERATION_TIMEOUT,
            ephemeral_inactivity_timeout: Self::DEFAULT_EPHEMERAL_INACTIVITY_TIMEOUT,
            certificates: None,
            web_session_lifetime: Self::DEFAULT_WEB_SESSION_LIFETIME,
            web_session_idle_timeout: None,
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
    #[error("that node key belongs to another node")]
    NodeKeyInUse,
    #[error(
        "this machine has nodes of several users, none of them the user the tagged key \
         belongs to, so the key cannot tell which to take over; remove all but one of them first"
    )]
    AmbiguousMachine,
    /// A user who logs in asking for tags would need the machine's tagged
    /// node, and someone else put that one there.
    #[error(
        "this machine already has a tagged node that another user put there; remove that node \
         first, or log in without asking for tags"
    )]
    MachineTaggedByAnother,
    /// A setting of the configuration file, by its name there.
    #[error("{0} is set in the server's configuration file and can only be changed there")]
    FixedInConfig(&'static str),
    #[error("{0}")]
    UnusableDns(String),
    /// A login that would have cleared the user's email because the
    /// provider could not be asked for it.
    #[error(
        "the identity provider did not answer when asked about your account; \
         try again in a few minutes"
    )]
    ProviderSilent,
    #[error("you cannot change your own role")]
    OwnRole,
    #[error("only an Owner can make someone an Owner or change an Owner's role")]
    NotAnOwner,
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

/// Refuse a login that would clear the email of `before`, the user as
/// stored, only because the provider could not be asked for it. Policy
/// rules that name the email would stop matching.
fn keeps_email(before: Option<&User>, identity: &Identity) -> CoreResult<()> {
    let stored = before.is_some_and(|user| user.email.is_some());
    match identity.email_unknown && identity.profile.email.is_none() && stored {
        true => Err(CoreError::ProviderSilent),
        false => Ok(()),
    }
}

/// The user `node` belongs to; `None` for a tagged node that belongs
/// to its tags alone.
async fn user_of(store: &dyn Store, node: &Node) -> CoreResult<Option<User>> {
    let Some(id) = node.user else {
        return Ok(None);
    };
    match store.get_user(id).await? {
        Some(user) => Ok(Some(user)),
        None => Err(PluginError::NotFound(format!("user {}", id.0)).into()),
    }
}

/// What a plugin's refusal says, without the words [`PluginError`] puts
/// in front for logs.
fn invalid_reason(e: PluginError) -> String {
    match e {
        PluginError::Invalid(reason) => reason,
        other => other.to_string(),
    }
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

/// Run `work` in a task of its own and wait for it. If the caller goes
/// away meanwhile, as when a request is dropped, `work` still runs to
/// its end.
async fn to_the_end<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> T {
    match tokio::spawn(work).await {
        Ok(done) => done,
        Err(e) => match e.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // Nothing aborts the task, so the runtime is shutting down,
            // and this task is about to be dropped too.
            Err(_) => std::future::pending().await,
        },
    }
}

/// Whether a node that has lost its last map stream needs an inactivity
/// timeout, going by what the store said of it. A node that could not
/// be read might be ephemeral, so it gets one.
fn may_be_ephemeral(node: NodeId, read: PluginResult<Option<Node>>) -> bool {
    match read {
        Ok(found) => found.is_some_and(|n| n.ephemeral),
        Err(e) => {
            tracing::warn!(node = node.0, error = %e, "reading a disconnected node");
            true
        }
    }
}

/// Whether a local user may take `name`, and be known as `<name>@local`:
/// the one called `renamed`, or a new one.
///
/// An `@` would let the name read as an address or as another user's
/// login name. Users from before names were limited may have one; a name
/// is refused while such a user is called what its holder would be known
/// by, because a policy could then not tell the two apart.
///
/// A letter may be of any script, since only administrators give these
/// names. Letters are what Unicode calls alphabetic: that takes in some
/// combining marks, such as vowel signs, and not others, such as accents.
async fn check_new_local_name(
    tx: &dyn Transaction,
    name: &str,
    renamed: Option<UserId>,
) -> CoreResult<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        let hint = match name.contains('@') {
            true => "; an email address goes in `users create --email`",
            false => "",
        };
        return Err(PluginError::Invalid(format!(
            "user name {name:?} may only have letters, digits, \"-\", \"_\" and \".\"{hint}"
        ))
        .into());
    }
    let login = User::local(UserId(0), name).login_name(&[]).into_owned();
    let users = tx.list_users().await?;
    let taken = users
        .iter()
        .any(|user| Some(user.id) != renamed && user.provider.is_local() && user.name == login);
    if taken {
        return Err(PluginError::Conflict(format!(
            "{name:?} would be known as {login:?}, which is another user's name; \
             rename that one with `users rename`"
        ))
        .into());
    }
    Ok(())
}

/// Commit a transaction that changed something clients can see, having
/// moved the tailnet to its next generation in it. An operation uses
/// [`Tailnet::save`] instead, which has the clients told as well.
async fn commit_change(tx: Box<dyn Transaction>) -> CoreResult<()> {
    tx.bump_generation().await?;
    tx.commit().await?;
    Ok(())
}

/// Which of the nodes a machine has, if any, a registration with `grant`
/// renews. Any other registration makes the machine a new node.
///
/// A machine has a node for each user who logged in on it, as with
/// Tailscale's fast user switching, and at most one tagged node, which
/// belongs to its tags whoever put it there. `by_login` says the grant
/// comes from a user logging in, whose tags, if any, are ones the client
/// asked for, or from a user's credential without tags beside which the
/// client asked for them; otherwise it comes from a credential such as
/// a pre-auth key, which an administrator made for that purpose:
///
/// - A login never touches another user's node. Without tags it renews
///   that user's node; failing that it takes back the tagged node, if
///   this user is the one who tagged it. With tags it renews the tagged
///   node this user put there, or else tags this user's own node. A
///   tagged node someone else put there is in the way, since a machine
///   has one tagged node, and the login is refused. Someone logging in
///   for the first time gets a node of their own and the others stay as
///   they are, each with its own addresses.
/// - A credential without tags follows the same rule as a login without.
/// - A credential with tags renews the tagged node. Failing that it takes
///   over the node of the user who gives the tags, or of the one user
///   who has a node there; with nodes of several other users it cannot
///   know which, and is refused.
fn node_for_grant<'a>(
    on_machine: &'a [Node],
    grant: &Grant,
    by_login: bool,
) -> CoreResult<Option<&'a Node>> {
    let tagged = on_machine.iter().find(|node| !node.tags.is_empty());
    let of_users: Vec<&Node> = on_machine
        .iter()
        .filter(|node| node.tags.is_empty())
        .collect();
    let own = of_users
        .iter()
        .find(|node| node.user == grant.user)
        .copied();
    // A tagged node nobody put there is nobody's to take back or renew
    // by logging in.
    let put_there_by_them = |node: &&Node| grant.user.is_some() && node.user == grant.user;
    if grant.tags.is_empty() {
        return Ok(own.or(tagged.filter(put_there_by_them)));
    }
    if by_login {
        return match tagged {
            Some(tagged) if put_there_by_them(&tagged) => Ok(Some(tagged)),
            Some(_) => Err(CoreError::MachineTaggedByAnother),
            None => Ok(own),
        };
    }
    match (tagged, of_users.as_slice()) {
        (Some(tagged), _) => Ok(Some(tagged)),
        (None, []) => Ok(None),
        (None, [only]) => Ok(Some(only)),
        (None, _) => own.map(Some).ok_or(CoreError::AmbiguousMachine),
    }
}

fn log_registered(node: &Node) {
    tracing::info!(node = node.id.0, name = %node.given_name, "node registered");
}

/// How the steps of a registration ended.
enum Registered {
    /// A node was stored; committing makes it so.
    Node {
        node: Box<Node>,
        user: Option<User>,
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
        /// The user the node belongs to, if it has one; see
        /// [`Node::user`].
        user: Option<User>,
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
    /// The open map streams, to send a node a request; see [`ping`].
    pings: ping::Streams,
    /// Requests to clients that wait for an answer; see [`c2n`].
    c2n: c2n::Requests,
    /// The newest Tailscale clients, once the server has been told.
    newest_clients: std::sync::RwLock<Option<NewestClients>>,
    /// Which node serves each subnet route; see [`routes::elect`]. Kept
    /// so that a route stays with the node serving it for as long as
    /// that node can.
    primaries: Mutex<BTreeMap<IpNet, NodeId>>,
    /// Which routers stopped answering the server's probes.
    health: Mutex<health::Health>,
    /// Nodes without a map stream whose inactivity timeout is running.
    inactive: Mutex<Inactive>,
    pending: Pending,
    ssh_checks: SshChecks,
    challenges: certificates::Challenges,
    /// The extra DNS records clients are sent now.
    extra_records: std::sync::RwLock<Vec<DnsRecord>>,
}

/// The running inactivity timeouts, one per node at most.
#[derive(Debug, Default)]
struct Inactive {
    /// Numbers the timeouts, so that one that has run out can tell
    /// whether it is still the node's current one.
    started: u64,
    timeouts: HashMap<NodeId, (u64, tokio::task::AbortHandle)>,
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
        let extra_records = std::sync::RwLock::new(config.extra_records.clone());
        Self {
            plugins,
            inner: Arc::new(Inner {
                config,
                engine_policy: std::sync::Mutex::new(None),
                snapshot: tokio::sync::Mutex::new(None),
                changes,
                requests: AtomicU64::new(0),
                connections: Mutex::new(HashMap::new()),
                pings: ping::Streams::default(),
                c2n: c2n::Requests::default(),
                newest_clients: std::sync::RwLock::new(None),
                primaries: Mutex::new(BTreeMap::new()),
                health: Mutex::new(health::Health::default()),
                inactive: Mutex::new(Inactive::default()),
                pending: Pending::default(),
                ssh_checks: SshChecks::default(),
                challenges: certificates::Challenges::default(),
                extra_records,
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
        dns::reserved_names(&self.extra_records(), &self.inner.config.base_domain)
    }

    /// The extra DNS records clients are sent now.
    pub fn extra_records(&self) -> Vec<DnsRecord> {
        let records = self.inner.extra_records.read();
        records.unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replace the extra DNS records, and send connected clients the new
    /// ones. They are kept in memory: after a restart the tailnet has
    /// those of its configuration again. Returns whether they differ
    /// from the ones before.
    pub fn set_extra_records(&self, records: Vec<DnsRecord>) -> bool {
        {
            let current = self.inner.extra_records.write();
            let mut current = current.unwrap_or_else(|e| e.into_inner());
            if *current == records {
                return false;
            }
            *current = records;
        }
        self.notify_changed();
        true
    }

    /// Commit `tx`, in which an operation changed something clients can
    /// see, then run `then`, what else follows from the change, and wake
    /// every map stream.
    ///
    /// Every operation that changes what clients see ends here. Once it
    /// starts, nothing the caller does stops it halfway: a change that
    /// is stored is also announced. Call it outside [`within`], or the
    /// deadline could report a stored change as undone.
    ///
    /// If the commit fails, `then` is dropped without having run.
    pub(crate) async fn save<T: Send + 'static>(
        &self,
        tx: Box<dyn Transaction>,
        then: impl Future<Output = T> + Send + 'static,
    ) -> CoreResult<T> {
        let tailnet = self.clone();
        to_the_end(async move {
            commit_change(tx).await?;
            let followed = then.await;
            tailnet.notify_changed();
            Ok(followed)
        })
        .await
    }

    /// [`Self::save`] for a change that no client can see: the generation
    /// stays and nobody is woken.
    pub(crate) async fn save_unseen<T: Send + 'static>(
        &self,
        tx: Box<dyn Transaction>,
        then: impl Future<Output = T> + Send + 'static,
    ) -> CoreResult<T> {
        to_the_end(async move {
            tx.commit().await?;
            Ok(then.await)
        })
        .await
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
            self.save_unseen(tx, async {}).await?;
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
                let tailnet = self.clone();
                self.save(tx, async move {
                    if node.ephemeral {
                        // Counted from now, for a node that never opens
                        // a map stream.
                        let timeout = tailnet.inner.config.ephemeral_inactivity_timeout;
                        tailnet.start_inactivity_timeout(
                            node.id,
                            timeout.max(CoreConfig::EPHEMERAL_FIRST_CONNECTION_GRACE),
                        );
                    }
                    if !reattached {
                        log_registered(&node);
                    }
                    RegisterOutcome::Authorized { node, user }
                })
                .await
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

        // A known machine presenting its current node key is
        // re-attaching, not registering. Once its key has expired it has
        // to authenticate again, and so it does under a new node key,
        // whether or not it names the one it had: that is how `tailscale
        // up --force-reauth` arrives, and what it asks for is a new
        // login.
        //
        // An auth key vouches for a new node key. As on Tailscale, one
        // sent along with a node key that still stands is not judged,
        // used up or applied: programs that are given an auth key, such
        // as the official container, send it at every start, long after
        // a single-use one is spent.
        //
        // A machine may hold a node for each user who logged in on it;
        // the node key says which of them is coming back.
        if let Some(mut node) = state.node_by_node_key(&input.node_key).await?
            && node.machine_key == input.machine_key
            && !key_expired(&node, ctx.now())
        {
            if input.hostinfo.is_some() {
                node.hostinfo.clone_from(&input.hostinfo);
                self.approve_by_policy(ctx, state, &mut node).await?;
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
        // The policy, or the standing of whoever the tags come from, may
        // have changed since the credential was issued. Refusing here
        // undoes what the provider wrote: a single-use key is not used up.
        let asked = StateCtx::new(ctx, state, self.plugins.policy.as_deref());
        match asked.check_tags(grant.tags_by, &grant.tags).await {
            Ok(()) => {}
            Err(PluginError::Invalid(reason)) => return refused(reason),
            Err(e) => return Err(e.into()),
        }
        // A credential says which tags its nodes get. A client that
        // asks for some of those same tags beside it asks for nothing
        // new, and gets what the credential gives. One that asks for
        // any other tag gets the tags it asked for in place of the
        // credential's, where the credential may give every one of
        // them, and is refused otherwise.
        let mut grant = grant;
        let requested = pending::requested_tags(input.hostinfo.as_ref());
        if requested.cut {
            return refused(invalid_reason(tags_not_permitted(&requested.tags)));
        }
        // Tags a user's credential gives because the client asked are
        // that user's choice, as at a login, and reach no further on
        // the machine than a login would.
        let mut as_login = false;
        if !requested.tags.is_subset(&grant.tags) {
            match self
                .tags_in_place_of(ctx, state, &grant, &requested.tags)
                .await
            {
                Ok(()) => {
                    as_login = grant.tags.is_empty();
                    grant.tags = requested.tags;
                }
                Err(CoreError::Plugin(PluginError::Invalid(reason))) => return refused(reason),
                Err(e) => return Err(e),
            }
        }

        let admitted = self
            .admit(
                ctx,
                state,
                input.machine_key,
                input.node_key,
                &input.hostname,
                input.hostinfo.clone(),
                grant,
                as_login,
                None,
            )
            .await;
        let node = match admitted {
            Ok(node) => node,
            // For the user to see and act on, like a refused credential.
            Err(
                e @ (CoreError::NodeKeyInUse
                | CoreError::AmbiguousMachine
                | CoreError::MachineTaggedByAnother),
            ) => {
                return refused(e.to_string());
            }
            Err(e) => return Err(e),
        };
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
        // The client waiting on the registration, once it is taken out.
        let mut waiting = None;
        // In the transaction every admission runs in: a machine admitted
        // some other way since it asked has had its registration removed,
        // and none can be admitted between here and the commit below.
        let completed = within(&ctx, async {
            let tx = self.store().begin().await?;
            let state: &dyn Store = &*tx;
            let mut role_changed = false;
            // Taken out first, so two completions cannot both admit a node.
            // If admitting fails the waiting client finds the registration
            // gone and is handed a new login URL, unless the failure is
            // one that asking again would only repeat.
            let (pending, done) = self
                .inner
                .pending
                .take(id)
                .ok_or(CoreError::NoSuchRegistration)?;
            let done = waiting.insert(done);
            self.follow_stored_policy(&ctx, state).await?;
            // An administrator who assigns a device to a user has looked
            // at it: that is the approval. A login is not.
            let by_administrator = matches!(approval, Approval::Admin(_));
            let (user, key_expiry) = match approval {
                Approval::Login(identity) => {
                    let before = state
                        .user_by_provider_identity(&identity.profile.identity)
                        .await?;
                    keeps_email(before.as_ref(), &identity)?;
                    let user = state.upsert_provider_user(identity.profile).await?;
                    // The provider's word on the role, where it has one,
                    // replaces what was stored: in the same transaction,
                    // so the node is never admitted under the old role.
                    if let Some(role) = identity.role.filter(|role| *role != user.role) {
                        state.set_user_role(user.id, role).await?;
                        tracing::info!(user = user.id.0, from = %user.role, to = %role, "role changed at login");
                        role_changed = true;
                    }
                    (user.id, identity.key_expiry)
                }
                Approval::Admin(user) => {
                    if state.get_user(user).await?.is_none() {
                        return Err(PluginError::NotFound(format!("user {}", user.0)).into());
                    }
                    (user, None)
                }
            };
            let tags = self
                .tags_for(
                    &ctx,
                    state,
                    user,
                    pending.request_tags,
                    pending.request_tags_cut,
                )
                .await?;
            let grant = Grant {
                tags,
                approves_device: by_administrator,
                ..Grant::user(user)
            };
            let node = self
                .admit(
                    &ctx,
                    state,
                    pending.machine_key,
                    pending.node_key,
                    &pending.hostname,
                    None,
                    grant,
                    true,
                    key_expiry,
                )
                .await?;
            // The approval named a user, whose node this is.
            let user = user_of(state, &node)
                .await?
                .ok_or_else(|| PluginError::NotFound(format!("the user of node {}", node.id.0)))?;
            Ok((tx, node, user, done.clone(), role_changed))
        })
        .await;
        let (tx, node, user, done, role_changed) = match completed {
            Ok(completed) => completed,
            Err(e) => {
                // The client is told what the approver is told, rather
                // than sent to log in again for the same refusal.
                let reason = match &e {
                    CoreError::Plugin(PluginError::Invalid(reason)) => Some(reason.clone()),
                    CoreError::AmbiguousMachine | CoreError::MachineTaggedByAnother => {
                        Some(e.to_string())
                    }
                    _ => None,
                };
                if let (Some(reason), Some(done)) = (reason, waiting) {
                    let _ = done.send(Some(RegisterOutcome::Denied { reason }));
                }
                return Err(e);
            }
        };
        let tailnet = self.clone();
        self.save(tx, async move {
            if role_changed {
                // The user's other nodes may now have routes approved
                // for them.
                tailnet.approve_under_new_role().await;
            }
            log_registered(&node);
            let _ = done.send(Some(RegisterOutcome::Authorized {
                node: Box::new(node.clone()),
                user: Some(user.clone()),
            }));
            (node, user)
        })
        .await
    }

    /// The tags a node gets because its client asked for them and `user`,
    /// who vouches for it, may give them: each must be theirs to give
    /// under the policy's `tagOwners`. One that is not refuses the whole
    /// registration with [`PluginError::Invalid`]. `store` is the
    /// caller's transaction.
    async fn tags_for(
        &self,
        ctx: &Ctx,
        store: &dyn Store,
        user: UserId,
        requested: BTreeSet<String>,
        cut: bool,
    ) -> CoreResult<BTreeSet<String>> {
        // More was asked for than was kept: whoever approves would be
        // giving tags other than those the client named.
        if cut {
            return Err(tags_not_permitted(&requested).into());
        }
        if requested.is_empty() {
            return Ok(requested);
        }
        // Without a policy, or an engine to read it, nothing says who
        // owns a tag, and nobody does: giving a tag is a privilege a
        // policy grants, even where no policy lets everyone reach
        // everyone.
        let engine = self.plugins.policy.as_deref();
        if engine.is_none() || store.policy().await?.is_none() {
            return Err(tags_not_permitted(&requested).into());
        }
        StateCtx::new(ctx, store, engine)
            .check_tags(Actor::User(user), &requested)
            .await?;
        Ok(requested)
    }

    /// Whether a client that registers with a credential may have the
    /// tags it asked for, `requested`, in place of the tags the
    /// credential gives. As on Tailscale: a credential that gives tags
    /// may give those and the tags the policy lets one of them own; one
    /// that gives none may give the tags its user owns, and that the
    /// user who made it owns if that is someone else. A tag it may not
    /// give refuses the whole request with [`PluginError::Invalid`].
    /// `store` is the caller's transaction.
    async fn tags_in_place_of(
        &self,
        ctx: &Ctx,
        store: &dyn Store,
        grant: &Grant,
        requested: &BTreeSet<String>,
    ) -> CoreResult<()> {
        // As for a login: without a policy nobody owns a tag, and a
        // credential gives only its own.
        let beyond = || tags_not_permitted(requested.difference(&grant.tags));
        let Some(engine) = self.plugins.policy.as_deref() else {
            return Err(beyond().into());
        };
        if store.policy().await?.is_none() {
            return Err(beyond().into());
        }
        if !grant.tags.is_empty() {
            let users = store.list_users().await?;
            engine.check_tags(ctx, &users, TagGiver::Holding(&grant.tags), requested)?;
            return Ok(());
        }
        match grant.user {
            Some(user) => {
                let asked = StateCtx::new(ctx, store, Some(engine));
                asked.check_tags(Actor::User(user), requested).await?;
                // A key made by one user for another gives nothing its
                // maker could not give.
                if let Actor::User(maker) = grant.tags_by
                    && maker != user
                {
                    asked.check_tags(Actor::User(maker), requested).await?;
                }
                Ok(())
            }
            None => Err(beyond().into()),
        }
    }

    /// Create a node for a machine, or renew the node the machine
    /// already has for whom the grant is for (see [`node_for_grant`]),
    /// keeping its id, name and addresses. `store` is the caller's
    /// transaction.
    ///
    /// `key_expiry` is when whoever vouched for the node wants its key
    /// to expire, if they said; otherwise the configured lifetime
    /// applies. Either way only to a node that belongs to a user: the
    /// key of a node that logs in with tags does not expire. A node an
    /// administrator tags later keeps the expiry it had, if any.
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
        by_login: bool,
        key_expiry: Option<SystemTime>,
    ) -> CoreResult<Node> {
        if grant.user.is_none() && grant.tags.is_empty() {
            return Err(PluginError::Invalid("a node without tags needs a user".into()).into());
        }
        let on_machine = store.nodes_by_machine_key(&machine_key).await?;
        let existing = node_for_grant(&on_machine, &grant, by_login)?.cloned();
        // Approval is the device's, not the node's. A grant that
        // approves the device does so for every node it has. Without
        // one, a device that has nodes keeps the decision made for it,
        // and a new device waits where new devices are to be approved.
        let approved = if grant.approves_device {
            let renewed = existing.as_ref().map(|node| node.id);
            let others = on_machine.iter().filter(|node| Some(node.id) != renewed);
            for mut sibling in others.filter(|node| !node.approved).cloned() {
                sibling.approved = true;
                // What it advertised while it waited is judged now.
                self.approve_by_policy(ctx, store, &mut sibling).await?;
                store.update_node(sibling).await?;
            }
            true
        } else {
            match on_machine.first() {
                Some(known) => known.approved,
                // Read with the registration, so that a device that
                // registers as the setting is switched on is not let in
                // by what the setting was a moment before.
                None => !store.tailnet_settings().await?.device_approval,
            }
        };
        // A node key names one node. Checked here, in the transaction: a
        // waiting registration can change its node key until the moment
        // it is completed. The key may be the one the node already has,
        // but not that of another machine's node, nor that of a node
        // another user has on this machine.
        if let Some(holder) = store.node_by_node_key(&node_key).await?
            && Some(holder.id) != existing.as_ref().map(|node| node.id)
        {
            return Err(CoreError::NodeKeyInUse);
        }
        let key_expiry = if grant.tags.is_empty() {
            // A lifetime too long to be a point in time is no expiry.
            let lifetime = self.inner.config.node_expiry;
            key_expiry.or_else(|| lifetime.and_then(|d| ctx.now().checked_add(d)))
        } else {
            None
        };
        let hostname = dns::sanitize_hostname(hostname);
        let taken = store.list_nodes().await?;
        let node = match existing {
            Some(mut node) => {
                node.given_name =
                    dns::given_name_for(&hostname, Some(&node), &taken, &self.reserved_names());
                // Routes were approved for the node as it was: under
                // another user or other tags it starts with none.
                if node.user != grant.user || node.tags != grant.tags {
                    node.approved_routes.clear();
                }
                node.user = grant.user;
                node.tags = grant.tags;
                node.tags_given = false;
                node.ephemeral = grant.ephemeral;
                node.node_key = node_key;
                node.hostname = hostname;
                if hostinfo.is_some() {
                    node.hostinfo = hostinfo;
                }
                node.key_expiry = key_expiry;
                node.paused_key_expiry = None;
                node.approved = approved;
                store.update_node(node.clone()).await?;
                node
            }
            None => {
                let config = &self.inner.config;
                let allocation = config.ip_allocation;
                let ipv4 = allocation.v4(config.ipv4_prefix, &taken);
                let ipv6 = allocation.v6(config.ipv6_prefix, &taken);
                let ipv4 = ipv4.ok_or(CoreError::AddressesExhausted)?;
                let ipv6 = ipv6.ok_or(CoreError::AddressesExhausted)?;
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
                        approved_routes: Vec::new(),
                        approved,
                    })
                    .await?
            }
        };
        // The routes it advertises that the policy approves for it as
        // it now is, with its user and tags.
        let mut node = node;
        self.follow_stored_policy(ctx, store).await?;
        if self.approve_by_policy(ctx, store, &mut node).await? {
            store.update_node(node.clone()).await?;
        }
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
    /// node is removed instead. A node that logged in with tags is left
    /// as it is: it belongs to its tags and its key does not expire, so
    /// there is no login to end; the client forgets its key all the
    /// same. A node an administrator tagged after it logged in as its
    /// user still holds that login, and logging out ends it.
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
            } else if (node.tags.is_empty() || node.tags_given) && !key_expired(&node, ctx.now()) {
                node.key_expiry = Some(ctx.now());
                node.paused_key_expiry = None;
                tx.update_node(node.clone()).await?;
            } else {
                return Ok(None);
            }
            Ok(Some((tx, node.id)))
        })
        .await?;
        if let Some((tx, node)) = changed {
            self.save(tx, async move {
                tracing::info!(node = node.0, "node logged out");
            })
            .await?;
        }
        Ok(RegisterOutcome::LoggedOut)
    }

    /// Set when the key of `node` expires: a time that has passed cuts
    /// the node off until someone logs in on it again, `None` lets the
    /// key live for good, until [`Self::resume_node_expiry`]. Returns the
    /// node as it now is, or `None` if there is no such node.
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
            node.paused_key_expiry = match key_expiry {
                Some(_) => None,
                None => node.key_expiry.or(node.paused_key_expiry),
            };
            node.key_expiry = key_expiry;
            tx.update_node(node.clone()).await?;
            Ok(Some((tx, node)))
        })
        .await?;
        let Some((tx, node)) = found else {
            return Ok(None);
        };
        self.save(tx, async move {
            tracing::info!(node = node.id.0, expiry = ?node.key_expiry, "node key expiry set");
            Some(node)
        })
        .await
    }

    /// Let the key of `node` expire again, at the time it was to before
    /// that was switched off, which may have passed. A key that never
    /// was to expire, such as that of a node that logged in with tags,
    /// is given the configured lifetime from now. One that expires
    /// already keeps its time. Returns the node as it now is, or `None`
    /// if there is no such node.
    ///
    /// Fails with [`PluginError::Invalid`] if there is no time to give:
    /// keys do not expire here by configuration.
    pub async fn resume_node_expiry(&self, node: NodeId) -> CoreResult<Option<Node>> {
        let ctx = self.ctx();
        let found = within(&ctx, async {
            let tx = self.store().begin().await?;
            let Some(mut node) = tx.get_node(node).await? else {
                return Ok(None);
            };
            if node.key_expiry.is_some() {
                return Ok(Some((None, node)));
            }
            let lifetime = self.inner.config.node_expiry;
            let expiry = node
                .paused_key_expiry
                .take()
                .or_else(|| lifetime.and_then(|d| ctx.now().checked_add(d)));
            if expiry.is_none() {
                return Err(PluginError::Invalid(
                    "the server is configured to let node keys live for good, \
                     so there is no time for this one to expire"
                        .into(),
                )
                .into());
            }
            node.key_expiry = expiry;
            tx.update_node(node.clone()).await?;
            Ok(Some((Some(tx), node)))
        })
        .await?;
        let Some((changed, node)) = found else {
            return Ok(None);
        };
        let Some(tx) = changed else {
            return Ok(Some(node));
        };
        self.save(tx, async move {
            tracing::info!(node = node.id.0, expiry = ?node.key_expiry, "node key expires again");
            Some(node)
        })
        .await
    }

    /// Approve the device `node` runs on, or take its approval back.
    /// The decision is the device's: every node of the machine takes it,
    /// whoever they belong to. A device that is not approved stays
    /// registered and may stay connected, but is told about nobody, and
    /// nobody about it, until it is approved; no new login is needed
    /// then. Returns the node as it now is, or `None` if there is no
    /// such node.
    ///
    /// This holds whether or not new devices wait for approval
    /// ([`Tailnet::device_approval`]): that setting only says what
    /// happens to a device when it first registers.
    pub async fn set_node_approval(
        &self,
        node: NodeId,
        approved: bool,
    ) -> CoreResult<Option<Node>> {
        let ctx = self.ctx();
        let found = within(&ctx, async {
            let tx = self.store().begin().await?;
            let Some(mut node) = tx.get_node(node).await? else {
                return Ok(None);
            };
            self.follow_stored_policy(&ctx, &*tx).await?;
            let mut changed = Vec::new();
            for mut sibling in tx.nodes_by_machine_key(&node.machine_key).await? {
                if sibling.approved != approved {
                    sibling.approved = approved;
                    // The routes it advertised while it waited are
                    // judged by the policy now that it is let in.
                    self.approve_by_policy(&ctx, &*tx, &mut sibling).await?;
                    changed.push(sibling.id);
                    if sibling.id == node.id {
                        node = sibling.clone();
                    }
                    tx.update_node(sibling).await?;
                }
            }
            Ok(Some((tx, node, changed)))
        })
        .await?;
        let Some((tx, node, changed)) = found else {
            return Ok(None);
        };
        if changed.is_empty() {
            return Ok(Some(node));
        }
        self.save(tx, async move {
            tracing::info!(node = node.id.0, nodes = ?changed, approved, "device approval changed");
            Some(node)
        })
        .await
    }

    /// Whether a device that registers for the first time waits for an
    /// administrator's approval before it is part of the tailnet (see
    /// [`Node::approved`]).
    pub async fn device_approval(&self) -> CoreResult<bool> {
        within(&self.ctx(), async {
            Ok(self.store().tailnet_settings().await?.device_approval)
        })
        .await
    }

    /// Say whether new devices wait for approval from now on. It is kept
    /// in the store and holds across restarts. No device that is already
    /// registered changes: the ones that wait keep waiting when it is
    /// switched off, and the ones let in stay in when it is switched on.
    /// Returns whether the setting changed.
    pub async fn set_device_approval(&self, waits: bool) -> CoreResult<bool> {
        let changed = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let mut settings = tx.tailnet_settings().await?;
            if settings.device_approval == waits {
                return Ok(None);
            }
            settings.device_approval = waits;
            tx.set_tailnet_settings(&settings).await?;
            Ok(Some(tx))
        })
        .await?;
        let Some(tx) = changed else {
            return Ok(false);
        };
        self.save_unseen(tx, async move {
            tracing::info!(waits, "device approval setting changed");
            true
        })
        .await
    }

    /// Create a local user, described by `profile`. The name is letters,
    /// digits, `-`, `_` and `.`; users from before that keep theirs. A new user can change
    /// what others are known by (see [`User::login_name`]), so nodes are
    /// told.
    pub async fn create_user(&self, name: &str, profile: LocalProfile) -> CoreResult<User> {
        let (tx, user) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            check_new_local_name(&*tx, name, None).await?;
            let mut user = tx.create_user(name).await?;
            if profile != LocalProfile::default() {
                user = tx.set_user_profile(user.id, profile).await?;
            }
            Ok((tx, user))
        })
        .await?;
        self.save(tx, async move { user }).await
    }

    /// Give a user a role. Roles decide who is in the policy's role
    /// autogroups, so nodes are told, and routes the policy approves for
    /// the holders of a role are approved for the user's nodes. As with
    /// any approval by the policy, losing the role withdraws none.
    pub async fn set_user_role(&self, user: UserId, role: Role) -> CoreResult<()> {
        self.set_user_role_by(Actor::Admin, user, role).await
    }

    /// [`set_user_role`](Self::set_user_role) as `by`, who has the right
    /// to change roles. As on Tailscale nobody changes their own, and
    /// only an Owner makes an Owner or changes an Owner's role; an
    /// administrator at the socket may do both.
    pub async fn set_user_role_by(&self, by: Actor, user: UserId, role: Role) -> CoreResult<()> {
        if by == Actor::User(user) {
            return Err(CoreError::OwnRole);
        }
        let tx = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            // Who is an Owner is asked in the transaction that changes
            // it, so that nobody becomes or stops being one in between.
            let is_owner = async |id| -> CoreResult<bool> {
                let user = tx.get_user(id).await?;
                Ok(user.is_some_and(|user| user.role == Role::Owner))
            };
            let by_owner = match by {
                Actor::Admin => true,
                Actor::User(id) => is_owner(id).await?,
                Actor::OAuthClient(_) => false,
            };
            if !by_owner && (role == Role::Owner || is_owner(user).await?) {
                return Err(CoreError::NotAnOwner);
            }
            tx.set_user_role(user, role).await?;
            Ok(tx)
        })
        .await?;
        let tailnet = self.clone();
        self.save(tx, async move { tailnet.approve_under_new_role().await })
            .await
    }

    /// Give a local user another name. Nodes are told: the name is what
    /// peers know the user's nodes by.
    ///
    /// A policy that names the user by the old name no longer matches
    /// them, as on Headscale: it is the administrator's to update.
    pub async fn rename_user(&self, id: UserId, name: &str) -> CoreResult<User> {
        let (tx, user) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            check_new_local_name(&*tx, name, Some(id)).await?;
            let user = tx.rename_user(id, name).await?;
            Ok((tx, user))
        })
        .await?;
        self.save(tx, async move {
            tracing::info!(user = id.0, name = %user.name, "user renamed");
            user
        })
        .await
    }

    /// Remove a user, their pre-auth keys and the keys they created
    /// for others, which carried their right to tags. Returns whether the user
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
            let owned = nodes.iter().filter(|n| n.user == Some(id)).count();
            if owned > 0 {
                return Err(PluginError::Conflict(format!(
                    "user {} still has {owned} node(s); delete them first",
                    id.0
                ))
                .into());
            }
            let mut keys = 0;
            for key in tx.list_auth_keys().await? {
                if key.user == Some(id) || key.created_by == Actor::User(id) {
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
        self.save(tx, async move {
            tracing::info!(user = id.0, keys, "user deleted with their pre-auth keys");
            true
        })
        .await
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
            self.save_unseen(tx, async move {
                tracing::info!(key = id.0, "pre-auth key expired by an administrator");
            })
            .await?;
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
        self.save_unseen(tx, async move {
            tracing::info!(key = id.0, "pre-auth key deleted");
            true
        })
        .await
    }

    /// Remove an OAuth client of the API, with its access tokens and
    /// the pre-auth keys it created. The nodes those keys registered
    /// stay. Returns whether the client existed.
    pub async fn delete_oauth_client(
        &self,
        id: rustscale_types::OAuthClientId,
    ) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            Ok(tx.delete_oauth_client(id).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = deleted else {
            return Ok(false);
        };
        self.save_unseen(tx, async move {
            tracing::info!(
                client = id.0,
                "OAuth client deleted with its tokens and keys"
            );
            true
        })
        .await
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
        cap_version: u32,
    ) -> CoreResult<()> {
        self.record_report(node, disco_key, endpoints, hostinfo, cap_version, false)
            .await
    }

    /// Record what a client said beside its request to open a map
    /// stream, where nothing was known of the node yet.
    ///
    /// Clients report changes in requests of their own, which overlap
    /// with this one. It may have been written before such a report and
    /// be handled after it, and the client does not repeat a report that
    /// was accepted, so nothing it says replaces what is stored.
    pub async fn fill_in_endpoints(
        &self,
        node: NodeId,
        disco_key: Option<DiscoKey>,
        endpoints: Vec<SocketAddr>,
        hostinfo: Option<serde_json::Value>,
        cap_version: u32,
    ) -> CoreResult<()> {
        self.record_report(node, disco_key, endpoints, hostinfo, cap_version, true)
            .await
    }

    /// `only_missing`: leave what is stored as it is.
    async fn record_report(
        &self,
        node: NodeId,
        disco_key: Option<DiscoKey>,
        endpoints: Vec<SocketAddr>,
        hostinfo: Option<serde_json::Value>,
        cap_version: u32,
        only_missing: bool,
    ) -> CoreResult<()> {
        // One transaction from reading the node to writing it back:
        // clients send map requests that overlap, and one working from an
        // older copy would otherwise undo a rename made by the other.
        // Names are chosen in it too, so two nodes cannot pick one at
        // once.
        let ctx = self.ctx();
        let changed = within(&ctx, async {
            let tx = self.store().begin().await?;
            let Some(mut current) = tx.get_node(node).await? else {
                return Ok(None);
            };
            let before = current.clone();
            // A client that reported its disco key reported its endpoints
            // with it, and having none is a report too.
            if !only_missing || before.disco_key.is_none() {
                current.endpoints = endpoints;
            }
            if disco_key.is_some() && (!only_missing || before.disco_key.is_none()) {
                current.disco_key = disco_key;
            }
            if hostinfo.is_some() && (!only_missing || before.hostinfo.is_none()) {
                current.hostinfo = hostinfo;
            }
            // A request that gives no version says nothing about the
            // client, and leaves what an earlier one said.
            if cap_version != 0 && (!only_missing || before.cap_version.is_none()) {
                current.cap_version = Some(cap_version);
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
            if current.hostinfo != before.hostinfo {
                self.follow_stored_policy(&ctx, &*tx).await?;
                self.approve_by_policy(&ctx, &*tx, &mut current).await?;
            }
            tx.update_node(current).await?;
            Ok(Some(tx))
        })
        .await?;
        if let Some(tx) = changed {
            self.save(tx, async {}).await?;
        }
        Ok(())
    }

    /// Replace the routes `node` is approved to serve, and return the
    /// node as stored. A route takes effect once the node advertises it;
    /// approving one it does not advertise yet is allowed, and approvals
    /// of routes it stops advertising are kept. Approving either exit
    /// route approves both, because clients only treat a node as an exit
    /// node when it has both.
    pub async fn set_approved_routes(&self, node: NodeId, routes: &[IpNet]) -> CoreResult<Node> {
        let approved = routes::normalize(routes);
        let (changed, stored) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let Some(mut current) = tx.get_node(node).await? else {
                return Err(PluginError::NotFound(format!("node {}", node.0)).into());
            };
            if current.approved_routes == approved {
                return Ok((None, current));
            }
            current.approved_routes = approved;
            tx.update_node(current.clone()).await?;
            Ok((Some(tx), current))
        })
        .await?;
        let Some(tx) = changed else {
            return Ok(stored);
        };
        self.save(tx, async move {
            tracing::info!(node = node.0, routes = ?stored.approved_routes, "approved routes set");
            stored
        })
        .await
    }

    /// Add to `node`'s approved routes those it advertises that the
    /// policy approves for it, and return whether that added any. `node`
    /// is as it is about to be stored, and `state` the caller's
    /// transaction, which has followed the stored policy. An approval
    /// is only ever added here: one the policy no longer gives stays
    /// until an administrator withdraws it.
    ///
    /// Nothing is approved for a node whose device waits for approval,
    /// and the policy is not shown the waiting ones: they are not part
    /// of the tailnet. What such a node advertises is judged when its
    /// device is approved.
    async fn approve_by_policy(
        &self,
        ctx: &Ctx,
        state: &dyn Store,
        node: &mut Node,
    ) -> CoreResult<bool> {
        let Some(engine) = &self.plugins.policy else {
            return Ok(false);
        };
        if !node.approved {
            return Ok(false);
        }
        let advertised = node.advertised_routes();
        if advertised
            .iter()
            .all(|route| node.approved_routes.contains(route))
        {
            return Ok(false);
        }
        let users = state.list_users().await?;
        let mut nodes = state.list_nodes().await?;
        nodes.retain(|n| n.approved);
        match nodes.iter_mut().find(|n| n.id == node.id) {
            Some(stored) => *stored = node.clone(),
            None => nodes.push(node.clone()),
        }
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
        };
        let mut approved = node.approved_routes.clone();
        approved.extend(engine.auto_approved_routes(ctx, view, node.id)?);
        let approved = routes::normalize(&approved);
        if approved == node.approved_routes {
            return Ok(false);
        }
        tracing::info!(node = node.id.0, routes = ?approved, "routes approved by the policy");
        node.approved_routes = approved;
        Ok(true)
    }

    /// Have the policy approve what it approves of the routes every node
    /// advertises. Run after the policy changes: routes advertised
    /// before the policy approved them would otherwise wait for their
    /// node to advertise them again. Part of what follows a change in
    /// [`Self::save`], which wakes the map streams afterwards.
    async fn approve_all_by_policy(&self) -> CoreResult<()> {
        let ctx = self.ctx();
        let changed = within(&ctx, async {
            let tx = self.store().begin().await?;
            self.follow_stored_policy(&ctx, &*tx).await?;
            let mut changed = false;
            for mut node in tx.list_nodes().await? {
                if self.approve_by_policy(&ctx, &*tx, &mut node).await? {
                    tx.update_node(node).await?;
                    changed = true;
                }
            }
            Ok(changed.then_some(tx))
        })
        .await?;
        if let Some(tx) = changed {
            commit_change(tx).await?;
        }
        Ok(())
    }

    /// [`Self::approve_all_by_policy`] after a user's role changed. The
    /// role is set either way; a failure here leaves routes to be
    /// approved when their nodes next report them.
    pub(crate) async fn approve_under_new_role(&self) {
        if let Err(e) = self.approve_all_by_policy().await {
            tracing::warn!(error = %e, "approving routes under the new role");
        }
    }

    /// The nodes whose IPv4 address is switched off by the policy's
    /// `disable-ipv4` attribute: each keeps the address, unused, and
    /// gets it back when the attribute goes.
    pub async fn nodes_without_ipv4(&self) -> CoreResult<BTreeSet<NodeId>> {
        netmap::without_ipv4(self).await
    }

    /// The routes each node is serving now: the subnet routes it was
    /// chosen for among the nodes that could serve them, and its exit
    /// routes. Nodes serving none are left out.
    pub async fn serving_routes(&self) -> CoreResult<BTreeMap<NodeId, Vec<IpNet>>> {
        let snapshot = self.snapshot().await?;
        Ok(self.serving(&snapshot.nodes, self.ctx().now()))
    }

    pub(crate) fn serving(&self, nodes: &[Node], now: SystemTime) -> BTreeMap<NodeId, Vec<IpNet>> {
        self.routers(nodes, now)
            .into_iter()
            .filter(|router| !router.serving.is_empty())
            .map(|router| (router.node, router.serving))
            .collect()
    }

    /// What each router can hand to its peers now: the routes it serves
    /// and those it stands by for. Nodes with neither are left out.
    pub(crate) fn routers(&self, nodes: &[Node], now: SystemTime) -> Vec<RouterRoutes> {
        let config = &self.inner.config;
        let able: Vec<&Node> = {
            let health = self.health();
            nodes
                .iter()
                .filter(|n| self.is_online(n.id) && !key_expired(n, now))
                .filter(|n| !health.is_unhealthy(n.id))
                .collect()
        };
        let mut primaries = self
            .inner
            .primaries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let elected = routes::elect(&able, &primaries, |route| {
            routes::is_served(route, config.ipv4_prefix, config.ipv6_prefix)
        });
        if elected != *primaries {
            *primaries = elected;
            // The election runs in whichever netmap build gets here
            // first, and not every cause of a change wakes every stream
            // (a router's key running out wakes only the streams that
            // have it as a peer). The other streams elect the same
            // again and find they have nothing new to send.
            self.notify_changed();
        }
        // A node whose key has run out serves no routes and is offered
        // as an exit node to no one, though its peers still list it.
        let current = nodes.iter().filter(|n| !key_expired(n, now));
        let mut serving = routes::serving(current, &primaries);
        let mut standby = routes::standby(&able, &primaries);
        let routers: BTreeSet<NodeId> = serving.keys().chain(standby.keys()).copied().collect();
        routers
            .into_iter()
            .map(|node| RouterRoutes {
                node,
                serving: serving.remove(&node).unwrap_or_default(),
                standby: standby.remove(&node).unwrap_or_default(),
            })
            .collect()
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
        self.save(tx, async move {
            tracing::info!(node = node.0, "node deleted");
            true
        })
        .await
    }

    /// Give a node the name an administrator chose, or with `None` let
    /// its name follow the device's hostname again. Returns `None` if
    /// there is no such node.
    ///
    /// A chosen name is taken exactly or refused: with
    /// [`PluginError::Invalid`] if it is not a name the DNS can carry,
    /// with [`PluginError::Conflict`] if another node or an extra DNS
    /// record has it. It then stays when the device changes its
    /// hostname, until an administrator hands the name back to the
    /// device.
    pub async fn rename_node(&self, id: NodeId, name: Option<&str>) -> CoreResult<Option<Node>> {
        if let Some(name) = name {
            dns::check_given_name(name, &self.inner.config.base_domain)
                .map_err(PluginError::Invalid)?;
        }
        let renamed = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let Some(mut node) = tx.get_node(id).await? else {
                return Ok(None);
            };
            let before = (node.given_name.clone(), node.name_chosen);
            let reserved = self.reserved_names();
            let mut others = tx.list_nodes().await?;
            others.retain(|n| n.id != id);
            match name {
                Some(name) => {
                    // A node sharing a record's name would be sent part
                    // of what was meant for the record.
                    if name != node.given_name && reserved.iter().any(|r| r == name) {
                        return Err(PluginError::Conflict(format!(
                            "{name:?} is the name of an extra DNS record"
                        ))
                        .into());
                    }
                    if others.iter().any(|n| n.given_name == name) {
                        return Err(PluginError::Conflict(format!(
                            "another node is named {name:?}"
                        ))
                        .into());
                    }
                    name.clone_into(&mut node.given_name);
                    node.name_chosen = true;
                }
                None if node.name_chosen => {
                    node.name_chosen = false;
                    node.given_name = dns::given_name_for(&node.hostname, None, &others, &reserved);
                }
                None => {}
            }
            if before == (node.given_name.clone(), node.name_chosen) {
                return Ok(Some((None, node)));
            }
            tx.update_node(node.clone()).await?;
            Ok(Some((Some(tx), node)))
        })
        .await?;
        let Some((tx, node)) = renamed else {
            return Ok(None);
        };
        let Some(tx) = tx else {
            return Ok(Some(node));
        };
        self.save(tx, async move {
            tracing::info!(
                node = id.0,
                name = %node.given_name,
                chosen = node.name_chosen,
                "node renamed by an administrator"
            );
            Some(node)
        })
        .await
    }

    /// Replace a node's tags with `tags`, which makes it a tagged node:
    /// one the policy treats as owned by its tags rather than its user.
    /// Returns `None` if there is no such node.
    ///
    /// The tags last until a login renews the node (see
    /// [`node_for_grant`]): a login carries its own tags, or none, and
    /// those replace these. The node still holds the login it had, with
    /// its key expiry, and logging out ends it. Its approved routes are
    /// not kept:
    /// as at a login that changes its tags, it keeps only those the
    /// policy approves for the tags it now has.
    ///
    /// Fails with [`PluginError::Invalid`] if `tags` is empty, since
    /// tags are not taken off a node this way; if one of them is not of
    /// the form `tag:name`; or if the policy in force does not define
    /// one of them. Fails with [`PluginError::Conflict`] if the machine
    /// already has a tagged node other than this one: a machine has at
    /// most one.
    pub async fn set_node_tags(
        &self,
        id: NodeId,
        tags: BTreeSet<String>,
    ) -> CoreResult<Option<Node>> {
        self.set_node_tags_by(id, Actor::Admin, tags).await
    }

    /// [`Tailnet::set_node_tags`], on behalf of `by`: it also fails with
    /// [`PluginError::Invalid`] if one of the tags is not theirs to
    /// give.
    pub async fn set_node_tags_by(
        &self,
        id: NodeId,
        by: Actor,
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
            StateCtx::new(&ctx, &*tx, self.plugins.policy.as_deref())
                .check_tags(by, &tags)
                .await?;
            if node.tags == tags {
                return Ok(Some((None, node)));
            }
            if node.tags.is_empty() {
                let on_machine = tx.nodes_by_machine_key(&node.machine_key).await?;
                if let Some(other) = on_machine.iter().find(|n| !n.tags.is_empty()) {
                    return Err(PluginError::Conflict(format!(
                        "node {} on the same machine is tagged already, and a machine has \
                         one tagged node at most",
                        other.id.0
                    ))
                    .into());
                }
            }
            // A node that logged in as its user holds that login still.
            node.tags_given = node.tags.is_empty() || node.tags_given;
            node.tags = tags;
            // As at a login that changes them: routes were approved for
            // the node as it was, and under other tags it starts with
            // those the policy approves for it now.
            node.approved_routes.clear();
            self.approve_by_policy(&ctx, &*tx, &mut node).await?;
            tx.update_node(node.clone()).await?;
            Ok(Some((Some(tx), node)))
        })
        .await?;
        let Some((tx, node)) = tagged else {
            return Ok(None);
        };
        let Some(tx) = tx else {
            return Ok(Some(node));
        };
        self.save(tx, async move {
            tracing::info!(node = id.0, tags = ?node.tags, ?by, "node tags set");
            Some(node)
        })
        .await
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
                    let ip = config
                        .ip_allocation
                        .v4(config.ipv4_prefix, &nodes)
                        .ok_or(CoreError::AddressesExhausted)?;
                    nodes[at].ipv4 = Some(ip);
                    changes.push(format!("assigned IPv4 {ip} to node {id} ({hostname})"));
                }
                if nodes[at].ipv6.is_none() {
                    let ip = config
                        .ip_allocation
                        .v6(config.ipv6_prefix, &nodes)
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
        if changes.is_empty() {
            return Ok(changes);
        }
        self.save(tx, async move {
            tracing::info!(addresses = changes.len(), "addresses backfilled");
            changes
        })
        .await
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
        self.health().connected(node);
        self.stop_inactivity_timeout(node);
        let pings = self.inner.pings.add(node);
        self.notify_changed();
        Connection {
            tailnet: self.clone(),
            node,
            pings,
        }
    }

    /// Tell the tailnet which Tailscale clients are the newest, for
    /// [`update_available`](Self::update_available). Kept in memory.
    pub fn set_newest_clients(&self, newest: NewestClients) {
        let slot = self.inner.newest_clients.write();
        *slot.unwrap_or_else(|e| e.into_inner()) = Some(newest);
    }

    /// Whether a newer Tailscale client exists than the one `node`
    /// reports. False whenever that is not known: the tailnet was not
    /// told which clients are newest, the node reports no version, or
    /// nobody lists a client for its kind of device, as for phones.
    pub fn update_available(&self, node: &Node) -> bool {
        let newest = self.inner.newest_clients.read();
        let newest = newest.unwrap_or_else(|e| e.into_inner());
        newest
            .as_ref()
            .is_some_and(|newest| newest.newer_than(node))
    }

    /// Send a connected node a request to call the server back. It goes
    /// out on every map stream the node has open, at once and in a map
    /// response of its own. Returns false, and sends nothing later, when
    /// the node has no open stream or its streams have stopped taking
    /// requests. The answer is the caller's to wait for, at the URL the
    /// request names.
    pub fn send_ping(&self, node: NodeId, ping: Ping) -> bool {
        self.inner.pings.send(node, &ping)
    }

    pub fn is_online(&self, node: NodeId) -> bool {
        self.inner
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&node)
            .is_some_and(|n| *n > 0)
    }

    fn health(&self) -> std::sync::MutexGuard<'_, health::Health> {
        self.inner.health.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The routers that stopped answering the server's probes and serve
    /// no subnet until they answer again.
    pub fn unhealthy_routers(&self) -> BTreeSet<NodeId> {
        self.health().unhealthy().clone()
    }

    /// Ask every router that shares a subnet with another to call the
    /// server back, and wait up to `timeout` for the answers. A router
    /// that does not answer serves no subnet until it does; its subnets
    /// move to the routers that did.
    ///
    /// `send` hands a node the name of its probe and says whether the
    /// node could be told. The node answers by having
    /// [`Tailnet::probe_answered`] called with that name. A connected
    /// node that cannot be told has stopped reading its map stream, and
    /// counts as not answering.
    ///
    /// A router is not marked on the first probe of a connection: it may
    /// not have taken in its first map yet. A router marked before is
    /// probed again even when it is the only one left for its subnets,
    /// so that it can take them back.
    pub async fn probe_routers(
        &self,
        timeout: Duration,
        send: impl Fn(NodeId, &str) -> bool,
    ) -> CoreResult<()> {
        let snapshot = self.snapshot().await?;
        let now = self.ctx().now();
        let config = &self.inner.config;
        let served =
            |route: &IpNet| routes::is_served(route, config.ipv4_prefix, config.ipv6_prefix);
        let connected: Vec<&Node> = snapshot
            .nodes
            .iter()
            .filter(|n| self.is_online(n.id) && !key_expired(n, now))
            .collect();
        let routers = routes::subnet_routers(&connected, served);
        let mut probes = Vec::new();
        let dropped = {
            let mut health = self.health();
            let dropped = health.keep_only(&routers);
            let mut probed = routes::sharing_a_subnet(&connected, served);
            probed.extend(health.unhealthy());
            for node in connected.iter().filter(|n| probed.contains(&n.id)) {
                let (Some(session), Some(id)) = (health.session(node.id), health::probe_id())
                else {
                    continue;
                };
                let seen_before = health.probing(node.id, session);
                let answer = health.wait(id.clone(), node.id, node.machine_key);
                probes.push((node.id, session, seen_before, id, answer));
            }
            dropped
        };
        // Every router is told before any answer is waited for, and all
        // answers are due at the same moment and taken over at once, so
        // that a subnet moves once per round however many of its routers
        // changed.
        let probes: Vec<_> = probes
            .into_iter()
            .map(|(node, session, seen_before, id, answer)| {
                (node, session, seen_before, send(node, &id), id, answer)
            })
            .collect();
        let due = tokio::time::Instant::now() + timeout;
        let mut verdicts = Vec::new();
        for (node, session, seen_before, told, id, answer) in probes {
            let answered = told && matches!(tokio::time::timeout_at(due, answer).await, Ok(Ok(())));
            self.health().give_up(&id);
            let healthy = if answered {
                true
            } else if seen_before {
                false
            } else {
                continue;
            };
            match (healthy, self.health().is_unhealthy(node)) {
                (false, false) => tracing::warn!(
                    node = node.0,
                    ?timeout,
                    "router did not answer its probe and serves no subnet until it does"
                ),
                (true, true) => tracing::info!(node = node.0, "router answers its probe again"),
                _ => {}
            }
            verdicts.push((node, health::Verdict { healthy, session }));
        }
        if self.health().apply(&verdicts) || dropped {
            self.notify_changed();
        }
        Ok(())
    }

    /// A probe was answered over a connection `machine` proved to be at
    /// the other end of. Returns whether the server was waiting for that
    /// answer from a node on that machine.
    pub fn probe_answered(&self, id: &str, machine: &MachineKey) -> bool {
        self.health().answered(id, machine).is_some()
    }

    /// How many nodes have a map stream open.
    pub fn connected_nodes(&self) -> usize {
        self.inner
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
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
            self.health().disconnected(node);
            self.start_inactivity_timeout(node, self.inner.config.ephemeral_inactivity_timeout);
        }
        self.notify_changed();
    }

    /// Start the inactivity timeout of every stored ephemeral node that
    /// has no map stream. Called once at startup: a node that was
    /// connected when the server stopped and never comes back would
    /// otherwise be kept for ever.
    pub async fn remove_inactive_ephemeral_nodes(&self) -> CoreResult<()> {
        // A client that was connected needs a moment to notice and dial
        // again, as one that has just registered does to connect.
        let timeout = self
            .inner
            .config
            .ephemeral_inactivity_timeout
            .max(CoreConfig::EPHEMERAL_FIRST_CONNECTION_GRACE);
        for node in self.store().list_nodes().await? {
            if node.ephemeral && !self.is_online(node.id) {
                self.start_inactivity_timeout(node.id, timeout);
            }
        }
        Ok(())
    }

    /// Remove `node` once `timeout` has passed, if it is ephemeral and
    /// has not opened a map stream by then. Replaces a timeout already
    /// running for the node.
    fn start_inactivity_timeout(&self, node: NodeId, timeout: Duration) {
        let mut inactive = self
            .inner
            .inactive
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Checked under the lock `connect` stops the timeout under, so a
        // node that connected in the meantime is left without one.
        if self.is_online(node) {
            return;
        }
        inactive.started += 1;
        let number = inactive.started;
        let tailnet = self.clone();
        let task = tokio::spawn(async move {
            // Most nodes are not ephemeral, and those need no timer. A
            // node that could not be read is given the whole timeout:
            // whether it is ephemeral is looked at again before it is
            // removed.
            let ephemeral = may_be_ephemeral(node, tailnet.store().get_node(node).await);
            if ephemeral {
                tokio::time::sleep(timeout).await;
            }
            // From here on a new map stream no longer stops this task
            // halfway. The removal looks once more whether the node has
            // a stream, but a stream that opens after that look still
            // loses the node, and is told so like any stream of a
            // deleted node: to that client the timeout ended just before
            // it came back.
            if !tailnet.inactivity_timeout_ended(node, number) || !ephemeral {
                return;
            }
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
        });
        if let Some((_, replaced)) = inactive
            .timeouts
            .insert(node, (number, task.abort_handle()))
        {
            replaced.abort();
        }
    }

    fn stop_inactivity_timeout(&self, node: NodeId) {
        let stopped = self
            .inner
            .inactive
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .timeouts
            .remove(&node);
        if let Some((_, task)) = stopped {
            task.abort();
        }
    }

    /// Forget the timeout numbered `number`, which has run out. Returns
    /// whether it was still the node's current one.
    fn inactivity_timeout_ended(&self, node: NodeId, number: u64) -> bool {
        let mut inactive = self
            .inner
            .inactive
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match inactive.timeouts.get(&node) {
            Some((current, _)) if *current == number => {
                inactive.timeouts.remove(&node);
                true
            }
            _ => false,
        }
    }

    /// Remove `node` if it is ephemeral and has no map stream.
    async fn remove_if_ephemeral(&self, node: NodeId) -> CoreResult<()> {
        let removed = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            if let Some(n) = tx.get_node(node).await?
                && n.ephemeral
                && !self.is_online(node)
            {
                tx.delete_node(node).await?;
                return Ok(Some(tx));
            }
            Ok(None)
        })
        .await?;
        let Some(tx) = removed else {
            return Ok(());
        };
        self.save(tx, async move {
            tracing::info!(
                node = node.0,
                "ephemeral node removed after its inactivity timeout"
            );
        })
        .await
    }

    /// The DERP map sent to clients: the configured sources merged, as
    /// the policy in force changes them.
    pub async fn derp_map(&self) -> CoreResult<DerpMap> {
        let ctx = self.ctx();
        let snapshot = self.snapshot().await?;
        let policy = self.policy_for(&ctx, &snapshot).await?;
        Ok(self.derp_map_in(&ctx, &*policy).await?)
    }

    pub(crate) async fn derp_map_in(
        &self,
        ctx: &Ctx,
        policy: &dyn TailnetPolicy,
    ) -> PluginResult<DerpMap> {
        // The policy has the last word: it can add relays of the
        // tailnet's own and take configured ones out.
        Ok(policy.derp_map(self.configured_derp_map_in(ctx).await?))
    }

    /// The relays of the server's sources, before the policy changes
    /// them.
    pub async fn configured_derp_map(&self) -> PluginResult<DerpMap> {
        self.configured_derp_map_in(&self.ctx()).await
    }

    async fn configured_derp_map_in(&self, ctx: &Ctx) -> PluginResult<DerpMap> {
        let mut maps = Vec::with_capacity(self.plugins.derp.len());
        for source in &self.plugins.derp {
            maps.push(source.derp_map(ctx).await?);
        }
        Ok(DerpMap::merge(maps))
    }

    /// Says so in the log when the policy in force takes every
    /// configured relay away and adds none. Clients do not finish
    /// connecting without a relay, and nothing else would tell the
    /// administrator why. Returns whether that is the case.
    pub async fn warn_if_policy_leaves_no_relays(&self) -> bool {
        let (Ok(configured), Ok(sent)) = (self.configured_derp_map().await, self.derp_map().await)
        else {
            return false;
        };
        let none_left = sent.regions.is_empty() && !configured.regions.is_empty();
        if none_left {
            tracing::warn!(
                configured = configured.regions.len(),
                "the policy's derpMap removes every DERP relay this server is configured \
                 with: clients need one to finish connecting"
            );
        }
        none_left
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
    pub async fn check_policy(&self, text: &str) -> CoreResult<()> {
        let engine = self.policy_engine()?;
        let snapshot = self.snapshot().await?;
        let view = snapshot.view();
        Ok(engine.check(&self.ctx(), Some(view), text)?)
    }

    /// Whether the policy in force lets `by` give a node `tags`. Without
    /// a policy engine nothing restricts tags.
    pub async fn check_tags(&self, by: Actor, tags: &BTreeSet<String>) -> CoreResult<()> {
        let ctx = self.ctx();
        let store = self.store();
        let asked = StateCtx::new(&ctx, store, self.plugins.policy.as_deref());
        Ok(asked.check_tags(by, tags).await?)
    }

    /// Whether the policy in force lets someone who holds the tags
    /// `held`, and is nobody else, give a node `tags`; see
    /// [`TagGiver::Holding`]. Without a policy engine they give what
    /// they hold.
    pub async fn check_tags_held(
        &self,
        held: &BTreeSet<String>,
        tags: &BTreeSet<String>,
    ) -> CoreResult<()> {
        let Some(engine) = &self.plugins.policy else {
            return match tags.is_subset(held) {
                true => Ok(()),
                false => Err(tags_not_permitted(tags.difference(held)).into()),
            };
        };
        let ctx = self.ctx();
        let users = self.store().list_users().await?;
        Ok(engine.check_tags(&ctx, &users, TagGiver::Holding(held), tags)?)
    }

    /// Replaces the policy and has every connected node told what it now
    /// may reach. A policy the engine refuses changes nothing.
    pub async fn set_policy(&self, text: &str) -> CoreResult<()> {
        self.replace_policy(Some(text), |_| true).await.map(drop)
    }

    /// [`Tailnet::set_policy`] if `expected` says so of the policy now
    /// stored, and otherwise nothing: `false` is returned. No other
    /// change of the policy comes between the question and the
    /// replacement. `None` goes back to having no policy.
    pub async fn replace_policy(
        &self,
        new: Option<&str>,
        expected: impl FnOnce(Option<&str>) -> bool + Send,
    ) -> CoreResult<bool> {
        let engine = self.policy_engine()?;
        let ctx = self.ctx();
        // Judged against the tailnet as it is now. A device that joins
        // while the policy is being stored is not part of the judgement,
        // which is the case for every device that joins afterwards too.
        let snapshot = self.snapshot().await?;
        let view = snapshot.view();
        if let Some(text) = new {
            engine.check(&ctx, Some(view), text)?;
        }
        // Stored first: if that fails the engine keeps enforcing what the
        // store still holds. Of two changes at once, the engine ends up
        // with the one the store kept, whichever reaches it last.
        let changed = within(&ctx, async {
            let tx = self.store().begin().await?;
            if !expected(tx.policy().await?.as_deref()) {
                return Ok(None);
            }
            tx.set_policy(new).await?;
            let version = tx.policy_version().await?;
            Ok(Some((tx, version)))
        })
        .await?;
        let Some((tx, version)) = changed else {
            return Ok(false);
        };
        let tailnet = self.clone();
        let new = new.map(str::to_owned);
        self.save(tx, async move {
            match &new {
                Some(text) => tracing::info!(bytes = text.len(), version, "policy replaced"),
                None => tracing::info!(version, "policy removed; the default applies"),
            }
            let engine = tailnet.policy_engine()?;
            tailnet.give_engine(&ctx, engine, version, new.as_deref())?;
            // The policy is in force either way; a failure here leaves
            // routes to be approved when their nodes next report them.
            if let Err(e) = tailnet.approve_all_by_policy().await {
                tracing::warn!(error = %e, "approving routes under the new policy");
            }
            tailnet.warn_if_policy_leaves_no_relays().await;
            Ok(true)
        })
        .await?
    }

    /// The users, nodes and DNS settings of the tailnet's current generation.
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
        let mut nodes = tx.list_nodes().await?;
        // An approved route that is never served (see `routes::is_served`)
        // is no route of the node's to anything built from the snapshot:
        // the policy engine must not count it either, or the node would
        // be sent peers and filter rules for an address that is another
        // node's.
        let config = &self.inner.config;
        for node in &mut nodes {
            // Clients refuse a whole map over one `Hostinfo` they cannot
            // read. The server takes none in; this is for one a store
            // still holds from before it checked.
            if let Some(hostinfo) = &mut node.hostinfo
                && let Err(e) = check_hostinfo(hostinfo)
            {
                tracing::warn!(
                    node = node.id.0,
                    reason = %e,
                    "leaving out what a node reported of itself until it reports again"
                );
                node.hostinfo = None;
            }
            node.approved_routes
                .retain(|route| routes::is_served(route, config.ipv4_prefix, config.ipv6_prefix));
        }
        // A device that waits for approval is not part of the tailnet.
        let (nodes, waiting) = nodes.into_iter().partition(|node| node.approved);
        let users = tx.list_users().await?;
        let snapshot = Arc::new(Snapshot {
            generation: tx.generation().await?,
            nodes,
            waiting,
            login_names: users
                .iter()
                .map(|user| (user.id, user.login_name(&users).into_owned()))
                .collect(),
            users,
            dns: DnsSettings::in_force(
                &config.dns,
                &tx.tailnet_settings().await?.dns,
                &config.base_domain,
            ),
            policy: tokio::sync::Mutex::new(None),
        });
        drop(tx);
        *latest = Some(Arc::clone(&snapshot));
        Ok(snapshot)
    }

    /// What the policy in force means for the tailnet of `snapshot`. The
    /// engine is asked once, however many maps are built from the answer.
    /// Without an engine every node may reach every other, matching
    /// Headscale's behaviour without a policy file.
    pub(crate) async fn policy_for(
        &self,
        ctx: &Ctx,
        snapshot: &Snapshot,
    ) -> PluginResult<Arc<dyn TailnetPolicy>> {
        let mut answered = snapshot.policy.lock().await;
        // Read before the engine is asked. If it is given another policy
        // meanwhile, its answer may be by either, and is asked for again.
        let version = *self.engine_policy();
        if let Some(answer) = &*answered
            && answer.version == version
        {
            return Ok(Arc::clone(&answer.policy));
        }
        let view = snapshot.view();
        let policy = match &self.plugins.policy {
            Some(engine) => engine.evaluate(ctx, view)?,
            None => Arc::new(AllowAll::new(view)),
        };
        *answered = Some(PolicyAnswer {
            version,
            policy: Arc::clone(&policy),
        });
        Ok(policy)
    }

    /// Everything node `id` should currently be told, or `None` if the
    /// node no longer exists.
    pub async fn netmap(&self, id: NodeId) -> CoreResult<Option<NetMap>> {
        netmap::build(self, id).await
    }
}

/// The users, nodes and DNS settings of the tailnet as of one generation. A node's
/// approved routes here are only those that can be served.
#[derive(Debug)]
pub(crate) struct Snapshot {
    pub(crate) generation: u64,
    /// The nodes that are part of the tailnet: what peers, routes and
    /// the policy are worked out from.
    pub(crate) nodes: Vec<Node>,
    /// The nodes of devices that wait for approval. Nothing is worked
    /// out from them: each is told only about itself.
    pub(crate) waiting: Vec<Node>,
    pub(crate) users: Vec<User>,
    /// What each user is known by to peers; see [`User::login_name`].
    /// Worked out once, because each name is compared with every user.
    pub(crate) login_names: BTreeMap<UserId, String>,
    /// The DNS settings in force.
    pub(crate) dns: DnsSettings,
    /// What the policy engine last answered for this tailnet; see
    /// [`Tailnet::policy_for`].
    policy: tokio::sync::Mutex<Option<PolicyAnswer>>,
}

#[derive(Debug)]
struct PolicyAnswer {
    /// The version of the stored policy the engine had when asked.
    version: Option<u64>,
    policy: Arc<dyn TailnetPolicy>,
}

impl Snapshot {
    /// What the policy engine is shown of it.
    pub(crate) fn view(&self) -> TailnetView<'_> {
        TailnetView {
            users: &self.users,
            nodes: &self.nodes,
        }
    }
}

/// Keeps a node marked online; dropping it marks the stream closed.
#[derive(Debug)]
pub struct Connection {
    tailnet: Tailnet,
    node: NodeId,
    pings: ping::Inbox,
}

impl Connection {
    /// The next request to send the node on this stream; see
    /// [`Tailnet::send_ping`]. Waits until there is one, and loses none
    /// when it is dropped before that.
    pub async fn next_ping(&mut self) -> Ping {
        self.pings.next().await
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.tailnet.inner.pings.remove(self.node, &self.pings);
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

//! The core: owns tailnet state and calls plugins through their traits.
//!
//! Front ends (the Noise control protocol, the admin API) call into
//! [`Tailnet`]; it decides registrations, allocates addresses, tracks which
//! nodes are connected, and builds each node's [`NetMap`]. Every change bumps
//! a generation counter that map streams subscribe to.

mod audit;
mod c2n;
mod certificates;
mod client_versions;
mod connections;
mod credentials;
pub mod dns;
mod ephemeral;
mod health;
mod ipalloc;
mod netmap;
mod nodes;
mod pending;
mod ping;
mod policy;
mod reads;
mod registration;
mod relays;
mod routes;
mod snapshot;
mod source;
mod ssh_check;
mod users;
mod watch;
mod web_session;
mod zones;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rustscale_plugin_api::{
    AuthProvider, Ctx, DerpSource, DnsPropagation, DnsProvider, InteractiveAuth, PluginError,
    PluginResult, PolicyEngine, RequestId, Store, Transaction,
};
use rustscale_types::NodeId;

pub use audit::AUDIT_LOG_KEPT;
pub use c2n::{
    ANSWER_PATH as C2N_ANSWER_PATH, ClientUpdate, MAX_ANSWER_BYTES as MAX_C2N_ANSWER_BYTES,
    UPDATE_WINDOW as CLIENT_UPDATE_WINDOW, as_devices_name_it, clean_client_text, client_version,
};
pub use certificates::{ACME_CHALLENGE_PREFIX, CertificateSettings, ChallengeError};
pub use client_versions::NewestClients;
pub use connections::{Connection, Presence};
pub use credentials::{API_TOKEN_PREFIX, CLIENT_SECRET_PREFIX, CREDENTIAL_ID_BYTES, TokenHolder};
pub use dns::{DOMAIN_RULES, DnsConfig, DnsRecord, DnsSettings, is_domain};
use ephemeral::Inactive;
pub use ipalloc::IpAllocation;
pub use netmap::NetMap;
pub use nodes::{is_tag, key_expired};
use pending::Pending;
pub use pending::PendingRegistration;
pub use ping::Ping;
pub use reads::{Credentials, Members};
pub use registration::{Approval, RegisterInput, RegisterOutcome};
pub use rustscale_types::{DnsChoices, Resolver, ResolverAddr};
use snapshot::Snapshot;
pub use source::Source;
use ssh_check::SshChecks;
pub use ssh_check::{
    DEFAULT_CHECK_PERIOD, PendingSshCheck, SshCheckAnswer, SshCheckDecision, SshCheckRefusal,
    SshConnection,
};
pub use web_session::{ConsoleSignIn, SessionUse};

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
    /// A credential places the machine's node in a DNS zone that has no
    /// room for the name an administrator chose for it.
    #[error("the auth key places this machine in the DNS zone {zone:?}, and {reason}")]
    NameTakenInZone { zone: String, reason: String },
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
    #[error("the last Owner cannot remove their own user; make someone else an Owner first")]
    LastOwner,
    #[error("only an Owner can make someone an Owner, or change or remove an Owner")]
    NotAnOwner,
    /// Whoever asked may not do this: their role does not allow it, or
    /// no longer does, or they are gone.
    #[error("your role does not allow this")]
    NotAllowed,
    /// Nothing the operation wrote to the store is kept. A login that
    /// was waiting on it is over, as after any failed completion: the
    /// client asks again and is handed a new login URL.
    #[error("the operation took too long and was abandoned; what it stored was undone")]
    TimedOut,
}

pub type CoreResult<T> = Result<T, CoreError>;

/// What a plugin's refusal says, without the words [`PluginError`] puts
/// in front for logs.
fn invalid_reason(e: PluginError) -> String {
    match e {
        PluginError::Invalid(reason) => reason,
        other => other.to_string(),
    }
}

/// `N` random bytes from the operating system.
fn random<const N: usize>() -> PluginResult<[u8; N]> {
    rustscale_secrets::random().map_err(|e| PluginError::Backend {
        plugin: "core",
        source: e.into(),
    })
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

/// Commit a transaction that changed something clients can see, having
/// moved the tailnet to its next generation in it. An operation uses
/// [`Tailnet::save`] instead, which has the clients told as well.
async fn commit_change(tx: Box<dyn Transaction>) -> CoreResult<()> {
    tx.bump_generation().await?;
    tx.commit().await?;
    Ok(())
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
    /// What changed in the store since that snapshot.
    steps: Arc<watch::Steps>,
    /// How often every node and user was read for a snapshot.
    #[cfg(test)]
    snapshots_read: AtomicU64,
    changes: tokio::sync::watch::Sender<u64>,
    /// How many operations have started; numbers their contexts.
    requests: AtomicU64,
    /// The nodes with a map stream open, and those that had one since the
    /// server started.
    connections: Mutex<HashMap<NodeId, connections::Streams>>,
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
    /// What the relay sources last answered.
    relays: relays::LastAnswers,
    /// Whether network maps can be built, as the log was last told.
    maps_fail: netmap::Failures,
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

    pub fn with_config(mut plugins: Plugins, config: CoreConfig) -> Self {
        let steps = Arc::new(watch::Steps::default());
        plugins.store = watch::watched(plugins.store, Arc::clone(&steps));
        let (changes, _) = tokio::sync::watch::channel(0);
        let extra_records = std::sync::RwLock::new(config.extra_records.clone());
        Self {
            plugins,
            inner: Arc::new(Inner {
                config,
                engine_policy: std::sync::Mutex::new(None),
                snapshot: tokio::sync::Mutex::new(None),
                steps,
                #[cfg(test)]
                snapshots_read: AtomicU64::new(0),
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
                relays: relays::LastAnswers::default(),
                maps_fail: netmap::Failures::default(),
            }),
        }
    }

    /// Ask the store something small, to find out whether it answers.
    /// Not under the operation deadline: whoever asks says how long to
    /// wait.
    pub async fn ask_store(&self) -> CoreResult<()> {
        self.plugins.store.generation().await?;
        Ok(())
    }

    /// Where users log in; see [`Plugins::interactive`].
    pub fn interactive(&self) -> &[Arc<dyn InteractiveAuth>] {
        &self.plugins.interactive
    }

    /// The plugins, the store among them, for a test to look at what is
    /// stored or to put there what no operation would. Nothing else
    /// reads the store past the core: a change made here moves no
    /// generation and is told to no client. The store is the one given
    /// to [`Self::with_config`] with its changes watched (see
    /// [`watch`]): a test that writes to a running tailnet's store
    /// writes to this one, not to a handle it kept from before.
    #[cfg(any(test, feature = "testing"))]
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
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.changes.subscribe()
    }
}

#[cfg(test)]
mod tests;

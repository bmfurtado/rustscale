//! Front ends of the rustscale control server.
//!
//! [`router`] serves what Tailscale clients talk to: `/key`, and `/ts2021`,
//! which upgrades to the Noise channel carrying registration and map
//! streaming. [`admin_router`] is the local admin API the CLI uses, served
//! on a Unix socket. [`metrics_router`] serves Prometheus metrics, on a
//! listener of its own.
//! [`App`] is the whole program, for people who build their own with more
//! plugins (`docs/plugins.md`).

pub mod admin;
pub mod api;
mod app;
mod background;
#[cfg(feature = "client-versions")]
pub mod client_versions;
mod clients;
mod commands;
pub mod config;
mod connections;
mod control;
#[cfg(feature = "derp-server")]
pub mod derp;
mod login;
pub mod metrics;
pub mod offline;
mod places;
mod plugins;
mod services;
pub mod tailcfg;
pub mod tcp;
mod web;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rustscale_auth_preauth::PreAuthKeys;
use rustscale_core::{CoreConfig, Plugins, Tailnet};
use rustscale_noise::ControlKey;
use rustscale_plugin_api::{Plugin, PluginError, StaticDerpSource, Store, StorePurpose};
use rustscale_policy::AclPolicyEngine;
use rustscale_types::DerpMap;

use crate::config::Config;
use crate::metrics::Metrics;
use crate::plugins::Extensions;

pub use crate::app::App;
pub use crate::background::Background;

/// What every request handler needs.
#[derive(Debug, Clone)]
pub struct AppState {
    pub tailnet: Tailnet,
    pub control_key: Arc<ControlKey>,
    /// The URL clients and browsers reach this server at, without a
    /// trailing slash. Login URLs handed to clients are built on it.
    pub server_url: Arc<str>,
    pub metrics: Arc<Metrics>,
    /// The server's recurring work.
    pub background: Background,
    written_peers: Arc<control::peers::WrittenPeers>,
    /// Whether programs may call the API under `/api/v2`. The admin
    /// console calls it either way.
    pub api_enabled: bool,
    /// What devices may do while no policy is set.
    pub default_policy: config::DefaultPolicy,
    logins: Arc<login::Confirmations>,
    /// Logins that browsers have been sent to a provider for.
    logging_in: Arc<login::LoginsInProgress>,
    /// Sign-ins to the admin console that are under way.
    console: Arc<web::SignIns>,
    /// Whether the admin console and its sign-in are served.
    web: bool,
    /// Connections that are not upgraded.
    connections: Arc<places::Places>,
    /// The reverse proxies that tell where their clients are.
    proxies: Arc<clients::Proxies>,
    /// Connections of machines that are not in the tailnet.
    strangers: Arc<clients::Limit>,
    /// Connections past that limit that name a machine of the tailnet and
    /// have not shown yet that they are its.
    unproven: Arc<places::Places>,
    /// Connections to the relay that have not proven their key.
    #[cfg(feature = "derp-server")]
    relay_handshakes: Arc<places::Places>,
    /// The relay this server runs itself, if any.
    #[cfg(feature = "derp-server")]
    relay: Option<Arc<rustscale_derp_server::Relay>>,
    /// What plugins have started and stopped with the server.
    services: services::Services,
}

impl AppState {
    pub fn new(tailnet: Tailnet, control_key: Arc<ControlKey>, server_url: &str) -> Self {
        Self::with_metrics(tailnet, control_key, server_url, Arc::default())
    }

    fn with_metrics(
        tailnet: Tailnet,
        control_key: Arc<ControlKey>,
        server_url: &str,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            written_peers: Arc::new(control::peers::WrittenPeers::new(tailnet.subscribe())),
            tailnet,
            control_key,
            server_url: server_url.trim_end_matches('/').into(),
            background: Background::new(Arc::clone(&metrics)),
            metrics,
            api_enabled: true,
            default_policy: config::DefaultPolicy::default(),
            logins: Arc::default(),
            logging_in: Arc::default(),
            console: Arc::default(),
            web: true,
            connections: connections::limit_connections(),
            proxies: Arc::default(),
            strangers: control::limit_strangers(),
            unproven: control::limit_unproven(),
            #[cfg(feature = "derp-server")]
            relay_handshakes: derp::limit_handshakes(),
            #[cfg(feature = "derp-server")]
            relay: None,
            services: services::Services::default(),
        }
    }

    /// Start what is started with a server: the services of plugins,
    /// and the reading of the relays at `derp.urls`. Until then a state
    /// from [`build`](Self::build) answers requests without them. The
    /// first service that fails to start is the error, and what had
    /// started by then is stopped again.
    pub async fn start_services(&self) -> anyhow::Result<()> {
        let started = self.start_services_only().await;
        if started.is_err() {
            self.stop_services(app::CLEANUP).await;
        }
        started
    }

    /// [`start_services`](Self::start_services) for a caller that may
    /// give up waiting for it: nothing is stopped when a start fails, so
    /// the caller calls [`stop_services`](Self::stop_services) then, and
    /// when it has given up.
    pub(crate) async fn start_services_only(&self) -> anyhow::Result<()> {
        self.services.start(&self.tailnet, &self.metrics).await
    }

    /// Stop what [`start_services`](Self::start_services) started,
    /// waiting no longer than `limit` for it.
    pub async fn stop_services(&self, limit: Duration) {
        self.services.stop(&self.tailnet, limit).await;
    }

    /// Serve `relay` on `/derp`; see [`derp::start`].
    #[cfg(feature = "derp-server")]
    pub fn with_relay(mut self, relay: Option<Arc<rustscale_derp_server::Relay>>) -> Self {
        self.relay = relay;
        self
    }

    /// Serve the admin console and its sign-in, or do not.
    pub fn with_web(mut self, enabled: bool) -> Self {
        self.web = enabled;
        self
    }

    /// Believe the reverse proxies in `trusted` about where the clients
    /// are whose requests they pass on.
    pub fn with_trusted_proxies(mut self, trusted: Vec<ipnet::IpNet>) -> Self {
        self.proxies = Arc::new(clients::Proxies::new(trusted));
        self
    }

    /// The state of a server run from `config`: [`build_tailnet`], with
    /// the store's calls timed in the state's metrics. `plugins` are the
    /// ones of this build that `config` may have sections for. Their
    /// services are not started yet: see
    /// [`start_services`](Self::start_services).
    pub async fn build(
        config: &Config,
        control_key: Arc<ControlKey>,
        plugins: &[Arc<dyn Plugin>],
    ) -> anyhow::Result<Self> {
        Self::build_with_key(config, plugins, || Ok(control_key)).await
    }

    /// As [`build`](Self::build), with `control_key` asked for only once
    /// the database is this server's: a second server on a database must
    /// not make a key of its own first.
    pub(crate) async fn build_with_key(
        config: &Config,
        plugins: &[Arc<dyn Plugin>],
        control_key: impl FnOnce() -> anyhow::Result<Arc<ControlKey>>,
    ) -> anyhow::Result<Self> {
        let metrics = Arc::new(Metrics::new());
        let background = Background::new(Arc::clone(&metrics));
        let opened = open_for_server(config, plugins).await?;
        let control_key = control_key()?;
        let (tailnet, services) = tailnet_from(config, opened, Some(&metrics), &background).await?;
        let mut state = Self::with_metrics(tailnet, control_key, &config.server_url, metrics);
        state.background = background;
        state.services = services;
        state.api_enabled = config.api.enabled;
        state.default_policy = config.policy.default;
        Ok(state
            .with_web(config.web.enabled)
            .with_trusted_proxies(config.trusted_proxies.clone()))
    }
}

/// Say so when a local user is called what another one is known by, or
/// is known by the same name as a user from an identity provider. New
/// names cannot do that; users from before names were limited may.
fn warn_of_names_that_fit_two_users(users: &[rustscale_types::User]) {
    for (login, user, other) in names_that_fit_two_users(users) {
        tracing::warn!(
            "{login:?} names both user {} and user {}, so rustscale cannot tell which is meant; \
             give user {} another name with `rustscale users rename`",
            user.0,
            other.0,
            other.0,
        );
    }
}

/// Each name that fits two users, the user known by it, and the local
/// one to rename.
fn names_that_fit_two_users(
    users: &[rustscale_types::User],
) -> Vec<(String, rustscale_types::UserId, rustscale_types::UserId)> {
    let mut found = Vec::new();
    for user in users {
        let login = user.login_name(users);
        let other = users.iter().find(|other| {
            other.id != user.id
                && other.provider.is_local()
                && (other.name == *login || other.login_name(users) == login)
        });
        if let Some(other) = other {
            found.push((login.into_owned(), user.id, other.id));
        }
    }
    found
}

/// Everything `serve` would refuse to start with that can be seen without
/// starting: no network, no database, and nothing is written. The files
/// the config names are read, so the caller needs the server's access to
/// them.
///
/// Not part of [`Config::load`]: commands that only talk to a running
/// server read the config too, and must work without that access.
pub fn check_config(config: &Config, plugins: &[Arc<dyn Plugin>]) -> anyhow::Result<()> {
    Extensions::build(config, plugins)?;
    // The server makes these two keys itself when they are missing.
    let path = &config.noise_private_key_path;
    if is_there(path)? {
        ControlKey::load_or_create(path)
            .with_context(|| format!("loading Noise key {}", path.display()))?;
    }
    #[cfg(feature = "derp-server")]
    if config.derp.server.enabled && is_there(&config.derp.server.private_key_path)? {
        derp::load_key(&config.derp.server)?;
    }
    config.read_extra_records()?;
    Ok(())
}

/// Whether there is a file at `path`. Not being allowed to look is an
/// error, not a no.
fn is_there(path: &std::path::Path) -> anyhow::Result<bool> {
    path.try_exists()
        .with_context(|| format!("looking for {}", path.display()))
}

/// Build the tailnet from config by instantiating the selected plugins,
/// and put the stored policy in force. Takes no plugins but rustscale's
/// own, and starts nothing that runs beside the server, so the relays
/// at `derp.urls` are not read and no OIDC provider is asked whether it
/// is there; see [`AppState::build`], which also lets
/// the tailnet's recurring work be stopped and asked after: here it
/// runs for as long as the process.
pub async fn build_tailnet(config: &Config) -> anyhow::Result<Tailnet> {
    let opened = open_for_server(config, &[]).await?;
    let (tailnet, _not_started) =
        tailnet_from(config, opened, None, &Background::detached()).await?;
    Ok(tailnet)
}

/// Open the database that the plugins of a configuration came to.
/// Opening it takes it: no other process has it meanwhile.
async fn open_store(
    extensions: &mut Extensions,
    purpose: StorePurpose,
) -> anyhow::Result<Arc<dyn Store>> {
    let database = extensions.store.take();
    let database = database.context("this build of rustscale has no database")?;
    let opened = database.open(purpose).await;
    match &extensions.store_from {
        Some(name) => opened.with_context(|| format!("opening the database of [plugins.{name}]")),
        // Ours say what they were doing.
        None => opened.map_err(|error| match error {
            PluginError::Backend { source, .. } => anyhow::anyhow!(source),
            other => other.into(),
        }),
    }
}

fn policy_engine(config: &Config) -> Arc<AclPolicyEngine> {
    let default = match config.policy.default {
        config::DefaultPolicy::AllowAll => rustscale_policy::DefaultPolicy::AllowAll,
        config::DefaultPolicy::DenyAll => rustscale_policy::DefaultPolicy::DenyAll,
    };
    Arc::new(AclPolicyEngine::with_default(default))
}

fn core_config(config: &Config) -> anyhow::Result<CoreConfig> {
    let certificates = &config.dns.certificates;
    Ok(CoreConfig {
        server_url: config.server_url.clone(),
        ipv4_prefix: config.prefixes.v4,
        ipv6_prefix: config.prefixes.v6,
        ip_allocation: match config.prefixes.allocation {
            config::Allocation::Sequential => rustscale_core::IpAllocation::Sequential,
            config::Allocation::Random => rustscale_core::IpAllocation::Random,
        },
        base_domain: config.dns.base_domain.clone(),
        node_expiry: config.node.expiry.0,
        dns: config.dns.choices()?,
        extra_records: config.dns.records()?,
        client_log_upload: config.logtail.enabled,
        taildrop: config.taildrop.enabled,
        auto_update: config.auto_update.enabled,
        operation_timeout: config.operation_timeout,
        ephemeral_inactivity_timeout: config.node.ephemeral.inactivity_timeout,
        certificates: certificates
            .enabled
            .then(|| rustscale_core::CertificateSettings {
                zone: certificates.zone(&config.dns.base_domain).to_owned(),
                propagation_timeout: certificates.propagation_timeout,
            }),
        web_session_lifetime: config.web.session_lifetime,
        web_session_idle_timeout: config.web.session_idle_timeout,
    })
}

/// What the plugins of `config` add to a server, and its database,
/// opened.
async fn open_for_server(
    config: &Config,
    plugins: &[Arc<dyn Plugin>],
) -> anyhow::Result<(Extensions, Arc<dyn Store>)> {
    // First, so that a mistake in their settings is found before the
    // database is touched.
    let mut extensions = Extensions::build(config, plugins)?;
    for name in config.plugins.keys() {
        tracing::info!(plugin = name, "plugin enabled");
    }
    let store = open_store(&mut extensions, StorePurpose::Serve).await?;
    Ok((extensions, store))
}

async fn tailnet_from(
    config: &Config,
    (extensions, store): (Extensions, Arc<dyn Store>),
    metrics: Option<&Arc<Metrics>>,
    background: &Background,
) -> anyhow::Result<(Tailnet, services::Services)> {
    let store = match metrics {
        Some(metrics) => metrics.timed_store(store),
        None => store,
    };
    let mut plugins = Plugins::with_store(store.clone());
    // rustscale's own before those of plugins.
    let mut services: Vec<(String, Arc<dyn rustscale_plugin_api::Service>)> = Vec::new();
    plugins.interactive.extend(extensions.login);
    login::check_providers(&config.server_url, &plugins.interactive)?;
    // The key provider asks the policy about a key's tags before spending
    // the key; the core refuses the registration either way.
    plugins.auth.push(Arc::new(PreAuthKeys::new()));
    if !extensions.registration.is_empty() {
        plugins.auth.push(Arc::new(plugins::OwnCredentials));
        plugins.auth.extend(extensions.registration);
    }
    plugins.policy = Some(policy_engine(config));
    // Fetched maps come first among these, so a region written in the
    // config replaces a fetched one with the same id.
    plugins.derp.extend(extensions.relays);
    // The server's own relay is announced with the relays written in the
    // config; the two never share an id.
    let mut own_regions = config.derp.regions.clone();
    if config.derp.server.enabled {
        own_regions.push(config.derp.server.region(&config.server_url)?);
    }
    if !own_regions.is_empty() {
        let map = DerpMap {
            regions: own_regions,
        };
        plugins.derp.push(Arc::new(StaticDerpSource(map)));
    }
    let certificates = &config.dns.certificates;
    if certificates.enabled {
        plugins.dns = extensions.dns;
        plugins.dns_propagation = extensions.dns_propagation;
        tracing::info!(
            zone = certificates.zone(&config.dns.base_domain),
            "nodes can get HTTPS certificates; their names become public in certificate logs"
        );
        if config.server_url.starts_with("http://") {
            // A client asks for its record over HTTPS, whatever the
            // server's URL says.
            tracing::warn!(
                "dns.certificates is enabled but server_url is not https://: Tailscale \
                 clients cannot ask this server to publish their records"
            );
        }
    }
    let core = core_config(config)?;
    let tailnet = Tailnet::with_config(plugins, core);
    // A stored policy that cannot be enforced stops the server from
    // starting; running without it would open the tailnet to everyone.
    tailnet.load_policy().await.context(
        "loading the stored policy (read it with `rustscale policy get --offline` \
         and replace it with `rustscale policy set --offline`)",
    )?;
    warn_of_names_that_fit_two_users(&tailnet.users().await?);
    // Like any other setting, records that cannot be read at start stop
    // the server; a file that goes bad later does not.
    if let (Some(path), Some((text, records))) =
        (&config.dns.extra_records_path, config.read_extra_records()?)
    {
        tailnet.set_extra_records(records);
        background.run("extra-records", {
            let (tailnet, path) = (tailnet.clone(), path.clone());
            // Only the first run knows what the tailnet was given. One
            // started again cannot tell what the run before it got to,
            // and gives the tailnet whatever the file holds.
            let read_at_start = std::sync::Mutex::new(Some(text));
            move || {
                let mut known = read_at_start.lock().unwrap_or_else(|e| e.into_inner());
                follow_extra_records(tailnet.clone(), path.clone(), known.take())
            }
        });
    }
    // Ephemeral nodes left over from before the restart get the same
    // time to come back as ones that disconnect now.
    tailnet
        .remove_inactive_ephemeral_nodes()
        .await
        .context("reading the stored nodes")?;
    background.run("connected-nodes", {
        let tailnet = tailnet.clone();
        move || note_connected_nodes(tailnet.clone())
    });
    if let Some((interval, timeout)) = config.node.routes.ha.enabled() {
        tracing::info!(?interval, ?timeout, "probing routers that share a subnet");
        let (tailnet, server_url) = (tailnet.clone(), config.server_url.clone());
        background.run("router-probes", move || {
            probe_routers(tailnet.clone(), server_url.clone(), interval, timeout)
        });
    }
    services.extend(extensions.services);
    Ok((tailnet, services::Services::new(services)))
}

/// How often it is written down which nodes are connected: after a crash,
/// those that do not come back are shown as last seen up to this much too
/// early.
const NOTE_CONNECTED_INTERVAL: Duration = Duration::from_secs(10 * 60);

async fn note_connected_nodes(tailnet: Tailnet) {
    loop {
        tokio::time::sleep(NOTE_CONNECTED_INTERVAL).await;
        if let Err(e) = tailnet.note_connected_nodes().await {
            tracing::warn!(error = %e, "noting which nodes are connected");
        }
    }
}

/// Every `interval`, ask the routers that share a subnet to call the
/// server back, and move their subnets away from those that do not
/// within `timeout`.
async fn probe_routers(
    tailnet: Tailnet,
    server_url: String,
    interval: Duration,
    timeout: Duration,
) {
    let mut rounds = tokio::time::interval(interval);
    // A round that was held up is not made up for by two in a row.
    rounds.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        rounds.tick().await;
        let send = |node, id: &str| {
            tailnet.send_ping(
                node,
                rustscale_core::Ping {
                    url: control::ping_response_url(&server_url, id),
                    url_is_noise: true,
                    types: String::new(),
                    payload: Vec::new(),
                    log: false,
                },
            )
        };
        if let Err(e) = tailnet.probe_routers(timeout, send).await {
            tracing::warn!(error = %e, "probing routers failed");
        }
    }
}

/// How often the extra records file is read again.
const EXTRA_RECORDS_INTERVAL: Duration = if cfg!(test) {
    Duration::from_millis(50)
} else {
    Duration::from_secs(2)
};

/// Read the extra records file again and again, and give the tailnet
/// its records whenever its text is
/// not `last` any more; with no `last`, at the first reading whatever it
/// holds. A file that is missing or cannot be used leaves
/// the records as they were: it may be in the middle of being replaced,
/// and names that vanish for a moment break more than stale ones.
async fn follow_extra_records(
    tailnet: Tailnet,
    path: std::path::PathBuf,
    mut last: Option<String>,
) {
    {
        let mut unreadable = false;
        loop {
            tokio::time::sleep(EXTRA_RECORDS_INTERVAL).await;
            let text = match tokio::fs::read_to_string(&path).await {
                Ok(text) => text,
                Err(error) => {
                    // Said once per failure, not on every reading.
                    if !unreadable {
                        tracing::warn!(path = %path.display(), %error,
                            "cannot read the extra records file; keeping the last records");
                    }
                    unreadable = true;
                    continue;
                }
            };
            unreadable = false;
            if last.as_ref() == Some(&text) {
                continue;
            }
            match config::extra_records_from_json(&text) {
                Ok(records) => {
                    let count = records.len();
                    if tailnet.set_extra_records(records) {
                        tracing::info!(path = %path.display(), count,
                            "extra records file changed");
                    }
                }
                Err(error) => tracing::warn!(path = %path.display(), %error,
                    "the extra records file cannot be used; keeping the last records"),
            }
            last = Some(text);
        }
    }
}

/// What `/version` and `rustscale version` report.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VersionInfo {
    pub version: String,
}

impl VersionInfo {
    /// This build.
    pub fn current() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").into(),
        }
    }
}

/// How long the store has to answer for the server to count as healthy:
/// longer than a large write holds it, shorter than a health check waits.
const HEALTH_STORE_TIMEOUT: Duration = Duration::from_secs(5);

/// `GET /health`: whether the server can serve its clients, which it
/// cannot without its store. The answer is 503 while the store fails or
/// does not answer in time, and 200 with a first line `ok` otherwise.
///
/// A piece of recurring work that has ended and waits to be started
/// again is named on a line of its own after `ok`. It does not make the
/// answer 503: clients stay connected without any of it, and a proxy
/// that takes the server out over it would disconnect them all
/// (`docs/decisions/0046-health-endpoint.md`). Anybody can ask, so the
/// answer names what is wrong and not why: that is in the log.
async fn health(axum::extract::State(state): axum::extract::State<AppState>) -> Response {
    let asked = tokio::time::timeout(HEALTH_STORE_TIMEOUT, state.tailnet.ask_store());
    let store = match asked.await {
        Ok(Ok(())) => None,
        Ok(Err(error)) => {
            tracing::warn!(%error, "health check: the store fails");
            Some("the store fails")
        }
        Err(_) => {
            tracing::warn!(within = ?HEALTH_STORE_TIMEOUT, "health check: the store does not answer");
            Some("the store does not answer")
        }
    };
    let mut lines = vec![store.unwrap_or("ok").to_owned()];
    for task in state.background.not_running() {
        lines.push(format!("background task {task} is not running"));
    }
    for work in state.services.not_running() {
        lines.push(format!("plugin work {work} is not running"));
    }
    let status = match store {
        Some(_) => StatusCode::SERVICE_UNAVAILABLE,
        None => StatusCode::OK,
    };
    // A server with nothing wrong answers `ok` and no more, which is
    // what scripts compare with.
    let body = match lines.len() {
        1 => lines.remove(0),
        _ => lines.join("\n") + "\n",
    };
    (status, body).into_response()
}

/// The public router: everything Tailscale clients reach. Serve it with
/// the peer's `SocketAddr` as connection info, or nothing is limited by
/// address.
pub fn router(state: AppState) -> Router {
    let router = Router::new()
        .route("/health", get(health))
        .route(
            "/version",
            get(|| async { axum::Json(VersionInfo::current()) }),
        )
        .merge(control::routes())
        .merge(login::routes());
    let router = match state.api_enabled {
        true => router.merge(api::token_routes()),
        false => router,
    };
    let router = match state.api_enabled || state.web {
        true => router.merge(api::routes()),
        false => router,
    };
    #[cfg(feature = "derp-server")]
    let router = router.merge(derp::routes());
    let router = match state.web {
        true => router.merge(web::routes()),
        false => router.merge(login::device_approval_routes()),
    };
    router
        .fallback(unknown_endpoint)
        .layer(axum::middleware::from_fn_with_state(
            state.proxies.clone(),
            clients::identify,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.metrics.clone(),
            metrics::track_http,
        ))
        .with_state(state)
}

/// The admin API router, to be served on the admin socket only: the
/// socket's own routes, and the API with every request taken as the
/// administrator's.
pub fn admin_router(state: AppState) -> Router {
    admin::routes()
        .merge(api::routes())
        .layer(axum::Extension(api::auth::AtTheSocket))
        .with_state(state)
}

/// The metrics router, to be served on the metrics listener only: what
/// it shows is for the operator, and it asks nobody who they are.
pub fn metrics_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(metrics::serve))
        .with_state(state)
}

async fn unknown_endpoint(uri: Uri) -> StatusCode {
    tracing::debug!(path = %uri.path(), "unknown endpoint");
    StatusCode::NOT_FOUND
}

/// Store a new pre-auth key for a test, without asking whether it may
/// exist.
#[cfg(test)]
pub(crate) async fn create_test_key(
    store: &dyn rustscale_plugin_api::Store,
    user: Option<rustscale_types::UserId>,
    created_by: rustscale_types::Actor,
    opts: rustscale_auth_preauth::KeyOptions,
) -> rustscale_plugin_api::PluginResult<(String, rustscale_types::AuthKey)> {
    let now = std::time::SystemTime::now();
    let made = rustscale_auth_preauth::make_key(user, created_by, opts, String::new(), now)?;
    Ok((made.0, store.create_auth_key(made.1).await?))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use rustscale_noise::ControlKey;
    use rustscale_plugin_api::StoreOps as _;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use rustscale_types::Actor;

    use super::*;

    /// Start of a test config: tests fetch no DERP maps from the internet.
    const NO_FETCHING: &str = "server_url = \"http://localhost\"\n[derp]\nurls = []\n";

    async fn state() -> AppState {
        let cfg = Config::from_toml(&format!(
            "{NO_FETCHING}[store]\nbackend = \"memory\"\n\
             [prefixes]\nallocation = \"sequential\""
        ))
        .unwrap();
        AppState::new(
            build_tailnet(&cfg).await.unwrap(),
            Arc::new(ControlKey::generate().unwrap()),
            &cfg.server_url,
        )
    }

    /// An operation abandoned at its limit is the server being busy, not
    /// broken: the caller is told to come back.
    #[tokio::test]
    async fn admin_calls_that_time_out_answer_503() {
        let cfg = Config::from_toml(&format!(
            "operation_timeout = \"1s\"\n{NO_FETCHING}[store]\nbackend = \"memory\""
        ))
        .unwrap();
        let state = AppState::new(
            build_tailnet(&cfg).await.unwrap(),
            Arc::new(ControlKey::generate().unwrap()),
            &cfg.server_url,
        );
        let app = admin_router(state.clone());
        // Something else holds the store for longer than the limit.
        let held = state.tailnet.plugins().store.begin().await.unwrap();

        for (method, path, body) in [
            ("DELETE", "/v1/nodes/1", None),
            ("POST", "/api/rustscale/v1/keys/1/expire", None),
            ("DELETE", "/api/rustscale/v1/keys/1", None),
            (
                "POST",
                "/api/rustscale/v1/users",
                Some(json!({"name": "alice"})),
            ),
            ("POST", "/api/v2/users/1/delete", None),
            (
                "POST",
                "/api/rustscale/v1/users/1/name",
                Some(json!({"name": "bob"})),
            ),
            ("POST", "/v1/nodes/1/rename", Some(json!({"new_name": "a"}))),
            ("POST", "/v1/nodes/1/tags", Some(json!({"tags": ["tag:a"]}))),
            ("POST", "/v1/nodes/backfillips", Some(json!(null))),
        ] {
            let (status, body) = call(&app, method, path, body).await;
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{method} {path}: {body}"
            );
        }
        drop(held);
        let (status, _) = call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    /// What a key gives the devices that join with it.
    fn gives(key: &Value) -> &Value {
        &key["capabilities"]["devices"]["create"]
    }

    /// rustscale's own keys at the socket.
    const KEYS: &str = "/api/rustscale/v1/keys";

    /// The request for a key as `rustscale preauthkeys create` sends it,
    /// from the options as the command has them.
    fn key_for(options: Value) -> Value {
        let mut request = serde_json::Map::new();
        let mut create = serde_json::Map::new();
        for (name, value) in options.as_object().unwrap().clone() {
            match name.as_str() {
                "created_by" => request.insert("createdBy".into(), value),
                "expires_in_secs" => request.insert("expirySeconds".into(), value),
                "preapproved" => create.insert("preauthorized".into(), value),
                "reusable" | "ephemeral" | "tags" | "zone" => create.insert(name, value),
                _ => request.insert(name, value),
            };
        }
        if !create.is_empty() {
            request.insert(
                "capabilities".into(),
                json!({"devices": {"create": create}}),
            );
        }
        request.into()
    }

    /// Give the user known by `login` a role, as `rustscale users
    /// set-role` does: the server says who the login names, and
    /// Tailscale's endpoint changes the role of the user with that id.
    /// The answer is the user as listed afterwards.
    async fn set_role(app: &Router, login: &str, role: &str) -> (StatusCode, Value) {
        let login = login.replace('@', "%40").replace('#', "%23");
        let known = format!("/api/rustscale/v1/users?login={login}");
        let (_, known) = call(app, "GET", &known, None).await;
        let user = match known.as_array().unwrap().as_slice() {
            [user] => user,
            [] => return (StatusCode::NOT_FOUND, known),
            _ => return (StatusCode::CONFLICT, known),
        };
        let path = format!("/api/v2/users/{}/role", user["id"].as_str().unwrap());
        let (status, body) = call(app, "POST", &path, Some(json!({"role": role}))).await;
        if status != StatusCode::OK {
            return (status, body);
        }
        let now = format!(
            "/api/rustscale/v1/users?id={}",
            user["id"].as_str().unwrap()
        );
        let (status, now) = call(app, "GET", &now, None).await;
        (status, now[0].clone())
    }

    async fn call(
        app: &Router,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(path);
        let body = match body {
            Some(json) => {
                req = req.header("content-type", "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// A store that answers nothing while someone holds `hung`, as a
    /// database that hangs would. Holding a transaction does not do:
    /// reads do not wait for one.
    #[derive(Debug)]
    struct Hangs {
        inner: Arc<dyn rustscale_plugin_api::Store>,
        hung: Arc<tokio::sync::Mutex<()>>,
    }

    macro_rules! hangs {
        ($( $name:ident ( $( $arg:ident : $ty:ty ),* ) -> $ret:ty; )*) => {
            #[rustscale_plugin_api::async_trait]
            impl rustscale_plugin_api::StoreOps for Hangs {
                fn name(&self) -> &'static str {
                    self.inner.name()
                }

                $(
                    async fn $name(
                        &self,
                        $( $arg: $ty ),*
                    ) -> rustscale_plugin_api::PluginResult<$ret> {
                        drop(self.hung.lock().await);
                        self.inner.$name($( $arg ),*).await
                    }
                )*
            }
        };
    }

    rustscale_plugin_api::store_ops!(hangs);

    #[rustscale_plugin_api::async_trait]
    impl rustscale_plugin_api::Store for Hangs {
        async fn begin(
            &self,
        ) -> rustscale_plugin_api::PluginResult<Box<dyn rustscale_plugin_api::Transaction>>
        {
            drop(self.hung.lock().await);
            self.inner.begin().await
        }
    }

    /// A server on a store that hangs while the lock is held.
    fn state_on_a_store_that_hangs() -> (AppState, Arc<tokio::sync::Mutex<()>>) {
        let hung = Arc::new(tokio::sync::Mutex::new(()));
        let plugins = rustscale_core::Plugins::with_store(Arc::new(Hangs {
            inner: Arc::new(rustscale_store_memory::MemoryStore::new()),
            hung: Arc::clone(&hung),
        }));
        let state = AppState::new(
            rustscale_core::Tailnet::new(plugins),
            Arc::new(ControlKey::generate().unwrap()),
            "http://localhost",
        );
        (state, hung)
    }

    /// What `GET /health` answers.
    async fn health_of(app: &Router) -> (StatusCode, String) {
        let req = Request::get("/health").body(Body::empty()).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn health_returns_ok() {
        let (status, body) = health_of(&router(state().await)).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "ok"));
    }

    #[tokio::test(start_paused = true)]
    async fn health_says_when_the_store_does_not_answer() {
        let (state, hung) = state_on_a_store_that_hangs();
        let app = router(state.clone());
        let held = hung.lock().await;
        let (status, body) = health_of(&app).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, "the store does not answer");
        drop(held);
        let (status, body) = health_of(&app).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "ok"));
    }

    #[tokio::test(start_paused = true)]
    async fn health_names_recurring_work_that_is_not_running() {
        let (state, hung) = state_on_a_store_that_hangs();
        let app = router(state.clone());
        let broken = Arc::new(std::sync::atomic::AtomicBool::new(true));
        state.background.run("steady", std::future::pending);
        state.background.run("doomed", {
            let broken = Arc::clone(&broken);
            move || {
                let broken = Arc::clone(&broken);
                async move {
                    assert!(!broken.load(std::sync::atomic::Ordering::Relaxed), "broken");
                    std::future::pending().await
                }
            }
        });
        tokio::task::yield_now().await;
        // Said, but no reason to take the server away from its clients.
        let (status, body) = health_of(&app).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "ok\nbackground task doomed is not running\n");
        let scrape = metrics::scrape(&state).await;
        let restarts = "rustscale_background_task_restarts_total{task=\"doomed\"}";
        assert_eq!(metrics::sample(&scrape, restarts), Some(1.0), "{scrape}");
        // Without the store it is both.
        let held = hung.lock().await;
        let (status, body) = health_of(&app).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            "the store does not answer\nbackground task doomed is not running\n"
        );
        drop(held);

        // It is started again by itself, and once it runs the server is
        // healthy again.
        broken.store(false, std::sync::atomic::Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(60)).await;
        let (status, body) = health_of(&app).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "ok"));

        // Nothing is asked after once the work has been stopped.
        state.background.stop().await;
        let (status, body) = health_of(&app).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "ok"));
    }

    /// The task that follows the extra records file, started again after
    /// it ended, does not know what the tailnet was last given.
    #[tokio::test]
    async fn following_the_extra_records_file_again_starts_from_what_it_holds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("records.json");
        let at_start = r#"[{"name": "a.example.com", "type": "A", "value": "192.0.2.1"}]"#;
        std::fs::write(&path, at_start).unwrap();
        let tailnet = state().await.tailnet;
        let given = || tailnet.extra_records().len();
        let follow = |last: Option<&str>| {
            let following =
                follow_extra_records(tailnet.clone(), path.clone(), last.map(str::to_owned));
            tokio::time::timeout(EXTRA_RECORDS_INTERVAL * 6, following)
        };

        // The file changed and was changed back while the tailnet kept
        // other records: a run that goes by the text read at start sees
        // nothing to do, one that was started again gives the tailnet
        // the file's.
        assert_eq!(given(), 0);
        follow(Some(at_start)).await.unwrap_err();
        assert_eq!(given(), 0);
        follow(None).await.unwrap_err();
        assert_eq!(given(), 1);
    }

    /// What a server started from a config keeps doing on its own is
    /// there to be stopped: nothing of it runs on beside the server.
    #[tokio::test]
    async fn a_servers_recurring_work_is_held_by_its_state() {
        let dir = tempfile::tempdir().unwrap();
        let records = dir.path().join("records.json");
        std::fs::write(&records, "[]").unwrap();
        let cfg = Config::from_toml(&format!(
            "{NO_FETCHING}[store]\nbackend = \"memory\"\n\
             [dns]\nextra_records_path = {records:?}\n\
             [node.routes.ha]\nprobe_interval = \"30s\"\n"
        ))
        .unwrap();
        let key = Arc::new(ControlKey::generate().unwrap());
        let state = AppState::build(&cfg, key, &[]).await.unwrap();
        let tailnet = state.tailnet.clone();
        assert!(state.background.not_running().is_empty());

        // The file is followed while the work runs, and no longer once
        // it is stopped.
        let record = r#"[{"name": "a.example.com", "type": "A", "value": "192.0.2.1"}]"#;
        std::fs::write(&records, record).unwrap();
        let wait = Duration::from_secs(10);
        let followed = async {
            while tailnet.extra_records().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(wait, followed).await.unwrap();
        state.background.stop().await;
        std::fs::write(&records, "[]").unwrap();
        tokio::time::sleep(EXTRA_RECORDS_INTERVAL * 6).await;
        assert_eq!(tailnet.extra_records().len(), 1);
    }

    #[tokio::test]
    async fn version_endpoint_reports_the_build() {
        let (status, body) = call(&router(state().await), "GET", "/version", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"version": env!("CARGO_PKG_VERSION")}));
    }

    #[tokio::test]
    async fn admin_api_is_not_on_the_public_router() {
        let (status, _) = call(&router(state().await), "GET", "/v1/nodes", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call(
            &router(state().await),
            "POST",
            "/v1/nodes/register",
            Some(json!({"user": "eve", "key": "x"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// What the metrics show is for the operator alone, so neither the
    /// port clients reach nor the admin socket serves them.
    #[tokio::test]
    async fn metrics_are_served_by_the_metrics_router_only() {
        let state = state().await;
        for method in ["GET", "POST"] {
            let (status, _) = call(&router(state.clone()), method, "/metrics", None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            let (status, _) = call(&admin_router(state.clone()), method, "/metrics", None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        let scrape = metrics::scrape(&state).await;
        assert!(
            scrape.contains("# TYPE rustscale_nodes_connected gauge\n"),
            "{scrape}"
        );
        assert!(scrape.ends_with("# EOF\n"), "{scrape}");
        // Nothing else is on the metrics listener: not the admin API, not
        // what clients use.
        for path in ["/v1/nodes", "/key", "/health", "/"] {
            let (status, _) = call(&metrics_router(state.clone()), "GET", path, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[tokio::test]
    async fn metrics_count_and_time_requests_by_route_and_status() {
        let state = state().await;
        let app = router(state.clone());
        for _ in 0..3 {
            call(&app, "GET", "/health", None).await;
        }
        call(&app, "GET", "/key", None).await;
        call(&app, "POST", "/health", None).await;
        // Paths and methods of a client's own making.
        call(&app, "GET", "/wp-login.php", None).await;
        call(&app, "GET", "/users/secret-token-123", None).await;
        call(&app, "BREW", "/coffee", None).await;
        // A path under the console is counted by its route, whatever it is.
        call(&app, "GET", "/admin/secret-token-456", None).await;

        let scrape = metrics::scrape(&state).await;
        let requests = |labels: &str| {
            metrics::sample(
                &scrape,
                &format!("rustscale_http_requests_total{{{labels}}}"),
            )
        };
        assert_eq!(
            requests(r#"method="GET",path="/health",code="200""#),
            Some(3.0),
            "{scrape}"
        );
        assert_eq!(
            requests(r#"method="GET",path="/key",code="200""#),
            Some(1.0)
        );
        assert_eq!(
            requests(r#"method="POST",path="/health",code="405""#),
            Some(1.0)
        );
        // They are counted without becoming label values, or anyone could
        // grow the server's metrics without bound, and put text in them.
        assert_eq!(
            requests(r#"method="GET",path="unmatched",code="404""#),
            Some(2.0)
        );
        assert_eq!(
            requests(r#"method="GET",path="/admin/{*path}",code="200""#),
            Some(1.0),
            "{scrape}"
        );
        assert_eq!(
            requests(r#"method="other",path="unmatched",code="404""#),
            Some(1.0)
        );
        for made_up in ["wp-login", "secret-token", "BREW", "coffee"] {
            assert!(!scrape.contains(made_up), "{scrape}");
        }

        // Every request is in the duration histogram of its route.
        let timed = |labels: &str| {
            metrics::sample(
                &scrape,
                &format!("rustscale_http_request_duration_seconds_count{{{labels}}}"),
            )
        };
        assert_eq!(timed(r#"method="GET",path="/health""#), Some(3.0));
        assert_eq!(timed(r#"method="GET",path="unmatched""#), Some(2.0));
        let slowest_bucket = metrics::sample(
            &scrape,
            r#"rustscale_http_request_duration_seconds_bucket{le="+Inf",method="GET",path="/health"}"#,
        );
        assert_eq!(slowest_bucket, Some(3.0), "{scrape}");
        // Scrapes are not requests from clients.
        assert!(!scrape.contains("/metrics"), "{scrape}");
    }

    /// A server run from a config times what its operations do in the
    /// store.
    #[tokio::test]
    async fn metrics_time_the_store_calls_of_a_running_server() {
        let cfg =
            Config::from_toml(&format!("{NO_FETCHING}[store]\nbackend = \"memory\"")).unwrap();
        let key = Arc::new(ControlKey::generate().unwrap());
        let state = AppState::build(&cfg, key, &[]).await.unwrap();
        let app = admin_router(state.clone());
        let (status, _) = call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        let scrape = metrics::scrape(&state).await;
        let timed = |operation: &str| {
            let name = "rustscale_store_operation_duration_seconds_count";
            metrics::sample(&scrape, &format!("{name}{{operation=\"{operation}\"}}"))
        };
        // Both attempts ran in a transaction of their own; one was kept.
        assert_eq!(timed("create_user"), Some(2.0), "{scrape}");
        assert_eq!(timed("commit"), Some(1.0), "{scrape}");
        assert!(timed("begin") >= Some(2.0), "{scrape}");
        assert_eq!(timed("delete_node"), None);
        assert!(!scrape.contains("alice"), "{scrape}");
    }

    #[tokio::test]
    async fn admin_users_create_and_list() {
        let app = admin_router(state().await);
        let (status, user) = call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let alice = json!({"id": "1", "name": "alice", "loginName": "alice@local", "role": "member",
                           "provider": {"issuer": "local", "subject": "1"}});
        assert_eq!(user, alice);
        let (status, _) = call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "  "})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (_, users) = call(&app, "GET", "/api/rustscale/v1/users", None).await;
        assert_eq!(users, json!([alice]));
    }

    #[tokio::test]
    async fn admin_users_create_with_a_profile_and_list_filtered() {
        let state = state().await;
        let app = admin_router(state.clone());
        let full = json!({
            "name": "alice",
            "displayName": " Alice Example ",
            "email": "alice@example.com",
            "profilePicUrl": "https://example.com/alice.png",
        });
        let (status, alice) = call(&app, "POST", "/api/rustscale/v1/users", Some(full)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            alice,
            json!({
                "id": "1",
                "name": "alice",
                "displayName": "Alice Example",
                "email": "alice@example.com",
                "profilePicUrl": "https://example.com/alice.png",
                "loginName": "alice@local",
                "provider": {"issuer": "local", "subject": "1"},
                "role": "member",
            })
        );
        let (_, bob) = call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "bob", "email": "bob@example.com"})),
        )
        .await;
        assert_eq!(
            bob,
            json!({
                "id": "2",
                "name": "bob",
                "email": "bob@example.com",
                "loginName": "bob@local",
                "provider": {"issuer": "local", "subject": "2"},
                "role": "member",
            })
        );
        // Refused, and no user is left behind.
        for bad in [
            json!({"name": "carol", "email": " "}),
            json!({"name": "carol", "displayName": ""}),
            json!({"name": "carol", "profilePicUrl": " "}),
            json!({"name": "carol", "profilePicUrl": "javascript:alert(1)"}),
            json!({"name": "carol", "profilePicUrl": "example.com/carol.png"}),
        ] {
            let (status, body) =
                call(&app, "POST", "/api/rustscale/v1/users", Some(bad.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
        }
        // A user from an identity provider, who has an address.
        let dave = rustscale_types::UserProfile {
            identity: rustscale_types::ProviderIdentity::new("https://idp.example", "sub-1"),
            name: "dave".into(),
            display_name: None,
            email: Some("dave@example.com".into()),
            profile_pic_url: None,
        };
        let store = &state.tailnet.plugins().store;
        store.upsert_provider_user(dave).await.unwrap();

        let list = |query: &str| {
            let (app, path) = (app.clone(), format!("/api/rustscale/v1/users{query}"));
            async move {
                let (_, users) = call(&app, "GET", &path, None).await;
                let ids = users.as_array().unwrap().iter();
                let ids = ids.map(|u| u["id"].as_str().unwrap().parse::<u64>().unwrap());
                ids.collect::<Vec<_>>()
            }
        };
        assert_eq!(list("").await, [1, 2, 3]);
        assert_eq!(list("?").await, [1, 2, 3]);
        assert_eq!(list("?id=2").await, [2]);
        assert_eq!(list("?name=alice").await, [1]);
        // By address, whether a provider gave it or an administrator
        // noted it.
        assert_eq!(list("?email=dave%40example.com").await, [3]);
        assert_eq!(list("?email=bob%40example.com").await, [2]);
        assert!(
            list("?name=alice&email=dave%40example.com")
                .await
                .is_empty()
        );
        assert!(list("?name=alice&email=bob%40example.com").await.is_empty());
        assert!(list("?name=carol").await.is_empty());
        assert!(list("?email=dave").await.is_empty());
        assert!(list("?email=alice").await.is_empty());
    }

    #[tokio::test]
    async fn admin_users_rename_and_destroy() {
        let state = state().await;
        let app = admin_router(state.clone());
        for name in ["alice", "bob"] {
            call(
                &app,
                "POST",
                "/api/rustscale/v1/users",
                Some(json!({"name": name})),
            )
            .await;
        }
        let rename = |id: u64, name: &str| {
            let body = json!({"name": name});
            let path = format!("/api/rustscale/v1/users/{id}/name");
            let app = app.clone();
            async move { call(&app, "POST", &path, Some(body)).await }
        };

        let (status, user) = rename(1, " alicia ").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            user,
            json!({"id": "1", "name": "alicia", "loginName": "alicia@local", "role": "member",
                   "provider": {"issuer": "local", "subject": "1"}})
        );
        let (status, _) = rename(1, "bob").await;
        assert_eq!(status, StatusCode::CONFLICT);
        // Letters are not only the ones English uses.
        let (status, user) = rename(1, "zoë").await;
        assert_eq!(
            (status, &user["loginName"]),
            (StatusCode::OK, &json!("zoë@local"))
        );
        assert_eq!(rename(1, "alicia").await.0, StatusCode::OK);
        for bad in [
            // `zoë` with the dots as a character of their own.
            "zoe\u{308}",
            "alicia@local",
            "alicia@example.com",
            "a b",
            "a#b",
            "a:b",
            "a/b",
        ] {
            let (status, body) = rename(1, bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
            let (status, body) = call(
                &app,
                "POST",
                "/api/rustscale/v1/users",
                Some(json!({"name": bad})),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
        }
        let (status, _) = rename(1, "  ").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = rename(9, "nobody").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // A user who logs in through a provider keeps the provider's name.
        let carol = state
            .tailnet
            .plugins()
            .store
            .upsert_provider_user(rustscale_types::UserProfile {
                identity: rustscale_types::ProviderIdentity::new("https://idp.example", "sub-1"),
                name: "carol".into(),
                display_name: None,
                email: None,
                profile_pic_url: None,
            })
            .await
            .unwrap();
        let (status, body) = rename(carol.id.0, "caroline").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (_, users) = call(&app, "GET", "/api/rustscale/v1/users", None).await;
        let names: Vec<_> = users
            .as_array()
            .unwrap()
            .iter()
            .map(|u| &u["name"])
            .collect();
        assert_eq!(names, ["alicia", "bob", "carol"]);

        // A user goes with their keys and their device.
        let key = json!({"user": "alicia", "reusable": true});
        let (_, key) = call(&app, "POST", KEYS, Some(key_for(key))).await;
        call(&app, "POST", KEYS, Some(key_for(json!({"user": "bob"})))).await;
        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([2; 32]),
            hostname: "laptop".into(),
            hostinfo: None,
            auth_key: Some(key["key"].as_str().unwrap().to_owned()),
            expiry: None,
            followup: None,
        };
        state.tailnet.register(input).await.unwrap();
        let (_, keys) = call(&app, "GET", KEYS, None).await;
        assert_eq!(keys.as_array().unwrap().len(), 2);

        let (status, _) = call(&app, "POST", "/api/v2/users/1/delete", None).await;
        assert_eq!(status, StatusCode::OK);
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes, json!([]));
        let (status, _) = call(&app, "POST", "/api/v2/users/1/delete", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Only bob's key is left, and the name is free again.
        let (_, keys) = call(&app, "GET", KEYS, None).await;
        assert_eq!(keys.as_array().unwrap().len(), 1);
        assert_eq!(keys[0]["user"], "bob@local");
        let (status, user) = call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alicia"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(user["id"], (carol.id.0 + 1).to_string());
        // A provider user can be removed too.
        let path = format!("/api/v2/users/{}/delete", carol.id.0);
        let (status, _) = call(&app, "POST", &path, None).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// A key that gives tags needs no user, and its nodes have none.
    #[tokio::test]
    async fn admin_preauthkeys_for_tagged_nodes_need_no_user() {
        let state = state().await;
        let app = admin_router(state.clone());

        let (status, body) = call(&app, "POST", KEYS, Some(key_for(json!({})))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["message"].as_str().unwrap().contains("--user"),
            "{body}"
        );
        let (_, keys) = call(&app, "GET", KEYS, None).await;
        assert_eq!(keys, json!([]));

        let req = json!({"tags": ["tag:ci"], "reusable": true});
        let (status, key) = call(&app, "POST", KEYS, Some(key_for(req))).await;
        assert_eq!(status, StatusCode::OK, "{key}");
        assert_eq!(key["user"], Value::Null);
        let (_, keys) = call(&app, "GET", KEYS, None).await;
        assert_eq!(keys[0]["user"], Value::Null);
        let stored = state.tailnet.plugins().store.list_auth_keys().await;
        assert_eq!(stored.unwrap()[0].user, None);

        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([2; 32]),
            hostname: "runner".into(),
            hostinfo: None,
            auth_key: Some(key["key"].as_str().unwrap().to_owned()),
            expiry: None,
            followup: None,
        };
        state.tailnet.register(input).await.unwrap();
        let nodes = state.tailnet.plugins().store.list_nodes().await.unwrap();
        assert_eq!((nodes.len(), nodes[0].user), (1, None));
        let (_, listed) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(listed[0]["user"], Value::Null);
        assert_eq!(listed[0]["tags"], json!(["tag:ci"]));
        let (_, none) = call(&app, "GET", "/v1/nodes?user=alice", None).await;
        assert_eq!(none, json!([]));
        // Not even a user named like the account clients see tagged
        // nodes under is listed with what belongs to nobody.
        let named = json!({"name": "tagged-devices"});
        let (status, _) = call(&app, "POST", "/api/rustscale/v1/users", Some(named)).await;
        assert_eq!(status, StatusCode::OK);
        let (_, theirs) = call(&app, "GET", "/v1/nodes?user=tagged-devices", None).await;
        assert_eq!(theirs, json!([]));
    }

    #[tokio::test]
    async fn admin_oauth_clients_create_list_and_delete() {
        let state = state().await;
        let app = admin_router(state.clone());
        let path = "/v1/oauth-clients";

        for refused in [
            json!({"scopes": []}),
            json!({"scopes": ["nonsense"], "tags": ["tag:ci"]}),
            json!({"scopes": ["auth_keys"]}),
            json!({"scopes": ["auth_keys"], "tags": ["ci"]}),
        ] {
            let (status, body) = call(&app, "POST", path, Some(refused.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}: {body}");
        }
        let (_, none) = call(&app, "GET", path, None).await;
        assert_eq!(none, json!([]));

        let req = json!({
            "scopes": ["devices:core", "auth_keys"],
            "tags": ["tag:ci"],
            "description": "the operator",
        });
        let (status, made) = call(&app, "POST", path, Some(req)).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        let client_id = made["client_id"].as_str().unwrap();
        let secret = made["secret"].as_str().unwrap();
        assert!(secret.starts_with(&format!("tskey-client-{client_id}-")));
        assert_eq!(made["scopes"], json!(["auth_keys", "devices:core"]));
        assert_eq!(made["tags"], json!(["tag:ci"]));
        assert_eq!(made["description"], "the operator");

        // Listing never shows the secret again.
        let (_, listed) = call(&app, "GET", path, None).await;
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["client_id"], client_id);
        assert!(listed[0].get("secret").is_none());
        assert!(
            !listed
                .to_string()
                .contains(secret.rsplit('-').next().unwrap())
        );

        // The secret is the client's, until the client is deleted.
        let found = state.tailnet.oauth_client_for_secret(secret).await;
        assert_eq!(found.unwrap().unwrap().client_id, client_id);
        let one = format!("{path}/{}", made["id"]);
        let (status, _) = call(&app, "DELETE", &one, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let found = state.tailnet.oauth_client_for_secret(secret).await;
        assert_eq!(found.unwrap(), None);
        let (status, _) = call(&app, "DELETE", &one, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (_, none) = call(&app, "GET", path, None).await;
        assert_eq!(none, json!([]));
    }

    #[tokio::test]
    async fn admin_api_tokens_create_list_and_delete() {
        let state = state().await;
        let app = admin_router(state.clone());
        let path = "/v1/api-tokens";
        call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;

        // A user with no role to use it, and one who does not exist.
        for (user, refused) in [
            ("alice", StatusCode::BAD_REQUEST),
            ("nobody", StatusCode::NOT_FOUND),
        ] {
            let req = json!({"user": user, "days": 30});
            let (status, body) = call(&app, "POST", path, Some(req)).await;
            assert_eq!(status, refused, "{user}: {body}");
        }
        let store = &state.tailnet.plugins().store;
        let alice = store.list_users().await.unwrap()[0].id;
        store
            .set_user_role(alice, rustscale_types::Role::Admin)
            .await
            .unwrap();
        let req = json!({"user": "alice", "days": 91});
        let (status, _) = call(&app, "POST", path, Some(req)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let req = json!({"user": "alice", "days": 30, "description": "scripts"});
        let (status, made) = call(&app, "POST", path, Some(req)).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        let id = made["id"].as_str().unwrap();
        let token = made["token"].as_str().unwrap();
        assert!(token.starts_with(&format!("tskey-api-{id}-")), "{token}");
        let now = std::time::SystemTime::now();
        let holder = state.tailnet.token_holder(now, token).await;
        assert_eq!(
            holder.unwrap().map(api::auth::Caller::from),
            Some(api::auth::Caller::User {
                id: alice,
                role: rustscale_types::Role::Admin
            })
        );

        let (_, listed) = call(&app, "GET", path, None).await;
        let mut expected = made.clone();
        expected.as_object_mut().unwrap().remove("token");
        assert_eq!(listed, json!([expected]), "the token is shown once");

        let one = format!("{path}/{id}");
        let (status, _) = call(&app, "DELETE", &one, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let holder = state.tailnet.token_holder(now, token).await;
        assert_eq!(holder.unwrap(), None);
        let (status, _) = call(&app, "DELETE", &one, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn admin_preauthkeys_create_and_list() {
        let app = admin_router(state().await);
        call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;

        let req =
            json!({"user": "alice", "reusable": true, "tags": ["tag:ci"], "expires_in_secs": 3600});
        let (status, key) = call(&app, "POST", KEYS, Some(key_for(req))).await;
        assert_eq!(status, StatusCode::OK);
        let text = key["key"].as_str().unwrap();
        assert!(text.starts_with("rskey-auth-"), "{text}");
        assert_eq!(key["user"], "alice@local");
        assert_eq!(gives(&key)["tags"], json!(["tag:ci"]));
        assert_eq!(key["expirySeconds"], 3600);
        assert!(key["expires"].is_string());

        // Listing never reveals the secret again.
        let (_, keys) = call(&app, "GET", KEYS, None).await;
        assert_eq!(keys.as_array().unwrap().len(), 1);
        assert!(keys[0].get("key").is_none());
        assert_eq!(keys[0]["prefix"], key["prefix"]);
        assert!(!keys.to_string().contains(text.rsplit('-').next().unwrap()));

        let (status, _) = call(&app, "POST", KEYS, Some(key_for(json!({"user": "nobody"})))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let bad_tag = json!({"user": "alice", "tags": ["server"]});
        let (status, _) = call(&app, "POST", KEYS, Some(key_for(bad_tag))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn admin_preauthkeys_expire_and_delete() {
        let state = state().await;
        let app = admin_router(state.clone());
        call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        let create = || async {
            let req = json!({"user": "alice", "reusable": true, "expires_in_secs": 3600});
            let (_, key) = call(&app, "POST", KEYS, Some(key_for(req))).await;
            (
                key["id"].as_str().unwrap().parse::<u64>().unwrap(),
                key["key"].as_str().unwrap().to_owned(),
            )
        };
        let (expired, expired_text) = create().await;
        let (deleted, deleted_text) = create().await;
        let (kept, kept_text) = create().await;
        let register = |machine: u8, key: &str| {
            state.tailnet.register(rustscale_core::RegisterInput {
                machine_key: rustscale_types::MachineKey::from_bytes([machine; 32]),
                node_key: rustscale_types::NodeKey::from_bytes([machine; 32]),
                hostname: format!("node-{machine}"),
                hostinfo: None,
                auth_key: Some(key.to_owned()),
                expiry: None,
                followup: None,
            })
        };
        let denied = |reason: &str| rustscale_core::RegisterOutcome::Denied {
            reason: reason.into(),
        };
        // Each key registers a node while it is good.
        for (machine, key) in [(1, &expired_text), (2, &deleted_text)] {
            let outcome = register(machine, key).await.unwrap();
            assert!(
                matches!(outcome, rustscale_core::RegisterOutcome::Authorized { .. }),
                "{outcome:?}"
            );
        }
        let listed = || async {
            let (_, keys) = call(&app, "GET", KEYS, None).await;
            keys.as_array().unwrap().clone()
        };
        let before = listed().await;

        let (status, _) = call(
            &app,
            "POST",
            &format!("/api/rustscale/v1/keys/{expired}/expire"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            register(3, &expired_text).await.unwrap(),
            denied("auth key expired")
        );
        // Still listed, with only its expiry moved, to no later than now.
        let after = listed().await;
        assert_eq!(after.len(), 3);
        let at = |keys: &[Value]| keys[0]["expires"].as_str().unwrap().to_owned();
        assert!(at(&after) < at(&before), "{after:?}");
        assert!(at(&after) <= crate::tailcfg::format_time(std::time::SystemTime::now()));
        assert_eq!(after[1..], before[1..]);
        // Expiring it again keeps the time it stopped working.
        let (status, _) = call(
            &app,
            "POST",
            &format!("/api/rustscale/v1/keys/{expired}/expire"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(listed().await, after);

        let (status, _) = call(
            &app,
            "DELETE",
            &format!("/api/rustscale/v1/keys/{deleted}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            register(4, &deleted_text).await.unwrap(),
            denied("invalid auth key")
        );
        let ids: Vec<_> = listed().await.iter().map(|k| k["id"].clone()).collect();
        assert_eq!(ids, [json!(expired.to_string()), json!(kept.to_string())]);

        // A key that is gone, or never was, is reported as such.
        for (method, path) in [
            ("DELETE", format!("/api/rustscale/v1/keys/{deleted}")),
            ("POST", format!("/api/rustscale/v1/keys/{deleted}/expire")),
            ("POST", "/api/rustscale/v1/keys/99/expire".to_owned()),
        ] {
            let (status, body) = call(&app, method, &path, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
            assert_eq!(body["message"], "key not found", "{body}");
        }

        // The nodes both keys registered are untouched, and the key left
        // alone still works.
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes.as_array().unwrap().len(), 2);
        assert!(matches!(
            register(5, &kept_text).await.unwrap(),
            rustscale_core::RegisterOutcome::Authorized { .. }
        ));
    }

    #[tokio::test]
    async fn admin_policy_get_and_set() {
        let state = state().await;
        let app = admin_router(state.clone());
        // The API's policy file, served at the socket to its
        // administrator: the text as written, and its version.
        let acl = "/api/v2/tailnet/-/acl";
        let exchange = async |app: &Router, method: &str, text: Option<&str>| {
            let req = Request::builder()
                .method(method)
                .uri(acl)
                .header("accept", "application/hujson")
                .header("content-type", "application/hujson");
            let body = text.map_or(Body::empty(), |text| Body::from(text.to_owned()));
            let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
            let version = res.headers().get("etag").cloned();
            let version = version.map(|v| v.to_str().unwrap().to_owned());
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await;
            let text = String::from_utf8(bytes.unwrap().to_vec()).unwrap();
            (status, version, text)
        };
        // With none set, a file that says what the default allows,
        // under the version of an unset file.
        let (status, version, unset) = exchange(&app, "GET", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(version.as_deref(), Some("\"ts-default\""));
        assert!(unset.contains("No policy file is set"), "{unset}");

        let text = "{\n  // nobody may reach anybody\n  \"acls\": [],\n}\n";
        let (status, _, _) = exchange(&app, "POST", Some(text)).await;
        assert_eq!(status, StatusCode::OK);
        // The file comes back as submitted, comments included.
        let (_, version, body) = exchange(&app, "GET", None).await;
        assert_eq!(body, text);
        assert_ne!(version.as_deref(), Some("\"ts-default\""));

        // A file with an error is refused with the reason and changes
        // nothing.
        let broken = r#"{"acls": [{"action": "accept", "src": ["tag:nope"], "dst": ["*:*"]}]}"#;
        let (status, _, body) = exchange(&app, "POST", Some(broken)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body, json!({"message": "src=tag not found: \"tag:nope\""}));
        let unsupported = r#"{"postures": {"posture:linux": ["node:os == 'linux'"]}}"#;
        let (status, _, body) = exchange(&app, "POST", Some(unsupported)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("\\\"postures\\\" is not supported"), "{body}");
        assert_eq!(state.tailnet.policy().await.unwrap().as_deref(), Some(text));

        // Over the network the same asks for a token, and the socket's
        // own route for the policy is gone.
        let network = router(state.clone());
        let (status, _, _) = exchange(&network, "GET", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = exchange(&network, "POST", Some("{}")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = call(&app, "GET", "/v1/policy", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(state.tailnet.policy().await.unwrap().as_deref(), Some(text));
    }

    #[tokio::test]
    async fn the_stored_policy_is_enforced_from_startup() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::from_toml(&format!(
            "{NO_FETCHING}[store]\nbackend = \"sqlite\"\npath = {:?}",
            dir.path().join("db.sqlite")
        ))
        .unwrap();

        let first = build_tailnet(&config).await.unwrap();
        let store = &first.plugins().store;
        // Two users: one user's own devices see each other under any
        // policy.
        for (byte, name) in [(1, "alice"), (2, "bob")] {
            let user = store.create_user(name).await.unwrap();
            let mut node = rustscale_plugin_api::testing::store::new_node(user.id, byte);
            node.ipv4 = Some([100, 64, 0, byte].into());
            store.create_node(node).await.unwrap();
        }
        let id = rustscale_types::NodeId(1);
        assert_eq!(first.netmap(id).await.unwrap().unwrap().peers.len(), 1);
        first
            .set_policy(Actor::Admin, r#"{"acls": []}"#)
            .await
            .unwrap();
        drop(first);

        // After a restart the policy applies before anything is served.
        let second = build_tailnet(&config).await.unwrap();
        let map = second.netmap(id).await.unwrap().unwrap();
        assert!(map.peers.is_empty());
        assert!(map.filter.is_empty());

        // A stored policy this version cannot enforce stops the start; it
        // does not fall back to allowing everything.
        second
            .plugins()
            .store
            .set_policy(Some(
                r#"{"postures": {"posture:linux": ["node:os == 'linux'"]}}"#,
            ))
            .await
            .unwrap();
        drop(second);
        let err = build_tailnet(&config).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("\"postures\" is not supported"),
            "{err:#}"
        );

        // A policy an earlier version accepted keeps working where this
        // one would refuse it as a new policy, as Tailscale does.
        let store =
            rustscale_store_sqlite::SqliteStore::open(&dir.path().join("db.sqlite")).unwrap();
        store
            .set_policy(Some(
                r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["0.0.0.0/0:*"]}]}"#,
            ))
            .await
            .unwrap();
        drop(store);
        let third = build_tailnet(&config).await.unwrap();
        assert_eq!(third.netmap(id).await.unwrap().unwrap().filter.len(), 1);
        let stored = third.policy().await.unwrap().unwrap();
        let refused = third.set_policy(Actor::Admin, &stored).await.unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("dst=\"0.0.0.0/0:*\": to allow all IP addresses"),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn the_default_policy_applies_until_a_policy_is_set_and_never_instead_of_one() {
        let dir = tempfile::tempdir().unwrap();
        let config = |default: &str| {
            Config::from_toml(&format!(
                "{NO_FETCHING}[store]\nbackend = \"sqlite\"\npath = {:?}\n\
                 [policy]\ndefault = \"{default}\"",
                dir.path().join("db.sqlite")
            ))
            .unwrap()
        };
        let id = rustscale_types::NodeId(1);
        let peers = async |tailnet: &Tailnet| {
            let map = tailnet.netmap(id).await.unwrap().unwrap();
            (map.peers.len(), map.filter.len())
        };

        let tailnet = build_tailnet(&config("deny-all")).await.unwrap();
        let store = &tailnet.plugins().store;
        // Two users: one user's own devices see each other under any
        // policy.
        for (byte, name) in [(1, "alice"), (2, "bob")] {
            let user = store.create_user(name).await.unwrap();
            let mut node = rustscale_plugin_api::testing::store::new_node(user.id, byte);
            node.ipv4 = Some([100, 64, 0, byte].into());
            store.create_node(node).await.unwrap();
        }
        // No policy yet: the default decides.
        assert_eq!(peers(&tailnet).await, (0, 0));
        drop(tailnet);
        assert_eq!(
            peers(&build_tailnet(&config("allow-all")).await.unwrap()).await,
            (1, 1)
        );

        // With a policy set, the default no longer matters.
        let tailnet = build_tailnet(&config("deny-all")).await.unwrap();
        tailnet
            .set_policy(
                Actor::Admin,
                r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#,
            )
            .await
            .unwrap();
        assert_eq!(peers(&tailnet).await, (1, 1));
        tailnet
            .set_policy(Actor::Admin, r#"{"acls": []}"#)
            .await
            .unwrap();
        drop(tailnet);
        assert_eq!(
            peers(&build_tailnet(&config("allow-all")).await.unwrap()).await,
            (0, 0)
        );

        // Neither default stands in for a stored policy that cannot be
        // loaded: the server does not start.
        let tailnet = build_tailnet(&config("allow-all")).await.unwrap();
        tailnet
            .plugins()
            .store
            .set_policy(Some(r#"{"acls": ["#))
            .await
            .unwrap();
        drop(tailnet);
        for default in ["allow-all", "deny-all"] {
            let err = build_tailnet(&config(default)).await.unwrap_err();
            assert!(format!("{err:#}").contains("stored policy"), "{err:#}");
        }
    }

    #[tokio::test]
    async fn admin_preauthkey_tags_must_be_defined_by_the_policy() {
        let app = admin_router(state().await);
        call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        let key = |tag: &str| {
            call(
                &app,
                "POST",
                KEYS,
                Some(key_for(json!({"user": "alice", "tags": [tag]}))),
            )
        };

        // No policy defines tags yet, so any tag is taken.
        assert_eq!(key("tag:db").await.0, StatusCode::OK);

        let policy = r#"{"tagOwners": {"tag:web": []}, "acls": []}"#;
        let file = Some(serde_json::from_str(policy).unwrap());
        let (status, _) = call(&app, "POST", "/api/v2/tailnet/-/acl", file).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(key("tag:web").await.0, StatusCode::OK);
        let (status, body) = key("tag:db").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["message"],
            "invalid input: tag:db is not defined in the policy's tagOwners"
        );
        // The refused key was not created.
        let (_, keys) = call(&app, "GET", KEYS, None).await;
        assert_eq!(keys.as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_single_use_key_survives_a_refusal_over_its_tag() {
        let state = state().await;
        let tailnet = &state.tailnet;
        let store = &tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let with_tag = r#"{"tagOwners": {"tag:old": []}, "acls": []}"#;
        tailnet.set_policy(Actor::Admin, with_tag).await.unwrap();
        let opts = rustscale_auth_preauth::KeyOptions {
            tags: ["tag:old".to_owned()].into(),
            ..Default::default()
        };
        let (key, _) =
            crate::create_test_key(&**store, Some(user.id), rustscale_types::Actor::Admin, opts)
                .await
                .unwrap();
        let attempt = |machine: u8| rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([machine; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([machine; 32]),
            hostname: "old".into(),
            hostinfo: None,
            auth_key: Some(key.clone()),
            expiry: None,
            followup: None,
        };

        // The policy drops the tag: the key registers nothing...
        tailnet
            .set_policy(Actor::Admin, r#"{"acls": []}"#)
            .await
            .unwrap();
        assert_eq!(
            tailnet.register(attempt(1)).await.unwrap(),
            rustscale_core::RegisterOutcome::Denied {
                reason: "tag:old is not defined in the policy's tagOwners".into()
            }
        );
        assert!(store.list_nodes().await.unwrap().is_empty());

        // ...but is not used up, so it works once the tag is back, once.
        tailnet.set_policy(Actor::Admin, with_tag).await.unwrap();
        assert!(matches!(
            tailnet.register(attempt(1)).await.unwrap(),
            rustscale_core::RegisterOutcome::Authorized { .. }
        ));
        assert_eq!(
            tailnet.register(attempt(2)).await.unwrap(),
            rustscale_core::RegisterOutcome::Denied {
                reason: "auth key already used".into()
            }
        );
    }

    #[tokio::test]
    async fn admin_users_set_role_and_list_it() {
        let state = state().await;
        let app = admin_router(state.clone());
        call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        // A provider user who chose the local user's name at the provider.
        let store = &state.tailnet.plugins().store;
        let profile = rustscale_types::UserProfile {
            identity: rustscale_types::ProviderIdentity::new("https://idp.example", "sub-1"),
            name: "alice".into(),
            display_name: None,
            email: Some("mallory@example.com".into()),
            profile_pic_url: None,
        };
        store.upsert_provider_user(profile).await.unwrap();
        let set = |user: &'static str, role: &'static str| set_role(&app, user, role);

        let (_, users) = call(&app, "GET", "/api/rustscale/v1/users", None).await;
        assert_eq!(users[0]["role"], "member");
        assert_eq!(users[1]["role"], "member");
        assert_eq!(users[1]["loginName"], "mallory@example.com");

        // "alice" is the local user, never the one who chose that name.
        let (status, user) = set("alice", "network-admin").await;
        assert_eq!(status, StatusCode::OK, "{user}");
        assert_eq!(
            (&user["id"], &user["role"]),
            (&json!("1"), &json!("network-admin"))
        );
        let (status, user) = set("mallory@example.com", "owner").await;
        assert_eq!(status, StatusCode::OK, "{user}");
        let (_, users) = call(&app, "GET", "/api/rustscale/v1/users", None).await;
        assert_eq!(users[0]["role"], "network-admin");
        assert_eq!(users[1]["role"], "owner");

        let (status, body) = set("alice", "root").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            body["message"].as_str().unwrap().contains("unknown role"),
            "{body}"
        );
        let (status, _) = set("nobody", "admin").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // A local user named exactly as a provider user without an
        // e-mail is listed: the login fits both, so it names neither.
        let profile = rustscale_types::UserProfile {
            identity: rustscale_types::ProviderIdentity::new("https://idp.example", "sub-2"),
            name: "eve".into(),
            display_name: None,
            email: None,
            profile_pic_url: None,
        };
        store.upsert_provider_user(profile).await.unwrap();
        let shared = "https://idp.example#sub-2";
        // From before names were limited.
        store.create_user(shared).await.unwrap();
        let (status, body) = set(shared, "owner").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let as_shared = json!({"user": "alice", "created_by": shared});
        let (status, _) = call(&app, "POST", KEYS, Some(key_for(as_shared))).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (_, users) = call(&app, "GET", "/api/rustscale/v1/users", None).await;
        assert_eq!(
            (&users[2]["role"], &users[3]["role"]),
            (&json!("member"), &json!("member"))
        );
        let (_, users) = call(&app, "GET", "/api/rustscale/v1/users", None).await;
        assert_eq!(users[0]["role"], "network-admin");
    }

    #[test]
    fn old_names_that_fit_two_users_are_found() {
        use rustscale_types::UserId;

        let local = |id, name: &str| rustscale_types::User::local(UserId(id), name);
        let mut provider = local(5, "eve");
        provider.provider =
            rustscale_types::ProviderIdentity::new("https://idp.example", "e@local");
        let mut users = vec![local(1, "alice"), local(2, "bob@example.com"), provider];
        assert_eq!(names_that_fit_two_users(&users), []);

        users.push(local(3, "alice@local"));
        users.push(local(4, "https://idp.example#e"));
        assert_eq!(
            names_that_fit_two_users(&users),
            [
                ("alice@local".to_owned(), UserId(1), UserId(3)),
                (
                    "https://idp.example#e@local".to_owned(),
                    UserId(5),
                    UserId(4)
                ),
            ]
        );
    }

    #[tokio::test]
    async fn a_key_made_for_a_user_carries_only_tags_that_user_may_apply() {
        let app = admin_router(state().await);
        for name in ["alice", "bob"] {
            call(
                &app,
                "POST",
                "/api/rustscale/v1/users",
                Some(json!({"name": name})),
            )
            .await;
        }
        let policy = r#"{"tagOwners": {"tag:web": ["alice@"], "tag:db": []}, "acls": []}"#;
        let file = Some(serde_json::from_str(policy).unwrap());
        let (status, _) = call(&app, "POST", "/api/v2/tailnet/-/acl", file).await;
        assert_eq!(status, StatusCode::OK);
        let key = |by: Option<&str>, tag: &str| {
            call(
                &app,
                "POST",
                KEYS,
                Some(key_for(
                    json!({"user": "bob", "tags": [tag], "created_by": by}),
                )),
            )
        };
        let refusal = |tag: &str| {
            format!("invalid input: requested tags [{tag}] are invalid or not permitted")
        };

        // The administrator applies any tag the policy defines.
        let (status, made) = key(None, "tag:db").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(made.get("created_by"), None);
        // Alice owns one tag and not the other; bob owns neither, though
        // the nodes would be his.
        let (status, made) = key(Some("alice"), "tag:web").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (&made["user"], &made["createdBy"]),
            (&json!("bob@local"), &json!("alice@local"))
        );
        let (status, body) = key(Some("alice"), "tag:db").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["message"], refusal("tag:db"));
        let (status, body) = key(Some("bob"), "tag:web").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["message"], refusal("tag:web"));
        let (status, _) = key(Some("nobody"), "tag:web").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // A role that applies any tag lifts the limit.
        set_role(&app, "bob", "admin").await;
        assert_eq!(key(Some("bob"), "tag:db").await.0, StatusCode::OK);

        // Only the keys that were allowed exist, each with its creator.
        let (_, keys) = call(&app, "GET", KEYS, None).await;
        let creators: Vec<_> = keys
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k.get("createdBy").cloned())
            .collect();
        assert_eq!(
            creators,
            [None, Some(json!("alice@local")), Some(json!("bob@local"))]
        );
    }

    #[tokio::test]
    async fn a_key_stops_working_when_its_creator_loses_the_tag() {
        let state = state().await;
        let app = admin_router(state.clone());
        let tailnet = &state.tailnet;
        for name in ["alice", "bob"] {
            call(
                &app,
                "POST",
                "/api/rustscale/v1/users",
                Some(json!({"name": name})),
            )
            .await;
        }
        let owned = r#"{"tagOwners": {"tag:web": ["alice@"], "tag:db": ["autogroup:it-admin"]}, "acls": []}"#;
        tailnet.set_policy(Actor::Admin, owned).await.unwrap();
        let role = |user: &'static str, role: &'static str| set_role(&app, user, role);
        role("bob", "it-admin").await;
        let mut keys = Vec::new();
        for (by, tag) in [("alice", "tag:web"), ("bob", "tag:db")] {
            let request = json!({"user": "alice", "tags": [tag], "created_by": by});
            let (status, made) = call(&app, "POST", KEYS, Some(key_for(request))).await;
            assert_eq!(status, StatusCode::OK, "{made}");
            keys.push(made["key"].as_str().unwrap().to_owned());
        }
        let attempt = |machine: u8, key: &str| rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([machine; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([machine; 32]),
            hostname: "node".into(),
            hostinfo: None,
            auth_key: Some(key.to_owned()),
            expiry: None,
            followup: None,
        };
        let denied = |tag: &str| rustscale_core::RegisterOutcome::Denied {
            reason: format!("requested tags [{tag}] are invalid or not permitted"),
        };

        // The policy takes alice's tag away from her; bob is demoted out
        // of the role that owned his.
        let moved =
            r#"{"tagOwners": {"tag:web": ["bob@"], "tag:db": ["autogroup:it-admin"]}, "acls": []}"#;
        tailnet.set_policy(Actor::Admin, moved).await.unwrap();
        role("bob", "member").await;
        assert_eq!(
            tailnet.register(attempt(1, &keys[0])).await.unwrap(),
            denied("tag:web")
        );
        assert_eq!(
            tailnet.register(attempt(2, &keys[1])).await.unwrap(),
            denied("tag:db")
        );
        let store = &tailnet.plugins().store;
        assert!(store.list_nodes().await.unwrap().is_empty());

        // Neither single-use key was spent: each works once its creator
        // has the tag back.
        tailnet.set_policy(Actor::Admin, owned).await.unwrap();
        role("bob", "it-admin").await;
        for (machine, key) in [(1, &keys[0]), (2, &keys[1])] {
            assert!(matches!(
                tailnet.register(attempt(machine, key)).await.unwrap(),
                rustscale_core::RegisterOutcome::Authorized { .. }
            ));
        }
        let nodes = store.list_nodes().await.unwrap();
        let tags: Vec<_> = nodes.iter().flat_map(|n| n.tags.iter().cloned()).collect();
        assert_eq!(tags, ["tag:web", "tag:db"]);

        // Nodes that carry a tag keep it when the creator loses it.
        tailnet.set_policy(Actor::Admin, moved).await.unwrap();
        assert_eq!(store.list_nodes().await.unwrap(), nodes);
    }

    #[tokio::test]
    async fn a_role_approves_the_routes_its_autogroup_approves() {
        let state = state().await;
        let app = admin_router(state.clone());
        let tailnet = &state.tailnet;
        call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        tailnet
            .set_policy(
                Actor::Admin,
                r#"{"acls": [], "autoApprovers": {"routes": {"10.0.0.0/8": ["autogroup:admin"]}}}"#,
            )
            .await
            .unwrap();
        let (_, made) = call(&app, "POST", KEYS, Some(key_for(json!({"user": "alice"})))).await;
        let outcome = tailnet
            .register(rustscale_core::RegisterInput {
                machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
                node_key: rustscale_types::NodeKey::from_bytes([1; 32]),
                hostname: "router".into(),
                hostinfo: Some(json!({"RoutableIPs": ["10.1.0.0/16"]})),
                auth_key: Some(made["key"].as_str().unwrap().to_owned()),
                expiry: None,
                followup: None,
            })
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            rustscale_core::RegisterOutcome::Authorized { .. }
        ));
        let store = &tailnet.plugins().store;
        let approved = async || store.list_nodes().await.unwrap()[0].approved_routes.clone();
        // A member's router: the policy approves nothing for it.
        assert!(approved().await.is_empty());

        let role = |role: &'static str| set_role(&app, "alice", role);
        // Not for a network admin either: no other role is in the group.
        role("network-admin").await;
        assert!(approved().await.is_empty());
        // But for an Owner, who is among the admins.
        role("owner").await;
        let subnet: Vec<rustscale_types::IpNet> = vec!["10.1.0.0/16".parse().unwrap()];
        assert_eq!(approved().await, subnet);
        // The policy only ever adds an approval.
        role("member").await;
        assert_eq!(approved().await, subnet);
    }

    #[tokio::test]
    async fn admin_nodes_list_and_delete() {
        let state = state().await;
        let app = admin_router(state.clone());
        let store = &state.tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let (key, _) = crate::create_test_key(
            &**store,
            Some(user.id),
            rustscale_types::Actor::Admin,
            Default::default(),
        )
        .await
        .unwrap();
        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([2; 32]),
            hostname: "laptop".into(),
            hostinfo: None,
            auth_key: Some(key),
            expiry: None,
            followup: None,
        };
        state.tailnet.register(input).await.unwrap();

        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes[0]["hostname"], "laptop");
        assert_eq!(nodes[0]["name"], "laptop");
        assert_eq!(nodes[0]["user"], "alice@local");
        assert_eq!(nodes[0]["ipv4"], "100.64.0.1");
        assert_eq!(nodes[0]["online"], false);
        assert!(nodes[0].get("last_seen").is_none());

        // One that is connected has no time it was last seen, one that
        // left has.
        let online = state.tailnet.connect(rustscale_types::NodeId(1));
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes[0]["online"], true);
        assert!(nodes[0].get("last_seen").is_none());
        drop(online);
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert!(nodes[0]["last_seen"].is_string());

        let (status, _) = call(&app, "DELETE", "/v1/nodes/1", None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = call(&app, "DELETE", "/v1/nodes/1", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes, json!([]));
    }

    /// A server where new devices wait for approval.
    async fn state_with_device_approval() -> AppState {
        let state = state().await;
        state
            .tailnet
            .set_device_approval(Actor::Admin, true)
            .await
            .unwrap();
        state
    }

    #[tokio::test]
    async fn admin_settings_are_shown_and_changed_while_running() {
        let state = state().await;
        let app = admin_router(state.clone());
        // The API's settings, served at the socket to its
        // administrator without a token.
        let settings = "/api/v2/tailnet/-/settings";
        let shown =
            |approval: bool| json!({"devicesApprovalOn": approval, "devicesAutoUpdatesOn": false});
        let (status, now) = call(&app, "GET", settings, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(now, shown(false));

        let turn_on = json!({"devicesApprovalOn": true});
        let (status, changed) = call(&app, "PATCH", settings, Some(turn_on)).await;
        assert_eq!(status, StatusCode::OK);
        let on = shown(true);
        assert_eq!(changed, on);
        assert!(state.tailnet.device_approval().await.unwrap());
        // A setting that is not named stays as it is.
        let (status, kept) = call(&app, "PATCH", settings, Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(kept, on);
        // One the server does not know, or a value that is no switch, is
        // refused and changes nothing.
        for bad in [
            json!({"devicesApprovalOn": "yes"}),
            json!({"devicesApprovalOn": false, "device_approval": true}),
        ] {
            let (status, _) = call(&app, "PATCH", settings, Some(bad.clone())).await;
            assert!(status.is_client_error(), "{bad}: {status}");
        }
        assert_eq!(call(&app, "GET", settings, None).await.1, on);

        let off = json!({"devicesApprovalOn": false});
        let (_, changed) = call(&app, "PATCH", settings, Some(off)).await;
        assert_eq!(changed, shown(false));
        assert!(!state.tailnet.device_approval().await.unwrap());
        // The socket's own route for it is gone.
        let (status, _) = call(&app, "GET", "/v1/settings", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn admin_nodes_approve_and_unapprove_and_keys_preapprove() {
        let state = state_with_device_approval().await;
        let app = admin_router(state.clone());
        call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;

        // A key approves the devices that join with it only if made to.
        let plain = json!({"user": "alice", "reusable": true});
        let (_, plain) = call(&app, "POST", KEYS, Some(key_for(plain))).await;
        assert_eq!(gives(&plain)["preauthorized"], false);
        let approving = json!({"user": "alice", "reusable": true, "preapproved": true});
        let (status, approving) = call(&app, "POST", KEYS, Some(key_for(approving))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(gives(&approving)["preauthorized"], true);
        let (_, keys) = call(&app, "GET", KEYS, None).await;
        assert_eq!(
            [
                &gives(&keys[0])["preauthorized"],
                &gives(&keys[1])["preauthorized"]
            ],
            [&json!(false), &json!(true)]
        );

        let register = |machine: u8, key: &Value| {
            state.tailnet.register(rustscale_core::RegisterInput {
                machine_key: rustscale_types::MachineKey::from_bytes([machine; 32]),
                node_key: rustscale_types::NodeKey::from_bytes([machine; 32]),
                hostname: format!("node-{machine}"),
                hostinfo: None,
                auth_key: Some(key["key"].as_str().unwrap().to_owned()),
                expiry: None,
                followup: None,
            })
        };
        register(1, &approving).await.unwrap();
        register(2, &plain).await.unwrap();

        // Listings say which devices wait, and can show only those.
        let ids = |nodes: &Value| -> Vec<u64> {
            let nodes = nodes.as_array().unwrap().iter();
            nodes.map(|node| node["id"].as_u64().unwrap()).collect()
        };
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(
            [&nodes[0]["approved"], &nodes[1]["approved"]],
            [&json!(true), &json!(false)]
        );
        let (_, waiting) = call(&app, "GET", "/v1/nodes?approved=false", None).await;
        assert_eq!(ids(&waiting), [2]);
        let (_, approved) = call(&app, "GET", "/v1/nodes?approved=true", None).await;
        assert_eq!(ids(&approved), [1]);

        let put = |path: &str, body: Value| {
            let (app, path) = (app.clone(), path.to_owned());
            async move { call(&app, "PUT", &path, Some(body)).await }
        };
        let (status, node) = put("/v1/nodes/2/approval", json!({"approved": true})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!((&node["id"], &node["approved"]), (&json!(2), &json!(true)));
        let (_, waiting) = call(&app, "GET", "/v1/nodes?approved=false", None).await;
        assert_eq!(ids(&waiting), [0; 0]);

        let (status, node) = put("/v1/nodes/1/approval", json!({"approved": false})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(node["approved"], false);
        let (_, waiting) = call(&app, "GET", "/v1/nodes?approved=false", None).await;
        assert_eq!(ids(&waiting), [1]);

        let (status, _) = put("/v1/nodes/9/approval", json!({"approved": true})).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // A misspelt or missing field is refused, not read as a decision.
        for bad in [
            json!({}),
            json!({"approve": true}),
            json!({"approved": "yes"}),
        ] {
            let (status, body) = put("/v1/nodes/1/approval", bad.clone()).await;
            assert!(status.is_client_error(), "{bad}: {status} {body}");
        }
        let (_, waiting) = call(&app, "GET", "/v1/nodes?approved=false", None).await;
        assert_eq!(ids(&waiting), [1]);
    }

    /// `tailscale up` sends whoever runs a waiting device to `/admin`. A
    /// device can be made to wait whether or not new ones do, so the
    /// page is there either way.
    #[tokio::test]
    async fn the_page_clients_link_to_says_how_to_approve_a_device() {
        // Nor does it matter whether the admin console has that address.
        for state in [
            state_with_device_approval().await,
            state().await,
            state().await.with_web(false),
        ] {
            let req = Request::builder().uri("/admin").body(Body::empty());
            let res = router(state).oneshot(req.unwrap()).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let body = axum::body::to_bytes(res.into_body(), usize::MAX).await;
            let page = String::from_utf8(body.unwrap().to_vec()).unwrap();
            assert!(page.contains("rustscale nodes approve"), "{page}");
        }
    }

    #[tokio::test]
    async fn admin_nodes_list_says_which_clients_are_out_of_date() {
        let state = state().await;
        let app = admin_router(state.clone());
        let store = &state.tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let opts = rustscale_auth_preauth::KeyOptions {
            reusable: true,
            ..Default::default()
        };
        let (key, _) =
            crate::create_test_key(&**store, Some(user.id), rustscale_types::Actor::Admin, opts)
                .await
                .unwrap();
        for (n, hostname, version) in [(1, "old", "1.90.1-t1"), (2, "new", "1.92.3-t2")] {
            let input = rustscale_core::RegisterInput {
                machine_key: rustscale_types::MachineKey::from_bytes([n; 32]),
                node_key: rustscale_types::NodeKey::from_bytes([n; 32]),
                hostname: hostname.into(),
                hostinfo: Some(json!({"OS": "linux", "IPNVersion": version})),
                auth_key: Some(key.clone()),
                expiry: None,
                followup: None,
            };
            state.tailnet.register(input).await.unwrap();
        }
        let out_of_date = async || {
            let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
            [
                nodes[0]["update_available"].clone(),
                nodes[1]["update_available"].clone(),
            ]
        };
        // Nothing is known before the list of newest clients is read.
        assert_eq!(out_of_date().await, [json!(false), json!(false)]);
        state
            .tailnet
            .set_newest_clients(rustscale_core::NewestClients {
                tarballs: "1.92.3".to_owned(),
                ..Default::default()
            });
        assert_eq!(out_of_date().await, [json!(true), json!(false)]);
    }

    #[tokio::test]
    async fn admin_update_client_says_why_a_node_was_not_asked() {
        let state = state().await;
        let app = admin_router(state.clone());
        let store = &state.tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let opts = rustscale_auth_preauth::KeyOptions {
            reusable: true,
            ..Default::default()
        };
        let (key, _) =
            crate::create_test_key(&**store, Some(user.id), rustscale_types::Actor::Admin, opts)
                .await
                .unwrap();
        for (n, hostname, hostinfo) in [
            (
                1,
                "allows",
                json!({"IPNVersion": "1.90.1-t1", "AllowsUpdate": true}),
            ),
            (2, "plain", json!({"IPNVersion": "1.88.0-t2-g3"})),
        ] {
            let input = rustscale_core::RegisterInput {
                machine_key: rustscale_types::MachineKey::from_bytes([n; 32]),
                node_key: rustscale_types::NodeKey::from_bytes([n; 32]),
                hostname: hostname.into(),
                hostinfo: Some(hostinfo),
                auth_key: Some(key.clone()),
                expiry: None,
                followup: None,
            };
            state.tailnet.register(input).await.unwrap();
        }

        // The version is listed without the client's build suffix.
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes[0]["client_version"], "1.90.1");
        assert_eq!(nodes[1]["client_version"], "1.88.0");
        assert_eq!(nodes[0]["client_updating"], false);

        // A version is the device's own text. One that is not made like
        // a version, such as one that would rewrite the line it is
        // printed on, is not listed at all.
        for forged in [
            "1.90.1\u{1b}[2K\rspoofed",
            "1.90.1 yes tag:prod",
            "1.90.1\n9",
        ] {
            let hostinfo = json!({"IPNVersion": forged, "AllowsUpdate": true});
            let id = rustscale_types::NodeId(1);
            let reported = state
                .tailnet
                .update_endpoints(id, None, Vec::new(), Some(hostinfo), 0);
            reported.await.unwrap();
            let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
            assert!(nodes[0].get("client_version").is_none(), "{forged:?}");
        }

        let update = async |id: u64| {
            let path = format!("/v1/nodes/{id}/update-client");
            let (status, body) = call(&app, "POST", &path, None).await;
            (
                status,
                body["error"].as_str().unwrap_or_default().to_owned(),
            )
        };
        let (status, why) = update(9).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(why, "no node with id 9");
        // Neither is connected.
        let (status, why) = update(1).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(why.contains("node 1 (allows) is not connected"), "{why}");

        let _allows = state.tailnet.connect(rustscale_types::NodeId(1));
        let _plain = state.tailnet.connect(rustscale_types::NodeId(2));
        let (status, why) = update(2).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(
            why.contains("node 2 (plain) does not allow remote updates"),
            "{why}"
        );
        assert!(why.contains("tailscale set --auto-update"), "{why}");
    }

    #[tokio::test]
    async fn admin_zones_are_managed_and_nodes_placed_in_them() {
        let state = state().await;
        let app = admin_router(state.clone());
        let store = &state.tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let (key, _) = crate::create_test_key(
            &**store,
            Some(user.id),
            rustscale_types::Actor::Admin,
            rustscale_auth_preauth::KeyOptions::default(),
        )
        .await
        .unwrap();
        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([1; 32]),
            hostname: "nas".into(),
            hostinfo: None,
            auth_key: Some(key),
            expiry: None,
            followup: None,
        };
        state.tailnet.register(input).await.unwrap();

        // The API's zones, served at the socket to its administrator.
        let zones_path = "/api/v2/tailnet/-/dns/zones";
        let lisbon = Some(json!({"name": "lisbon"}));
        let (status, zones) = call(&app, "POST", zones_path, lisbon).await;
        assert_eq!(status, StatusCode::OK, "{zones}");
        let domain = format!("lisbon.{}", state.tailnet.config().base_domain);
        let listed = |nodes: u64| {
            json!({
                "zones": ["lisbon"],
                "details": [{"name": "lisbon", "domain": domain, "devices": nodes}],
            })
        };
        assert_eq!(zones, listed(0));
        for (body, expected) in [
            (json!({"name": "Lis bon"}), StatusCode::BAD_REQUEST),
            (json!({"name": "nas"}), StatusCode::CONFLICT),
        ] {
            let (status, answer) = call(&app, "POST", zones_path, Some(body)).await;
            assert_eq!(status, expected, "{answer}");
        }

        let place = async |body| call(&app, "PUT", "/v1/nodes/1/zone", Some(body)).await;
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes[0].get("zone"), None);
        let (status, node) = place(json!({"zone": "lisbon"})).await;
        assert_eq!(status, StatusCode::OK, "{node}");
        assert_eq!(
            (&node["name"], &node["zone"]),
            (&json!("nas"), &json!("lisbon"))
        );
        let (_, zones) = call(&app, "GET", zones_path, None).await;
        assert_eq!(zones, listed(1));
        let (status, _) = place(json!({"zone": "porto"})).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        for (zone, expected) in [
            ("lisbon", StatusCode::OK),
            ("porto", StatusCode::BAD_REQUEST),
        ] {
            let key = json!({"user": "alice", "expires_in_secs": 0, "zone": zone});
            let (status, key) = call(&app, "POST", KEYS, Some(key_for(key))).await;
            assert_eq!(status, expected, "{key}");
            if expected == StatusCode::OK {
                assert_eq!(gives(&key)["zone"], zone);
            }
        }
        // Only an explicit null takes a node out of its zone.
        let (status, _) = place(json!({})).await;
        assert!(status.is_client_error(), "{status}");

        let lisbon = format!("{zones_path}/lisbon");
        let (status, _) = call(&app, "DELETE", &lisbon, None).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, node) = place(json!({"zone": null})).await;
        assert_eq!((status, node.get("zone")), (StatusCode::OK, None));
        let (status, _) = call(&app, "DELETE", &lisbon, None).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(&app, "DELETE", &lisbon, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // The socket's own routes for zones are gone.
        let (status, _) = call(&app, "GET", "/v1/zones", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// `rustscale audit` reads the log at the socket, asked for and
    /// given as the API has it.
    #[tokio::test]
    async fn admin_reads_the_audit_log() {
        let state = state().await;
        let app = admin_router(state.clone());
        for name in ["lisbon", "porto"] {
            let zone = Some(json!({"name": name}));
            let (status, _) = call(&app, "POST", "/api/v2/tailnet/-/dns/zones", zone).await;
            assert_eq!(status, StatusCode::OK);
        }
        let porto = "/api/v2/tailnet/-/dns/zones/porto";
        let (status, _) = call(&app, "DELETE", porto, None).await;
        assert_eq!(status, StatusCode::OK);

        let window = "start=2020-01-01T00:00:00Z&end=2100-01-01T00:00:00Z";
        let all = format!(
            "/api/v2/tailnet/-/logging/configuration?{window}&event=TAILNET.UPDATE.DNS_CONFIG"
        );
        let (status, log) = call(&app, "GET", &all, None).await;
        assert_eq!(status, StatusCode::OK, "{log}");
        let told = |log: &serde_json::Value| -> Vec<(String, String)> {
            (log["logs"].as_array().unwrap().iter())
                .map(|log| {
                    assert_eq!(log["actor"]["id"], "admin");
                    assert_eq!(log["origin"], "CONTROL");
                    let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
                    (text(&log["actionDetails"]), text(&log["target"]["id"]))
                })
                .collect()
        };
        let pair = |action: &str, zone: &str| (action.to_owned(), zone.to_owned());
        assert_eq!(
            told(&log),
            [
                pair("zone.create", "lisbon"),
                pair("zone.create", "porto"),
                pair("zone.delete", "porto")
            ]
        );
        let (_, log) = call(&app, "GET", &format!("{all}&target=lis"), None).await;
        assert_eq!(told(&log), [pair("zone.create", "lisbon")]);
        let past = "/api/v2/tailnet/-/logging/configuration?start=2020-01-01T00:00:00Z&end=2020-01-02T00:00:00Z";
        let (status, log) = call(&app, "GET", past, None).await;
        assert_eq!((status, told(&log)), (StatusCode::OK, vec![]));

        // A time window is required.
        let (status, refused) = call(
            &app,
            "GET",
            "/api/v2/tailnet/-/logging/configuration?end=soon",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(refused["message"], "start is required");
    }

    #[tokio::test]
    async fn admin_nodes_rename_and_tag() {
        let state = state().await;
        let app = admin_router(state.clone());
        let store = &state.tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let opts = rustscale_auth_preauth::KeyOptions {
            reusable: true,
            ..Default::default()
        };
        let (key, _) =
            crate::create_test_key(&**store, Some(user.id), rustscale_types::Actor::Admin, opts)
                .await
                .unwrap();
        for (machine, hostname) in [(1, "laptop"), (2, "phone")] {
            let input = rustscale_core::RegisterInput {
                machine_key: rustscale_types::MachineKey::from_bytes([machine; 32]),
                node_key: rustscale_types::NodeKey::from_bytes([machine; 32]),
                hostname: hostname.into(),
                hostinfo: None,
                auth_key: Some(key.clone()),
                expiry: None,
                followup: None,
            };
            state.tailnet.register(input).await.unwrap();
        }
        let post = |path: &str, body: Value| {
            let (app, path) = (app.clone(), path.to_owned());
            async move { call(&app, "POST", &path, Some(body)).await }
        };

        let (status, node) = post("/v1/nodes/1/rename", json!({"new_name": "db"})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (&node["name"], &node["name_chosen"], &node["hostname"]),
            (&json!("db"), &json!(true), &json!("laptop"))
        );
        assert_eq!(node["user"], "alice@local");
        let (status, body) = post("/v1/nodes/1/rename", json!({"new_name": "phone"})).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        for bad in ["My DB", ""] {
            let (status, body) = post("/v1/nodes/1/rename", json!({"new_name": bad})).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}: {body}");
        }
        let (status, _) = post("/v1/nodes/9/rename", json!({"new_name": "ghost"})).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // With no name, the node is named after its device again.
        let (status, node) = post("/v1/nodes/1/rename", json!({})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (&node["name"], &node["name_chosen"]),
            (&json!("laptop"), &json!(false))
        );
        post("/v1/nodes/1/rename", json!({"new_name": "db"})).await;
        // A misspelt field is refused, not read as no name at all.
        for misspelt in [json!({"name": "web"}), json!({"newName": "web"})] {
            let (status, body) = post("/v1/nodes/1/rename", misspelt.clone()).await;
            assert!(status.is_client_error(), "{misspelt}: {status} {body}");
        }
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        let named = nodes.as_array().unwrap().iter().find(|n| n["id"] == 1);
        assert_eq!(
            (&named.unwrap()["name"], &named.unwrap()["name_chosen"]),
            (&json!("db"), &json!(true))
        );

        // Tags are checked against the policy in force.
        let policy = r#"{"tagOwners": {"tag:web": [], "tag:db": []}, "acls": []}"#;
        state
            .tailnet
            .set_policy(Actor::Admin, policy)
            .await
            .unwrap();
        let (status, node) = post("/v1/nodes/1/tags", json!({"tags": ["tag:web", "tag:db"]})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(node["tags"], json!(["tag:db", "tag:web"]));
        for refused in [json!([]), json!(["web"]), json!(["tag:web", "tag:nope"])] {
            let (status, body) = post("/v1/nodes/1/tags", json!({"tags": refused})).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}: {body}");
        }
        let (status, _) = post("/v1/nodes/9/tags", json!({"tags": ["tag:web"]})).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes[0]["name"], "db");
        assert_eq!(nodes[0]["tags"], json!(["tag:db", "tag:web"]));
        assert_eq!(nodes[1]["tags"], json!([]));
    }

    #[tokio::test]
    async fn admin_nodes_list_by_user_and_backfill() {
        let state = state().await;
        let app = admin_router(state.clone());
        let store = &state.tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let opts = rustscale_auth_preauth::KeyOptions {
            reusable: true,
            ..Default::default()
        };
        let (key, _) =
            crate::create_test_key(&**store, Some(user.id), rustscale_types::Actor::Admin, opts)
                .await
                .unwrap();
        for (machine, hostname) in [(1, "laptop"), (2, "phone")] {
            let input = rustscale_core::RegisterInput {
                machine_key: rustscale_types::MachineKey::from_bytes([machine; 32]),
                node_key: rustscale_types::NodeKey::from_bytes([machine; 32]),
                hostname: hostname.into(),
                hostinfo: None,
                auth_key: Some(key.clone()),
                expiry: None,
                followup: None,
            };
            state.tailnet.register(input).await.unwrap();
        }
        let post = |path: &str, body: Value| {
            let (app, path) = (app.clone(), path.to_owned());
            async move { call(&app, "POST", &path, Some(body)).await }
        };

        // A listing can be narrowed to one user's nodes.
        store.create_user("bob & co").await.unwrap();
        let (_, nodes) = call(&app, "GET", "/v1/nodes?user=alice", None).await;
        assert_eq!(nodes.as_array().unwrap().len(), 2);
        let (_, nodes) = call(&app, "GET", "/v1/nodes?user=bob%20%26%20co", None).await;
        assert_eq!(nodes, json!([]));
        let (_, nodes) = call(&app, "GET", "/v1/nodes?user=nobody", None).await;
        assert_eq!(nodes, json!([]));

        // Nothing lacks an address, then one node does.
        let (status, done) = post("/v1/nodes/backfillips", json!(null)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(done, json!({"changes": []}));
        let mut phone = store
            .get_node(rustscale_types::NodeId(2))
            .await
            .unwrap()
            .unwrap();
        phone.ipv6 = None;
        store.update_node(phone).await.unwrap();
        store.bump_generation().await.unwrap();
        let (_, done) = post("/v1/nodes/backfillips", json!(null)).await;
        assert_eq!(
            done,
            json!({"changes": ["assigned IPv6 fd7a:115c:a1e0::2 to node 2 (phone)"]})
        );
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes[1]["ipv6"], "fd7a:115c:a1e0::2");
        assert_eq!(nodes[1]["ipv4"], "100.64.0.2");
    }

    #[tokio::test]
    async fn admin_routes_are_approved_and_listed() {
        let state = state().await;
        let app = admin_router(state.clone());
        let store = &state.tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let (key, _) = crate::create_test_key(
            &**store,
            Some(user.id),
            rustscale_types::Actor::Admin,
            Default::default(),
        )
        .await
        .unwrap();
        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([2; 32]),
            hostname: "router".into(),
            hostinfo: Some(json!({"RoutableIPs": ["10.1.0.0/16", "0.0.0.0/0", "::/0"]})),
            auth_key: Some(key),
            expiry: None,
            followup: None,
        };
        state.tailnet.register(input).await.unwrap();
        let _online = state.tailnet.connect(rustscale_types::NodeId(1));

        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(
            nodes[0]["advertised_routes"],
            json!(["0.0.0.0/0", "10.1.0.0/16", "::/0"])
        );
        assert_eq!(nodes[0]["approved_routes"], json!([]));
        assert_eq!(nodes[0]["serving_routes"], json!([]));

        // One exit route approves both; a route not advertised is
        // approved but not served.
        let approve = json!({"routes": ["10.1.0.0/16", "::/0", "192.168.0.0/24"]});
        let (status, node) = call(&app, "PUT", "/v1/nodes/1/routes", Some(approve)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            node["approved_routes"],
            json!(["0.0.0.0/0", "10.1.0.0/16", "192.168.0.0/24", "::/0"])
        );
        assert_eq!(
            node["serving_routes"],
            json!(["0.0.0.0/0", "10.1.0.0/16", "::/0"])
        );
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes[0], node);

        // An empty list withdraws every approval.
        let (status, node) = call(
            &app,
            "PUT",
            "/v1/nodes/1/routes",
            Some(json!({"routes": []})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(node["approved_routes"], json!([]));
        assert_eq!(node["serving_routes"], json!([]));

        let (status, body) = call(
            &app,
            "PUT",
            "/v1/nodes/1/routes",
            Some(json!({"routes": ["10.1.0.0"]})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, _) = call(
            &app,
            "PUT",
            "/v1/nodes/9/routes",
            Some(json!({"routes": []})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// A tailnet with the real policy engine and three nodes of alice's:
    /// a router (1), tagged `tag:router`, a client (2) and a server (3).
    async fn tailnet_with_a_router(policy: &str) -> rustscale_core::Tailnet {
        let state = state().await;
        let store = &state.tailnet.plugins().store;
        let alice = store.create_user("alice").await.unwrap();
        for byte in [1, 2, 3] {
            let mut node = rustscale_plugin_api::testing::store::new_node(alice.id, byte);
            node.ipv4 = Some([100, 64, 0, byte].into());
            if byte == 1 {
                node.tags = ["tag:router".to_owned()].into();
            }
            store.create_node(node).await.unwrap();
        }
        state
            .tailnet
            .set_policy(Actor::Admin, policy)
            .await
            .unwrap();
        state.tailnet
    }

    /// Ids of the peers node `id` is told about.
    async fn peers_of(tailnet: &rustscale_core::Tailnet, id: u64) -> Vec<u64> {
        let map = tailnet.netmap(rustscale_types::NodeId(id)).await.unwrap();
        map.unwrap().peers.iter().map(|(n, _)| n.id.0).collect()
    }

    /// The filter node `id` is sent.
    async fn filter_of(
        tailnet: &rustscale_core::Tailnet,
        id: u64,
    ) -> Vec<rustscale_types::FilterRule> {
        let map = tailnet.netmap(rustscale_types::NodeId(id)).await.unwrap();
        map.unwrap().filter
    }

    /// Every destination in the filter node `id` is sent.
    async fn filter_destinations(tailnet: &rustscale_core::Tailnet, id: u64) -> Vec<String> {
        let rules = filter_of(tailnet, id).await;
        rules
            .iter()
            .flat_map(|rule| rule.dst_ports.iter().map(|dst| dst.ip.clone()))
            .collect()
    }

    async fn advertise(tailnet: &rustscale_core::Tailnet, id: u64, routes: &[&str]) {
        let hostinfo = json!({"RoutableIPs": routes});
        tailnet
            .update_endpoints(
                rustscale_types::NodeId(id),
                None,
                Vec::new(),
                Some(hostinfo),
                0,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_policy_counts_a_route_only_once_advertised_and_approved() {
        // The client may reach the subnet, and nothing else.
        let tailnet = tailnet_with_a_router(
            r#"{
                "tagOwners": {"tag:router": []},
                "acls": [{"action": "accept", "src": ["alice@"], "dst": ["10.1.0.0/16:*"]}],
            }"#,
        )
        .await;
        let router = rustscale_types::NodeId(1);
        let subnet = ["10.1.0.0/16".parse().unwrap()];
        // The client's only peer without the router: the other device,
        // which is the same user's.
        let own = [3];

        // Approved but not advertised, then advertised but not approved:
        // the router is nobody's peer and is sent no rule.
        tailnet
            .set_approved_routes(Actor::Admin, router, &subnet)
            .await
            .unwrap();
        assert_eq!(peers_of(&tailnet, 2).await, own);
        assert!(filter_destinations(&tailnet, 1).await.is_empty());
        tailnet
            .set_approved_routes(Actor::Admin, router, &[])
            .await
            .unwrap();
        advertise(&tailnet, 1, &["10.1.0.0/16"]).await;
        assert_eq!(peers_of(&tailnet, 2).await, own);
        assert!(filter_destinations(&tailnet, 1).await.is_empty());

        // Both: the clients see the router, which accepts traffic for
        // the subnet.
        tailnet
            .set_approved_routes(Actor::Admin, router, &subnet)
            .await
            .unwrap();
        assert_eq!(peers_of(&tailnet, 2).await, [1, 3]);
        assert_eq!(peers_of(&tailnet, 1).await, [2, 3]);
        assert_eq!(filter_destinations(&tailnet, 1).await, ["10.1.0.0/16"]);

        // No longer advertised: gone again.
        advertise(&tailnet, 1, &[]).await;
        assert_eq!(peers_of(&tailnet, 2).await, own);
        assert!(filter_destinations(&tailnet, 1).await.is_empty());
    }

    #[tokio::test]
    async fn a_device_is_told_only_of_the_routes_the_policy_lets_it_use() {
        // The client may reach one of the router's two subnets. The
        // other device may reach the router itself and neither subnet.
        let tailnet = tailnet_with_a_router(
            r#"{
                "tagOwners": {"tag:router": []},
                "hosts": {"client": "100.64.0.2", "other": "100.64.0.3"},
                "acls": [
                    {"action": "accept", "src": ["client"], "dst": ["10.1.0.0/16:*"]},
                    {"action": "accept", "src": ["other"], "dst": ["tag:router:*"]},
                ],
            }"#,
        )
        .await;
        let router = rustscale_types::NodeId(1);
        let subnets: Vec<rustscale_types::IpNet> = vec![
            "10.1.0.0/16".parse().unwrap(),
            "10.2.0.0/16".parse().unwrap(),
        ];
        advertise(&tailnet, 1, &["10.1.0.0/16", "10.2.0.0/16"]).await;
        tailnet
            .set_approved_routes(Actor::Admin, router, &subnets)
            .await
            .unwrap();
        let _online = tailnet.connect(router);
        let routes_of_router = async |id: u64| {
            let map = tailnet.netmap(rustscale_types::NodeId(id)).await.unwrap();
            let map = map.unwrap();
            assert!(map.peers.iter().any(|(n, _)| n.id == router));
            map.routes.get(&router).cloned().unwrap_or_default()
        };

        assert_eq!(routes_of_router(2).await, subnets[..1]);
        assert!(routes_of_router(3).await.is_empty());
        // The router is told of all it serves, whoever may use it.
        assert_eq!(routes_of_router_itself(&tailnet).await, subnets);
    }

    async fn routes_of_router_itself(
        tailnet: &rustscale_core::Tailnet,
    ) -> Vec<rustscale_types::IpNet> {
        let id = rustscale_types::NodeId(1);
        let map = tailnet.netmap(id).await.unwrap().unwrap();
        map.routes.get(&id).cloned().unwrap_or_default()
    }

    #[tokio::test]
    async fn a_route_naming_another_nodes_address_gives_its_router_nothing() {
        // The client may reach the server; the router only its port 80.
        let tailnet = tailnet_with_a_router(
            r#"{
                "tagOwners": {"tag:router": []},
                "hosts": {"client": "100.64.0.2", "server": "100.64.0.3"},
                "acls": [
                    {"action": "accept", "src": ["client"], "dst": ["server:*"]},
                    {"action": "accept", "src": ["*"], "dst": ["server:80"]},
                ],
            }"#,
        )
        .await;
        let seen = async || {
            (
                peers_of(&tailnet, 1).await,
                filter_of(&tailnet, 1).await,
                peers_of(&tailnet, 2).await,
                peers_of(&tailnet, 3).await,
                filter_of(&tailnet, 3).await,
            )
        };
        let before = seen().await;
        assert_eq!(before.0, [3], "the router reaches the server's port 80");
        assert!(before.1.is_empty());

        // The router is approved for the client's and the server's own
        // addresses, in every spelling, and advertises them.
        let theirs = [
            "100.64.0.2/32",
            "100.64.0.3/32",
            "::ffff:100.64.0.3/128",
            "fd7a:115c:a1e0::3/128",
        ];
        advertise(&tailnet, 1, &theirs).await;
        let approved: Vec<_> = theirs.iter().map(|r| r.parse().unwrap()).collect();
        let router = rustscale_types::NodeId(1);
        let shown = tailnet
            .set_approved_routes(Actor::Admin, router, &approved)
            .await;
        // They are stored, and are no routes of the router's to anyone
        // who is shown it.
        let stored = tailnet.plugins().store.get_node(router).await.unwrap();
        assert_eq!(stored.unwrap().approved_routes.len(), 4);
        assert!(shown.unwrap().approved_routes.is_empty());

        // Nothing changed for anyone: the router gained no peer and no
        // rule, and the server is sent the same filter.
        assert_eq!(before, seen().await);
        assert!(tailnet.serving_routes().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn admin_nodes_expire_sets_ends_and_disables_key_expiry() {
        let state = state().await;
        let app = admin_router(state.clone());
        let store = &state.tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let (key, _) = crate::create_test_key(
            &**store,
            Some(user.id),
            rustscale_types::Actor::Admin,
            Default::default(),
        )
        .await
        .unwrap();
        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([2; 32]),
            hostname: "laptop".into(),
            hostinfo: None,
            auth_key: Some(key),
            expiry: None,
            followup: None,
        };
        state.tailnet.register(input.clone()).await.unwrap();
        let expire = |id: u64, body: Value| {
            let app = app.clone();
            async move { call(&app, "POST", &format!("/v1/nodes/{id}/expire"), Some(body)).await }
        };
        let stored_expiry = async || store.list_nodes().await.unwrap()[0].key_expiry;

        // A time to come is kept as given.
        let (status, node) = expire(1, json!({"expiry": "2031-02-03T04:05:06Z"})).await;
        assert_eq!(status, StatusCode::OK, "{node}");
        assert_eq!(node["key_expiry"], "2031-02-03T04:05:06Z");
        assert_eq!(node["hostname"], "laptop");
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes[0]["key_expiry"], "2031-02-03T04:05:06Z");

        // No time: the key expires now, and the node has to log in again.
        let before = std::time::SystemTime::now();
        let (status, node) = expire(1, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{node}");
        let expiry = stored_expiry().await.unwrap();
        assert!(expiry >= before && expiry <= std::time::SystemTime::now());
        let no_key = rustscale_core::RegisterInput {
            auth_key: None,
            ..input.clone()
        };
        assert!(matches!(
            state.tailnet.register(no_key.clone()).await.unwrap(),
            rustscale_core::RegisterOutcome::Pending { .. }
        ));

        // Disabled: it is let back in under the key it has.
        let (status, node) = expire(1, json!({"disable": true})).await;
        assert_eq!(status, StatusCode::OK, "{node}");
        assert!(node.get("key_expiry").is_none(), "{node}");
        assert_eq!(stored_expiry().await, None);
        assert!(matches!(
            state.tailnet.register(no_key).await.unwrap(),
            rustscale_core::RegisterOutcome::Authorized { .. }
        ));

        // What cannot be meant is refused and changes nothing.
        for body in [
            json!({"expiry": "tomorrow"}),
            json!({"expiry": "9999-01-01T00:00:00Z"}),
            json!({"expiry": "1960-01-01T00:00:00Z"}),
            json!({"expiry": "2031-02-03T04:05:06Z", "disable": true}),
        ] {
            let (status, answer) = expire(1, body.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        }
        assert_eq!(stored_expiry().await, None);
        let (status, _) = expire(7, json!({})).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn admin_ssh_checks_list_approve_and_deny() {
        let state = state().await;
        let app = admin_router(state.clone());
        let mut machines = Vec::new();
        for (n, name) in [(1u8, "laptop"), (2, "desk")] {
            let key = json!({"user": "alice"});
            if n == 1 {
                call(
                    &app,
                    "POST",
                    "/api/rustscale/v1/users",
                    Some(json!({"name": "alice"})),
                )
                .await;
            }
            let (_, key) = call(&app, "POST", KEYS, Some(key_for(key))).await;
            let machine_key = rustscale_types::MachineKey::from_bytes([n; 32]);
            let input = rustscale_core::RegisterInput {
                machine_key,
                node_key: rustscale_types::NodeKey::from_bytes([n + 10; 32]),
                hostname: name.into(),
                hostinfo: None,
                auth_key: Some(key["key"].as_str().unwrap().to_owned()),
                expiry: None,
                followup: None,
            };
            state.tailnet.register(input).await.unwrap();
            machines.push(machine_key);
        }
        let policy = r#"{"ssh": [{"action": "check", "src": ["alice@"],
            "dst": ["autogroup:self"], "users": ["autogroup:nonroot"], "checkPeriod": "always"}]}"#;
        state
            .tailnet
            .set_policy(Actor::Admin, policy)
            .await
            .unwrap();

        let (status, none) = call(&app, "GET", "/v1/ssh/checks", None).await;
        assert_eq!((status, none), (StatusCode::OK, json!([])));

        let connection = rustscale_core::SshConnection {
            source: rustscale_types::NodeId(1),
            destination: rustscale_types::NodeId(2),
            ssh_user: "ops".into(),
            local_user: "ops".into(),
        };
        let ask = async |waiting_on: Option<&rustscale_plugin_api::RegistrationId>| {
            state
                .tailnet
                .ssh_check(&machines[1], &connection, waiting_on)
                .await
                .unwrap()
                .unwrap()
        };
        let sign_in = async || match ask(None).await {
            rustscale_core::SshCheckAnswer::SignIn(id) => id,
            other => panic!("expected a sign-in, got {other:?}"),
        };

        let id = sign_in().await;
        let (_, listed) = call(&app, "GET", "/v1/ssh/checks", None).await;
        assert_eq!(
            listed,
            json!([{
                "id": id.to_string(),
                "approval_covers": "this connection only",
                "user": "alice@local",
                "source": "laptop",
                "destination": "desk",
                "ssh_user": "ops",
                "local_user": "ops",
            }])
        );
        let approve = format!("/v1/ssh/checks/{id}/approve");
        let (status, _) = call(&app, "POST", &approve, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(ask(Some(&id)).await, rustscale_core::SshCheckAnswer::Accept);
        // Decided, it is no longer listed and cannot be decided again.
        let (_, listed) = call(&app, "GET", "/v1/ssh/checks", None).await;
        assert_eq!(listed, json!([]));
        let (status, body) = call(&app, "POST", &approve, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, _) = call(&app, "POST", "/v1/ssh/checks/nonsense/approve", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let id = sign_in().await;
        let deny = format!("/v1/ssh/checks/{id}/deny");
        let (status, _) = call(&app, "POST", &deny, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(
            ask(Some(&id)).await,
            rustscale_core::SshCheckAnswer::Refuse(rustscale_core::SshCheckRefusal::Denied)
        );
    }

    #[tokio::test]
    async fn admin_nodes_register_approves_a_waiting_node() {
        let state = state().await;
        let app = admin_router(state.clone());
        call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([2; 32]),
            hostname: "laptop".into(),
            hostinfo: None,
            auth_key: None,
            expiry: None,
            followup: None,
        };
        let rustscale_core::RegisterOutcome::Pending { registration } =
            state.tailnet.register(input).await.unwrap()
        else {
            panic!("expected a pending registration");
        };
        let key = registration.to_string();

        let unknown_user = json!({"user": "nobody", "key": key});
        let (status, _) = call(&app, "POST", "/v1/nodes/register", Some(unknown_user)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // A name a provider user chose does not make them the one an
        // administrator means by it.
        let profile = rustscale_types::UserProfile {
            identity: rustscale_types::ProviderIdentity::new("https://idp.example", "sub-1"),
            name: "ops".into(),
            display_name: None,
            email: None,
            profile_pic_url: None,
        };
        let store = &state.tailnet.plugins().store;
        store.upsert_provider_user(profile).await.unwrap();
        let provider_user = json!({"user": "ops", "key": key});
        let (status, _) = call(&app, "POST", "/v1/nodes/register", Some(provider_user)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call(&app, "POST", KEYS, Some(key_for(json!({"user": "ops"})))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        for bad in ["", "not-a-key", &"ab".repeat(32)] {
            let req = json!({"user": "alice", "key": bad});
            let (status, body) = call(&app, "POST", "/v1/nodes/register", Some(req)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{bad:?}");
            assert!(
                body["error"]
                    .as_str()
                    .unwrap()
                    .contains("no node is waiting")
            );
        }
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes, json!([]));

        let req = json!({"user": "alice", "key": format!(" {key}\n")});
        let (status, node) = call(&app, "POST", "/v1/nodes/register", Some(req.clone())).await;
        assert_eq!(status, StatusCode::OK, "{node}");
        assert_eq!(node["hostname"], "laptop");
        assert_eq!(node["user"], "alice@local");
        // Approved nodes expire like logged-in ones.
        assert!(node["key_expiry"].is_string());
        let (status, _) = call(&app, "POST", "/v1/nodes/register", Some(req)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "a key works once");

        // Not reachable from the network.
        let req = json!({"user": "alice", "key": key});
        let (status, _) = call(&router(state), "POST", "/v1/nodes/register", Some(req)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn admin_nodes_register_gives_requested_tags_only_for_their_owner() {
        let state = state().await;
        let app = admin_router(state.clone());
        for name in ["alice", "bob"] {
            call(
                &app,
                "POST",
                "/api/rustscale/v1/users",
                Some(json!({"name": name})),
            )
            .await;
        }
        let policy = r#"{"tagOwners": {"tag:server": ["alice@"]}, "acls": []}"#;
        let file = Some(serde_json::from_str(policy).unwrap());
        let (status, _) = call(&app, "POST", "/api/v2/tailnet/-/acl", file).await;
        assert_eq!(status, StatusCode::OK);
        let asking = async |node_key: u8, tags: serde_json::Value| {
            let input = rustscale_core::RegisterInput {
                machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
                node_key: rustscale_types::NodeKey::from_bytes([node_key; 32]),
                hostname: "server".into(),
                hostinfo: Some(json!({"RequestTags": tags})),
                auth_key: None,
                expiry: None,
                followup: None,
            };
            match state.tailnet.register(input).await.unwrap() {
                rustscale_core::RegisterOutcome::Pending { registration } => {
                    registration.to_string()
                }
                other => panic!("expected a pending registration, got {other:?}"),
            }
        };

        // Someone who does not own the tag, then a tag nobody defined.
        for (user, tags, refused) in [
            ("bob", json!(["tag:server"]), "[tag:server]"),
            ("alice", json!(["tag:server", "tag:other"]), "[tag:other]"),
        ] {
            let req = json!({"user": user, "key": asking(2, tags).await});
            let (status, body) = call(&app, "POST", "/v1/nodes/register", Some(req)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            let error = body["error"].as_str().unwrap();
            assert!(
                error.contains(&format!(
                    "requested tags {refused} are invalid or not permitted"
                )),
                "{error}"
            );
        }
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes, json!([]));

        let req = json!({"user": "alice", "key": asking(2, json!(["tag:server"])).await});
        let (status, node) = call(&app, "POST", "/v1/nodes/register", Some(req)).await;
        assert_eq!(status, StatusCode::OK, "{node}");
        assert_eq!(node["tags"], json!(["tag:server"]));
        // Tagged nodes do not expire.
        assert!(node.get("key_expiry").is_none(), "{node}");
    }

    #[tokio::test]
    async fn admin_node_lists_do_not_show_a_provider_users_chosen_name() {
        let state = state().await;
        let app = admin_router(state.clone());
        call(
            &app,
            "POST",
            "/api/rustscale/v1/users",
            Some(json!({"name": "alice"})),
        )
        .await;
        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([2; 32]),
            hostname: "laptop".into(),
            hostinfo: None,
            auth_key: None,
            expiry: None,
            followup: None,
        };
        let rustscale_core::RegisterOutcome::Pending { registration } =
            state.tailnet.register(input).await.unwrap()
        else {
            panic!("expected a pending registration");
        };
        // Someone at the provider picked the local user's name.
        let identity = rustscale_plugin_api::Identity {
            profile: rustscale_types::UserProfile {
                identity: rustscale_types::ProviderIdentity::new("https://idp.example", "sub-9"),
                name: "alice".into(),
                display_name: None,
                email: None,
                profile_pic_url: None,
            },
            key_expiry: None,
            role: None,
            email_unknown: false,
        };
        let login = rustscale_core::Approval::Login(identity);
        let tailnet = &state.tailnet;
        tailnet
            .complete_registration(&registration, login)
            .await
            .unwrap();

        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes[0]["user"], "https://idp.example#sub-9");
    }

    #[tokio::test]
    async fn admin_users_list_shows_provider_identity() {
        let state = state().await;
        let store = &state.tailnet.plugins().store;
        store.create_user("local").await.unwrap();
        let profile = rustscale_types::UserProfile {
            identity: rustscale_types::ProviderIdentity::new("https://idp.example", "alice"),
            name: "alice".into(),
            display_name: Some("Alice".into()),
            email: Some("alice@example.com".into()),
            profile_pic_url: None,
        };
        store.upsert_provider_user(profile).await.unwrap();
        let (_, users) = call(&admin_router(state), "GET", "/api/rustscale/v1/users", None).await;
        assert_eq!(
            users,
            json!([
                {"id": "1", "name": "local", "loginName": "local@local", "role": "member",
                 "provider": {"issuer": "local", "subject": "1"}},
                {"id": "2", "name": "alice", "displayName": "Alice",
                 "loginName": "alice@example.com", "role": "member",
                 "email": "alice@example.com",
                 "provider": {"issuer": "https://idp.example", "subject": "alice"}},
            ])
        );
    }

    /// A local user is named with and without the `@local` they are
    /// known by, wherever a request names a user.
    #[tokio::test]
    async fn admin_requests_name_a_local_user_with_or_without_local() {
        let state = state().await;
        let app = admin_router(state.clone());
        for name in ["alice", "bob"] {
            call(
                &app,
                "POST",
                "/api/rustscale/v1/users",
                Some(json!({"name": name})),
            )
            .await;
        }
        for name in ["alice", "alice@local"] {
            let req = json!({"user": name, "created_by": name, "reusable": true});
            let (status, key) = call(&app, "POST", KEYS, Some(key_for(req))).await;
            assert_eq!(status, StatusCode::OK, "{key}");
            assert_eq!(key["user"], "alice@local");
            assert_eq!(key["createdBy"], "alice@local");
            let (status, user) = set_role(&app, name, "auditor").await;
            assert_eq!(status, StatusCode::OK, "{user}");
            assert_eq!(user["id"], "1");
            assert_eq!(user["role"], "auditor");
        }
        let key = json!({"user": "alice", "reusable": true});
        let (_, key) = call(&app, "POST", KEYS, Some(key_for(key))).await;
        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([2; 32]),
            hostname: "laptop".into(),
            hostinfo: None,
            auth_key: Some(key["key"].as_str().unwrap().to_owned()),
            expiry: None,
            followup: None,
        };
        state.tailnet.register(input).await.unwrap();
        for (name, nodes) in [("alice", 1), ("alice@local", 1), ("bob", 0), ("alice@", 0)] {
            let query = name.replace('@', "%40");
            let (_, found) = call(&app, "GET", &format!("/v1/nodes?user={query}"), None).await;
            assert_eq!(found.as_array().unwrap().len(), nodes, "{name}");
            let (_, found) = call(
                &app,
                "GET",
                &format!("/api/rustscale/v1/users?name={query}"),
                None,
            )
            .await;
            let users = usize::from(!name.ends_with('@'));
            assert_eq!(found.as_array().unwrap().len(), users, "{name}");
        }

        // Only a local user's login name has a shorter form.
        let store = &state.tailnet.plugins().store;
        let carol = rustscale_types::UserProfile {
            identity: rustscale_types::ProviderIdentity::new("https://idp.example", "c@local"),
            name: "carol".into(),
            display_name: None,
            email: None,
            profile_pic_url: None,
        };
        let carol = store.upsert_provider_user(carol).await.unwrap();
        let mut node = store.list_nodes().await.unwrap().remove(0);
        node.user = Some(carol.id);
        store.update_node(node).await.unwrap();
        for (login, nodes) in [("c%40local", 1), ("c", 0)] {
            let path = format!("/v1/nodes?user=https://idp.example%23{login}");
            let (_, found) = call(&app, "GET", &path, None).await;
            assert_eq!(found.as_array().unwrap().len(), nodes, "{login}: {found}");
        }

        // From before names were limited: a user called what alice is
        // known by. The name then fits both, and gives neither anything.
        let store = &state.tailnet.plugins().store;
        store.create_user("alice@local").await.unwrap();
        let req = json!({"user": "alice@local"});
        let (status, body) = call(&app, "POST", KEYS, Some(key_for(req))).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        // Asked who is known by it, the server names both, and the
        // command that gives a role gives it to neither.
        let path = "/api/rustscale/v1/users?login=alice%40local";
        let (_, known) = call(&app, "GET", path, None).await;
        assert_eq!(known.as_array().unwrap().len(), 2, "{known}");
        let req = json!({"user": "alice"});
        let (status, body) = call(&app, "POST", KEYS, Some(key_for(req))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A provider nobody listens at: the server refuses to start, unless
    /// told to start all the same.
    #[cfg(feature = "oidc")]
    #[tokio::test]
    async fn an_unreachable_oidc_provider_stops_startup_unless_told_otherwise() {
        let config = |extra: &str| {
            Config::from_toml(&format!(
                "{NO_FETCHING}[store]\nbackend = \"memory\"\n\
                 [oidc]\nissuer = \"http://127.0.0.1:9\"\nclient_id = \"rustscale\"\n\
                 client_secret = \"s\"\n{extra}"
            ))
            .unwrap()
        };
        // The provider is asked when the server starts what runs beside
        // it, after everything else that can keep it from starting.
        let started = |config: Config| async move {
            let key = Arc::new(ControlKey::generate().unwrap());
            let state = AppState::build(&config, key, &[]).await?;
            state.start_services().await?;
            anyhow::Ok(state.tailnet.clone())
        };
        let error = started(config("")).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("[oidc]: OIDC discovery at http://127.0.0.1:9"),
            "{error:#}"
        );
        assert!(
            started(config("only_start_if_oidc_is_available = true\n"))
                .await
                .is_err()
        );

        // A mistake in the config is not an unreachable provider: the
        // secret's file does not exist.
        let broken = Config::from_toml(&format!(
            "{NO_FETCHING}[store]\nbackend = \"memory\"\n\
             [oidc]\nissuer = \"http://127.0.0.1:9\"\nclient_id = \"rustscale\"\n\
             client_secret_path = \"/nonexistent/secret\"\n\
             only_start_if_oidc_is_available = false\n"
        ))
        .unwrap();
        let error = build_tailnet(&broken).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("/nonexistent/secret"),
            "{error:#}"
        );
        assert!(check_config(&broken, &[]).is_err());

        // Nor are settings the provider would never be asked with.
        for (issuer, client_id) in [
            ("htps//127.0.0.1:9", "rustscale"),
            ("http://127.0.0.1:9", ""),
        ] {
            let broken = Config::from_toml(&format!(
                "{NO_FETCHING}[store]\nbackend = \"memory\"\n\
                 [oidc]\nissuer = \"{issuer}\"\nclient_id = \"{client_id}\"\n\
                 client_secret = \"s\"\nonly_start_if_oidc_is_available = false\n"
            ))
            .unwrap();
            let error = build_tailnet(&broken).await.unwrap_err();
            // It says which provider's settings they are.
            assert!(
                format!("{error:#}").contains("[oidc]: invalid OIDC configuration"),
                "{issuer:?} {client_id:?}: {error:#}"
            );
            assert!(check_config(&broken, &[]).is_err());
        }

        let tailnet = started(config("only_start_if_oidc_is_available = false\n"))
            .await
            .unwrap();
        // The provider is there, to be asked again when somebody logs
        // in: `login::tests` has what such a login is shown.
        assert_eq!(tailnet.plugins().interactive.len(), 1);

        // Each provider is asked, and says for itself whether the server
        // may start without it.
        let two = |second: &str| {
            Config::from_toml(&format!(
                "{NO_FETCHING}[store]\nbackend = \"memory\"\n\
                 [oidc]\nissuer = \"http://127.0.0.1:9\"\nclient_id = \"rustscale\"\n\
                 client_secret = \"s\"\nonly_start_if_oidc_is_available = false\n\
                 [[oidc_providers]]\nname = \"partners\"\n\
                 issuer = \"http://127.0.0.1:9/partners\"\nclient_id = \"rustscale\"\n\
                 client_secret = \"s\"\n{second}"
            ))
            .unwrap()
        };
        let error = started(two("")).await.unwrap_err();
        assert!(format!("{error:#}").contains("partners"), "{error:#}");
        let without = two("only_start_if_oidc_is_available = false\n");
        let tailnet = started(without).await.unwrap();
        let names = tailnet.plugins().interactive.iter().map(|p| p.name());
        assert_eq!(names.collect::<Vec<_>>(), ["oidc", "partners"]);
    }

    #[tokio::test]
    async fn admin_client_talks_to_the_socket() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run").join("admin.sock");
        // A stale socket file from a previous run is replaced.
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"stale").unwrap();
        let mode_of =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        // The mode is the configured one, whatever the process's umask.
        let other = dir.path().join("other.sock");
        let owner_only = admin::bind(&other, config::SocketMode(0o600))
            .await
            .unwrap();
        assert_eq!(mode_of(&other), 0o600);
        // A socket somebody listens on is another server's.
        let error = admin::bind(&other, config::SocketMode(0o770))
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("already running"),
            "{error:#}"
        );
        assert_eq!(mode_of(&other), 0o600);
        // Once that server is gone, its socket is replaced. What it had
        // left to clean up does not take the new one with it.
        let left_behind = admin::SocketFile::new(&other).unwrap();
        drop(owner_only);
        let _group_too = admin::bind(&other, config::SocketMode(0o770))
            .await
            .unwrap();
        assert_eq!(mode_of(&other), 0o770);
        drop(left_behind);
        assert_eq!(mode_of(&other), 0o770);
        drop(admin::SocketFile::new(&other).unwrap());
        assert!(!other.exists());

        let listener = admin::bind(&path, config::SocketMode::default())
            .await
            .unwrap();
        // Nothing is left next to the socket.
        let left: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["admin.sock"]);

        // What was in the directory before stays, whatever its name, and
        // a second socket in the same directory does not disturb the first.
        let beside = path.parent().unwrap();
        let theirs = beside.join(".s");
        std::fs::create_dir(&theirs).unwrap();
        std::fs::write(theirs.join("kept"), "x").unwrap();
        let other = beside.join("other.sock");
        let _other = admin::bind(&other, config::SocketMode::default())
            .await
            .unwrap();
        assert!(theirs.join("kept").exists());
        let mut left: Vec<_> = std::fs::read_dir(beside)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, [".s", "admin.sock", "other.sock"]);

        // A path at the limit for sockets still works: the socket's first
        // path is no longer than its final one.
        let room = 107 - dir.path().as_os_str().len() - "/".len();
        let longest = dir.path().join("s".repeat(room));
        let _at_the_limit = admin::bind(&longest, config::SocketMode::default())
            .await
            .unwrap();
        assert_eq!(mode_of(&longest), 0o660);
        // So does one with a short file name.
        for name in ["a.s", "ab.s", "abc.s", "abcd.s"] {
            let room = 107 - dir.path().as_os_str().len() - "//".len() - name.len();
            let deep = dir.path().join("d".repeat(room));
            std::fs::create_dir_all(&deep).unwrap();
            let short = deep.join(name);
            assert_eq!(short.as_os_str().len(), 107);
            let _short = admin::bind(&short, config::SocketMode::default())
                .await
                .unwrap();
            assert_eq!(mode_of(&short), 0o660);
            assert_eq!(std::fs::read_dir(&deep).unwrap().count(), 1);
        }
        assert_eq!(mode_of(&path), 0o660, "socket must not be world-accessible");
        tokio::spawn(async move {
            axum::serve(listener, admin_router(state().await))
                .await
                .unwrap()
        });

        let client = admin::Client::new(&path);
        let user: admin::User = client
            .post(
                "/api/rustscale/v1/users",
                &admin::CreateUser {
                    name: "alice".into(),
                    display_name: Some("Alice".into()),
                    email: None,
                    profile_pic_url: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(user.name, "alice");
        assert_eq!(user.display_name.as_deref(), Some("Alice"));
        let users: Vec<admin::User> = client.get("/api/rustscale/v1/users").await.unwrap();
        assert_eq!(users, vec![user]);
        let err = client.delete("/v1/nodes/42").await.unwrap_err();
        assert_eq!(err.to_string(), "no node with id 42");
    }
}

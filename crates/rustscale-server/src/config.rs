//! Server configuration, read from a TOML file.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rustscale_core::{DOMAIN_RULES, DnsChoices, DnsRecord, Resolver, ResolverAddr, is_domain};
use rustscale_types::{DerpNode, DerpRegion};
use serde::Deserialize;

use crate::login::{OIDC, is_provider_name};

/// Where the admin socket lives unless the config says otherwise.
pub const DEFAULT_ADMIN_SOCKET: &str = "/var/run/rustscale/rustscale.sock";

// Not `Deserialize` itself: a config read past [`Config::from_toml`]
// would lack the file as it was written, which plugins are given.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct Config {
    /// URL clients use to reach this server (`tailscale up --login-server`).
    pub server_url: String,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: SocketAddr,
    /// Addresses, or ranges of them, of the reverse proxies in front of
    /// the server. Only they are believed when they say, in
    /// `X-Forwarded-For`, which address a request comes from.
    #[serde(default, deserialize_with = "addresses_and_ranges")]
    pub trusted_proxies: Vec<IpNet>,
    /// The server's Noise private key. Created on first start. Clients pin
    /// the matching public key, so losing it forces every node to log in again.
    #[serde(default = "default_noise_key_path")]
    pub noise_private_key_path: PathBuf,
    /// Unix socket of the admin API used by the CLI. Anyone who can open
    /// it administers the server.
    #[serde(default = "default_admin_socket")]
    pub admin_socket: PathBuf,
    /// Address Prometheus metrics are served on, at `/metrics`. Left
    /// out, no metrics are served. They are never served on
    /// `listen_addr`.
    #[serde(default)]
    pub metrics_listen_addr: Option<SocketAddr>,
    /// File mode of the admin socket, in octal.
    #[serde(default)]
    pub admin_socket_permission: SocketMode,
    #[serde(default)]
    pub log: Log,
    #[serde(default)]
    pub prefixes: Prefixes,
    #[serde(default)]
    pub dns: Dns,
    #[serde(default)]
    pub derp: Derp,
    #[serde(default)]
    pub store: StoreConfig,
    #[serde(default)]
    pub node: NodeConfig,
    /// Log in through an OpenID Connect provider. Without it, a client
    /// that registers without a pre-auth key waits for an administrator
    /// to run `rustscale nodes register`.
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    /// More providers to log in through, beside `[oidc]` or without it.
    /// With several, people choose one.
    #[serde(default)]
    pub oidc_providers: Vec<OidcConfig>,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub logtail: Logtail,
    #[serde(default)]
    pub taildrop: Taildrop,
    #[serde(default)]
    pub auto_update: AutoUpdate,
    #[serde(default)]
    pub api: Api,
    #[serde(default)]
    pub web: Web,
    /// The settings of plugins this build of rustscale was given, by
    /// name; see `docs/plugins.md`. A plugin without a section is off.
    #[serde(default)]
    pub plugins: BTreeMap<String, rustscale_plugin_api::Settings>,
    /// How long one operation (a registration, a policy change, ...) may
    /// take before it is abandoned and undone, so that a stuck one
    /// cannot stall the others.
    #[serde(default = "default_operation_timeout", deserialize_with = "duration")]
    pub operation_timeout: Duration,
    /// The file as it was written, for the keys that are a plugin's
    /// alone. A config changed after it was read still has those as the
    /// file had them.
    #[serde(skip)]
    pub(crate) written: Written,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NodeConfig {
    /// How long a node that belongs to a user stays logged in after it
    /// joins, through a login or with a pre-auth key, e.g. `180d`; `0`
    /// means until it logs out. Tagged nodes never expire.
    pub expiry: Expiry,
    pub ephemeral: EphemeralConfig,
    pub routes: RoutesConfig,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            expiry: Expiry(Some(rustscale_core::CoreConfig::DEFAULT_NODE_EXPIRY)),
            ephemeral: EphemeralConfig::default(),
            routes: RoutesConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutesConfig {
    pub ha: RouterProbes,
}

/// Probes of the routers that share a subnet. The keys are Headscale's
/// `node.routes.ha`; unlike there, probing is off unless an interval is
/// set.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RouterProbes {
    /// How often the routers that share a subnet are asked whether they
    /// are still there, e.g. `10s`. A router that does not answer within
    /// `probe_timeout` serves no subnet until it answers again. Absent
    /// or `0s`, routers are not probed, and a subnet moves only when its
    /// router's connection to the server closes.
    #[serde(deserialize_with = "duration")]
    pub probe_interval: Duration,
    /// How long a router has to answer a probe.
    #[serde(deserialize_with = "duration")]
    pub probe_timeout: Duration,
}

impl Default for RouterProbes {
    fn default() -> Self {
        Self {
            probe_interval: Duration::ZERO,
            // What Headscale waits for an answer.
            probe_timeout: Duration::from_secs(5),
        }
    }
}

impl RouterProbes {
    /// The interval and timeout to probe with, or `None` when routers
    /// are not probed.
    pub fn enabled(&self) -> Option<(Duration, Duration)> {
        (!self.probe_interval.is_zero()).then_some((self.probe_interval, self.probe_timeout))
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.enabled().is_none() {
            return Ok(());
        }
        // Headscale's limits. A round must be over before the next one
        // starts, and a device needs a moment to answer.
        anyhow::ensure!(
            self.probe_interval >= Duration::from_secs(2),
            "node.routes.ha.probe_interval must be at least 2s, or 0s to switch probing off"
        );
        anyhow::ensure!(
            self.probe_timeout >= Duration::from_secs(1),
            "node.routes.ha.probe_timeout must be at least 1s"
        );
        anyhow::ensure!(
            self.probe_timeout < self.probe_interval,
            "node.routes.ha.probe_timeout must be shorter than node.routes.ha.probe_interval"
        );
        Ok(())
    }
}

/// Nodes registered with an ephemeral pre-auth key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EphemeralConfig {
    /// How long an ephemeral node may stay disconnected before it is
    /// removed, e.g. `30m`.
    #[serde(deserialize_with = "duration")]
    pub inactivity_timeout: Duration,
}

impl Default for EphemeralConfig {
    fn default() -> Self {
        Self {
            inactivity_timeout: rustscale_core::CoreConfig::DEFAULT_EPHEMERAL_INACTIVITY_TIMEOUT,
        }
    }
}

/// A lifetime written as a number and a unit (`90s`, `30m`, `12h`, `180d`,
/// `26w`), or `0` for none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expiry(pub Option<Duration>);

/// Longest expiry accepted. Anything longer is a typo or means "never",
/// which is written `0`.
pub(crate) const MAX_EXPIRY_SECS: u64 = 100 * 365 * 86_400;

impl<'de> Deserialize<'de> for Expiry {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        if text == "0" {
            return Ok(Self(None));
        }
        match parse_duration_secs(&text) {
            Ok(0) => Ok(Self(None)),
            Ok(secs) if secs > MAX_EXPIRY_SECS => Err(serde::de::Error::custom(format!(
                "duration {text:?} is longer than 100 years; use 0 for no expiry"
            ))),
            Ok(secs) => Ok(Self(Some(Duration::from_secs(secs)))),
            Err(e) => Err(serde::de::Error::custom(format!(
                "invalid duration {text:?} ({e}): expected e.g. 12h, 180d or 0"
            ))),
        }
    }
}

/// Seconds in a duration written as a whole number and a unit: `s`, `m`,
/// `h`, `d` or `w`.
pub fn parse_duration_secs(text: &str) -> anyhow::Result<u64> {
    let duration = rustscale_plugin_api::parse_duration(text).map_err(anyhow::Error::msg)?;
    Ok(duration.as_secs())
}

/// A value that must not reach logs: `Debug` shows a placeholder.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The `[oidc]` section, or one of `[[oidc_providers]]`. Keys follow
/// Headscale's, but for `name` and `title`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Names one of `[[oidc_providers]]` in its callback address,
    /// `<server_url>/login/<name>/callback`. `[oidc]` has none.
    pub name: Option<String>,
    /// What the page that has people choose calls the provider. The
    /// issuer's host if left out.
    pub title: Option<String>,
    /// The provider's issuer URL; `/.well-known/openid-configuration`
    /// under it must be reachable when the server starts.
    pub issuer: String,
    pub client_id: String,
    /// The client secret. Prefer `client_secret_path`, which keeps it
    /// out of the config file.
    pub client_secret: Option<Secret>,
    /// A file holding the client secret.
    pub client_secret_path: Option<PathBuf>,
    #[serde(default = "default_oidc_scope")]
    pub scope: Vec<String>,
    /// Extra query parameters for the provider's login page.
    #[serde(default)]
    pub extra_params: BTreeMap<String, String>,
    /// Only admit users with an email in these domains.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Only admit users with these email addresses.
    #[serde(default)]
    pub allowed_users: Vec<String>,
    /// Only admit members of at least one of these groups.
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// Give users a role by their groups at the provider, at every
    /// login: `admin = ["netops"]`. A user in the groups of several
    /// roles gets the highest (owner first, as `users set-role` lists
    /// them); one in none of them becomes a member. Left out, roles are
    /// set only with `users set-role`.
    #[serde(default)]
    pub role_groups: BTreeMap<rustscale_types::Role, Vec<String>>,
    /// Use an email only if the provider reports it as verified.
    #[serde(default = "yes")]
    pub require_verified_email: bool,
    /// For an SSH `check` rule the provider is asked to have the person
    /// sign in again, and has to say when they did (`auth_time`). Set
    /// to false only for a provider that does not send it; whether the
    /// person really signed in again is then the provider's word.
    #[serde(default = "yes")]
    pub require_auth_time: bool,
    /// Expire a node when the ID token of its login expires, instead of
    /// after `node.expiry`.
    #[serde(default)]
    pub use_expiry_from_token: bool,
    /// Whether the server refuses to start while the provider cannot be
    /// reached or does not answer as this issuer. Set to false, it starts
    /// all the same: logins through the provider fail until it answers,
    /// and it is asked again when somebody logs in. A mistyped issuer on
    /// a host that answers looks the same.
    #[serde(default = "yes")]
    pub only_start_if_oidc_is_available: bool,
}

impl Config {
    /// Every provider people can log in through, in the order they are
    /// offered in.
    pub fn login_providers(&self) -> impl Iterator<Item = &OidcConfig> {
        self.oidc.iter().chain(&self.oidc_providers)
    }

    fn validate_login_providers(&self) -> anyhow::Result<()> {
        if let Some(oidc) = &self.oidc {
            anyhow::ensure!(
                oidc.name.is_none(),
                "[oidc] takes no name; a provider with a name goes in [[oidc_providers]]"
            );
        }
        for provider in &self.oidc_providers {
            let issuer = &provider.issuer;
            let Some(name) = provider.name.as_deref() else {
                anyhow::bail!("the provider {issuer} in [[oidc_providers]] needs a name");
            };
            anyhow::ensure!(
                is_provider_name(name),
                "{}: a name has only lower-case letters, digits and `-`",
                provider.section()
            );
            anyhow::ensure!(
                name != OIDC,
                "{}: that is what the provider of the [oidc] section is called",
                provider.section()
            );
        }
        let providers: Vec<_> = self.login_providers().collect();
        for (n, provider) in providers.iter().enumerate() {
            for other in &providers[..n] {
                anyhow::ensure!(
                    provider.name != other.name,
                    "there are two {}",
                    provider.section()
                );
                // A user belongs to an issuer: with two providers for one
                // it could not be said which of them a user signs in at,
                // nor which one's rules on who may join hold.
                anyhow::ensure!(
                    provider.issuer_id() != other.issuer_id(),
                    "{} and {} have the same issuer",
                    other.section(),
                    provider.section()
                );
            }
        }
        Ok(())
    }
}

impl OidcConfig {
    /// The section of the config file this is, for messages.
    pub fn section(&self) -> String {
        match &self.name {
            None => "[oidc]".into(),
            Some(name) => format!("[[oidc_providers]] {name:?}"),
        }
    }

    /// The issuer, written the same however the file writes it.
    fn issuer_id(&self) -> String {
        let issuer = self.issuer.trim_end_matches('/');
        match issuer.split_once("://") {
            Some((scheme, rest)) => {
                let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
                format!("{scheme}://{host}").to_ascii_lowercase() + "/" + path
            }
            None => issuer.to_owned(),
        }
    }

    /// What the provider is called in its callback address.
    pub(crate) fn login_name(&self) -> &str {
        self.name.as_deref().unwrap_or(OIDC)
    }

    /// The client secret, from the config or from its file.
    pub fn read_client_secret(&self) -> anyhow::Result<String> {
        match (&self.client_secret, &self.client_secret_path) {
            (Some(secret), None) => Ok(secret.0.clone()),
            (None, Some(path)) => {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading OIDC client secret {}", path.display()))?;
                let secret = text.trim();
                anyhow::ensure!(!secret.is_empty(), "{} is empty", path.display());
                Ok(secret.to_owned())
            }
            (Some(_), Some(_)) => {
                anyhow::bail!(
                    "set only one of client_secret and client_secret_path in {}",
                    self.section()
                )
            }
            (None, None) => {
                anyhow::bail!(
                    "set client_secret_path or client_secret in {}",
                    self.section()
                )
            }
        }
    }
}

fn default_oidc_scope() -> Vec<String> {
    ["openid", "profile", "email"].map(String::from).to_vec()
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// What nodes may do while no policy has been set. Once one is set
    /// (`rustscale policy set`), only that policy counts.
    pub default: DefaultPolicy,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefaultPolicy {
    /// Every node can reach every other node.
    #[default]
    AllowAll,
    /// Nodes can reach nothing and see no peers.
    DenyAll,
}

/// The file mode of a Unix socket, written in octal: `"0660"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketMode(pub u32);

impl Default for SocketMode {
    fn default() -> Self {
        Self(0o660)
    }
}

impl<'de> Deserialize<'de> for SocketMode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let digits = (3..=4).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
        match u32::from_str_radix(&text, 8) {
            Ok(mode) if digits && mode <= 0o777 => Ok(Self(mode)),
            _ => Err(serde::de::Error::custom(format!(
                "invalid socket permission {text:?}: expected an octal file mode such as \"0660\""
            ))),
        }
    }
}

/// What the server logs, and how.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
    /// The least severe messages logged. The `RUST_LOG` environment
    /// variable, when set, takes its place.
    pub level: LogLevel,
    pub format: LogFormat,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One line of text per message.
    #[default]
    Text,
    /// One JSON object per message.
    Json,
}

/// How a new node's addresses are chosen from the prefixes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Allocation {
    /// The lowest free address: often the one a deleted node had.
    Sequential,
    /// A free address picked at random.
    #[default]
    Random,
}

/// Address ranges nodes are allocated from. They have to lie inside the
/// ranges Tailscale itself uses (100.64.0.0/10 and fd7a:115c:a1e0::/48):
/// clients treat only those as tailnet addresses, and `*` in a policy
/// means exactly those ranges.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Prefixes {
    pub v4: Ipv4Net,
    pub v6: Ipv6Net,
    pub allocation: Allocation,
}

impl Default for Prefixes {
    fn default() -> Self {
        Self {
            v4: default_v4(),
            v6: default_v6(),
            allocation: Allocation::default(),
        }
    }
}

impl Prefixes {
    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            default_v4().contains(&self.v4),
            "prefixes.v4 = {} is outside {}, the only IPv4 range Tailscale clients \
             accept as tailnet addresses",
            self.v4,
            default_v4()
        );
        anyhow::ensure!(
            default_v6().contains(&self.v6),
            "prefixes.v6 = {} is outside {}, the only IPv6 range Tailscale clients \
             accept as tailnet addresses",
            self.v6,
            default_v6()
        );
        let via: Ipv6Net = "fd7a:115c:a1e0:b1a::/64".parse().expect("valid");
        anyhow::ensure!(
            !via.contains(&self.v6),
            "prefixes.v6 = {} lies inside {via}, which Tailscale clients route to subnet \
             routers (4via6): no node can have an address there",
            self.v6
        );
        Ok(())
    }
}

/// Tailscale clients upload their own logs to Tailscale's log server
/// (`log.tailscale.com`) unless the control server tells them not to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Logtail {
    /// Whether clients are left to upload their logs to Tailscale.
    pub enabled: bool,
}

/// Client updates: whether clients update themselves where their user
/// has not chosen, and whether the server learns which client is newest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AutoUpdate {
    pub enabled: bool,
    /// Whether the server reads the list of newest Tailscale clients, to
    /// tell which devices could be updated. Off, the server never calls
    /// `client_versions_url` and no device is shown as out of date.
    pub check_client_versions: bool,
    /// Where that list is read: Tailscale's package server, or a copy
    /// of its list kept elsewhere.
    pub client_versions_url: String,
}

/// Tailscale's list of its newest stable clients. Written here too, so
/// that the configuration reads the same in a build that cannot fetch.
pub const DEFAULT_CLIENT_VERSIONS_URL: &str = "https://pkgs.tailscale.com/stable/?mode=json";

impl Default for AutoUpdate {
    fn default() -> Self {
        Self {
            enabled: false,
            check_client_versions: true,
            client_versions_url: DEFAULT_CLIENT_VERSIONS_URL.to_owned(),
        }
    }
}

impl AutoUpdate {
    fn validate(&self) -> anyhow::Result<()> {
        #[cfg(feature = "client-versions")]
        if self.check_client_versions {
            crate::client_versions::check_url(&self.client_versions_url)
                .context("auto_update.client_versions_url")?;
        }
        Ok(())
    }
}

/// Taildrop: nodes send files to the other nodes of their user.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Taildrop {
    pub enabled: bool,
}

impl Default for Taildrop {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// The API under `/api/v2`, for programs written for Tailscale's.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Api {
    pub enabled: bool,
}

impl Default for Api {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// The admin console and signing in to it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Web {
    /// Whether the console and its sign-in are served, under `/admin`
    /// on `listen_addr`.
    pub enabled: bool,
    /// How long a sign-in to the console lasts, e.g. `30d`.
    #[serde(deserialize_with = "duration")]
    pub session_lifetime: Duration,
    /// How long a console session may go unused before it ends, e.g.
    /// `1h`. Left out, a session runs for its whole lifetime.
    #[serde(deserialize_with = "optional_duration")]
    pub session_idle_timeout: Option<Duration>,
}

impl Default for Web {
    fn default() -> Self {
        Self {
            enabled: true,
            session_lifetime: rustscale_core::CoreConfig::DEFAULT_WEB_SESSION_LIFETIME,
            session_idle_timeout: None,
        }
    }
}

impl Web {
    /// The shortest idle timeout: Tailscale's, and well above how often
    /// the use of a session is written down.
    const MIN_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.session_lifetime >= Self::MIN_IDLE_TIMEOUT
                && self.session_lifetime.as_secs() <= MAX_EXPIRY_SECS,
            "web.session_lifetime must be between 5m and 100 years"
        );
        if let Some(idle) = self.session_idle_timeout {
            anyhow::ensure!(
                idle >= Self::MIN_IDLE_TIMEOUT && idle <= self.session_lifetime,
                "web.session_idle_timeout must be at least 5m and no longer than \
                 web.session_lifetime; leave it out for no idle timeout"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dns {
    // `magic_dns`, `nameservers.global`, `nameservers.split`,
    // `override_local_dns` and `search_domains` may be left out, and are
    // then an administrator's to change while the server runs; see
    // `docs/decisions/0026-dns-settings.md`.
    /// Whether clients are told to resolve node names themselves
    /// (MagicDNS). They are unless it is turned off.
    pub magic_dns: Option<bool>,
    /// Domain node names live under: `<name>.<base_domain>`.
    pub base_domain: String,
    pub nameservers: Nameservers,
    /// Whether `nameservers.global` replace the resolvers a device
    /// already has, or are only used by devices that have none. Unset
    /// means they replace them, as in Headscale.
    pub override_local_dns: Option<bool>,
    /// Domains clients try bare names under, after the base domain.
    pub search_domains: Option<Vec<String>>,
    /// Address records clients answer themselves.
    pub extra_records: Vec<ExtraRecord>,
    /// A JSON file of such records, read again whenever it changes.
    /// Used instead of `extra_records`, not together with it.
    pub extra_records_path: Option<PathBuf>,
    /// HTTPS certificates for nodes (`tailscale cert`).
    pub certificates: Certificates,
}

/// Lets nodes get certificates for their names from Let's Encrypt. A
/// node does that itself; the server publishes the DNS record that
/// proves the node holds its name. See
/// `docs/decisions/0018-node-certificates.md`.
///
/// Who writes the records (`provider`), and through which resolvers the
/// zone's nameservers are found (`resolvers`), is read by the plugins
/// that do that.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Certificates {
    pub enabled: bool,
    /// The public DNS zone the records are written into, when the base
    /// domain is not a zone of its own but lies inside one. Left out,
    /// the base domain.
    pub zone: Option<String>,
    /// How long a node waits for its record to show on every nameserver
    /// of the zone. `0s` answers as soon as the provider took the record.
    #[serde(deserialize_with = "duration")]
    pub propagation_timeout: Duration,
    /// The keys of the section that are not the server's.
    #[serde(flatten)]
    others: OtherKeys,
}

impl Default for Certificates {
    fn default() -> Self {
        Self {
            enabled: false,
            zone: None,
            propagation_timeout: Duration::from_secs(120),
            others: OtherKeys::default(),
        }
    }
}

impl Certificates {
    /// Whether the file has a `[dns.certificates.provider]`.
    pub(crate) fn names_a_provider(&self) -> bool {
        self.others.0.iter().any(|key| key == "provider")
    }

    /// The zone records are written into, given the base domain.
    pub fn zone<'a>(&'a self, base_domain: &'a str) -> &'a str {
        self.zone.as_deref().unwrap_or(base_domain)
    }

    /// `plugins` is whether the config has any: one may be the provider,
    /// which shows when they are built.
    fn validate(&self, magic_dns: bool, base_domain: &str, plugins: bool) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        anyhow::ensure!(
            magic_dns,
            "dns.certificates is enabled but dns.magic_dns is off: a certificate is for a \
             node's MagicDNS name"
        );
        anyhow::ensure!(
            self.names_a_provider() || plugins,
            "dns.certificates is enabled without a [dns.certificates.provider]: the server \
             needs one to publish the DNS records that prove a node holds its name"
        );
        let zone = self.zone(base_domain);
        anyhow::ensure!(
            is_domain(zone),
            "dns.certificates.zone = {zone:?} is not a domain name: {DOMAIN_RULES}"
        );
        let inside = base_domain
            .strip_suffix(zone)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
        anyhow::ensure!(
            inside,
            "dns.certificates.zone = {zone:?} does not contain dns.base_domain = \
             {base_domain:?}: records for node names could not be written into it"
        );
        Ok(())
    }
}

/// A resolver in the config file: its address, or a table that says more.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(
    untagged,
    expecting = "a nameserver is an address, or a table such as \
                 { address = \"9.9.9.9\", use_with_exit_node = true }"
)]
pub enum NameserverEntry {
    Address(String),
    Table(NameserverTable),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameserverTable {
    pub address: String,
    /// Whether a device that uses an exit node asks this nameserver all
    /// the same, instead of the exit node.
    #[serde(default)]
    pub use_with_exit_node: bool,
}

impl NameserverEntry {
    fn resolver(&self, setting: &str) -> anyhow::Result<Resolver> {
        let (address, use_with_exit_node) = match self {
            Self::Address(address) => (address, false),
            Self::Table(table) => (&table.address, table.use_with_exit_node),
        };
        Ok(Resolver {
            addr: parse_resolver(setting, address)?,
            use_with_exit_node,
        })
    }
}

/// Resolvers clients are told to use: IP addresses for plain DNS, or
/// `https://` URLs for DNS over HTTPS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Nameservers {
    /// For every name no other rule covers.
    pub global: Option<Vec<NameserverEntry>>,
    /// For the names under one domain (split DNS).
    pub split: Option<BTreeMap<String, Vec<NameserverEntry>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraRecord {
    pub name: String,
    /// `A` or `AAAA`. May be left out: the address says which.
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    pub value: IpAddr,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            magic_dns: None,
            base_domain: "rustscale.internal".into(),
            nameservers: Nameservers::default(),
            override_local_dns: None,
            search_domains: None,
            extra_records: Vec::new(),
            extra_records_path: None,
            certificates: Certificates::default(),
        }
    }
}

/// Where the resolver `text` names is asked, or what is wrong with it. `setting` says
/// where it was read from.
pub(crate) fn parse_resolver(setting: &str, text: &str) -> anyhow::Result<ResolverAddr> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(ResolverAddr::Ip(ip));
    }
    let is_https_url = text.starts_with("https://")
        && text
            .parse::<axum::http::Uri>()
            .is_ok_and(|uri| uri.host().is_some_and(|host| !host.is_empty()));
    anyhow::ensure!(
        is_https_url,
        "{setting} has {text:?}, which is neither an IP address nor an https:// URL of a \
         DNS-over-HTTPS resolver"
    );
    Ok(ResolverAddr::Https(text.to_owned()))
}

/// The records of `list`, or what is wrong with one of them. `source`
/// names where they were read from.
fn dns_records(source: &str, list: &[ExtraRecord]) -> anyhow::Result<Vec<DnsRecord>> {
    let mut records = Vec::with_capacity(list.len());
    for record in list {
        let ExtraRecord { name, kind, value } = record;
        anyhow::ensure!(
            is_domain(name),
            "{source} has the name {name:?}, which is not a domain name: {DOMAIN_RULES}"
        );
        let expected = if value.is_ipv4() { "A" } else { "AAAA" };
        if let Some(kind) = kind {
            anyhow::ensure!(
                kind == "A" || kind == "AAAA",
                "{source} has a record of type {kind:?} for {name}: clients only answer A \
                 and AAAA records"
            );
            anyhow::ensure!(
                kind == expected,
                "{source} gives {name} the address {value} in a record of type {kind}: that \
                 address needs type {expected}"
            );
        }
        records.push(DnsRecord {
            name: name.clone(),
            addr: *value,
        });
    }
    Ok(records)
}

/// The records in the text of an extra records file: a JSON array of
/// `{"name": ..., "type": ..., "value": ...}`, read as Headscale reads
/// it. Headscale decodes the file with Go's JSON decoder, which matches
/// a key whatever its case and skips keys it does not know, so a file
/// written by a Go program as `{"Name": ..., "Type": ..., "Value": ...}`
/// is the same records, and so it is here. One record giving a key
/// twice in different case is refused, where Headscale uses the last.
pub fn extra_records_from_json(text: &str) -> anyhow::Result<Vec<DnsRecord>> {
    let objects: Vec<serde_json::Map<String, serde_json::Value>> = serde_json::from_str(text)?;
    let mut list = Vec::with_capacity(objects.len());
    for object in objects {
        let mut known = serde_json::Map::new();
        for (key, value) in object {
            let lower = key.to_ascii_lowercase();
            if !matches!(lower.as_str(), "name" | "type" | "value") {
                continue;
            }
            // Headscale takes whichever spelling comes last in the
            // file. A record that says one thing twice is more likely a
            // mistake than a choice, so it is refused instead.
            anyhow::ensure!(
                known.insert(lower.clone(), value).is_none(),
                "the file has a record with {lower:?} more than once, in different case"
            );
        }
        list.push(serde_json::from_value::<ExtraRecord>(known.into())?);
    }
    dns_records("the file", &list)
}

impl Dns {
    fn validate(&self, server_url: &str, plugins: bool) -> anyhow::Result<()> {
        let domain = &self.base_domain;
        // A node name is a label of up to 63 bytes and a dot in front of
        // the domain, and a full name may not exceed 253.
        anyhow::ensure!(
            domain.len() <= 253 - 64 && is_domain(domain),
            "dns.base_domain = {domain:?} is not a domain name: {DOMAIN_RULES}, at most 189 \
             characters"
        );
        self.choices()?;
        self.records()?;
        self.certificates
            .validate(self.may_be_on(), domain, plugins)?;
        if !self.may_be_on() {
            return Ok(());
        }
        // Clients answer every name under the base domain themselves, so
        // a server named under it could no longer be found by its nodes.
        let host = server_url
            .parse::<axum::http::Uri>()
            .ok()
            .and_then(|uri| uri.host().map(str::to_ascii_lowercase));
        if let Some(host) = host {
            let host = host.trim_end_matches('.');
            let inside = host
                .strip_suffix(domain.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
            anyhow::ensure!(
                !inside,
                "server_url is {host}, which lies in dns.base_domain = {domain:?}: clients \
                 resolve every name under the base domain themselves and could not look \
                 up the server. Use a base domain the server is not part of"
            );
        }
        Ok(())
    }

    /// Whether MagicDNS is on or can be turned on while the server runs.
    fn may_be_on(&self) -> bool {
        self.magic_dns != Some(false)
    }

    /// The DNS settings the file fixes, or what is wrong with them.
    pub fn choices(&self) -> anyhow::Result<DnsChoices> {
        let resolvers = |setting: &str, list: &[NameserverEntry]| {
            list.iter()
                .map(|entry| entry.resolver(setting))
                .collect::<anyhow::Result<Vec<_>>>()
        };
        let global = self.nameservers.global.as_deref();
        let nameservers = global
            .map(|list| resolvers("dns.nameservers.global", list))
            .transpose()?;
        // Left out, the nameservers may be chosen while the server runs.
        anyhow::ensure!(
            self.override_local_dns != Some(true) || global.is_none_or(|list| !list.is_empty()),
            "dns.override_local_dns is true but dns.nameservers.global is empty: there is \
             nothing to replace a device's nameservers with. List some, or leave the \
             setting out to choose them while the server runs"
        );

        let mut split = BTreeMap::new();
        for (domain, list) in self.nameservers.split.iter().flatten() {
            let setting = format!("dns.nameservers.split.{domain:?}");
            anyhow::ensure!(
                is_domain(domain),
                "{setting} is not a domain name: {DOMAIN_RULES}"
            );
            // With MagicDNS on, clients answer for the base domain
            // themselves; a second answer for it would contradict that.
            anyhow::ensure!(
                !(self.may_be_on() && *domain == self.base_domain),
                "{setting} is dns.base_domain, which clients resolve themselves while \
                 magic_dns is on"
            );
            anyhow::ensure!(
                !list.is_empty(),
                "{setting} lists no nameservers: give at least one"
            );
            split.insert(domain.clone(), resolvers(&setting, list)?);
        }

        for domain in self.search_domains.iter().flatten() {
            anyhow::ensure!(
                is_domain(domain),
                "dns.search_domains has {domain:?}, which is not a domain name: {DOMAIN_RULES}"
            );
        }

        Ok(DnsChoices {
            // A certificate is for a node's MagicDNS name, so asking for
            // certificates asks for MagicDNS.
            magic_dns: self.magic_dns.or(self.certificates.enabled.then_some(true)),
            nameservers,
            override_local_dns: self.override_local_dns,
            split: self.nameservers.split.is_some().then_some(split),
            search_domains: self.search_domains.clone(),
        })
    }

    /// The records in the config that clients answer themselves, or what
    /// is wrong with them.
    pub fn records(&self) -> anyhow::Result<Vec<DnsRecord>> {
        anyhow::ensure!(
            self.extra_records.is_empty() || self.extra_records_path.is_none(),
            "dns.extra_records and dns.extra_records_path are both set: list the records in \
             the config or in the file, not in both"
        );
        dns_records("dns.extra_records", &self.extra_records)
    }
}

/// DERP relays clients are told to use. Clients need at least one region:
/// they relay through it until a direct path is found, and do not report
/// themselves as running before they have a home relay.
///
/// Which maps are fetched (`urls`, `refresh_interval`) is read by the
/// plugin that fetches them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Derp {
    /// Relays of your own. A region here replaces a fetched one with the
    /// same id.
    pub regions: Vec<DerpRegion>,
    /// The relay this server runs itself.
    pub server: DerpServer,
    /// The keys of the section that are not the server's.
    #[serde(flatten)]
    others: OtherKeys,
}

/// The keys of a section that the server does not read itself: they are
/// a plugin's, or a mistake. Their values are in [`Config::keys`].
///
/// Like [`Written`], two of these are always equal.
#[derive(Debug, Clone, Default)]
struct OtherKeys(Vec<String>);

impl PartialEq for OtherKeys {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for OtherKeys {}

impl<'de> Deserialize<'de> for OtherKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let keys = BTreeMap::<String, serde::de::IgnoredAny>::deserialize(deserializer)?;
        Ok(Self(keys.into_keys().collect()))
    }
}

/// The configuration file as it was written, for the plugins that read
/// keys of it.
///
/// Two of these are always equal: the same settings can be written in
/// many ways, and what a plugin makes of its keys is compared by asking
/// the plugin.
#[derive(Clone, Default)]
pub(crate) struct Written(serde_json::Map<String, serde_json::Value>);

impl PartialEq for Written {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Written {}

/// Shows nothing: the file holds secrets.
impl fmt::Debug for Written {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Written").finish_non_exhaustive()
    }
}

/// `[derp.server]`: a DERP relay and STUN server inside rustscale, so
/// that nodes need no relay from anyone else. The relay answers on the
/// server's own address under `/derp`; STUN needs a UDP port of its own.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DerpServer {
    pub enabled: bool,
    /// Id the relay's region is announced under. Tailscale leaves 900 to
    /// 999 to relays of your own.
    pub region_id: u32,
    pub region_code: String,
    pub region_name: String,
    /// UDP address the STUN server listens on. Nodes are told its port.
    pub stun_listen_addr: SocketAddr,
    /// The relay's private key. Created on first start.
    pub private_key_path: PathBuf,
    /// Serve only this server's nodes. Turned off, anyone who can reach
    /// the server can relay through it.
    pub verify_clients: bool,
    /// The server's public addresses, so nodes reach the relay and STUN
    /// without a DNS lookup.
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl Default for DerpServer {
    fn default() -> Self {
        Self {
            enabled: false,
            region_id: 999,
            region_code: "rustscale".into(),
            region_name: "rustscale embedded relay".into(),
            stun_listen_addr: SocketAddr::from(([0, 0, 0, 0], 3478)),
            private_key_path: PathBuf::from("/var/lib/rustscale/derp_private.key"),
            verify_clients: true,
            ipv4: None,
            ipv6: None,
        }
    }
}

impl DerpServer {
    /// The region nodes are told about: one node, at the host and port
    /// of `server_url`, where they reach this server already.
    pub fn region(&self, server_url: &str) -> anyhow::Result<DerpRegion> {
        let uri = server_url
            .parse::<axum::http::Uri>()
            .ok()
            .filter(|uri| uri.host().is_some());
        let Some(uri) = uri else {
            anyhow::bail!(
                "derp.server needs server_url = {server_url:?} to name the host nodes reach \
                 the relay at"
            );
        };
        let derp_port = uri.port_u16().unwrap_or(match uri.scheme_str() {
            Some("http") => 80,
            _ => 443,
        });
        let host = uri.host().unwrap_or_default();
        Ok(DerpRegion {
            id: self.region_id,
            code: self.region_code.clone(),
            name: self.region_name.clone(),
            avoid: false,
            no_measure_no_home: false,
            nodes: vec![DerpNode {
                name: format!("{}a", self.region_id),
                // Brackets are how a URL writes an IPv6 address, not part
                // of it.
                host_name: host.trim_matches(['[', ']']).to_owned(),
                cert_name: None,
                ipv4: self.ipv4,
                ipv6: self.ipv6,
                no_ipv4: false,
                no_ipv6: false,
                derp_port,
                stun_port: Some(self.stun_listen_addr.port()),
                stun_only: false,
                can_port_80: false,
            }],
        })
    }

    fn validate(&self, server_url: &str, regions: &[DerpRegion]) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        anyhow::ensure!(
            cfg!(feature = "derp-server"),
            "derp.server is enabled, but this rustscale was built without the `derp-server` \
             feature and has no relay"
        );
        anyhow::ensure!(self.region_id != 0, "derp.server.region_id must not be 0");
        anyhow::ensure!(
            !self.region_code.trim().is_empty(),
            "derp.server.region_code must not be empty"
        );
        anyhow::ensure!(
            self.stun_listen_addr.port() != 0,
            "derp.server.stun_listen_addr needs a fixed port: nodes are told which one"
        );
        // Which of the two would nodes get? Neither silently.
        anyhow::ensure!(
            regions.iter().all(|region| region.id != self.region_id),
            "derp.server.region_id = {} is also the id of a [[derp.regions]] entry",
            self.region_id
        );
        self.region(server_url).map(drop)
    }
}

impl Derp {
    fn validate(&self, server_url: &str) -> anyhow::Result<()> {
        self.validate_regions()?;
        self.server.validate(server_url, &self.regions)
    }

    /// Nodes tell regions apart by id, with 0 for none, and the nodes of a
    /// region by name. Of two that are alike they would get one.
    fn validate_regions(&self) -> anyhow::Result<()> {
        let mut ids = BTreeSet::new();
        for region in &self.regions {
            let id = region.id;
            anyhow::ensure!(id != 0, "the id of a [[derp.regions]] entry must not be 0");
            anyhow::ensure!(
                ids.insert(id),
                "two [[derp.regions]] entries have id = {id}"
            );
            let mut names = BTreeSet::new();
            for node in &region.nodes {
                let name = &node.name;
                anyhow::ensure!(
                    names.insert(name),
                    "two nodes of derp region {id} have name = {name:?}"
                );
                anyhow::ensure!(
                    !node.host_name.is_empty(),
                    "node {name:?} of derp region {id} has an empty host_name"
                );
            }
        }
        Ok(())
    }
}

/// Ranges such as `10.0.0.0/24`, and single addresses.
fn addresses_and_ranges<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<IpNet>, D::Error> {
    let invalid = |text: &str, why| serde::de::Error::custom(format!("{text:?} {why}"));
    (Vec::<String>::deserialize(d)?.iter())
        .map(|text| {
            let net = (text.parse::<IpNet>())
                .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| {
                    invalid(text, "is not an IP address or a range such as 10.0.0.0/24")
                })?;
            if net.prefix_len() == 0 {
                return Err(invalid(
                    text,
                    "would have every client believed to be a proxy",
                ));
            }
            Ok(net.trunc())
        })
        .collect()
}

fn optional_duration<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Duration>, D::Error> {
    duration(deserializer).map(Some)
}

fn duration<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_duration_secs(&text)
        .map(Duration::from_secs)
        .map_err(|e| {
            serde::de::Error::custom(format!(
                "invalid duration {text:?} ({e}): expected e.g. 90s, 30m, 3h or 7d"
            ))
        })
}

/// Where users, nodes and keys are kept.
///
/// The server reads which kind of database it is. The settings of that
/// kind, such as the `path` of a SQLite file, are read by its plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct StoreConfig {
    pub backend: StoreBackend,
    /// The keys of the section that are not the server's.
    #[serde(flatten)]
    others: OtherKeys,
}

/// A kind of database.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreBackend {
    /// A SQLite database file, created on first start.
    #[default]
    Sqlite,
    /// State is lost on restart. For tests and throwaway setups.
    Memory,
    /// The database of the plugin that adds one, with the settings in
    /// that plugin's own section.
    Plugin,
}

fn default_listen_addr() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

fn default_noise_key_path() -> PathBuf {
    PathBuf::from("/var/lib/rustscale/noise_private.key")
}

fn default_operation_timeout() -> Duration {
    rustscale_core::CoreConfig::DEFAULT_OPERATION_TIMEOUT
}

fn default_admin_socket() -> PathBuf {
    PathBuf::from(DEFAULT_ADMIN_SOCKET)
}

fn default_v4() -> Ipv4Net {
    "100.64.0.0/10".parse().expect("valid")
}

fn default_v6() -> Ipv6Net {
    "fd7a:115c:a1e0::/48".parse().expect("valid")
}

/// Refuse a `server_url` that login links and redirect addresses could
/// not be made from by adding a path to it.
fn check_server_url(url: &str) -> anyhow::Result<()> {
    let host_and_port = ["https://", "http://"]
        .iter()
        .find_map(|scheme| url.strip_prefix(scheme))
        .with_context(|| format!("server_url = {url:?} must start with https:// (or http://)"))?;
    let host_and_port = host_and_port.strip_suffix('/').unwrap_or(host_and_port);
    anyhow::ensure!(
        !host_and_port.contains(['/', '?', '#', '@']),
        "server_url = {url:?} must be a host with an optional port, without a user name, a \
         path or a query"
    );
    let uri = url.parse::<axum::http::Uri>();
    let host = uri.as_ref().ok().and_then(|uri| uri.host());
    let host = host.filter(|host| !host.is_empty());
    let host = host.with_context(|| format!("server_url = {url:?} names no valid host"))?;
    let port_is_valid = match host_and_port.strip_prefix(host) {
        Some("") => true,
        Some(port) => port
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok())
            .is_some_and(|port| port != 0),
        None => false,
    };
    anyhow::ensure!(port_is_valid, "server_url = {url:?} has no valid port");
    Ok(())
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let mut config = Self::deserialize(toml::de::Deserializer::parse(text)?)?;
        config.written = Written(toml::from_str(text)?);
        check_server_url(&config.server_url)?;
        config.prefixes.validate()?;
        config
            .dns
            .validate(&config.server_url, !config.plugins.is_empty())?;
        config.validate_login_providers()?;
        config.derp.validate(&config.server_url)?;
        config.auto_update.validate()?;
        config.web.validate()?;
        anyhow::ensure!(
            !config.operation_timeout.is_zero(),
            "operation_timeout must be longer than 0"
        );
        config.node.routes.ha.validate()?;
        Ok(config)
    }

    /// The text and records of the extra records file, if the config
    /// names one, or why the file cannot be used. Not part of
    /// [`Self::load`]: commands that only talk to a running server read
    /// the config too, and must work while the file is being replaced.
    pub fn read_extra_records(&self) -> anyhow::Result<Option<(String, Vec<DnsRecord>)>> {
        let Some(path) = &self.dns.extra_records_path else {
            return Ok(None);
        };
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading dns.extra_records_path {}", path.display()))?;
        let records = extra_records_from_json(&text)
            .with_context(|| format!("in dns.extra_records_path {}", path.display()))?;
        Ok(Some((text, records)))
    }

    /// The settings a plugin gets that reads `keys` of the file, such as
    /// `derp.urls`: those keys where the file has them, and nothing
    /// else. A key that is a table stands for all of it.
    ///
    /// A plugin can be given two kinds of key: one of a section of the
    /// server's that the server does not read itself, and one of the
    /// server's own that [`Self::own_key`] offers. Any other is refused
    /// by name, so that no plugin is handed a setting, or a secret,
    /// that was written for something else.
    pub(crate) fn keys(&self, keys: &[&str]) -> Result<rustscale_plugin_api::Settings, String> {
        fn copy(from: &Table, key: &str, to: &mut Table) {
            let (first, rest) = match key.split_once('.') {
                Some((first, rest)) => (first, Some(rest)),
                None => (key, None),
            };
            match (from.get(first), rest) {
                (Some(value), None) => drop(to.insert(first.to_owned(), value.clone())),
                (Some(serde_json::Value::Object(from)), Some(rest)) => {
                    let mut inner = match to.remove(first) {
                        Some(serde_json::Value::Object(inner)) => inner,
                        _ => Table::new(),
                    };
                    copy(from, rest, &mut inner);
                    if !inner.is_empty() {
                        to.insert(first.to_owned(), inner.into());
                    }
                }
                // Not there, or not a table: the server's own reading
                // of the file has said so where it matters.
                _ => {}
            }
        }
        type Table = serde_json::Map<String, serde_json::Value>;
        fn put(to: &mut Table, key: &str, value: serde_json::Value) {
            match key.split_once('.') {
                None => drop(to.insert(key.to_owned(), value)),
                Some((first, rest)) => {
                    let inner = to.entry(first).or_insert_with(|| Table::new().into());
                    if let serde_json::Value::Object(inner) = inner {
                        put(inner, rest, value);
                    }
                }
            }
        }
        let mut settings = Table::new();
        for key in keys {
            // What the server reads too is given as the server has it,
            // so that the two cannot differ.
            match self.own_key(key) {
                Some(value) => put(&mut settings, key, value),
                None if self.is_for_plugins(key) => copy(&self.written.0, key, &mut settings),
                None => return Err((*key).to_owned()),
            }
        }
        Ok(serde_json::from_value(settings.into()).expect("settings are a table"))
    }

    /// The sections of the server's that take keys for plugins: each
    /// with the keys of it that the file has and the server did not
    /// read, and the keys the server reads there itself, which are the
    /// fields of its type.
    fn sections_for_plugins(&self) -> [(&'static str, &OtherKeys, &'static [&'static str]); 3] {
        [
            ("store", &self.store.others, &["backend"]),
            ("derp", &self.derp.others, &["regions", "server"]),
            (
                "dns.certificates",
                &self.dns.certificates.others,
                &["enabled", "zone", "propagation_timeout"],
            ),
        ]
    }

    /// Whether `key` is in a section of the server's that takes keys for
    /// plugins, and is not one the server reads there itself.
    fn is_for_plugins(&self, key: &str) -> bool {
        self.sections_for_plugins().iter().any(|(section, _, own)| {
            let in_section = key
                .strip_prefix(section)
                .and_then(|rest| rest.strip_prefix('.'));
            let first = in_section.and_then(|rest| rest.split('.').next());
            first.is_some_and(|first| !own.contains(&first))
        })
    }

    /// A key of the server's own that plugins read as well, as this
    /// config has it.
    fn own_key(&self, key: &str) -> Option<serde_json::Value> {
        let value = match key {
            "derp.regions" => serde_json::to_value(&self.derp.regions),
            "derp.server.enabled" => Ok(self.derp.server.enabled.into()),
            "dns.certificates.enabled" => Ok(self.dns.certificates.enabled.into()),
            "store.backend" => serde_json::to_value(self.store.backend),
            _ => return None,
        };
        Some(value.expect("these are written as JSON"))
    }

    /// The keys of the file that the server does not read itself, though
    /// they are in a section of its own, such as `derp.urls`. Each needs
    /// a plugin that reads it.
    pub(crate) fn keys_for_plugins(&self) -> impl Iterator<Item = String> {
        let sections = self.sections_for_plugins().into_iter();
        sections.flat_map(|(section, others, _)| {
            let keys = others.0.iter();
            keys.map(move |key| format!("{section}.{key}"))
        })
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::from_toml(&text).with_context(|| format!("parsing config {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustscale_plugin_api::StaticDerpSource;
    use rustscale_types::DerpMap;

    use super::*;

    /// What the plugin that fetches DERP maps makes of the file, once
    /// the file is one a server starts with.
    #[cfg(feature = "derp-url")]
    fn fetched(config: &Config) -> anyhow::Result<rustscale_derp_url::Fetched> {
        use rustscale_plugin_api::Plugin as _;
        crate::plugins::Extensions::build(config, &[])?;
        let settings = config.keys(rustscale_derp_url::DerpUrl.reads());
        let settings = settings.map_err(anyhow::Error::msg)?;
        Ok(rustscale_derp_url::DerpUrl::fetched(&settings)?)
    }

    /// The database the plugins make of the file, as it shows itself.
    fn database_of(config: &Config) -> String {
        let extensions = crate::plugins::Extensions::build(config, &[]).unwrap();
        format!("{:?}", extensions.store.expect("a database"))
    }

    #[cfg(feature = "derp-url")]
    fn fetched_urls(config: &Config) -> Vec<String> {
        fetched(config).unwrap().urls
    }

    #[cfg(feature = "derp-url")]
    fn default_derp_urls() -> Vec<String> {
        vec![rustscale_derp_url::TAILSCALE_DERP_MAP_URL.to_owned()]
    }

    #[test]
    fn minimal_config_uses_defaults() {
        let cfg = Config::from_toml(r#"server_url = "https://ts.example.com""#).unwrap();
        assert_eq!(cfg.listen_addr, default_listen_addr());
        assert_eq!(cfg.store.backend, StoreBackend::Sqlite);
        assert!(database_of(&cfg).contains("\"/var/lib/rustscale/db.sqlite\""));
        assert_eq!(cfg.admin_socket, Path::new(DEFAULT_ADMIN_SOCKET));
        assert_eq!(cfg.metrics_listen_addr, None);
        assert_eq!(cfg.prefixes.v4.to_string(), "100.64.0.0/10");
        assert_eq!(cfg.dns.base_domain, "rustscale.internal");
        assert_eq!(cfg.dns.choices().unwrap(), DnsChoices::default());
        assert!(!cfg.logtail.enabled);
        assert!(cfg.taildrop.enabled);
        assert!(cfg.api.enabled);
        #[cfg(feature = "derp-url")]
        {
            let fetched = fetched(&cfg).unwrap();
            let tailscale = ["https://controlplane.tailscale.com/derpmap/default"];
            assert_eq!(fetched.urls, tailscale);
            assert_eq!(fetched.every, Duration::from_secs(3 * 3600));
        }
        assert!(cfg.derp.regions.is_empty());
        assert_eq!(cfg.policy.default, DefaultPolicy::AllowAll);
        assert_eq!(cfg.node.expiry.0, Some(Duration::from_secs(180 * 86_400)));
        assert_eq!(
            cfg.node.ephemeral.inactivity_timeout,
            Duration::from_secs(30 * 60)
        );
        assert_eq!(cfg.oidc, None);
        assert_eq!(cfg.operation_timeout, Duration::from_secs(10));
    }

    #[test]
    fn server_url_is_a_scheme_and_a_host() {
        let with = |url: &str| Config::from_toml(&format!("server_url = {url:?}"));
        for good in [
            "https://rs.example.com",
            "https://rs.example.com/",
            "http://rs.example.com:8080",
            "https://192.0.2.1:8443/",
            "https://[2001:db8::1]",
            "https://[2001:db8::1]:8443",
        ] {
            with(good).unwrap_or_else(|e| panic!("{good}: {e:#}"));
        }
        for bad in [
            "",
            "rs.example.com",
            "rs.example.com:8080",
            "ftp://rs.example.com",
            "https://",
            "https:///",
            "https://:8080",
            "https://rs.example.com:",
            "https://rs.example.com:0",
            "https://rs.example.com:99999",
            "https://rs.example.com/control",
            "https://rs.example.com//",
            "https://rs.example.com?a=b",
            "https://rs.example.com/#top",
            "https://admin@rs.example.com",
            "https://rs example.com",
            " https://rs.example.com",
        ] {
            let error = with(bad).expect_err(bad);
            assert!(format!("{error:#}").contains("server_url"), "{error:#}");
        }
    }

    #[test]
    fn routers_are_probed_only_when_an_interval_is_set() {
        let with = |ha: &str| {
            Config::from_toml(&format!(
                "server_url = \"https://rs.example.com\"\n[node.routes.ha]\n{ha}"
            ))
            .map(|cfg| cfg.node.routes.ha.enabled())
        };
        let secs = Duration::from_secs;
        assert_eq!(
            Config::from_toml("server_url = \"https://rs.example.com\"")
                .unwrap()
                .node
                .routes
                .ha
                .enabled(),
            None
        );
        assert_eq!(with("").unwrap(), None);
        assert_eq!(with("probe_interval = \"0s\"").unwrap(), None);
        // Off, the timeout is not looked at.
        assert_eq!(with("probe_timeout = \"0s\"").unwrap(), None);
        assert_eq!(
            with("probe_interval = \"10s\"").unwrap(),
            Some((secs(10), secs(5)))
        );
        assert_eq!(
            with("probe_interval = \"1m\"\nprobe_timeout = \"20s\"").unwrap(),
            Some((secs(60), secs(20)))
        );
        for refused in [
            "probe_interval = \"1s\"",
            "probe_interval = \"5s\"",
            "probe_interval = \"10s\"\nprobe_timeout = \"10s\"",
            "probe_interval = \"10s\"\nprobe_timeout = \"0s\"",
            "probe_interval = 10",
            "probe_every = \"10s\"",
        ] {
            assert!(with(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn ephemeral_inactivity_timeout_is_a_duration() {
        let with = |value: &str| {
            Config::from_toml(&format!(
                "server_url = \"https://rs.example.com\"\n\
                 [node.ephemeral]\ninactivity_timeout = {value}"
            ))
        };
        assert_eq!(
            with("\"2m\"").unwrap().node.ephemeral.inactivity_timeout,
            Duration::from_secs(120)
        );
        assert_eq!(
            with("\"0s\"").unwrap().node.ephemeral.inactivity_timeout,
            Duration::ZERO
        );
        assert!(with("\"soon\"").is_err());
        assert!(with("30").is_err());
    }

    #[test]
    fn operation_timeout_is_a_duration_longer_than_zero() {
        let with = |value: &str| {
            Config::from_toml(&format!(
                "server_url = \"https://rs.example.com\"\noperation_timeout = {value}"
            ))
        };
        assert_eq!(
            with("\"30s\"").unwrap().operation_timeout,
            Duration::from_secs(30)
        );
        assert!(with("\"0s\"").is_err());
        assert!(with("\"soon\"").is_err());
        assert!(with("30").is_err());
    }

    #[test]
    fn node_expiry_parses_durations_and_zero() {
        let expiry = |text: &str| {
            Config::from_toml(&format!(
                "server_url = \"http://x\"\n[node]\nexpiry = \"{text}\""
            ))
            .map(|c| c.node.expiry.0)
        };
        assert_eq!(
            expiry("30d").unwrap(),
            Some(Duration::from_secs(30 * 86_400))
        );
        assert_eq!(expiry("12h").unwrap(), Some(Duration::from_secs(12 * 3600)));
        assert_eq!(expiry("0").unwrap(), None);
        assert_eq!(expiry("0s").unwrap(), None);
        assert!(expiry("36500d").is_ok());
        for bad in [
            "",
            "30",
            "d",
            "1.5d",
            "-1d",
            "forever",
            "36501d",
            "200000000000000d",
        ] {
            assert!(expiry(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn oidc_section_parses_with_defaults_and_hides_its_secret() {
        let cfg = Config::from_toml(
            r#"
            server_url = "https://ts.example.com"
            [oidc]
            issuer = "https://sso.example.com"
            client_id = "rustscale"
            client_secret = "hunter2-secret"
            "#,
        )
        .unwrap();
        let oidc = cfg.oidc.clone().unwrap();
        assert_eq!(oidc.scope, ["openid", "profile", "email"]);
        assert!(oidc.require_verified_email && !oidc.use_expiry_from_token);
        assert!(oidc.require_auth_time);
        assert!(oidc.only_start_if_oidc_is_available);
        assert!(oidc.allowed_domains.is_empty() && oidc.allowed_groups.is_empty());
        assert_eq!(oidc.read_client_secret().unwrap(), "hunter2-secret");
        assert!(!format!("{cfg:?}").contains("hunter2"));

        let full = Config::from_toml(
            r#"
            server_url = "https://ts.example.com"
            [oidc]
            issuer = "https://sso.example.com"
            client_id = "rustscale"
            client_secret_path = "/nonexistent/secret"
            scope = ["openid", "email", "groups"]
            allowed_domains = ["example.com"]
            allowed_users = ["alice@example.com"]
            allowed_groups = ["vpn"]
            require_verified_email = false
            require_auth_time = false
            use_expiry_from_token = true
            role_groups = { network-admin = ["netops"], owner = ["founders", "board"] }
            [oidc.extra_params]
            domain_hint = "example.com"
            "#,
        )
        .unwrap()
        .oidc
        .unwrap();
        assert_eq!(full.allowed_groups, ["vpn"]);
        // Kept highest role first, whatever order the file has them in.
        let roles: Vec<_> = full.role_groups.iter().collect();
        assert_eq!(
            roles[0],
            (
                &rustscale_types::Role::Owner,
                &vec!["founders".into(), "board".into()]
            )
        );
        assert_eq!(
            roles[1],
            (&rustscale_types::Role::NetworkAdmin, &vec!["netops".into()])
        );
        assert!(oidc.role_groups.is_empty());
        let unknown = "server_url = \"http://x\"\n[oidc]\nissuer = \"i\"\nclient_id = \"c\"\n\
                       role_groups = { root = [\"wheel\"] }";
        assert!(Config::from_toml(unknown).is_err());
        assert_eq!(full.extra_params["domain_hint"], "example.com");
        assert!(!full.require_verified_email && full.use_expiry_from_token);
        assert!(!full.require_auth_time);
        assert!(full.read_client_secret().is_err());

        let typo = "server_url = \"http://x\"\n[oidc]\nissuer = \"i\"\nclient_id = \"c\"\nalowed_users = []";
        assert!(Config::from_toml(typo).is_err());
    }

    #[test]
    fn login_providers_beside_oidc_have_names_and_issuers_of_their_own() {
        let provider = |name: &str, issuer: &str| {
            format!("[[oidc_providers]]\n{name}\nissuer = \"{issuer}\"\nclient_id = \"c\"\n")
        };
        let config = |sections: &[String]| {
            Config::from_toml(&format!("server_url = \"http://x\"\n{}", sections.concat()))
        };
        let oidc = "[oidc]\nissuer = \"https://sso.example.com\"\nclient_id = \"c\"\n".to_owned();
        let partners = provider(
            "name = \"partners\"\ntitle = \"Partner Ltd\"",
            "https://p.example",
        );
        let lab = provider("name = \"lab-2\"", "https://sso.example.com/realms/lab");

        let all = config(&[oidc.clone(), partners.clone(), lab.clone()]).unwrap();
        let sections: Vec<_> = all.login_providers().map(OidcConfig::section).collect();
        assert_eq!(
            sections,
            [
                "[oidc]",
                "[[oidc_providers]] \"partners\"",
                "[[oidc_providers]] \"lab-2\""
            ]
        );
        assert_eq!(all.oidc_providers[0].title.as_deref(), Some("Partner Ltd"));
        // They need no `[oidc]` beside them, and take no key it does not.
        assert!(config(&[partners.clone(), lab]).is_ok());
        assert!(config(&[partners.clone() + "alowed_users = []\n"]).is_err());

        for (sections, why) in [
            (vec![provider("", "https://p.example")], "needs a name"),
            (
                vec![provider("name = \"oidc\"", "https://p.example")],
                "[oidc]",
            ),
            (
                vec![provider("name = \"P Ltd\"", "https://p.example")],
                "lower-case",
            ),
            (vec![oidc.clone() + "name = \"staff\"\n"], "takes no name"),
            (
                vec![
                    partners.clone(),
                    provider("name = \"partners\"", "https://q.example"),
                ],
                "two",
            ),
            (
                vec![
                    oidc,
                    provider("name = \"again\"", "https://SSO.example.com/"),
                ],
                "same issuer",
            ),
        ] {
            let error = config(&sections).unwrap_err();
            assert!(format!("{error:#}").contains(why), "{why}: {error:#}");
        }
    }

    #[test]
    fn oidc_client_secret_comes_from_exactly_one_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "from-file\n").unwrap();
        let oidc = |extra: &str| {
            Config::from_toml(&format!(
                "server_url = \"http://x\"\n[oidc]\nissuer = \"i\"\nclient_id = \"c\"\n{extra}"
            ))
            .unwrap()
            .oidc
            .unwrap()
        };
        let from_file = oidc(&format!("client_secret_path = {path:?}"));
        assert_eq!(from_file.read_client_secret().unwrap(), "from-file");
        let both = oidc(&format!(
            "client_secret = \"a\"\nclient_secret_path = {path:?}"
        ));
        assert!(both.read_client_secret().is_err());
        assert!(oidc("").read_client_secret().is_err());
        std::fs::write(&path, "\n").unwrap();
        assert!(from_file.read_client_secret().is_err());
    }

    #[test]
    fn default_policy_is_allow_all_or_deny_all() {
        let with = |value: &str| {
            Config::from_toml(&format!(
                "server_url = \"https://ts.example.com\"\n[policy]\ndefault = \"{value}\""
            ))
        };
        assert_eq!(
            with("deny-all").unwrap().policy.default,
            DefaultPolicy::DenyAll
        );
        assert_eq!(
            with("allow-all").unwrap().policy.default,
            DefaultPolicy::AllowAll
        );
        assert!(with("allow").is_err());
    }

    #[test]
    fn full_config_parses() {
        let cfg = Config::from_toml(
            r#"
            server_url = "http://127.0.0.1:9000"
            listen_addr = "127.0.0.1:9000"
            noise_private_key_path = "/tmp/noise.key"
            admin_socket = "/tmp/rustscale.sock"
            [prefixes]
            v4 = "100.80.0.0/16"
            [dns]
            base_domain = "ts.example.com"
            [store]
            backend = "memory"
            [derp]
            urls = []
            refresh_interval = "30m"
            [[derp.regions]]
            id = 900
            code = "home"
            name = "Home relay"
            [[derp.regions.nodes]]
            name = "900a"
            host_name = "derp.example.com"
            derp_port = 443
            stun_port = 3478
            "#,
        )
        .unwrap();
        assert_eq!(cfg.listen_addr.port(), 9000);
        assert_eq!(cfg.store.backend, StoreBackend::Memory);
        #[cfg(feature = "derp-url")]
        {
            let fetched = fetched(&cfg).unwrap();
            assert!(fetched.urls.is_empty());
            assert_eq!(fetched.every, Duration::from_secs(1800));
        }
        let node = &cfg.derp.regions[0].nodes[0];
        assert_eq!(
            (node.derp_port, node.stun_port, node.ipv4),
            (443, Some(3478), None)
        );
        assert_eq!(cfg.prefixes.v4.to_string(), "100.80.0.0/16");
        assert_eq!(cfg.prefixes.v6, default_v6());
        assert_eq!(cfg.dns.base_domain, "ts.example.com");
    }

    fn with_regions(regions: &str) -> anyhow::Result<Config> {
        Config::from_toml(&format!(
            "server_url = \"https://ts.example.com\"\n{regions}"
        ))
    }

    fn region(id: u32, nodes: &[(&str, &str)]) -> String {
        let mut text = format!("[[derp.regions]]\nid = {id}\ncode = \"r\"\nname = \"R\"\n");
        for (name, host) in nodes {
            text += &format!(
                "[[derp.regions.nodes]]\nname = \"{name}\"\nhost_name = \"{host}\"\nderp_port = 443\n"
            );
        }
        text
    }

    /// Two regions whose nodes share a name, which they may.
    fn two_regions() -> String {
        region(900, &[("a", "a.example.com"), ("b", "b.example.com")])
            + &region(901, &[("a", "c.example.com")])
    }

    rustscale_plugin_api::derp_source_tests!(Arc::new(StaticDerpSource(DerpMap {
        regions: with_regions(&two_regions()).unwrap().derp.regions,
    })));

    #[test]
    fn relays_nodes_could_not_tell_apart_are_refused() {
        with_regions(&two_regions()).unwrap();
        let node = ("a", "a.example.com");
        for (regions, why) in [
            (region(0, &[node]), "must not be 0"),
            (region(900, &[node]) + &region(900, &[node]), "id = 900"),
            (region(900, &[node, node]), "name = \"a\""),
            (region(900, &[("a", "")]), "empty host_name"),
        ] {
            let error = with_regions(&regions).unwrap_err().to_string();
            assert!(error.contains(why), "{error}");
        }
    }

    #[test]
    fn prefixes_outside_the_tailscale_ranges_are_refused() {
        let with = |prefixes: &str| {
            Config::from_toml(&format!(
                "server_url = \"https://ts.example.com\"\n[prefixes]\n{prefixes}"
            ))
        };
        let v4 = with(r#"v4 = "10.0.0.0/8""#).unwrap_err().to_string();
        assert!(v4.contains("prefixes.v4 = 10.0.0.0/8"), "{v4}");
        // Wider than the range is outside it too.
        assert!(with(r#"v4 = "100.0.0.0/8""#).is_err());
        let v6 = with(r#"v6 = "fd00::/8""#).unwrap_err().to_string();
        assert!(v6.contains("prefixes.v6 = fd00::/8"), "{v6}");
        assert!(with("v4 = \"100.100.0.0/16\"\nv6 = \"fd7a:115c:a1e0:ab12::/64\"").is_ok());
        // The 4via6 range holds no node addresses; a prefix that only
        // reaches into it has others to give.
        for inside in ["fd7a:115c:a1e0:b1a::/64", "fd7a:115c:a1e0:b1a:1::/80"] {
            let err = with(&format!("v6 = \"{inside}\"")).unwrap_err().to_string();
            assert!(err.contains("4via6"), "{err}");
        }
        assert!(with(r#"v6 = "fd7a:115c:a1e0:b1a::/63""#).is_ok());
    }

    #[test]
    fn client_log_uploads_can_be_left_on() {
        let cfg =
            Config::from_toml("server_url = \"https://ts.example.com\"\n[logtail]\nenabled = true")
                .unwrap();
        assert!(cfg.logtail.enabled);
    }

    #[test]
    fn taildrop_can_be_turned_off() {
        let cfg = Config::from_toml(
            "server_url = \"https://ts.example.com\"\n[taildrop]\nenabled = false",
        )
        .unwrap();
        assert!(!cfg.taildrop.enabled);
    }

    #[test]
    fn clients_can_be_told_to_update_themselves_by_default() {
        let cfg = Config::from_toml("server_url = \"https://ts.example.com\"").unwrap();
        assert!(!cfg.auto_update.enabled);
        let cfg = Config::from_toml(
            "server_url = \"https://ts.example.com\"\n[auto_update]\nenabled = true",
        )
        .unwrap();
        assert!(cfg.auto_update.enabled);
        // The newest clients are looked up unless the config says not to.
        assert!(cfg.auto_update.check_client_versions);
        assert_eq!(
            cfg.auto_update.client_versions_url,
            "https://pkgs.tailscale.com/stable/?mode=json"
        );
        let cfg = Config::from_toml(
            "server_url = \"https://ts.example.com\"\n[auto_update]\n\
             check_client_versions = false\nclient_versions_url = \"http://127.0.0.1:9/list\"",
        )
        .unwrap();
        assert!(!cfg.auto_update.check_client_versions);
        assert_eq!(
            cfg.auto_update.client_versions_url,
            "http://127.0.0.1:9/list"
        );
    }

    #[test]
    fn the_api_can_be_turned_off() {
        let cfg =
            Config::from_toml("server_url = \"https://ts.example.com\"\n[api]\nenabled = false")
                .unwrap();
        assert!(!cfg.api.enabled);
    }

    #[test]
    fn magic_dns_can_be_turned_off() {
        let cfg =
            Config::from_toml("server_url = \"https://ts.example.com\"\n[dns]\nmagic_dns = false")
                .unwrap();
        assert_eq!(cfg.dns.choices().unwrap().magic_dns, Some(false));
        assert_eq!(cfg.dns.base_domain, "rustscale.internal");
    }

    #[test]
    fn nameservers_search_domains_and_records_are_read() {
        let cfg = Config::from_toml(
            r#"
            server_url = "https://rs.example.com"
            [dns]
            base_domain = "ts.example.com"
            search_domains = ["corp.example.com"]
            extra_records = [
                { name = "grafana.ts.example.com", type = "A", value = "100.64.0.9" },
                { name = "grafana.ts.example.com", value = "fd7a:115c:a1e0::9" },
            ]
            [dns.nameservers]
            global = ["9.9.9.9", "2620:fe::fe", "https://dns.nextdns.io/abc123"]
            [dns.nameservers.split]
            "corp.example.com" = [{ address = "10.0.0.53", use_with_exit_node = true }]
            "#,
        )
        .unwrap();
        let ip = |s: &str| Resolver::from(ResolverAddr::Ip(s.parse().unwrap()));
        let record = |addr: &str| DnsRecord {
            name: "grafana.ts.example.com".into(),
            addr: addr.parse().unwrap(),
        };
        assert_eq!(
            cfg.dns.choices().unwrap(),
            DnsChoices {
                // Left out, so open to change while the server runs.
                magic_dns: None,
                override_local_dns: None,
                nameservers: Some(vec![
                    ip("9.9.9.9"),
                    ip("2620:fe::fe"),
                    ResolverAddr::Https("https://dns.nextdns.io/abc123".into()).into(),
                ]),
                split: Some(BTreeMap::from([(
                    "corp.example.com".to_owned(),
                    vec![Resolver {
                        use_with_exit_node: true,
                        ..ip("10.0.0.53")
                    }]
                )])),
                search_domains: Some(vec!["corp.example.com".into()]),
            }
        );
        assert_eq!(
            cfg.dns.records().unwrap(),
            [record("100.64.0.9"), record("fd7a:115c:a1e0::9")]
        );

        let cfg = Config::from_toml(
            "server_url = \"https://rs.example.com\"\n[dns]\noverride_local_dns = false\n\
             [dns.nameservers]\nglobal = [\"9.9.9.9\"]",
        )
        .unwrap();
        let choices = cfg.dns.choices().unwrap();
        assert_eq!(choices.override_local_dns, Some(false));
        // The one list of nameservers says nothing about the other.
        assert_eq!(choices.split, None);

        // Set to nothing is a choice too.
        let cfg = Config::from_toml(
            "server_url = \"https://rs.example.com\"\n[dns]\nsearch_domains = []\n\
             [dns.nameservers]\nglobal = []\n[dns.nameservers.split]",
        )
        .unwrap();
        assert_eq!(
            cfg.dns.choices().unwrap(),
            DnsChoices {
                nameservers: Some(vec![]),
                split: Some(BTreeMap::new()),
                search_domains: Some(vec![]),
                ..DnsChoices::default()
            }
        );

        // With nothing set, everything is open and there are no records.
        let cfg = Config::from_toml("server_url = \"https://rs.example.com\"").unwrap();
        assert_eq!(cfg.dns.choices().unwrap(), DnsChoices::default());
        assert_eq!(cfg.dns.records().unwrap(), []);
    }

    #[test]
    fn certificates_need_magic_dns_a_provider_and_a_zone_holding_the_base_domain() {
        const PROVIDER: &str = "[dns.certificates.provider]\nname = \"rfc2136\"\n\
             server = \"ns1.example.com\"\nkey_name = \"rustscale\"\n\
             key_path = \"/etc/rustscale/tsig.key\"\n";
        let parse = |dns: &str| {
            Config::from_toml(&format!(
                "server_url = \"https://rs.example.com\"\n[dns]\n{dns}"
            ))
        };
        // Off unless asked for, and then nothing else is looked at.
        let config = parse("").unwrap();
        assert!(!config.dns.certificates.enabled);
        assert_eq!(
            config.dns.certificates.propagation_timeout,
            Duration::from_secs(120)
        );
        parse("magic_dns = false\n[dns.certificates]\nzone = \"elsewhere.example\"").unwrap();

        // Left out, the zone is the base domain and the key is SHA-256.
        let config = parse(&format!(
            "base_domain = \"ts.example.com\"\n[dns.certificates]\nenabled = true\n{PROVIDER}"
        ))
        .unwrap();
        // Certificates are for MagicDNS names, so it cannot be turned off.
        assert_eq!(config.dns.choices().unwrap().magic_dns, Some(true));
        let certificates = &config.dns.certificates;
        assert_eq!(certificates.zone(&config.dns.base_domain), "ts.example.com");
        assert!(certificates.names_a_provider());
        // The provider's settings are its plugin's. They are right but
        // for the key, which is not there.
        #[cfg(feature = "certificates")]
        {
            let error = crate::plugins::Extensions::build(&config, &[]).unwrap_err();
            let missing = "reading dns.certificates.provider.key_path /etc/rustscale/tsig.key";
            assert!(error.to_string().contains(missing), "{error}");
        }
        // A zone the base domain lies in, and other settings.
        let config = parse(&format!(
            "base_domain = \"ts.example.com\"\n[dns.certificates]\nenabled = true\n\
             zone = \"example.com\"\npropagation_timeout = \"0s\"\n\
             resolvers = [\"9.9.9.9\", \"[2620:fe::fe]:5353\", \"10.0.0.53:5353\"]\n{PROVIDER}"
        ))
        .unwrap();
        let certificates = &config.dns.certificates;
        assert_eq!(certificates.zone(&config.dns.base_domain), "example.com");
        assert_eq!(certificates.propagation_timeout, Duration::ZERO);

        let refused = |dns: &str, why: &str| {
            let err = parse(dns).unwrap_err().to_string();
            assert!(err.contains(why), "{dns}: {err}");
        };
        refused(
            &format!("magic_dns = false\n[dns.certificates]\nenabled = true\n{PROVIDER}"),
            "dns.magic_dns is off",
        );
        refused(
            "[dns.certificates]\nenabled = true",
            "without a [dns.certificates.provider]",
        );
        // A zone that only ends like the base domain does not hold it.
        for zone in ["other.example", "s.example.com", "a.ts.example.com"] {
            refused(
                &format!(
                    "base_domain = \"ts.example.com\"\n[dns.certificates]\nenabled = true\n\
                     zone = \"{zone}\"\n{PROVIDER}"
                ),
                "does not contain dns.base_domain",
            );
        }
        refused(
            &format!("[dns.certificates]\nenabled = true\nzone = \"Example.com.\"\n{PROVIDER}"),
            "is not a domain name",
        );

        // What the plugins read is refused when they are built, which is
        // before a server starts or a configuration passes its check.
        let refused = |dns: &str, why: &str| {
            let config = parse(dns).unwrap();
            let error = crate::plugins::Extensions::build(&config, &[]).unwrap_err();
            assert!(error.to_string().contains(why), "{dns}: {error}");
        };
        #[cfg(feature = "certificates")]
        refused(
            &format!(
                "[dns.certificates]\nenabled = true\nresolvers = [\"dns.example.com\"]\n{PROVIDER}"
            ),
            "not an IP address",
        );
        // Only providers this build has, and only their own settings,
        // also where certificates are off.
        for enabled in [true, false] {
            refused(
                &format!(
                    "[dns.certificates]\nenabled = {enabled}\n[dns.certificates.provider]\n\
                     name = \"cloudflare\"\napi_token = \"t\""
                ),
                "unknown variant",
            );
            refused(
                &format!("[dns.certificates]\nenabled = {enabled}\n{PROVIDER}key = \"c2VjcmV0\""),
                "unknown field",
            );
        }
        // And only the keys that something reads.
        refused(
            "[dns.certificates]\nresolver = [\"9.9.9.9\"]",
            "dns.certificates.resolver,",
        );
        #[cfg(not(feature = "certificates"))]
        refused(
            &format!("[dns.certificates]\nenabled = true\n{PROVIDER}"),
            "leaves certificates out",
        );
    }

    #[test]
    fn dns_settings_clients_could_not_use_are_refused() {
        let refused = |dns: &str, why: &str| {
            let text = format!("server_url = \"https://rs.example.com\"\n[dns]\n{dns}");
            let err = Config::from_toml(&text).unwrap_err().to_string();
            assert!(err.contains(why), "{dns}: {err}");
        };
        // Nameservers are IP addresses or DNS-over-HTTPS URLs.
        for bad in [
            "dns.example.com",
            "9.9.9.9:53",
            "http://9.9.9.9/q",
            "https://",
            "",
        ] {
            refused(
                &format!("[dns.nameservers]\nglobal = [\"{bad}\"]"),
                "neither an IP address nor an https:// URL",
            );
            refused(
                &format!("[dns.nameservers.split]\n\"corp.example.com\" = [\"{bad}\"]"),
                "neither an IP address nor an https:// URL",
            );
        }
        refused(
            "[dns.nameservers]\nglobal = [{ address = \"9.9.9.9\", with_exit_node = true }]",
            "a nameserver is an address, or a table such as",
        );
        // There is nothing to override with, and nobody could add it.
        refused(
            "override_local_dns = true\n[dns.nameservers]\nglobal = []",
            "dns.nameservers.global is empty",
        );
        // With the nameservers left out, somebody can.
        Config::from_toml(
            "server_url = \"https://rs.example.com\"\n[dns]\noverride_local_dns = true",
        )
        .unwrap();
        // Split DNS needs a domain, other than the one clients answer
        // for themselves, and somewhere to send its queries.
        for bad in ["Corp.example.com", "corp.example.com.", "*.example.com", ""] {
            refused(
                &format!("[dns.nameservers.split]\n\"{bad}\" = [\"10.0.0.53\"]"),
                "is not a domain name",
            );
            refused(
                &format!("search_domains = [\"{bad}\"]"),
                "is not a domain name",
            );
            refused(
                &format!("extra_records = [{{ name = \"{bad}\", value = \"100.64.0.9\" }}]"),
                "is not a domain name",
            );
        }
        refused(
            "[dns.nameservers.split]\n\"rustscale.internal\" = [\"10.0.0.53\"]",
            "which clients resolve themselves",
        );
        refused(
            "[dns.nameservers.split]\n\"corp.example.com\" = []",
            "lists no nameservers",
        );
        // Records are addresses, of the type they say.
        refused(
            "extra_records = [{ name = \"a.example.com\", type = \"CNAME\", value = \"100.64.0.9\" }]",
            "only answer A and AAAA",
        );
        refused(
            "extra_records = [{ name = \"a.example.com\", type = \"AAAA\", value = \"100.64.0.9\" }]",
            "needs type A",
        );
        refused(
            "extra_records = [{ name = \"a.example.com\", type = \"A\", value = \"fd7a::9\" }]",
            "needs type AAAA",
        );
        refused(
            "extra_records = [{ name = \"a.example.com\", value = \"elsewhere.example.com\" }]",
            "invalid IP address",
        );

        // With MagicDNS off nothing answers for the base domain, so its
        // names may be sent to a nameserver.
        Config::from_toml(
            "server_url = \"https://rs.example.com\"\n[dns]\nmagic_dns = false\n\
             [dns.nameservers.split]\n\"rustscale.internal\" = [\"10.0.0.53\"]",
        )
        .unwrap();
    }

    #[test]
    fn an_extra_records_file_holds_headscales_json() {
        let records = extra_records_from_json(
            r#"[
                {"name": "grafana.ts.example.com", "type": "A", "value": "100.64.0.9"},
                {"name": "grafana.ts.example.com", "type": "AAAA", "value": "fd7a:115c:a1e0::9"},
                {"name": "wiki.example.com", "value": "10.2.2.2"}
            ]"#,
        )
        .unwrap();
        let names: Vec<_> = records
            .iter()
            .map(|r| format!("{} {}", r.name, r.addr))
            .collect();
        assert_eq!(
            names,
            [
                "grafana.ts.example.com 100.64.0.9",
                "grafana.ts.example.com fd7a:115c:a1e0::9",
                "wiki.example.com 10.2.2.2"
            ]
        );
        assert_eq!(extra_records_from_json("[]").unwrap(), []);

        // Keys as a Go program writes them, and keys Headscale's decoder
        // would skip, give the same records.
        let from_go = extra_records_from_json(
            r#"[
                {"Name": "grafana.ts.example.com", "Type": "A", "Value": "100.64.0.9"},
                {"NAME": "grafana.ts.example.com", "TYPE": "AAAA", "value": "fd7a:115c:a1e0::9"},
                {"name": "wiki.example.com", "value": "10.2.2.2", "comment": "the wiki"}
            ]"#,
        )
        .unwrap();
        assert_eq!(from_go, records);

        // Held to the same rules as records in the config, and a file
        // caught half-written is not an empty list.
        for (bad, why) in [
            ("", "EOF"),
            (
                r#"[{"name": "a.example.com", "value": "100.64.0.9"}"#,
                "EOF",
            ),
            (r#"{"a.example.com": "100.64.0.9"}"#, "invalid type"),
            (r#"[{"name": "a.example.com"}]"#, "missing field `value`"),
            (
                r#"[{"name": "a.example.com", "value": "10.0.0.1", "Value": "10.0.0.2"}]"#,
                "\"value\" more than once",
            ),
            (r#"[{"Value": "100.64.0.9"}]"#, "missing field `name`"),
            (
                r#"[{"name": "A.example.com", "value": "100.64.0.9"}]"#,
                "not a domain name",
            ),
            (
                r#"[{"name": "a.example.com", "type": "TXT", "value": "100.64.0.9"}]"#,
                "only answer A and AAAA",
            ),
            (
                r#"[{"name": "a.example.com", "type": "A", "value": "fd7a::9"}]"#,
                "needs type AAAA",
            ),
            (
                r#"[{"name": "a.example.com", "value": "b.example.com"}]"#,
                "invalid IP address",
            ),
        ] {
            let err = extra_records_from_json(bad).unwrap_err().to_string();
            assert!(err.contains(why), "{bad}: {err}");
        }

        // The config names the file or lists records, not both.
        let err = Config::from_toml(
            "server_url = \"https://rs.example.com\"\n[dns]\n\
             extra_records_path = \"/etc/rustscale/records.json\"\n\
             extra_records = [{ name = \"a.example.com\", value = \"100.64.0.9\" }]",
        )
        .unwrap_err();
        assert!(err.to_string().contains("not in both"), "{err}");
    }

    #[test]
    fn base_domain_must_be_a_domain_the_server_is_not_in() {
        let with = |server_url: &str, dns: &str| {
            Config::from_toml(&format!("server_url = \"{server_url}\"\n[dns]\n{dns}"))
        };
        let url = "https://ts.example.com";
        for bad in [
            "",
            "Example.com",
            "example.com.",
            ".example.com",
            "a..b",
            "-a.com",
            "a_b.com",
        ] {
            let err = with(url, &format!("base_domain = \"{bad}\"")).unwrap_err();
            assert!(
                err.to_string().contains("is not a domain name"),
                "{bad}: {err}"
            );
        }
        let too_long = format!("{}.com", "a".repeat(64));
        assert!(with(url, &format!("base_domain = \"{too_long}\"")).is_err());
        assert!(with(url, "base_domain = \"tail-1.example.net\"").is_ok());

        // The server itself, or a parent domain of it, would be shadowed.
        for shadowing in ["ts.example.com", "example.com", "com"] {
            let err = with(url, &format!("base_domain = \"{shadowing}\"")).unwrap_err();
            assert!(err.to_string().contains("lies in dns.base_domain"), "{err}");
        }
        assert!(
            with(
                "http://TS.Example.com:8080/",
                "base_domain = \"example.com\""
            )
            .is_err()
        );
        // A sibling, or a name that merely ends the same way, is fine.
        assert!(with(url, "base_domain = \"net.example.com\"").is_ok());
        assert!(with("https://ts.notexample.com", "base_domain = \"example.com\"").is_ok());
        // Without MagicDNS clients do not answer for the base domain.
        assert!(with(url, "magic_dns = false\nbase_domain = \"example.com\"").is_ok());
    }

    #[test]
    #[cfg(feature = "derp-url")]
    fn example_config_parses_and_documents_the_defaults() {
        let example = include_str!("../../../config-example.toml");
        let cfg = Config::from_toml(example).unwrap();
        let defaults =
            Config::from_toml(r#"server_url = "https://rustscale.example.com""#).unwrap();
        assert_eq!(cfg, defaults);
        // What plugins read of the file is not part of that comparison.
        assert_eq!(fetched(&cfg).unwrap(), fetched(&defaults).unwrap());

        // The relay of your own that the example shows commented out.
        let uncommented: String = example
            .split_inclusive('\n')
            .skip_while(|line| !line.starts_with("# [[derp.regions]]"))
            .map(|line| line.strip_prefix("# ").unwrap_or(line))
            .collect();
        let with_relay = Config::from_toml(&format!("{example}\n{uncommented}")).unwrap();
        assert_eq!(with_relay.derp.regions.len(), 1);
        // With a relay of its own the server no longer fetches Tailscale's.
        assert_eq!(fetched_urls(&cfg), default_derp_urls());
        assert!(fetched_urls(&with_relay).is_empty());
        let node = &with_relay.derp.regions[0].nodes[0];
        assert_eq!(node.host_name, "derp.example.com");
        assert_eq!(node.ipv4, Some("203.0.113.10".parse().unwrap()));
    }

    /// Every option the example shows commented out can be uncommented
    /// where it stands, also together with the others.
    #[test]
    #[cfg(all(feature = "derp-url", feature = "derp-server"))]
    fn every_commented_option_of_the_example_works_where_it_stands() {
        let uncommented = |left_out: &str| {
            let mut in_array = false;
            let mut options = 0;
            let mut text = String::new();
            for line in include_str!("../../../config-example.toml").lines() {
                let bare = line.trim_start_matches("# ");
                let key = bare.split_once(" = ").map(|(key, _)| key);
                let is_key = key.is_some_and(|key| {
                    let key = key.trim_matches('"');
                    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_.-".contains(&b);
                    !key.is_empty() && key.bytes().all(plain)
                });
                let is_table = bare.starts_with('[') && bare.ends_with(']');
                let is_option = line != bare && (is_key || is_table || in_array);
                if is_option && key != Some(left_out) && !(in_array && left_out == "extra_records")
                {
                    options += 1;
                    text.push_str(bare);
                } else {
                    text.push_str(line);
                }
                text.push('\n');
                if is_option {
                    in_array = bare.ends_with('[') || (in_array && bare != "]");
                }
            }
            assert!(options > 50, "only {options} options found");
            // Certificates are for names in a public zone, which the
            // default base domain is not.
            let base_domain = "base_domain = \"rustscale.internal\"";
            assert!(text.contains(base_domain));
            text.replace(base_domain, "base_domain = \"tailnet.example.com\"")
        };
        // The records are listed in the config or in a file, not in both.
        for left_out in ["extra_records", "extra_records_path"] {
            let text = uncommented(left_out);
            let config = Config::from_toml(&text).unwrap_or_else(|e| panic!("{e:#}\n{text}"));
            let dns = &config.dns;
            assert_eq!(
                dns.extra_records.is_empty(),
                dns.extra_records_path.is_some()
            );
            assert_eq!(dns.override_local_dns, Some(true));
            assert!(dns.certificates.enabled && dns.certificates.names_a_provider());
            assert!(dns.nameservers.global.is_some() && dns.nameservers.split.is_some());
            assert!(config.metrics_listen_addr.is_some());
            assert_eq!(config.trusted_proxies.len(), 2);
            assert!(config.node.routes.ha.enabled().is_some());
            assert!(config.web.session_idle_timeout.is_some());
            assert_eq!(config.login_providers().count(), 2);
            assert!(!config.oidc.unwrap().extra_params.is_empty());
            assert!(config.derp.server.ipv6.is_some());
            assert!(config.derp.regions[0].nodes[0].ipv6.is_some());
        }
    }

    #[test]
    fn an_empty_section_means_the_same_as_none() {
        let with = |section: &str| {
            Config::from_toml(&format!(
                "server_url = \"https://rs.example.com\"\n{section}"
            ))
            .unwrap_or_else(|e| panic!("{section}: {e:#}"))
        };
        for section in [
            "log",
            "prefixes",
            "dns",
            "dns.nameservers",
            "dns.certificates",
            "derp",
            "derp.server",
            "node",
            "node.ephemeral",
            "node.routes",
            "node.routes.ha",
            "policy",
            "logtail",
            "taildrop",
            "auto_update",
            "api",
            "web",
        ] {
            assert_eq!(with(&format!("[{section}]")), with(""), "{section}");
        }
    }

    #[test]
    #[cfg(feature = "derp-url")]
    fn tailscales_relays_are_the_default_only_without_relays_of_your_own() {
        const REGION: &str = "[[derp.regions]]\nid = 900\ncode = \"home\"\nname = \"Home\"\n\
            [[derp.regions.nodes]]\nname = \"900a\"\nhost_name = \"derp.example.com\"\n\
            derp_port = 443\n";
        let with = |derp: &str| {
            let text = format!("server_url = \"https://ts.example.com\"\n{derp}");
            Config::from_toml(&text).unwrap()
        };
        let tailscale = default_derp_urls();
        assert_eq!(fetched_urls(&with("")), tailscale);
        let interval = with("[derp]\nrefresh_interval = \"1h\"");
        assert_eq!(fetched_urls(&interval), tailscale);

        // A server with its own relays announces only those...
        let own = with(REGION);
        assert_eq!(own.derp.regions.len(), 1);
        assert!(fetched_urls(&own).is_empty());
        // Also when it got them after the file was read.
        let mut changed = with("");
        changed.derp.regions = own.derp.regions.clone();
        assert!(fetched_urls(&changed).is_empty());
        // ...unless it asks for fetched ones as well.
        let both = with(&format!(
            "[derp]\nurls = [\"https://controlplane.tailscale.com/derpmap/default\"]\n{REGION}"
        ));
        assert_eq!(
            (fetched_urls(&both), both.derp.regions.len()),
            (tailscale, 1)
        );
    }

    #[test]
    #[cfg(feature = "derp-server")]
    fn the_embedded_relay_is_off_by_default_and_announced_at_the_server_url() {
        let with =
            |url: &str, derp: &str| Config::from_toml(&format!("server_url = \"{url}\"\n{derp}"));
        let off = with("https://ts.example.com", "").unwrap().derp;
        assert!(!off.server.enabled);
        assert_eq!(off.server, DerpServer::default());

        let on = with("https://ts.example.com", "[derp.server]\nenabled = true")
            .unwrap()
            .derp;
        assert!(
            on.server.verify_clients,
            "an open relay has to be asked for"
        );
        assert_eq!(on.server.stun_listen_addr.port(), 3478);
        let region = on.server.region("https://ts.example.com").unwrap();
        assert_eq!((region.id, region.code.as_str()), (999, "rustscale"));
        let node = &region.nodes[0];
        assert_eq!(
            (node.host_name.as_str(), node.derp_port, node.stun_port),
            ("ts.example.com", 443, Some(3478))
        );

        // The port of the URL, or the scheme's.
        let port = |url: &str| on.server.region(url).unwrap().nodes[0].derp_port;
        assert_eq!(port("https://ts.example.com:8443/"), 8443);
        assert_eq!(port("http://ts.example.com"), 80);
        assert_eq!(port("http://ts.example.com:8080"), 8080);
        let v6 = on.server.region("https://[2001:db8::1]:8443").unwrap();
        assert_eq!(v6.nodes[0].host_name, "2001:db8::1");

        let custom = with(
            "https://ts.example.com",
            "[derp.server]\nenabled = true\nregion_id = 901\nregion_code = \"home\"\n\
             stun_listen_addr = \"[::]:3479\"\nverify_clients = false\n\
             ipv4 = \"203.0.113.10\"\nipv6 = \"2001:db8::10\"\n\
             private_key_path = \"/tmp/derp.key\"",
        )
        .unwrap()
        .derp
        .server;
        let node = &custom.region("https://ts.example.com").unwrap().nodes[0];
        assert_eq!(node.name, "901a");
        assert_eq!(node.stun_port, Some(3479));
        assert_eq!(node.ipv4, Some("203.0.113.10".parse().unwrap()));
        assert_eq!(node.ipv6, Some("2001:db8::10".parse().unwrap()));
        assert!(!custom.verify_clients);
    }

    #[test]
    #[cfg(feature = "derp-server")]
    fn embedded_relay_settings_that_cannot_work_are_refused() {
        const REGION: &str = "[[derp.regions]]\nid = 999\ncode = \"home\"\nname = \"Home\"\n\
            [[derp.regions.nodes]]\nname = \"999a\"\nhost_name = \"derp.example.com\"\n\
            derp_port = 443\n";
        let error = |url: &str, derp: &str| {
            Config::from_toml(&format!("server_url = \"{url}\"\n{derp}"))
                .unwrap_err()
                .to_string()
        };
        let on = "[derp.server]\nenabled = true\n";
        let url = "https://ts.example.com";
        assert!(error(url, &format!("{on}region_id = 0")).contains("region_id"));
        assert!(error(url, &format!("{on}region_code = \" \"")).contains("region_code"));
        assert!(
            error(url, &format!("{on}stun_listen_addr = \"0.0.0.0:0\"")).contains("fixed port")
        );
        // Two regions with one id: nodes would get only one of them.
        assert!(error(url, &format!("{REGION}{on}")).contains("also the id"));
        assert!(error("not a url", on).contains("server_url"));
        assert!(Config::from_toml(&format!("server_url = \"{url}\"\n{on}typo = 1")).is_err());
        // None of it matters while the relay is off.
        let off = format!("server_url = \"{url}\"\n{REGION}[derp.server]\nregion_id = 999");
        assert!(Config::from_toml(&off).is_ok());
    }

    /// The server's own relay is a relay of your own: with it, Tailscale's
    /// are announced only when the config names them.
    #[test]
    #[cfg(all(feature = "derp-server", feature = "derp-url"))]
    fn enabling_the_embedded_relay_stops_the_default_fetch_of_tailscales_relays() {
        let with = |derp: &str| {
            let text = format!("server_url = \"https://ts.example.com\"\n{derp}");
            fetched_urls(&Config::from_toml(&text).unwrap())
        };
        assert!(with("[derp.server]\nenabled = true").is_empty());
        assert_eq!(with("[derp.server]\nenabled = false"), default_derp_urls());
        let both = "[derp]\nurls = [\"https://controlplane.tailscale.com/derpmap/default\"]\n\
            [derp.server]\nenabled = true";
        assert_eq!(with(both), default_derp_urls());
    }

    #[test]
    #[cfg(feature = "derp-url")]
    fn fetching_derp_maps_can_be_turned_off_or_pointed_elsewhere() {
        let with = |derp: &str| {
            let text = format!("server_url = \"https://ts.example.com\"\n[derp]\n{derp}");
            fetched(&Config::from_toml(&text)?)
        };
        assert!(with("urls = []").unwrap().urls.is_empty());
        let two = r#"urls = ["https://derp.example.com/map.json", "http://127.0.0.1:8080/map"]"#;
        assert_eq!(with(two).unwrap().urls.len(), 2);
        let err = with(r#"urls = ["derp.example.com/map"]"#).unwrap_err();
        assert!(format!("{err:#}").contains("derp.urls"), "{err:#}");
        assert!(with(r#"urls = ["https://user:pw@example.com/map"]"#).is_err());
        let err = with(r#"urls = ["http://derp.example.com/map"]"#).unwrap_err();
        assert!(format!("{err:#}").contains("plain http"), "{err:#}");

        let interval = |text: &str| with(&format!("refresh_interval = \"{text}\""));
        assert_eq!(interval("1d").unwrap().every, Duration::from_secs(86_400));
        assert!(interval("1m").is_ok());
        let err = interval("59s").unwrap_err().to_string();
        assert!(err.contains("at least 1m"), "{err}");
        let err = interval("3 hours").unwrap_err().to_string();
        assert!(err.contains("invalid duration"), "{err}");
    }

    /// The keys of `[derp]` that say what is fetched are the plugin's,
    /// and the section still takes no key that nobody reads.
    #[test]
    fn a_section_of_the_servers_takes_only_the_keys_that_something_reads() {
        let with = |derp: &str| {
            let text = format!("server_url = \"https://ts.example.com\"\n[derp]\n{derp}");
            crate::plugins::Extensions::build(&Config::from_toml(&text)?, &[]).map(drop)
        };
        for unread in ["urlz = []", "refresh = \"1h\"", "secret = \"hunter2\""] {
            let error = format!("{:#}", with(unread).unwrap_err());
            assert!(!error.contains("hunter2"), "{error}");
            assert!(error.contains("nothing in this build"), "{error}");
        }
        // A build that cannot fetch DERP maps takes a file that asks
        // for none.
        #[cfg(not(feature = "derp-url"))]
        {
            let error = with("urls = [\"https://example.com/map\"]").unwrap_err();
            assert!(error.to_string().contains("derp-url"), "{error}");
            assert!(with("").is_ok());
            // The interval is checked as in a build that fetches.
            for wrong in ["\"1s\"", "\"3 hours\"", "5"] {
                assert!(with(&format!("refresh_interval = {wrong}")).is_err());
            }
        }
        assert!(with("urls = []\nrefresh_interval = \"1h\"").is_ok());
    }

    #[test]
    fn store_backends_parse() {
        let with_store = |store: &str| {
            Config::from_toml(&format!(
                "server_url = \"http://x\"\n[store]\n{store}\n[derp]\nurls = []\n"
            ))
        };
        let sqlite = with_store("backend = \"sqlite\"\npath = \"/data/rs.db\"").unwrap();
        assert_eq!(sqlite.store.backend, StoreBackend::Sqlite);
        assert!(database_of(&sqlite).contains("\"/data/rs.db\""));
        let sqlite = with_store("backend = \"sqlite\"").unwrap();
        assert!(database_of(&sqlite).contains("\"/var/lib/rustscale/db.sqlite\""));
        let memory = with_store("backend = \"memory\"").unwrap();
        assert_eq!(memory.store.backend, StoreBackend::Memory);
        assert_eq!(database_of(&memory), "Memory");
        let plugin = with_store("backend = \"plugin\"").unwrap();
        assert_eq!(plugin.store.backend, StoreBackend::Plugin);
        assert!(with_store("backend = \"postgres\"").is_err());

        // A path only makes sense for a backend that has a file, and a
        // key that no kind of database reads is a mistake.
        let refused = |store: &str| {
            let config = with_store(store).unwrap();
            let error = crate::plugins::Extensions::build(&config, &[]).unwrap_err();
            format!("{error:#}")
        };
        let error = refused("backend = \"memory\"\npath = \"/data/rs.db\"");
        assert!(error.contains("store.path is the file of"), "{error}");
        let error = refused("pth = \"/data/rs.db\"");
        assert!(error.contains("store.pth, which nothing"), "{error}");
    }

    #[test]
    fn address_allocation_is_sequential_or_random() {
        let with = |allocation: &str| {
            Config::from_toml(&format!(
                "server_url = \"http://x\"\n[prefixes]\nallocation = \"{allocation}\"\n"
            ))
        };
        let default = Config::from_toml("server_url = \"http://x\"").unwrap();
        assert_eq!(default.prefixes.allocation, Allocation::Random);
        assert_eq!(
            with("sequential").unwrap().prefixes.allocation,
            Allocation::Sequential
        );
        assert_eq!(
            with("random").unwrap().prefixes.allocation,
            Allocation::Random
        );
        assert!(with("lucky").is_err());
    }

    #[test]
    fn log_level_and_format_are_read_from_the_config() {
        let default = Config::from_toml("server_url = \"http://x\"").unwrap();
        assert_eq!(default.log.level, LogLevel::Info);
        assert_eq!(default.log.format, LogFormat::Text);
        let cfg = Config::from_toml(
            "server_url = \"http://x\"\n[log]\nlevel = \"debug\"\nformat = \"json\"\n",
        )
        .unwrap();
        assert_eq!(cfg.log.level.as_str(), "debug");
        assert_eq!(cfg.log.format, LogFormat::Json);
        for bad in ["level = \"loud\"", "format = \"xml\"", "colour = true"] {
            let text = format!("server_url = \"http://x\"\n[log]\n{bad}\n");
            assert!(Config::from_toml(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn admin_socket_permission_is_an_octal_file_mode() {
        let with = |mode: &str| {
            Config::from_toml(&format!(
                "server_url = \"http://x\"\nadmin_socket_permission = {mode}\n"
            ))
        };
        let default = Config::from_toml("server_url = \"http://x\"").unwrap();
        assert_eq!(default.admin_socket_permission, SocketMode(0o660));
        assert_eq!(
            with("\"0770\"").unwrap().admin_socket_permission,
            SocketMode(0o770)
        );
        assert_eq!(
            with("\"600\"").unwrap().admin_socket_permission,
            SocketMode(0o600)
        );
        // A number would be read as decimal: 660 is not mode 0660.
        for bad in [
            "660",
            "\"0888\"",
            "\"1777\"",
            "\"rw-rw----\"",
            "\"\"",
            "\"+660\"",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn trusted_proxies_are_addresses_and_ranges() {
        let with = |list: &str| {
            Config::from_toml(&format!(
                "server_url = \"https://rs.example.com\"\ntrusted_proxies = {list}"
            ))
            .map(|config| config.trusted_proxies)
        };
        let nets =
            |list: &[&str]| -> Vec<IpNet> { list.iter().map(|net| net.parse().unwrap()).collect() };
        assert_eq!(
            with(r#"["127.0.0.1", "::1", "10.1.2.3/16"]"#).unwrap(),
            nets(&["127.0.0.1/32", "::1/128", "10.1.0.0/16"])
        );
        for bad in ["proxy.example", "10.0.0.0/33", "0.0.0.0/0", "::/0", ""] {
            let error = with(&format!("[{bad:?}]")).unwrap_err().to_string();
            assert!(error.contains(&format!("{bad:?}")), "{error}");
        }
    }

    #[test]
    fn metrics_listen_addr_is_an_address_and_port() {
        let with = |value: &str| {
            Config::from_toml(&format!(
                "server_url = \"https://rs.example.com\"\nmetrics_listen_addr = {value}"
            ))
        };
        assert_eq!(
            with("\"127.0.0.1:9090\"").unwrap().metrics_listen_addr,
            Some(SocketAddr::from(([127, 0, 0, 1], 9090)))
        );
        assert_eq!(
            with("\"[::1]:9090\"").unwrap().metrics_listen_addr,
            Some("[::1]:9090".parse().unwrap())
        );
        for bad in ["\"\"", "\"localhost\"", "\":9090\"", "9090", "true"] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    /// Whether new devices wait for approval is a setting of the
    /// tailnet, kept in the store. Headscale's key for it is refused, so
    /// that nobody runs a server believing it makes devices wait.
    #[test]
    fn the_config_file_does_not_say_whether_new_devices_wait() {
        let config = "server_url = \"https://rs.example.com\"\n[node]\ndevice_approval = true";
        let refused = Config::from_toml(config).unwrap_err().to_string();
        assert!(refused.contains("device_approval"), "{refused}");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err =
            Config::from_toml("server_url = \"http://x\"\nlisten_adr = \"0.0.0.0:1\"").unwrap_err();
        assert!(err.to_string().contains("listen_adr"), "{err}");
    }

    #[test]
    fn web_section_defaults_to_tailscales_session_and_checks_its_durations() {
        let base = "server_url = \"http://localhost\"\n";
        let cfg = Config::from_toml(base).unwrap();
        assert!(cfg.web.enabled);
        assert_eq!(cfg.web.session_lifetime, Duration::from_secs(30 * 86_400));
        assert_eq!(cfg.web.session_idle_timeout, None);

        let web = |body: &str| Config::from_toml(&format!("{base}[web]\n{body}")).map(|c| c.web);
        let set = web("enabled = false\nsession_lifetime = \"12h\"\nsession_idle_timeout = \"5m\"");
        let set = set.unwrap();
        assert!(!set.enabled);
        assert_eq!(set.session_lifetime, Duration::from_secs(12 * 3600));
        assert_eq!(set.session_idle_timeout, Some(Duration::from_secs(300)));

        for bad in [
            "session_lifetime = \"4m\"",
            "session_lifetime = \"0s\"",
            "session_lifetime = \"forever\"",
            "session_idle_timeout = \"1m\"",
            "session_idle_timeout = \"0s\"",
            "session_lifetime = \"1h\"\nsession_idle_timeout = \"2h\"",
            "sessions = 3",
        ] {
            assert!(web(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn durations_parse_with_units() {
        assert_eq!(parse_duration_secs("90s").unwrap(), 90);
        assert_eq!(parse_duration_secs("30m").unwrap(), 1800);
        assert_eq!(parse_duration_secs("1h").unwrap(), 3600);
        assert_eq!(parse_duration_secs("7d").unwrap(), 604_800);
        assert_eq!(parse_duration_secs("2w").unwrap(), 1_209_600);
        for bad in [
            "",
            "10",
            "h",
            "1.5h",
            "-1h",
            "1 h",
            "1y",
            "99999999999999999999s",
            "18446744073709551615w",
        ] {
            assert!(
                parse_duration_secs(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }
}

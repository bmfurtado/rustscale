//! Plugins from outside rustscale that a build was given: which of them
//! the configuration file switches on, and what they add to the server.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::Context;
use rustscale_plugin_api::types::ProviderIdentity;
use rustscale_plugin_api::{
    AuthDecision, AuthProvider, DerpSource, DnsProvider, Extension, InteractiveAuth, OpenStore,
    Plugin, PluginError, PluginResult, RegistrationRequest, Service, StateCtx, async_trait,
};

use crate::config::{Config, StoreBackend};
use crate::login::{check_providers, is_provider_name};

/// What the plugins of the configuration file add to the server.
#[derive(Debug, Default)]
pub(crate) struct Extensions {
    pub login: Vec<Arc<dyn InteractiveAuth>>,
    pub registration: Vec<Arc<dyn AuthProvider>>,
    pub relays: Vec<Arc<dyn DerpSource>>,
    /// There is one in a server with `dns.certificates`.
    pub dns: Option<Arc<dyn DnsProvider>>,
    pub dns_propagation: Option<Arc<dyn rustscale_plugin_api::DnsPropagation>>,
    /// Every server has one: rustscale's own, or the one of the plugin
    /// in `store_from`.
    pub store: Option<Arc<dyn OpenStore>>,
    pub store_from: Option<String>,
    /// Each with the name of its plugin. Only a server that serves
    /// starts them.
    pub services: Vec<(String, Arc<dyn Service>)>,
}

/// rustscale's own plugins, which every server has before the ones its
/// build adds. Each reads keys of the configuration file's own sections
/// (see [`Plugin::reads`]), and does nothing in a server whose file asks
/// for nothing of it.
pub(crate) fn own() -> Vec<Arc<dyn Plugin>> {
    vec![
        Arc::new(rustscale_store_sqlite::SqlitePlugin),
        Arc::new(rustscale_store_memory::MemoryPlugin),
        #[cfg(feature = "oidc")]
        Arc::new(rustscale_auth_oidc::OidcPlugin),
        #[cfg(not(feature = "oidc"))]
        Arc::new(NoOidc),
        #[cfg(feature = "derp-url")]
        Arc::new(rustscale_derp_url::DerpUrl),
        #[cfg(not(feature = "derp-url"))]
        Arc::new(NoDerpUrl),
        #[cfg(feature = "certificates")]
        Arc::new(rustscale_dns_propagation::Propagation),
        #[cfg(feature = "certificates")]
        Arc::new(rustscale_dns_rfc2136::Rfc2136Plugin),
        #[cfg(not(feature = "certificates"))]
        Arc::new(NoCertificates),
    ]
}

/// Stands where the plugin that fetches DERP maps would, in a build
/// without it: a file written for any build may say that nothing is
/// fetched, and one that asks for maps is told why it gets none.
#[cfg(not(feature = "derp-url"))]
#[derive(Debug)]
struct NoDerpUrl;

#[cfg(not(feature = "derp-url"))]
impl Plugin for NoDerpUrl {
    fn name(&self) -> &'static str {
        "derp-url"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn reads(&self) -> &'static [&'static str] {
        &["derp.urls", "derp.refresh_interval"]
    }

    fn build(&self, settings: &rustscale_plugin_api::Settings) -> PluginResult<Vec<Extension>> {
        use rustscale_plugin_api::PluginError;
        #[derive(Default, serde::Deserialize)]
        #[serde(default)]
        struct Derp {
            urls: Vec<String>,
            refresh_interval: Option<String>,
        }
        #[derive(Default, serde::Deserialize)]
        #[serde(default)]
        struct File {
            derp: Derp,
        }
        let Derp {
            urls,
            refresh_interval,
        } = settings.parse::<File>()?.derp;
        // Checked as the plugin checks it, so that a file is right or
        // wrong for every build alike.
        if let Some(text) = refresh_interval {
            let interval = rustscale_plugin_api::parse_duration(&text).map_err(|e| {
                PluginError::Invalid(format!(
                    "derp.refresh_interval: invalid duration {text:?} ({e}): \
                     expected e.g. 90s, 30m, 3h or 7d"
                ))
            })?;
            if interval < std::time::Duration::from_secs(60) {
                let error = "derp.refresh_interval must be at least 1m";
                return Err(PluginError::Invalid(error.to_owned()));
            }
        }
        match urls.is_empty() {
            true => Ok(Vec::new()),
            false => Err(PluginError::Invalid(
                "derp.urls is set, but this rustscale was built without the `derp-url` \
                 feature and cannot fetch DERP maps"
                    .to_owned(),
            )),
        }
    }
}

/// What rustscale's own plugin that tells when a DNS record can be seen
/// is called.
const OWN_PROPAGATION: &str = "dns-propagation";

/// The names of rustscale's own plugins that are kinds of database.
const OWN_STORES: [&str; 2] = ["store-sqlite", "store-memory"];

/// Whether a plugin that reads `named` reads `key` of the file: a key
/// that is a table stands for all of it.
fn is_read(named: &str, key: &str) -> bool {
    key.strip_prefix(named)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// Stands where the plugins for nodes' certificates would, in a build
/// without them: it takes the settings they would, and a file that
/// turns certificates on is told why it gets none.
#[cfg(not(feature = "certificates"))]
#[derive(Debug)]
struct NoCertificates;

#[cfg(not(feature = "certificates"))]
impl Plugin for NoCertificates {
    fn name(&self) -> &'static str {
        "dns-certificates"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn reads(&self) -> &'static [&'static str] {
        &[
            "dns.certificates.enabled",
            "dns.certificates.provider",
            "dns.certificates.resolvers",
        ]
    }

    fn build(&self, settings: &rustscale_plugin_api::Settings) -> PluginResult<Vec<Extension>> {
        use rustscale_plugin_api::PluginError;
        use serde::Deserialize;
        // As the plugins read them, so that a file is right or wrong
        // for every build alike.
        #[derive(Deserialize)]
        #[serde(tag = "name", rename_all = "lowercase", deny_unknown_fields)]
        #[allow(dead_code)]
        enum Provider {
            Rfc2136 {
                server: String,
                key_name: String,
                key_algorithm: Option<String>,
                key_path: std::path::PathBuf,
            },
        }
        #[derive(Default, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        #[allow(dead_code)]
        struct Certificates {
            enabled: bool,
            provider: Option<Provider>,
            resolvers: Vec<String>,
        }
        #[derive(Default, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        struct Dns {
            certificates: Certificates,
        }
        #[derive(Default, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        struct File {
            dns: Dns,
        }
        match settings.parse::<File>()?.dns.certificates.enabled {
            false => Ok(Vec::new()),
            true => Err(PluginError::Invalid(
                "dns.certificates is enabled, but this build of rustscale leaves \
                 certificates out (the `certificates` feature)"
                    .to_owned(),
            )),
        }
    }
}

/// Stands where the plugin of the OIDC providers would, in a build
/// without it: a file that has one is told why it gets none.
#[cfg(not(feature = "oidc"))]
#[derive(Debug)]
struct NoOidc;

#[cfg(not(feature = "oidc"))]
impl Plugin for NoOidc {
    fn name(&self) -> &'static str {
        "auth-oidc"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn reads(&self) -> &'static [&'static str] {
        &["oidc", "oidc_providers"]
    }

    fn build(&self, settings: &rustscale_plugin_api::Settings) -> PluginResult<Vec<Extension>> {
        let file = settings.parse::<serde_json::Map<String, serde_json::Value>>()?;
        // An empty list of providers is none, in every build.
        let none = |more: &serde_json::Value| more.as_array().is_some_and(Vec::is_empty);
        let any = file.contains_key("oidc") || file.get("oidc_providers").is_some_and(|m| !none(m));
        match !any {
            true => Ok(Vec::new()),
            false => Err(PluginError::Invalid(
                "the config has an OIDC provider, but this rustscale was built without OIDC \
                 (the `oidc` feature)"
                    .to_owned(),
            )),
        }
    }
}

impl Extensions {
    /// Build rustscale's own plugins and then those of `added`, the ones
    /// this build was given, that `config` has a section for, in the
    /// order the program lists them.
    pub(crate) fn build(config: &Config, added: &[Arc<dyn Plugin>]) -> anyhow::Result<Self> {
        Self::build_from(config, own(), added, true)
    }

    /// As [`Self::build`], for a command that works on the database of a
    /// server that is stopped. It needs the database and nothing that a
    /// server needs besides: not the key of a DNS provider, which the
    /// one who runs the command may not be able to read.
    pub(crate) fn build_for_command(
        config: &Config,
        added: &[Arc<dyn Plugin>],
    ) -> anyhow::Result<Self> {
        Self::build_from(config, own(), added, false)
    }

    /// As [`Self::build`], with `own` as rustscale's own plugins. A
    /// build that is not `to_serve` passes over what is wrong with
    /// their settings.
    fn build_from(
        config: &Config,
        own: Vec<Arc<dyn Plugin>>,
        added: &[Arc<dyn Plugin>],
        to_serve: bool,
    ) -> anyhow::Result<Self> {
        // Only rustscale's own read keys of the file: one from outside
        // would run in every server unasked, could take any setting,
        // and could claim a section's keys so that none is refused.
        if let Some(plugin) = added.iter().find(|p| !p.reads().is_empty()) {
            let name = plugin.name();
            anyhow::bail!(
                "the plugin {name:?} of this build reads keys of the configuration file \
                 (`Plugin::reads`), which only rustscale's own plugins may; its settings \
                 belong in [plugins.{name}]"
            );
        }
        let available = Vec::from_iter(own.into_iter().chain(added.iter().cloned()));
        let mut names = BTreeSet::new();
        for plugin in &available {
            let name = plugin.name();
            anyhow::ensure!(
                is_provider_name(name),
                "a plugin in this build is called {name:?}; a name has only lower-case \
                 letters, digits and `-`"
            );
            anyhow::ensure!(
                names.insert(name),
                "two plugins in this build are called {name:?}"
            );
        }
        // Those whose settings are a section of their own.
        let with_section = available.iter().filter(|p| p.reads().is_empty());
        let with_section = BTreeSet::from_iter(with_section.map(|p| p.name()));
        if let Some(missing) = config.plugins.keys().find(|k| !names.contains(k.as_str())) {
            let has = match with_section.is_empty() {
                true => "no plugins".to_owned(),
                false => Vec::from_iter(with_section).join(", "),
            };
            anyhow::bail!(
                "the configuration has [plugins.{missing}], but this build of rustscale has \
                 no plugin of that name (it has {has}); see docs/plugins.md"
            );
        }
        for plugin in &available {
            let (name, reads) = (plugin.name(), plugin.reads());
            anyhow::ensure!(
                reads.is_empty() || !config.plugins.contains_key(name),
                "the configuration has [plugins.{name}], but the settings of {name} are {}",
                reads.join(", ")
            );
        }
        // A section of the server's own takes no key that nobody reads.
        for key in config.keys_for_plugins() {
            let mut read = available.iter().flat_map(|p| p.reads());
            anyhow::ensure!(
                read.any(|named| is_read(named, &key)),
                "the configuration has {key}, which nothing in this build of rustscale reads"
            );
        }

        let mut all = Self::default();
        let mut dns_from = None;
        let mut propagation_from = None;
        let mut store_from = None;
        // What is wrong with the settings of one of rustscale's own is
        // said last: a plugin that takes its place, such as another DNS
        // provider, is the mistake to mend first.
        let mut own_errors = Vec::new();
        // How many login providers are rustscale's own: they come first.
        let mut own_logins = 0;
        for plugin in &available {
            let name = plugin.name();
            // Only rustscale's own read keys, and they come first.
            let ours = !plugin.reads().is_empty();
            let added = match plugin.reads() {
                [] => {
                    let Some(settings) = config.plugins.get(name) else {
                        continue;
                    };
                    let added = plugin.build(settings);
                    added.with_context(|| format!("[plugins.{name}]"))?
                }
                // The plugin names the setting that is wrong.
                keys => {
                    let settings = config.keys(name, keys).map_err(|key| {
                        anyhow::anyhow!(
                            "the plugin {name:?} reads {key} of the configuration file, \
                             which the server does not give to plugins"
                        )
                    })?;
                    match plugin.build(&settings) {
                        Ok(added) => added,
                        Err(error) => {
                            own_errors.push((name, error));
                            continue;
                        }
                    }
                }
            };
            for extension in added {
                match extension {
                    Extension::Login(provider) => {
                        own_logins += usize::from(ours);
                        all.login.push(provider);
                    }
                    Extension::Registration(provider) => all.registration.push(provider),
                    Extension::Relays(source) => all.relays.push(source),
                    // The provider of the configuration file. A
                    // plugin's beside it is refused below.
                    Extension::Dns(provider) if ours => all.dns = Some(provider),
                    Extension::Dns(provider) => {
                        if let Some(other) = dns_from.replace(name) {
                            anyhow::bail!(
                                "[plugins.{other}] and [plugins.{name}] both write DNS records, \
                                 and a server has one DNS provider"
                            );
                        }
                        all.dns = Some(provider);
                    }
                    // rustscale's own look at the zone's nameservers
                    // gives way to a plugin's.
                    Extension::DnsPropagation(check) if ours => all.dns_propagation = Some(check),
                    Extension::DnsPropagation(check) => {
                        if let Some(other) = propagation_from.replace(name) {
                            anyhow::bail!(
                                "[plugins.{other}] and [plugins.{name}] both tell when DNS \
                                 records can be seen, and a server has one that does"
                            );
                        }
                        all.dns_propagation = Some(check);
                    }
                    // The kind of database the configuration names.
                    Extension::Store(store) if ours => all.store = Some(store),
                    Extension::Store(store) => {
                        if let Some(other) = store_from.replace(name) {
                            anyhow::bail!(
                                "[plugins.{other}] and [plugins.{name}] both add a database, \
                                 and a server has one"
                            );
                        }
                        all.store = Some(store);
                    }
                    Extension::Service(service) => all.services.push((name.to_owned(), service)),
                    other => anyhow::bail!(
                        "[plugins.{name}] adds something this version of rustscale does not \
                         know: {other:?}"
                    ),
                }
            }
        }
        if let Some(name) = dns_from {
            anyhow::ensure!(
                !config.dns.certificates.names_a_provider(),
                "[plugins.{name}] writes DNS records, and so does \
                 [dns.certificates.provider]; leave one of them out"
            );
            if !config.dns.certificates.enabled {
                tracing::warn!(
                    "[plugins.{name}] writes DNS records for certificates, but \
                     dns.certificates is not enabled"
                );
            }
        }
        // Said in the configuration, because there is a default: a server
        // must not start on an empty database of another kind unnoticed.
        all.store_from = store_from.map(str::to_owned);
        match (store_from, config.store.backend) {
            (None, StoreBackend::Plugin) => anyhow::bail!(
                "[store] has backend = \"plugin\", but none of the plugins with a section \
                 adds a database"
            ),
            (Some(_), StoreBackend::Plugin) | (None, _) => {}
            (Some(name), _) => anyhow::bail!(
                "[plugins.{name}] adds a database; set backend = \"plugin\" in [store] to \
                 use it, or leave the plugin's section out"
            ),
        }
        let from_plugins = &all.login[own_logins..];
        let own_logins = config.login_names();
        for provider in from_plugins {
            let name = provider.name();
            anyhow::ensure!(
                own_logins.iter().all(|own| *own != name),
                "a plugin's login provider is called {name:?}, as is one of the \
                 configuration's own"
            );
        }
        check_providers(&config.server_url, &all.login)?;
        for provider in from_plugins {
            let name = provider.name();
            // It could sign people in as users that are not its own.
            if let Some(issuer) = claimed_issuer(config, &**provider) {
                anyhow::bail!(
                    "a plugin's login provider, {name:?}, vouches for the users of {issuer:?}, \
                     which are not its own"
                );
            }
        }
        // rustscale's own look at a zone's nameservers is not needed
        // where a plugin's takes its place, so it does not matter there
        // that it cannot be set up. Settings that are wrong still do.
        if propagation_from.is_some() {
            own_errors.retain(|(name, error)| {
                *name != OWN_PROPAGATION || matches!(error, PluginError::Invalid(_))
            });
        }
        // A command works on the database, so what is wrong with the
        // settings of that is said to it too.
        if !to_serve {
            own_errors.retain(|(name, _)| OWN_STORES.contains(name));
        }
        if let Some((_, error)) = own_errors.into_iter().next() {
            return Err(error.into());
        }
        if !to_serve {
            return Ok(all);
        }
        anyhow::ensure!(
            !config.dns.certificates.enabled || all.dns.is_some(),
            "dns.certificates is enabled without a [dns.certificates.provider], and no plugin \
             is one: the server needs one to publish the DNS records that prove a node holds \
             its name"
        );
        Ok(all)
    }
}

/// Refuses what is, or was meant to be, a credential of rustscale's own:
/// a mistyped key still holds its secret, which no plugin should get.
/// Asked after the provider of pre-auth keys and before the plugins.
#[derive(Debug)]
pub(crate) struct OwnCredentials;

#[async_trait]
impl AuthProvider for OwnCredentials {
    fn name(&self) -> &'static str {
        "own-credentials"
    }

    async fn authenticate(
        &self,
        _: &StateCtx<'_>,
        request: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        // Pre-auth keys start with the first, and the API's credentials,
        // which are named as Tailscale's are, with the second.
        let own = (request.auth_key.as_deref()).is_some_and(|key| {
            ["rskey-", "tskey-"]
                .iter()
                .any(|own| key.trim().starts_with(own))
        });
        Ok(match own {
            true => AuthDecision::Denied {
                reason: "invalid auth key".into(),
            },
            false => AuthDecision::NotHandled,
        })
    }
}

/// An issuer that `provider`, a plugin's, vouches for although its users
/// belong to rustscale itself or to a provider of the configuration.
fn claimed_issuer<'a>(config: &'a Config, provider: &dyn InteractiveAuth) -> Option<&'a str> {
    let vouches = |issuer: &str| provider.vouches_for(&ProviderIdentity::new(issuer, ""));
    std::iter::once(ProviderIdentity::LOCAL)
        .chain(config.login_issuers())
        .find(|issuer| {
            // With and without the slash it is the same provider.
            let bare = issuer.trim_end_matches('/');
            vouches(issuer) || vouches(bare) || vouches(&format!("{bare}/"))
        })
}

#[cfg(test)]
mod tests {
    use rustscale_core::{RegisterInput, RegisterOutcome};
    use rustscale_noise::ControlKey;
    use rustscale_plugin_api::types::{MachineKey, NodeKey};
    use rustscale_plugin_api::{
        Ctx, Grant, LoginAnswer, LoginOutcome, LoginRequest, LoginStart, Settings,
        StaticDerpSource, Store, StoreOps as _, StorePurpose,
    };
    use rustscale_store_memory::MemoryStore;
    use rustscale_types::Actor;

    use super::*;
    use crate::login::tests::{Site, StubProvider};
    use crate::{AppState, check_config, router};

    /// Adds `adds` and takes any settings.
    #[derive(Debug)]
    struct Fake {
        name: &'static str,
        adds: Vec<Extension>,
    }

    impl Plugin for Fake {
        fn name(&self) -> &'static str {
            self.name
        }
        fn version(&self) -> &'static str {
            "1"
        }
        fn build(&self, _: &Settings) -> PluginResult<Vec<Extension>> {
            Ok(self.adds.clone())
        }
    }

    fn fake(name: &'static str, adds: Vec<Extension>) -> Arc<dyn Plugin> {
        Arc::new(Fake { name, adds })
    }

    /// Every kind of provider, which does nothing but refuse by name.
    #[derive(Debug)]
    struct Provider(&'static str);

    #[async_trait]
    impl InteractiveAuth for Provider {
        fn name(&self) -> &str {
            self.0
        }
        fn vouches_for(&self, _: &ProviderIdentity) -> bool {
            false
        }
        async fn begin(&self, _: &Ctx, _: &LoginRequest) -> PluginResult<LoginStart> {
            unreachable!("no test logs in")
        }
        async fn finish(&self, _: &Ctx, _: LoginAnswer) -> PluginResult<LoginOutcome> {
            unreachable!("no test logs in")
        }
    }

    #[async_trait]
    impl AuthProvider for Provider {
        fn name(&self) -> &'static str {
            self.0
        }
        async fn authenticate(
            &self,
            _: &StateCtx<'_>,
            request: &RegistrationRequest,
        ) -> PluginResult<AuthDecision> {
            let key = request.auth_key.as_deref().unwrap_or("nothing");
            Ok(AuthDecision::Denied {
                reason: format!("{} was shown {key}", self.0),
            })
        }
    }

    /// A DNS zone in memory.
    #[cfg(feature = "certificates")]
    #[derive(Debug, Default)]
    struct Zone(std::sync::Mutex<Vec<rustscale_plugin_api::TxtRecord>>);

    #[cfg(feature = "certificates")]
    #[async_trait]
    impl DnsProvider for Zone {
        fn name(&self) -> &'static str {
            "zone"
        }
        async fn add_txt(
            &self,
            _: &Ctx,
            record: &rustscale_plugin_api::TxtRecord,
        ) -> PluginResult<()> {
            self.0.lock().unwrap().push(record.clone());
            Ok(())
        }
        async fn remove_txt(
            &self,
            _: &Ctx,
            record: &rustscale_plugin_api::TxtRecord,
        ) -> PluginResult<()> {
            self.0.lock().unwrap().retain(|held| held != record);
            Ok(())
        }
    }

    /// A public DNS with nothing at any name, which shows what is written
    /// at once.
    #[cfg(feature = "certificates")]
    #[derive(Debug, Default)]
    struct Empty {
        /// The records it was asked to wait for, and the names it was
        /// asked about.
        waited_for: std::sync::Mutex<Vec<(String, String)>>,
        looked_at: std::sync::Mutex<Vec<String>>,
    }

    #[cfg(feature = "certificates")]
    #[async_trait]
    impl rustscale_plugin_api::DnsPropagation for Empty {
        async fn wait_for_txt(&self, _: &Ctx, name: &str, value: &str) -> PluginResult<()> {
            let asked = (name.to_owned(), value.to_owned());
            self.waited_for.lock().unwrap().push(asked);
            Ok(())
        }
        async fn records_at(
            &self,
            _: &Ctx,
            name: &str,
        ) -> PluginResult<Vec<rustscale_plugin_api::PublicRecord>> {
            self.looked_at.lock().unwrap().push(name.to_owned());
            Ok(Vec::new())
        }
    }

    fn login(name: &'static str) -> Extension {
        Extension::Login(Arc::new(Provider(name)))
    }

    /// A login that works, of the users of `issuer`.
    fn stub(issuer: &'static str) -> Extension {
        Extension::Login(Arc::new(StubProvider {
            issuer,
            vouches_for: issuer,
            ..StubProvider::default()
        }))
    }

    /// Lets devices in as the first user, and with a tag for a
    /// `badge-tagged`.
    #[derive(Debug)]
    struct Badges;

    #[async_trait]
    impl AuthProvider for Badges {
        fn name(&self) -> &'static str {
            "badges"
        }
        async fn authenticate(
            &self,
            ctx: &StateCtx<'_>,
            request: &RegistrationRequest,
        ) -> PluginResult<AuthDecision> {
            let tags = match request.auth_key.as_deref() {
                Some("badge") => BTreeSet::new(),
                Some("badge-tagged") => BTreeSet::from(["tag:server".to_owned()]),
                _ => return Ok(AuthDecision::NotHandled),
            };
            let user = ctx.store().list_users().await?[0].id;
            Ok(AuthDecision::Authorized(Grant {
                tags,
                ..Grant::user(user)
            }))
        }
    }

    /// A device that joins with the credential `key`.
    fn device(machine: u8, key: &str) -> RegisterInput {
        RegisterInput {
            machine_key: MachineKey::from_bytes([machine; 32]),
            node_key: NodeKey::from_bytes([machine; 32]),
            hostname: "printer".into(),
            hostinfo: None,
            auth_key: Some(key.into()),
            expiry: None,
            followup: None,
        }
    }

    #[cfg(feature = "certificates")]
    fn dns() -> Extension {
        Extension::Dns(Arc::<Zone>::default())
    }

    fn config(extra: &str) -> Config {
        let text = format!(
            "server_url = \"https://rs.example.com\"\n{extra}\n[store]\nbackend = \"memory\"\n\
             [derp]\nurls = []\n"
        );
        Config::from_toml(&text).unwrap()
    }

    #[cfg(feature = "certificates")]
    const CERTIFICATES: &str = "[dns]\nbase_domain = \"ts.example.com\"\n\
        [dns.certificates]\nenabled = true\nresolvers = [\"192.0.2.1\"]\n";

    async fn start(config: &Config, plugins: &[Arc<dyn Plugin>]) -> anyhow::Result<AppState> {
        let dir = tempfile::tempdir()?;
        let key = ControlKey::load_or_create(&dir.path().join("noise.key"))?;
        AppState::build(config, Arc::new(key), plugins).await
    }

    #[tokio::test]
    async fn what_a_plugin_adds_reaches_the_server_once_it_is_configured() {
        let relay = serde_json::from_value(serde_json::json!({"regions": [{
            "id": 900, "code": "home", "name": "Home",
            "nodes": [{"name": "900a", "host_name": "derp.example.com", "derp_port": 443}],
        }]}))
        .unwrap();
        let plugins = [fake(
            "all",
            vec![
                login("acme"),
                Extension::Registration(Arc::new(Provider("badge"))),
                Extension::Relays(Arc::new(StaticDerpSource(relay))),
            ],
        )];

        let off = start(&config(""), &plugins).await.unwrap().tailnet;
        assert!(off.plugins().interactive.is_empty());
        assert!(off.derp_map().await.unwrap().regions.is_empty());

        let on = start(&config("[plugins.all]"), &plugins)
            .await
            .unwrap()
            .tailnet;
        assert_eq!(on.plugins().interactive[0].name(), "acme");
        assert_eq!(on.derp_map().await.unwrap().regions[0].id, 900);
        let reason = async |key: &str| {
            let request = RegistrationRequest {
                machine_key: MachineKey::from_bytes([1; 32]),
                node_key: NodeKey::from_bytes([2; 32]),
                hostname: "laptop".into(),
                auth_key: Some(key.into()),
            };
            match on.authenticate(&request).await.unwrap() {
                AuthDecision::Denied { reason } => reason,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(reason("badge-1").await, "badge was shown badge-1");
        // rustscale's own keys never reach a plugin.
        let own = format!("rskey-auth-{}-{}", "a".repeat(12), "b".repeat(64));
        assert_eq!(reason(&own).await, "invalid auth key");
        // Nor do mistyped ones, or credentials of the API.
        for own in [
            &own[..30],
            "rskey-auth-short-x",
            " tskey-client-a-b",
            "tskey-api-a-b",
        ] {
            assert_eq!(reason(own).await, "invalid auth key", "{own}");
        }
    }

    #[tokio::test]
    async fn devices_join_through_a_plugins_login_and_with_its_credential() {
        let adds = vec![
            stub("https://idp.example"),
            Extension::Registration(Arc::new(Badges)),
        ];
        let state = start(&config("[plugins.acme]"), &[fake("acme", adds)])
            .await
            .unwrap();
        let site = Site {
            app: router(state.clone()),
            state,
        };

        // Without a credential: through the plugin's login in a browser.
        let id = site.device(1, "laptop").await;
        let (path, cookie, page) = site.log_in(&id).await;
        assert!(page.body.contains("alice@example.com"), "{}", page.body);
        let form = format!("csrf={}", page.csrf());
        let done = site.send("POST", &path, &cookie, Some(&form)).await;
        assert!(done.status.is_success(), "{}", done.body);
        assert_eq!(site.nodes().await, 1);

        let join = async |machine: u8, key: &str| {
            let input = device(machine, key);
            site.state.tailnet.register(input).await.unwrap()
        };
        match join(2, "badge").await {
            RegisterOutcome::Authorized { user, .. } => assert_eq!(user.unwrap().name, "alice"),
            other => panic!("{other:?}"),
        }
        // A plugin's word gives no tag that the policy does not.
        let policy = r#"{"tagOwners": {"tag:server": []}, "acls": []}"#;
        site.state
            .tailnet
            .set_policy(Actor::Admin, policy)
            .await
            .unwrap();
        match join(3, "badge-tagged").await {
            RegisterOutcome::Denied { reason } => assert!(reason.contains("tag:server")),
            other => panic!("{other:?}"),
        }
        assert_eq!(site.nodes().await, 2);
    }

    #[cfg(feature = "certificates")]
    #[tokio::test]
    async fn a_plugin_can_write_the_dns_records_of_certificates() {
        let zone = Arc::new(Zone::default());
        let adds = vec![
            Extension::Dns(zone.clone()),
            Extension::Registration(Arc::new(Badges)),
        ];
        // Another plugin tells when a record can be seen, in place of
        // rustscale's look at the zone's real nameservers.
        let public = Arc::new(Empty::default());
        let plugins = [
            fake("dns", adds),
            fake("other", vec![dns()]),
            fake("look", vec![Extension::DnsPropagation(public.clone())]),
        ];
        let on = config(&format!("{CERTIFICATES}[plugins.dns]\n[plugins.look]"));
        check_config(&on, &plugins).unwrap();
        let tailnet = start(&on, &plugins).await.unwrap().tailnet;
        let profile = Default::default();
        tailnet
            .create_user(Actor::Admin, "alice", profile)
            .await
            .unwrap();
        let outcome = tailnet.register(device(1, "badge")).await.unwrap();
        assert!(matches!(outcome, RegisterOutcome::Authorized { .. }));
        let name = "_acme-challenge.printer.ts.example.com";
        let device = device(1, "badge");
        let value = "a".repeat(43);
        tailnet
            .publish_challenge(&device.machine_key, &device.node_key, name, "TXT", &value)
            .await
            .unwrap();
        // The server asked the plugin whether the name is in use, and
        // then waited for the record until the plugin saw it.
        assert_eq!(
            *public.looked_at.lock().unwrap(),
            ["printer.ts.example.com"]
        );
        let waited_for = public.waited_for.lock().unwrap().clone();
        assert_eq!(waited_for, [(name.to_owned(), value.clone())]);
        let written = zone.0.lock().unwrap().clone();
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0].name, name);
        assert_eq!(written[0].zone, "ts.example.com");
        tailnet.close_challenges().await;
        assert!(zone.0.lock().unwrap().is_empty());

        let own = "[dns.certificates.provider]\nname = \"rfc2136\"\nserver = \"192.0.2.1\"\n\
                   key_name = \"k\"\nkey_path = \"/none\"\n";
        for (extra, why) in [
            ("[plugins.dns]\n[plugins.other]".to_owned(), "both write"),
            (format!("{own}[plugins.dns]"), "leave one of them out"),
        ] {
            let error = check_config(&config(&format!("{CERTIFICATES}{extra}")), &plugins);
            let error = format!("{:#}", error.unwrap_err());
            assert!(error.contains(why), "{error}");
        }
        // A plugin's own way to tell when a record can be seen takes the
        // place of rustscale's look at the zone's nameservers. A server
        // has one.
        let looks = |name| {
            let look = Extension::DnsPropagation(Arc::new(Empty::default()));
            fake(name, vec![look])
        };
        let with = |extra: &str, more: &[Arc<dyn Plugin>]| {
            let config = config(&format!("{CERTIFICATES}[plugins.dns]\n{extra}"));
            let mut all = vec![plugins[0].clone()];
            all.extend_from_slice(more);
            Extensions::build(&config, &all)
        };
        let ours = with("", &[]).unwrap().dns_propagation.unwrap();
        assert!(
            format!("{ours:?}").contains("AuthoritativeCheck"),
            "{ours:?}"
        );
        let theirs = with("[plugins.look]", &[looks("look")]).unwrap();
        let theirs = format!("{:?}", theirs.dns_propagation.unwrap());
        assert!(theirs.starts_with("Empty"), "{theirs}");
        let two = "[plugins.look]\n[plugins.look-too]";
        let error = with(two, &[looks("look"), looks("look-too")]).unwrap_err();
        assert!(error.to_string().contains("both tell when"), "{error}");

        // Where a plugin's takes its place, it does not matter that
        // rustscale's own cannot be set up, as on a machine that names
        // no resolvers. Settings that are wrong still matter.
        #[derive(Debug)]
        struct NoLook(bool);
        impl Plugin for NoLook {
            fn name(&self) -> &'static str {
                OWN_PROPAGATION
            }
            fn version(&self) -> &'static str {
                "1"
            }
            fn reads(&self) -> &'static [&'static str] {
                &["dns.certificates.resolvers"]
            }
            fn build(&self, _: &rustscale_plugin_api::Settings) -> PluginResult<Vec<Extension>> {
                Err(match self.0 {
                    true => PluginError::Invalid("a wrong resolver".into()),
                    false => PluginError::Backend {
                        plugin: OWN_PROPAGATION,
                        source: "no resolvers".into(),
                    },
                })
            }
        }
        let without_ours = |wrong_settings, extra: &str, more: &[Arc<dyn Plugin>]| {
            let config = config(&format!("{CERTIFICATES}[plugins.dns]\n{extra}"));
            let mut all = vec![plugins[0].clone()];
            all.extend_from_slice(more);
            let mut ours = super::own();
            ours.retain(|plugin| plugin.name() != OWN_PROPAGATION);
            ours.push(Arc::new(NoLook(wrong_settings)));
            Extensions::build_from(&config, ours, &all, true)
        };
        let theirs = without_ours(false, "[plugins.look]", &[looks("look")]).unwrap();
        assert!(theirs.dns_propagation.is_some());
        let error = without_ours(false, "", &[]).unwrap_err();
        assert!(error.to_string().contains("no resolvers"), "{error}");
        let error = without_ours(true, "[plugins.look]", &[looks("look")]).unwrap_err();
        assert!(error.to_string().contains("a wrong resolver"), "{error}");

        // A command that works on a stopped server's database does not
        // need the key of the provider.
        let unreadable = config(&format!("{CERTIFICATES}{own}"));
        let error = Extensions::build(&unreadable, &[]).unwrap_err();
        assert!(error.to_string().contains("key_path /none"), "{error}");
        Extensions::build_for_command(&unreadable, &[]).unwrap();

        // Another plugin does not make up for the missing provider.
        let without = config(&format!("{CERTIFICATES}[plugins.login]"));
        let error = check_config(&without, &[fake("login", vec![login("acme")])]).unwrap_err();
        assert!(
            format!("{error:#}").contains("without a [dns.certificates.provider]"),
            "{error:#}"
        );
    }

    /// A database in memory that notes what it was opened for.
    #[derive(Debug, Default)]
    struct Memory {
        opened: std::sync::Mutex<Vec<StorePurpose>>,
        store: Arc<MemoryStore>,
    }

    #[async_trait]
    impl OpenStore for Memory {
        async fn open(&self, purpose: StorePurpose) -> PluginResult<Arc<dyn Store>> {
            self.opened.lock().unwrap().push(purpose);
            Ok(self.store.clone())
        }
    }

    #[tokio::test]
    async fn a_plugin_can_be_the_database() {
        let memory = Arc::new(Memory::default());
        let plugins = [
            fake("db", vec![Extension::Store(memory.clone())]),
            fake("other", vec![Extension::Store(memory.clone())]),
        ];
        let with = |backend: &str, sections: &str| {
            let text = format!(
                "server_url = \"https://rs.example.com\"\n{sections}\n\
                 [store]\nbackend = {backend:?}\n[derp]\nurls = []\n"
            );
            Config::from_toml(&text).unwrap()
        };
        for (backend, sections, why) in [
            ("plugin", "", "none of the plugins"),
            ("memory", "[plugins.db]", "set backend = \"plugin\""),
            (
                "plugin",
                "[plugins.db]\n[plugins.other]",
                "both add a database",
            ),
        ] {
            let error = check_config(&with(backend, sections), &plugins).unwrap_err();
            assert!(format!("{error:#}").contains(why), "{error:#}");
        }

        let config = with("plugin", "[plugins.db]");
        check_config(&config, &plugins).unwrap();
        assert!(memory.opened.lock().unwrap().is_empty());
        let tailnet = start(&config, &plugins).await.unwrap().tailnet;
        let profile = Default::default();
        tailnet
            .create_user(Actor::Admin, "alice", profile)
            .await
            .unwrap();
        assert_eq!(memory.store.list_users().await.unwrap()[0].name, "alice");

        let stopped = crate::offline::stopped_tailnet(&config, &plugins)
            .await
            .unwrap();
        stopped
            .set_policy(Actor::Admin, r#"{"acls": []}"#)
            .await
            .unwrap();
        assert!(memory.store.policy().await.unwrap().is_some());
        assert_eq!(
            *memory.opened.lock().unwrap(),
            [StorePurpose::Serve, StorePurpose::Command]
        );
    }

    /// A build without OIDC says so to a file with a provider, whoever
    /// reads the file, and takes a file without one.
    #[cfg(not(feature = "oidc"))]
    #[test]
    fn a_build_without_oidc_refuses_a_file_with_a_provider() {
        let with = |top: &str, providers: &str| {
            // Before the first table, for a key that is no table.
            let text = format!(
                "server_url = \"https://rs.example.com\"\n{top}[derp]\nurls = []\n\
                 [store]\nbackend = \"memory\"\n{providers}"
            );
            Config::from_toml(&text).unwrap()
        };
        check_config(&with("", ""), &[]).unwrap();
        check_config(&with("oidc_providers = []\n", ""), &[]).unwrap();
        for providers in [
            "[oidc]\nissuer = \"https://id.example\"\nclient_id = \"id\"\n",
            "[[oidc_providers]]\nname = \"partners\"\nissuer = \"https://p.example\"\n",
        ] {
            let error = check_config(&with("", providers), &[]).unwrap_err();
            assert!(
                format!("{error:#}").contains("built without OIDC"),
                "{error:#}"
            );
        }
    }

    /// The kinds of database rustscale brings come in as plugins that
    /// read `[store]`, for a server and for a command on a stopped one.
    #[tokio::test]
    async fn the_databases_of_rustscale_are_plugins_that_read_the_store_section() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let with = |store: &str| {
            let text = format!(
                "server_url = \"https://rs.example.com\"\n[derp]\nurls = []\n[store]\n{store}\n"
            );
            Config::from_toml(&text).unwrap()
        };
        let offline = |config: Config| async move {
            let stopped = crate::offline::stopped_tailnet(&config, &[]).await;
            stopped.map(|_| ()).map_err(|error| format!("{error:#}"))
        };
        let sqlite = with(&format!("path = {path:?}"));

        // A command makes no database, and checking a file opens none.
        let error = offline(sqlite.clone()).await.unwrap_err();
        assert!(error.starts_with("there is no database at"), "{error}");
        check_config(&sqlite, &[]).unwrap();
        assert!(!path.exists());

        let tailnet = start(&sqlite, &[]).await.unwrap().tailnet;
        tailnet
            .create_user(Actor::Admin, "alice", Default::default())
            .await
            .unwrap();
        drop(tailnet);
        let stopped = crate::offline::stopped_tailnet(&sqlite, &[]).await.unwrap();
        assert_eq!(stopped.plugins().store.list_users().await.unwrap().len(), 1);

        // What is wrong with the settings of the database is said to a
        // command too, unlike what is wrong with the rest.
        let error = offline(with("backend = \"memory\"")).await.unwrap_err();
        assert!(error.contains("keeps nothing"), "{error}");
        let misplaced = format!("backend = \"memory\"\npath = {path:?}");
        let error = offline(with(&misplaced)).await.unwrap_err();
        assert!(error.contains("store.path is the file of"), "{error}");
        let error = check_config(&with(&misplaced), &[]).unwrap_err();
        assert!(format!("{error:#}").contains("store.path"), "{error:#}");

        let memory = start(&with("backend = \"memory\""), &[]).await.unwrap();
        assert!(
            memory
                .tailnet
                .plugins()
                .store
                .list_users()
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// A service that notes what is done to it, and does at its start
    /// what `at_start` says.
    #[derive(Debug, Default)]
    struct Noted {
        log: std::sync::Mutex<Vec<&'static str>>,
        at_start: AtStart,
        host: std::sync::Mutex<Option<rustscale_plugin_api::Host>>,
        /// How often the work it spawns has run.
        runs: std::sync::atomic::AtomicUsize,
    }

    #[derive(Debug, Default, Clone, Copy, PartialEq)]
    enum AtStart {
        #[default]
        Nothing,
        Fail,
        Hang,
        /// Spawn work that fails, then panics, then panics before it
        /// has made its future, then fails for good.
        SpawnWorkThatFails,
        /// Spawn work that ends without an error.
        SpawnWorkThatEnds,
        /// Never come back from `stop`.
        HangAtStop,
    }

    impl Noted {
        fn new(at_start: AtStart) -> Arc<Self> {
            Arc::new(Self {
                at_start,
                ..Self::default()
            })
        }
        fn log(&self) -> Vec<&'static str> {
            self.log.lock().unwrap().clone()
        }
        fn runs(&self) -> usize {
            self.runs.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn host(&self) -> rustscale_plugin_api::Host {
            self.host.lock().unwrap().clone().unwrap()
        }
    }

    #[async_trait]
    impl Service for Noted {
        async fn start(self: Arc<Self>, host: rustscale_plugin_api::Host) -> PluginResult<()> {
            use std::sync::atomic::Ordering::SeqCst;
            self.log.lock().unwrap().push("start");
            *self.host.lock().unwrap() = Some(host.clone());
            let service = self.clone();
            match self.at_start {
                AtStart::Nothing | AtStart::HangAtStop => {}
                AtStart::Fail => {
                    return Err(rustscale_plugin_api::PluginError::Invalid(
                        "no such account".into(),
                    ));
                }
                AtStart::Hang => std::future::pending().await,
                AtStart::SpawnWorkThatFails => host.spawn("poll", move || {
                    let run = service.runs.fetch_add(1, SeqCst);
                    assert!(run != 2, "the third run panics before it has a future");
                    async move {
                        assert!(run != 1, "the second run panics");
                        Err(rustscale_plugin_api::PluginError::Invalid(
                            "the list is gone".into(),
                        ))
                    }
                }),
                AtStart::SpawnWorkThatEnds => host.spawn("once", move || {
                    service.runs.fetch_add(1, SeqCst);
                    async { Ok(()) }
                }),
            }
            Ok(())
        }

        async fn stop(&self, ctx: &rustscale_plugin_api::Ctx) -> PluginResult<()> {
            assert!(ctx.deadline().is_some());
            self.log.lock().unwrap().push("stop");
            if self.at_start == AtStart::HangAtStop {
                std::future::pending::<()>().await;
            }
            Ok(())
        }
    }

    fn service(name: &'static str, service: &Arc<Noted>) -> Arc<dyn Plugin> {
        fake(name, vec![Extension::Service(service.clone())])
    }

    const LIMIT: std::time::Duration = std::time::Duration::from_secs(8);

    #[tokio::test]
    async fn a_service_starts_with_a_server_that_serves_and_stops_with_it() {
        let noted = Noted::new(AtStart::Nothing);
        let plugins = [service("lease", &noted)];
        let config = config("[plugins.lease]");

        // Checking the configuration builds the plugin and starts
        // nothing, and neither does building the server's state.
        check_config(&config, &plugins).unwrap();
        let state = start(&config, &plugins).await.unwrap();
        assert_eq!(noted.log(), [""; 0]);

        state.start_services().await.unwrap();
        assert_eq!(noted.log(), ["start"]);
        // Its word that something changed reaches whoever builds maps.
        let mut changes = state.tailnet.subscribe();
        changes.borrow_and_update();
        let host = noted.host();
        host.changed();
        tokio::time::timeout(LIMIT, changes.changed())
            .await
            .expect("the change was not announced")
            .unwrap();

        let stopping = tokio::spawn(async move { host.stopping().await });
        tokio::task::yield_now().await;
        assert!(!stopping.is_finished());
        state.stop_services(LIMIT).await;
        assert_eq!(noted.log(), ["start", "stop"]);
        tokio::time::timeout(LIMIT, stopping)
            .await
            .unwrap()
            .unwrap();
        // Once only, however often the server is told to stop.
        state.stop_services(LIMIT).await;
        assert_eq!(noted.log(), ["start", "stop"]);
    }

    #[tokio::test]
    async fn a_plugin_without_a_section_has_no_service_started() {
        let noted = Noted::new(AtStart::Nothing);
        let state = start(&config(""), &[service("lease", &noted)])
            .await
            .unwrap();
        state.start_services().await.unwrap();
        state.stop_services(LIMIT).await;
        assert_eq!(noted.log(), [""; 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_service_that_fails_or_hangs_at_its_start_stops_the_start() {
        for (at_start, why) in [
            (AtStart::Fail, "starting plugin bad: invalid"),
            (AtStart::Hang, "plugin bad did not start within 30 seconds"),
        ] {
            let (first, bad, last) = (
                Noted::new(AtStart::Nothing),
                Noted::new(at_start),
                Noted::new(AtStart::Nothing),
            );
            let plugins = [
                service("first", &first),
                service("bad", &bad),
                service("last", &last),
            ];
            let config = config("[plugins.first]\n[plugins.bad]\n[plugins.last]");
            let state = start(&config, &plugins).await.unwrap();
            let error = state.start_services().await.unwrap_err();
            let error = format!("{error:#}").to_lowercase();
            assert!(error.contains(why), "{error}");
            assert!(error.contains("no such account") || at_start == AtStart::Hang);
            // What had started is told that the server does not run
            // after all; what had not is left alone.
            assert_eq!(first.log(), ["start", "stop"]);
            assert_eq!(bad.log(), ["start", "stop"]);
            assert_eq!(last.log(), [""; 0]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn work_that_fails_or_panics_is_started_again_after_a_growing_wait() {
        use std::time::Duration;
        let flaky = Noted::new(AtStart::SpawnWorkThatFails);
        let done = Noted::new(AtStart::SpawnWorkThatEnds);
        let plugins = [service("flaky", &flaky), service("done", &done)];
        let state = start(&config("[plugins.flaky]\n[plugins.done]"), &plugins)
            .await
            .unwrap();
        state.start_services().await.unwrap();

        // Runs at the start, then after 1, 2 and 4 seconds more.
        let mut runs = Vec::new();
        for _ in 0..9 {
            tokio::time::sleep(Duration::from_millis(999)).await;
            runs.push(flaky.runs());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(runs, [1, 2, 2, 3, 3, 3, 3, 4, 4]);
        // Work that ended without an error is not run again.
        assert_eq!(done.runs(), 1);
        let scrape = crate::metrics::scrape(&state).await;
        let failures = |plugin: &str, work: &str| {
            let series = format!(
                "rustscale_plugin_work_failures_total{{plugin=\"{plugin}\",work=\"{work}\"}}"
            );
            crate::metrics::sample(&scrape, &series)
        };
        assert_eq!(failures("flaky", "poll"), Some(4.0), "{scrape}");
        assert_eq!(failures("done", "once"), None, "{scrape}");
        // `/health` names the work while it waits, and stays 200.
        let health = async || {
            use tower::ServiceExt;
            let request = axum::http::Request::get("/health")
                .body(axum::body::Body::empty())
                .unwrap();
            let answer = crate::router(state.clone()).oneshot(request).await.unwrap();
            let status = answer.status();
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
            (status, String::from_utf8(body.unwrap().to_vec()).unwrap())
        };
        assert_eq!(
            health().await,
            (
                axum::http::StatusCode::OK,
                "ok\nplugin work flaky/poll is not running\n".to_owned()
            )
        );

        // The wait stops growing at five minutes.
        tokio::time::sleep(Duration::from_secs(3600)).await;
        let before = flaky.runs();
        tokio::time::sleep(Duration::from_secs(301)).await;
        assert_eq!(flaky.runs(), before + 1);

        // A server that has stopped runs none of it again, and takes
        // no new work.
        state.stop_services(LIMIT).await;
        let before = flaky.runs();
        assert_eq!(health().await.1, "ok");
        let late = Noted::new(AtStart::Nothing);
        let ran = late.clone();
        flaky.host().spawn("late", move || {
            ran.runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { Ok(()) }
        });
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!((flaky.runs(), late.runs()), (before, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_service_that_hangs_at_its_stop_does_not_hold_the_server() {
        let hangs = Noted::new(AtStart::HangAtStop);
        let fine = Noted::new(AtStart::Nothing);
        let plugins = [service("hangs", &hangs), service("fine", &fine)];
        let state = start(&config("[plugins.hangs]\n[plugins.fine]"), &plugins)
            .await
            .unwrap();
        state.start_services().await.unwrap();
        let began = tokio::time::Instant::now();
        state.stop_services(LIMIT).await;
        assert_eq!(began.elapsed(), LIMIT);
        // The other one was not kept waiting for its turn.
        assert_eq!(fine.log(), ["start", "stop"]);
    }

    /// Reads keys of the server's own sections, and keeps what it was
    /// given.
    #[derive(Debug)]
    struct ReadsKeys(
        &'static [&'static str],
        std::sync::Mutex<Vec<serde_json::Value>>,
    );

    impl Plugin for ReadsKeys {
        fn name(&self) -> &'static str {
            "reads-keys"
        }

        fn version(&self) -> &'static str {
            "1"
        }

        fn reads(&self) -> &'static [&'static str] {
            self.0
        }

        fn build(&self, settings: &rustscale_plugin_api::Settings) -> PluginResult<Vec<Extension>> {
            self.1.lock().unwrap().push(settings.parse()?);
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_plugin_that_reads_keys_of_the_file_gets_those_and_nothing_else() {
        // A build without OIDC does not start on a file with a provider.
        let oidc = match cfg!(feature = "oidc") {
            true => {
                "[oidc]\nissuer = \"https://id.example\"\nclient_id = \"id\"\n\
                 client_secret = \"hunter2\"\n"
            }
            false => "",
        };
        let file = |derp: &str| {
            let text = format!(
                "server_url = \"https://rs.example.com\"\n{oidc}\
                 [dns.certificates]\nresolvers = [\"192.0.2.1\"]\n\
                 [derp]\nurls = []\n{derp}\n[derp.server]\nstun_listen_addr = \"0.0.0.0:3478\"\n"
            );
            Config::from_toml(&text).unwrap()
        };
        let reads = |keys| Arc::new(ReadsKeys(keys, Default::default()));
        let plugin = reads(&["derp.mine", "derp.server.enabled", "derp.not.there"]);
        let given = |config: &Config| {
            let mut ours = own();
            ours.push(plugin.clone());
            Extensions::build_from(config, ours, &[], true)?;
            anyhow::Ok(plugin.1.lock().unwrap().pop().unwrap())
        };

        // It is built without a section, with the keys as the file has
        // them: a table whole, a key the server reads too, and not what
        // the file leaves out.
        let mine = given(&file("mine = { every = \"1h\" }")).unwrap();
        let expected = serde_json::json!({
            "derp": {"mine": {"every": "1h"}, "server": {"enabled": false}},
        });
        assert_eq!(mine, expected);
        assert_eq!(
            given(&file("")).unwrap()["derp"]["mine"],
            serde_json::Value::Null
        );
        // A key of the server's own is given as the server has it now.
        let mut changed = file("");
        changed.derp.server.enabled = true;
        assert_eq!(given(&changed).unwrap()["derp"]["server"]["enabled"], true);

        // Without the plugin its key is one nobody reads, and so is a
        // key that only looks like it.
        let error = Extensions::build(&file("mine = 1"), &[]).unwrap_err();
        assert!(error.to_string().contains("derp.mine"), "{error}");
        let error = given(&file("mine_too = 1")).unwrap_err();
        assert!(error.to_string().contains("derp.mine_too"), "{error}");

        // A setting written for something else is given to no plugin,
        // whether or not the file has it.
        for key in [
            "oidc",
            "oidc.client_secret",
            "dns.certificates",
            "derp",
            "derp.server",
            "derp.server.stun_listen_addr",
            "derp.server.private_key_path",
            "derp.regions.nodes",
            "server_url",
        ] {
            let keys = Box::leak(Box::new([key]));
            let mut ours = own();
            ours.push(reads(keys));
            let error = Extensions::build_from(&file(""), ours, &[], true).unwrap_err();
            let error = error.to_string();
            assert!(error.contains(&format!("reads {key} of")), "{error}");
        }

        // Only a plugin of rustscale's own may read keys of the file.
        let added: Arc<dyn Plugin> = plugin.clone();
        let error = Extensions::build(&file(""), &[added]).unwrap_err();
        assert!(
            error.to_string().contains("[plugins.reads-keys]"),
            "{error}"
        );

        // Its settings are not in a section of its own.
        let mut with_section = file("");
        with_section.plugins = config("[plugins.reads-keys]").plugins;
        let error = given(&with_section).unwrap_err().to_string();
        assert!(
            error.contains("the settings of reads-keys are derp.mine"),
            "{error}"
        );
        #[cfg(feature = "derp-url")]
        {
            with_section.plugins = config("[plugins.derp-url]").plugins;
            let error = given(&with_section).unwrap_err().to_string();
            assert!(error.contains("derp.urls"), "{error}");
        }
    }

    #[tokio::test]
    async fn plugins_that_cannot_be_told_apart_or_are_missing_stop_the_start() {
        let oidc = "[oidc]\nissuer = \"https://idp.example.com\"\nclient_id = \"c\"\n\
                    client_secret = \"s\"\n";
        let a = "[plugins.a]";
        for (extra, plugins, why) in [
            (a, vec![], "it has no plugins"),
            (a, vec![fake("b", vec![])], "it has b"),
            (
                "",
                vec![fake("a", vec![]), fake("a", vec![])],
                "two plugins",
            ),
            ("", vec![fake("Not a name", vec![])], "lower-case"),
            (
                a,
                vec![fake("a", vec![login("x"), login("x")])],
                "two login providers",
            ),
            (
                &format!("{oidc}{a}"),
                vec![fake("a", vec![login("oidc")])],
                "as is one of the configuration's own",
            ),
            (
                &format!("{oidc}{a}"),
                vec![fake("a", vec![stub("https://idp.example.com/")])],
                "vouches for the users of \"https://idp.example.com\"",
            ),
            (
                a,
                vec![fake("a", vec![stub(ProviderIdentity::LOCAL)])],
                "vouches for the users of \"local\"",
            ),
        ] {
            let config = config(extra);
            let error = format!("{:#}", check_config(&config, &plugins).unwrap_err());
            assert!(error.contains(why), "{error}");
            let error = format!("{:#}", start(&config, &plugins).await.unwrap_err());
            assert!(error.contains(why), "{error}");
        }
    }
}

//! Plugins from outside rustscale that a build was given: which of them
//! the configuration file switches on, and what they add to the server.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::Context;
use rustscale_plugin_api::types::ProviderIdentity;
use rustscale_plugin_api::{
    AuthDecision, AuthProvider, DerpSource, DnsProvider, Extension, InteractiveAuth, OpenStore,
    Plugin, PluginResult, RegistrationRequest, StateCtx, async_trait,
};

use crate::config::{Config, StoreConfig};
use crate::login::{check_providers, is_provider_name};

/// What the plugins of the configuration file add to the server.
#[derive(Debug, Default)]
pub(crate) struct Extensions {
    pub login: Vec<Arc<dyn InteractiveAuth>>,
    pub registration: Vec<Arc<dyn AuthProvider>>,
    pub relays: Vec<Arc<dyn DerpSource>>,
    pub dns: Option<Arc<dyn DnsProvider>>,
    /// There is one exactly when the configuration asks for a plugin's.
    pub store: Option<Arc<dyn OpenStore>>,
}

impl Extensions {
    /// Build the plugins that `config` has a section for, in the order
    /// the program lists them. `available` are the ones in this build.
    pub(crate) fn build(config: &Config, available: &[Arc<dyn Plugin>]) -> anyhow::Result<Self> {
        let mut names = BTreeSet::new();
        for plugin in available {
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
        if let Some(missing) = config.plugins.keys().find(|k| !names.contains(k.as_str())) {
            let has = match names.is_empty() {
                true => "no plugins".to_owned(),
                false => Vec::from_iter(names).join(", "),
            };
            anyhow::bail!(
                "the configuration has [plugins.{missing}], but this build of rustscale has \
                 no plugin of that name (it has {has}); see docs/plugins.md"
            );
        }

        let mut all = Self::default();
        let mut dns_from = None;
        let mut store_from = None;
        for plugin in available {
            let name = plugin.name();
            let Some(settings) = config.plugins.get(name) else {
                continue;
            };
            let added = plugin
                .build(settings)
                .with_context(|| format!("[plugins.{name}]"))?;
            for extension in added {
                match extension {
                    Extension::Login(provider) => all.login.push(provider),
                    Extension::Registration(provider) => all.registration.push(provider),
                    Extension::Relays(source) => all.relays.push(source),
                    Extension::Dns(provider) => {
                        if let Some(other) = dns_from.replace(name) {
                            anyhow::bail!(
                                "[plugins.{other}] and [plugins.{name}] both write DNS records, \
                                 and a server has one DNS provider"
                            );
                        }
                        all.dns = Some(provider);
                    }
                    Extension::Store(store) => {
                        if let Some(other) = store_from.replace(name) {
                            anyhow::bail!(
                                "[plugins.{other}] and [plugins.{name}] both add a database, \
                                 and a server has one"
                            );
                        }
                        all.store = Some(store);
                    }
                    other => anyhow::bail!(
                        "[plugins.{name}] adds something this version of rustscale does not \
                         know: {other:?}"
                    ),
                }
            }
        }
        if let Some(name) = dns_from {
            anyhow::ensure!(
                config.dns.certificates.provider.is_none(),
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
        match (store_from, &config.store) {
            (None, StoreConfig::Plugin {}) => anyhow::bail!(
                "[store] has backend = \"plugin\", but none of the plugins with a section \
                 adds a database"
            ),
            (Some(_), StoreConfig::Plugin {}) | (None, _) => {}
            (Some(name), _) => anyhow::bail!(
                "[plugins.{name}] adds a database; set backend = \"plugin\" in [store] to \
                 use it, or leave the plugin's section out"
            ),
        }
        check_providers(&config.server_url, &all.login)?;
        for provider in &all.login {
            let name = provider.name();
            anyhow::ensure!(
                config
                    .login_providers()
                    .all(|oidc| oidc.login_name() != name),
                "a plugin's login provider is called {name:?}, as is one of the \
                 configuration's own"
            );
            // It could sign people in as users that are not its own.
            if let Some(issuer) = claimed_issuer(config, &**provider) {
                anyhow::bail!(
                    "a plugin's login provider, {name:?}, vouches for the users of {issuer:?}, \
                     which are not its own"
                );
            }
        }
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
        .chain(config.login_providers().map(|oidc| oidc.issuer.as_str()))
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
    #[derive(Debug)]
    struct Empty;

    #[cfg(feature = "certificates")]
    #[async_trait]
    impl rustscale_plugin_api::DnsPropagation for Empty {
        async fn wait_for_txt(&self, _: &Ctx, _: &str, _: &str) -> PluginResult<()> {
            Ok(())
        }
        async fn records_at(
            &self,
            _: &Ctx,
            _: &str,
        ) -> PluginResult<Vec<rustscale_plugin_api::PublicRecord>> {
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
        site.state.tailnet.set_policy(policy).await.unwrap();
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
        let plugins = [fake("dns", adds), fake("other", vec![dns()])];
        let on = config(&format!("{CERTIFICATES}[plugins.dns]"));
        check_config(&on, &plugins).unwrap();
        let tailnet = start(&on, &plugins).await.unwrap().tailnet;
        assert!(tailnet.plugins().dns_propagation.is_some());

        // The same server, but for the look at the real DNS.
        let mut with_empty_dns = tailnet.plugins().clone();
        with_empty_dns.dns_propagation = Some(Arc::new(Empty));
        let tailnet =
            rustscale_core::Tailnet::with_config(with_empty_dns, tailnet.config().clone());
        let profile = Default::default();
        tailnet.create_user("alice", profile).await.unwrap();
        let outcome = tailnet.register(device(1, "badge")).await.unwrap();
        assert!(matches!(outcome, RegisterOutcome::Authorized { .. }));
        let name = "_acme-challenge.printer.ts.example.com";
        let device = device(1, "badge");
        let value = "a".repeat(43);
        tailnet
            .publish_challenge(&device.machine_key, &device.node_key, name, "TXT", &value)
            .await
            .unwrap();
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
        tailnet.create_user("alice", profile).await.unwrap();
        assert_eq!(memory.store.list_users().await.unwrap()[0].name, "alice");

        let (stopped, _in_use) = crate::offline::stopped_tailnet(&config, &plugins)
            .await
            .unwrap();
        stopped.set_policy(r#"{"acls": []}"#).await.unwrap();
        assert!(memory.store.policy().await.unwrap().is_some());
        assert_eq!(
            *memory.opened.lock().unwrap(),
            [StorePurpose::Serve, StorePurpose::Command]
        );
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

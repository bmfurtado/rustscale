//! Login through OpenID Connect providers as a plugin of the server.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use rustscale_plugin_api::{
    Extension, Host, Plugin, PluginError, PluginResult, Service, Settings, async_trait,
};
use serde::Deserialize;

use crate::{OidcConfig, OidcError, OidcLogin};

/// The providers of the `[oidc]` section and of `[[oidc_providers]]`:
/// a login through each, and a look at each when the server starts.
#[derive(Debug, Clone, Copy, Default)]
pub struct OidcPlugin;

/// What the provider of the `[oidc]` section is called. Its callback
/// address is the one Headscale uses.
const OIDC: &str = "oidc";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    oidc: Option<Provider>,
    #[serde(default)]
    oidc_providers: Vec<Provider>,
}

/// The `[oidc]` section, or one of `[[oidc_providers]]`. Keys follow
/// Headscale's, but for `name` and `title`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provider {
    /// Names one of `[[oidc_providers]]` in its callback address,
    /// `<server_url>/login/<name>/callback`. `[oidc]` has none.
    name: Option<String>,
    /// What the page that has people choose calls the provider. The
    /// issuer's host if left out.
    title: Option<String>,
    /// The provider's issuer URL.
    issuer: String,
    client_id: String,
    /// The client secret. `client_secret_path` keeps it out of the
    /// configuration file.
    client_secret: Option<String>,
    /// A file holding the client secret.
    client_secret_path: Option<PathBuf>,
    #[serde(default = "default_scope")]
    scope: Vec<String>,
    /// Extra query parameters for the provider's login page.
    #[serde(default)]
    extra_params: BTreeMap<String, String>,
    /// Only admit users with an email in these domains.
    #[serde(default)]
    allowed_domains: Vec<String>,
    /// Only admit users with these email addresses.
    #[serde(default)]
    allowed_users: Vec<String>,
    /// Only admit members of at least one of these groups.
    #[serde(default)]
    allowed_groups: Vec<String>,
    /// Give users a role by their groups at the provider, at every
    /// login: `admin = ["netops"]`. A user in the groups of several
    /// roles gets the highest; one in none of them becomes a member.
    /// Left out, roles are set only with `users set-role`.
    #[serde(default)]
    role_groups: BTreeMap<rustscale_types::Role, Vec<String>>,
    /// Use an email only if the provider reports it as verified.
    #[serde(default = "yes")]
    require_verified_email: bool,
    /// For an SSH `check` rule the provider is asked to have the person
    /// sign in again, and has to say when they did (`auth_time`). Set
    /// to false only for a provider that does not send it.
    #[serde(default = "yes")]
    require_auth_time: bool,
    /// Expire a node when the ID token of its login expires, instead of
    /// after `node.expiry`.
    #[serde(default)]
    use_expiry_from_token: bool,
    /// Whether the server refuses to start while the provider cannot be
    /// reached or does not answer as this issuer. Set to false, it
    /// starts all the same: logins through the provider fail until it
    /// answers, and it is asked again when somebody logs in. A mistyped
    /// issuer on a host that answers looks the same.
    #[serde(default = "yes")]
    only_start_if_oidc_is_available: bool,
}

fn yes() -> bool {
    true
}

fn default_scope() -> Vec<String> {
    ["openid", "profile", "email"].map(str::to_owned).into()
}

fn invalid(what: String) -> PluginError {
    PluginError::Invalid(what)
}

/// Whether `name` can be part of a callback address.
fn is_provider_name(name: &str) -> bool {
    let plain = |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-');
    !name.is_empty() && name.bytes().all(plain)
}

impl Provider {
    /// The section of the configuration file this is, for messages.
    fn section(&self) -> String {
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

    /// The client secret, from the configuration or from its file.
    fn read_client_secret(&self) -> PluginResult<String> {
        let section = self.section();
        match (&self.client_secret, &self.client_secret_path) {
            (Some(secret), None) => Ok(secret.clone()),
            (None, Some(path)) => {
                let text = std::fs::read_to_string(path).map_err(|e| {
                    invalid(format!(
                        "{section}: reading OIDC client secret {}: {e}",
                        path.display()
                    ))
                })?;
                let secret = text.trim();
                if secret.is_empty() {
                    return Err(invalid(format!("{section}: {} is empty", path.display())));
                }
                Ok(secret.to_owned())
            }
            (Some(_), Some(_)) => Err(invalid(format!(
                "set only one of client_secret and client_secret_path in {section}"
            ))),
            (None, None) => Err(invalid(format!(
                "set client_secret_path or client_secret in {section}"
            ))),
        }
    }

    /// What the login through this provider is made from.
    fn settings(&self) -> PluginResult<OidcConfig> {
        Ok(OidcConfig {
            name: self.name.clone().unwrap_or_else(|| OIDC.to_owned()),
            title: self.title.clone(),
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.read_client_secret()?,
            scopes: self.scope.clone(),
            extra_params: self.extra_params.clone(),
            allowed_domains: self.allowed_domains.clone(),
            allowed_users: self.allowed_users.clone(),
            allowed_groups: self.allowed_groups.clone(),
            role_groups: self.role_groups.clone(),
            require_verified_email: self.require_verified_email,
            require_auth_time: self.require_auth_time,
            use_expiry_from_token: self.use_expiry_from_token,
        })
    }
}

/// The providers the file has, in the order they are offered in, once
/// they can be told apart.
fn providers(settings: &Settings) -> PluginResult<Vec<Provider>> {
    let Written {
        oidc,
        oidc_providers,
    } = settings.parse()?;
    if let Some(oidc) = &oidc
        && oidc.name.is_some()
    {
        return Err(invalid(
            "[oidc] takes no name; a provider with a name goes in [[oidc_providers]]".into(),
        ));
    }
    for provider in &oidc_providers {
        let Some(name) = provider.name.as_deref() else {
            let issuer = &provider.issuer;
            return Err(invalid(format!(
                "the provider {issuer} in [[oidc_providers]] needs a name"
            )));
        };
        let section = provider.section();
        if !is_provider_name(name) {
            return Err(invalid(format!(
                "{section}: a name has only lower-case letters, digits and `-`"
            )));
        }
        if name == OIDC {
            return Err(invalid(format!(
                "{section}: that is what the provider of the [oidc] section is called"
            )));
        }
    }
    let providers = Vec::from_iter(oidc.into_iter().chain(oidc_providers));
    for (n, provider) in providers.iter().enumerate() {
        for other in &providers[..n] {
            if provider.name == other.name {
                return Err(invalid(format!("there are two {}", provider.section())));
            }
            // A user belongs to an issuer: with two providers for one
            // it could not be said which of them a user signs in at,
            // nor which one's rules on who may join hold.
            if provider.issuer_id() == other.issuer_id() {
                return Err(invalid(format!(
                    "{} and {} have the same issuer",
                    other.section(),
                    provider.section()
                )));
            }
        }
    }
    Ok(providers)
}

impl Plugin for OidcPlugin {
    fn name(&self) -> &'static str {
        "auth-oidc"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn reads(&self) -> &'static [&'static str] {
        &["oidc", "oidc_providers"]
    }

    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>> {
        let mut added = Vec::new();
        let mut asked = Vec::new();
        for provider in providers(settings)? {
            let section = provider.section();
            // Settings that can never work, whatever the provider says.
            let login = OidcLogin::new(provider.settings()?)
                .map_err(|e| invalid(format!("{section}: {e}")))?;
            let login = Arc::new(login);
            added.push(Extension::Login(login.clone()));
            asked.push(Asked {
                section,
                issuer: provider.issuer,
                needed: provider.only_start_if_oidc_is_available,
                login,
            });
        }
        if !asked.is_empty() {
            added.push(Extension::Service(Arc::new(AtStart(asked))));
        }
        Ok(added)
    }
}

/// A provider that is asked how to log in through it when the server
/// starts.
#[derive(Debug)]
struct Asked {
    section: String,
    issuer: String,
    /// Whether the server does not start without its answer.
    needed: bool,
    login: Arc<OidcLogin>,
}

/// Asks every provider once, when the server starts. A provider that
/// cannot be reached, or does not answer as the issuer the file names,
/// may be started without: one that is down behind its proxy answers
/// wrongly too, so the two cannot be told apart. It is among the
/// providers all the same, and is asked again when somebody logs in.
#[derive(Debug)]
struct AtStart(Vec<Asked>);

#[async_trait]
impl Service for AtStart {
    async fn start(self: Arc<Self>, _: Host) -> PluginResult<()> {
        // All at once: each is given some seconds to answer, and the
        // server only so long to start.
        let mut asking = tokio::task::JoinSet::new();
        for (n, asked) in self.0.iter().enumerate() {
            let login = asked.login.clone();
            asking.spawn(async move { (n, login.discover_now().await) });
        }
        let mut answers = Vec::new();
        while let Some(answer) = asking.join_next().await {
            answers.push(answer.map_err(|e| PluginError::Backend {
                plugin: "auth-oidc",
                source: Box::new(e),
            })?);
        }
        answers.sort_by_key(|(n, _)| *n);
        for (n, answer) in answers {
            let Asked {
                section,
                issuer,
                needed,
                ..
            } = &self.0[n];
            match answer {
                Ok(()) => tracing::info!(%section, %issuer, "OIDC login enabled"),
                Err(error @ OidcError::Discovery { .. }) if !needed => tracing::warn!(
                    %section,
                    %issuer,
                    %error,
                    "the OIDC provider does not answer (check the issuer if it is up): \
                     logins through it fail until it does, and it is asked again \
                     whenever somebody logs in"
                ),
                Err(error) => {
                    return Err(PluginError::Backend {
                        plugin: "auth-oidc",
                        source: format!("{section}: {error}").into(),
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rustscale_plugin_api::testing::service::TestHost;
    use serde_json::{Value, json};

    use super::*;

    fn settings(file: Value) -> Settings {
        serde_json::from_value(file).unwrap()
    }

    fn one(extra: Value) -> Value {
        let mut oidc = json!({"issuer": "https://sso.example.com", "client_id": "rustscale"});
        oidc.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({ "oidc": oidc })
    }

    fn refused(file: Value) -> String {
        match OidcPlugin.build(&settings(file)) {
            Ok(added) => panic!("built {added:?}"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn the_oidc_section_has_its_defaults_and_hides_its_secret() {
        assert!(OidcPlugin.build(&settings(json!({}))).unwrap().is_empty());

        let file = settings(one(json!({"client_secret": "hunter2-secret"})));
        let oidc = providers(&file).unwrap().pop().unwrap();
        assert_eq!(oidc.scope, ["openid", "profile", "email"]);
        assert!(oidc.require_verified_email && !oidc.use_expiry_from_token);
        assert!(oidc.require_auth_time);
        assert!(oidc.only_start_if_oidc_is_available);
        assert!(oidc.allowed_domains.is_empty() && oidc.allowed_groups.is_empty());
        assert!(oidc.role_groups.is_empty());
        assert_eq!(oidc.read_client_secret().unwrap(), "hunter2-secret");
        let built = OidcPlugin.build(&file).unwrap();
        assert!(matches!(
            built[..],
            [Extension::Login(_), Extension::Service(_)]
        ));
        assert!(!format!("{built:?}").contains("hunter2"));

        let full = settings(one(json!({
            "client_secret_path": "/nonexistent/secret",
            "scope": ["openid", "email", "groups"],
            "allowed_domains": ["example.com"],
            "allowed_users": ["alice@example.com"],
            "allowed_groups": ["vpn"],
            "require_verified_email": false,
            "require_auth_time": false,
            "use_expiry_from_token": true,
            "role_groups": {"network-admin": ["netops"], "owner": ["founders", "board"]},
            "extra_params": {"domain_hint": "example.com"},
        })));
        let full = providers(&full).unwrap().pop().unwrap();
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
        assert_eq!(full.extra_params["domain_hint"], "example.com");
        assert!(!full.require_verified_email && full.use_expiry_from_token);
        assert!(!full.require_auth_time);
        let error = full.read_client_secret().unwrap_err().to_string();
        assert!(
            error.contains("[oidc]: reading OIDC client secret"),
            "{error}"
        );

        refused(one(
            json!({"client_secret": "s", "role_groups": {"root": ["wheel"]}}),
        ));
        refused(one(json!({"client_secret": "s", "alowed_users": []})));
        // What the provider could never be asked with.
        let error = refused(json!({"oidc": {
            "issuer": "https://sso.example.com", "client_id": "", "client_secret": "s",
        }}));
        assert!(error.contains("[oidc]: "), "{error}");
        assert!(error.contains("client_id is empty"), "{error}");
    }

    #[test]
    fn login_providers_beside_oidc_have_names_and_issuers_of_their_own() {
        let provider = |name: Option<&str>, issuer: &str| {
            let mut provider = json!({"issuer": issuer, "client_id": "c", "client_secret": "s"});
            if let Some(name) = name {
                provider["name"] = name.into();
            }
            provider
        };
        let oidc = provider(None, "https://sso.example.com");
        let mut partners = provider(Some("partners"), "https://p.example");
        partners["title"] = "Partner Ltd".into();
        let lab = provider(Some("lab-2"), "https://sso.example.com/realms/lab");

        let all = settings(json!({"oidc": oidc, "oidc_providers": [partners, lab]}));
        let all = providers(&all).unwrap();
        let sections: Vec<_> = all.iter().map(Provider::section).collect();
        assert_eq!(
            sections,
            [
                "[oidc]",
                "[[oidc_providers]] \"partners\"",
                "[[oidc_providers]] \"lab-2\""
            ]
        );
        assert_eq!(all[1].title.as_deref(), Some("Partner Ltd"));
        assert_eq!(all[1].settings().unwrap().name, "partners");
        assert_eq!(all[0].settings().unwrap().name, "oidc");
        // They need no `[oidc]` beside them, and take no key it does not.
        let alone = settings(json!({"oidc_providers": [partners, lab]}));
        assert_eq!(OidcPlugin.build(&alone).unwrap().len(), 3);
        let mut typo = partners.clone();
        typo["alowed_users"] = json!([]);
        refused(json!({"oidc_providers": [typo]}));

        let mut named = oidc.clone();
        named["name"] = "staff".into();
        for (file, why) in [
            (
                json!({"oidc_providers": [provider(None, "https://p.example")]}),
                "needs a name",
            ),
            (
                json!({"oidc_providers": [provider(Some("oidc"), "https://p.example")]}),
                "[oidc]",
            ),
            (
                json!({"oidc_providers": [provider(Some("P Ltd"), "https://p.example")]}),
                "lower-case",
            ),
            (json!({"oidc": named}), "takes no name"),
            (
                json!({"oidc_providers": [
                    partners, provider(Some("partners"), "https://q.example"),
                ]}),
                "two",
            ),
            (
                json!({"oidc": oidc, "oidc_providers": [
                    provider(Some("again"), "https://SSO.example.com/"),
                ]}),
                "same issuer",
            ),
        ] {
            let error = refused(file);
            assert!(error.contains(why), "{why}: {error}");
        }
    }

    #[test]
    fn the_client_secret_comes_from_exactly_one_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "from-file\n").unwrap();
        let oidc = |extra: Value| providers(&settings(one(extra))).unwrap().pop().unwrap();
        let from_file = oidc(json!({"client_secret_path": path}));
        assert_eq!(from_file.read_client_secret().unwrap(), "from-file");
        let both = oidc(json!({"client_secret": "a", "client_secret_path": path}));
        assert!(both.read_client_secret().is_err());
        assert!(oidc(json!({})).read_client_secret().is_err());
        std::fs::write(&path, "\n").unwrap();
        assert!(from_file.read_client_secret().is_err());
        // A server does not start on any of them.
        let error = refused(one(json!({})));
        assert!(error.contains("set client_secret_path or client_secret in [oidc]"));
    }

    /// The service of a file with one provider at `issuer`.
    fn at_start(issuer: &str, needed: bool) -> Arc<dyn Service> {
        let file = json!({"oidc": {
            "issuer": issuer, "client_id": "rustscale", "client_secret": "s",
            "only_start_if_oidc_is_available": needed,
        }});
        match OidcPlugin.build(&settings(file)).unwrap().pop() {
            Some(Extension::Service(service)) => service,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_provider_that_does_not_answer_stops_the_start_unless_told_otherwise() {
        // Nothing listens there.
        let down = "http://127.0.0.1:9";
        let error = at_start(down, true)
            .start(TestHost::new().host())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with("auth-oidc: [oidc]: OIDC discovery"),
            "{error}"
        );
        at_start(down, false)
            .start(TestHost::new().host())
            .await
            .unwrap();
    }
}

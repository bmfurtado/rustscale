use std::fmt;
use std::sync::Arc;

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::{AuthProvider, DerpSource, DnsProvider, InteractiveAuth, PluginError, PluginResult};

/// A plugin as the server's configuration file knows it: a name, and
/// what it adds to a server when it is given settings.
///
/// Whoever runs a server builds their own rustscale with the plugins they
/// want; see `docs/plugins.md`. A plugin that is built in does nothing
/// until the file has a section for it:
///
/// ```toml
/// [plugins.NAME]
/// some_setting = "value"
/// ```
///
/// A plugin runs inside the server and is trusted like the rest of it.
pub trait Plugin: Send + Sync + fmt::Debug {
    /// What the plugin's section is called: lower-case letters, digits
    /// and `-`, such as `acme-login`.
    fn name(&self) -> &'static str;

    /// The plugin's own version, for `rustscale version`. Usually
    /// `env!("CARGO_PKG_VERSION")`.
    fn version(&self) -> &'static str;

    /// What the plugin adds to a server with these settings. Settings it
    /// cannot work with are an error, which stops the server from
    /// starting; [`Settings::parse`] finds most of them.
    ///
    /// `rustscale configtest` calls this too, to check the settings, and
    /// throws the result away. So this may read files the settings name,
    /// but must not write anything, contact anybody or start a task. What
    /// needs another service, such as reading an identity provider's
    /// metadata, is done when the server first asks for it.
    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>>;
}

/// One thing a [`Plugin`] adds to a server.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Extension {
    /// A provider people can log in through in their browser, offered
    /// beside the ones of the configuration file.
    Login(Arc<dyn InteractiveAuth>),
    /// A way for a device to join with a credential. It is asked after
    /// rustscale's own pre-auth keys, which it therefore never sees.
    Registration(Arc<dyn AuthProvider>),
    /// Relays. A region written in the configuration file replaces one
    /// with the same id from here, and this one replaces a fetched one.
    Relays(Arc<dyn DerpSource>),
    /// Writes the DNS records for nodes' certificates, in place of a
    /// `[dns.certificates.provider]`. A server has one.
    Dns(Arc<dyn DnsProvider>),
}

/// The settings in a plugin's section of the configuration file.
///
/// In a plugin's own tests they can be read from any format serde knows,
/// such as with `serde_json::from_value`. Dates of TOML are not
/// supported; write them as text.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Settings(serde_json::Map<String, serde_json::Value>);

impl Settings {
    /// The settings as a type of the plugin's. Put
    /// `#[serde(deny_unknown_fields)]` on it, so that a misspelt setting
    /// is an error and not ignored.
    pub fn parse<T: DeserializeOwned>(&self) -> PluginResult<T> {
        T::deserialize(serde_json::Value::Object(self.0.clone()))
            .map_err(|e| PluginError::Invalid(e.to_string()))
    }
}

/// Shows no settings: some may be secrets.
impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Mine {
        server: String,
        #[serde(default)]
        port: Option<u16>,
    }

    fn settings(json: serde_json::Value) -> Settings {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn settings_become_the_plugins_own_type() {
        let mine: Mine = settings(serde_json::json!({"server": "a", "port": 1}))
            .parse()
            .unwrap();
        let expected = Mine {
            server: "a".into(),
            port: Some(1),
        };
        assert_eq!(mine, expected);
        for (wrong, why) in [
            (serde_json::json!({}), "missing field `server`"),
            (serde_json::json!({"server": "a", "prot": 1}), "`prot`"),
        ] {
            let error = settings(wrong).parse::<Mine>().unwrap_err();
            assert!(matches!(error, PluginError::Invalid(_)), "{error:?}");
            assert!(error.to_string().contains(why), "{error}");
        }
    }

    #[test]
    fn settings_are_not_shown_in_logs() {
        let shown = format!("{:?}", settings(serde_json::json!({"password": "hunter2"})));
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}

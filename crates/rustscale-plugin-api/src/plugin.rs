use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::{
    AuthProvider, DerpSource, DnsProvider, InteractiveAuth, PluginError, PluginResult, Service,
    Store,
};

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
    /// metadata, is done by a [`Service`] the plugin adds, or when the
    /// server first asks for it.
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
    /// The database, for a server with `backend = "plugin"` in its
    /// `[store]` section. A server has one.
    Store(Arc<dyn OpenStore>),
    /// What is started and stopped with the server, and may tell it
    /// that something changed. Services start in the order the plugins
    /// are listed in the program, and a plugin's own in the order given.
    Service(Arc<dyn Service>),
}

/// Opens the database a plugin adds. It is apart from [`Plugin::build`]
/// because opening one has effects, which checking a configuration must
/// not have.
#[async_trait]
pub trait OpenStore: Send + Sync + fmt::Debug {
    /// Connect to the database, bring its tables up to date and hand it
    /// over.
    ///
    /// **One process at a time may have a database.** Two servers on one
    /// would not tell their clients what the other changed. So this fails
    /// if another process has the database open, on whatever machine, and
    /// keeps others out until the [`Store`] is dropped or the process
    /// ends, however it ends. Databases have locks for this that end with
    /// a connection, such as Postgres's advisory locks.
    async fn open(&self, purpose: StorePurpose) -> PluginResult<Arc<dyn Store>>;
}

/// What a database is opened for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorePurpose {
    /// A server starts. One that has no database yet gets an empty one.
    Serve,
    /// A command such as `rustscale policy get --offline` works on the
    /// database of a server that is stopped. If there is none this is an
    /// error, rather than an empty database for what may be a mistake in
    /// the settings.
    Command,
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
    ///
    /// An error names the setting and what was expected, and leaves out
    /// the value, which may be a secret. An error that the type makes
    /// itself, with serde's `Error::custom`, is passed on as it is.
    pub fn parse<T: DeserializeOwned>(&self) -> PluginResult<T> {
        let settings = serde_json::Value::Object(self.0.clone());
        serde_path_to_error::deserialize(settings).map_err(|e| {
            let what = without_value(&e.inner().to_string());
            PluginError::Invalid(match e.path().iter().next() {
                Some(_) => format!("{}: {what}", e.path()),
                None => what,
            })
        })
    }
}

/// One of serde's messages without the value it quotes.
fn without_value(message: &str) -> String {
    for kind in ["invalid type", "invalid value", "unknown variant"] {
        if message.starts_with(&format!("{kind}: ")) || message.starts_with(&format!("{kind} `")) {
            // What was expected comes last, whatever the value holds.
            return match message.rsplit_once(", expected ") {
                Some((_, expected)) => format!("{kind}, expected {expected}"),
                None => kind.to_owned(),
            };
        }
    }
    message.to_owned()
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

    #[test]
    fn a_wrong_setting_is_named_and_its_value_is_not_shown() {
        #[derive(Debug, Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum Mode {
            Fast,
        }
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct Nested {
            mine: Option<Mine>,
            mode: Option<Mode>,
        }
        for (wrong, message) in [
            (
                serde_json::json!({"mine": {"server": 123456}}),
                "mine.server: invalid type, expected a string",
            ),
            (
                serde_json::json!({"mine": {"server": "a", "port": "x, expected 123456"}}),
                "mine.port: invalid type, expected u16",
            ),
            (
                serde_json::json!({"mine": {"server": "a", "port": 123456}}),
                "mine.port: invalid value, expected u16",
            ),
            (
                serde_json::json!({"mode": "123456"}),
                "mode: unknown variant, expected `fast`",
            ),
        ] {
            let error = settings(wrong).parse::<Nested>().unwrap_err().to_string();
            assert!(error.ends_with(message), "{error}");
            assert!(!error.contains("123456"), "{error}");
        }
    }
}

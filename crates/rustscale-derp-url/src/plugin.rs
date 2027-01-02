//! The relays of `derp.urls` as a plugin of the server.

use std::sync::Arc;
use std::time::Duration;

use rustscale_plugin_api::{
    Extension, Plugin, PluginError, PluginResult, Settings, parse_duration,
};
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::{REFRESH_INTERVAL, TAILSCALE_DERP_MAP_URL, UrlDerpSource};

/// The shortest `derp.refresh_interval`: the maps are other people's
/// servers, and relay lists change a few times a year.
const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Fetches the DERP maps the configuration file names at `derp.urls`,
/// every `derp.refresh_interval`.
///
/// Tailscale's public relays are for a server that has no relays of its
/// own. One that names its own, or runs one itself, keeps to them unless
/// it asks for more: nodes pick their home relay by latency, and would
/// otherwise start relaying through servers nobody chose. So the plugin
/// reads whether the server has relays of its own as well.
#[derive(Debug, Clone, Copy, Default)]
pub struct DerpUrl;

/// What a server with some settings fetches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    /// The URLs of the maps. Without any, nothing is fetched.
    pub urls: Vec<String>,
    /// How often they are read again.
    pub every: Duration,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct File {
    derp: Derp,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Derp {
    urls: Option<Vec<String>>,
    refresh_interval: Option<String>,
    regions: Vec<IgnoredAny>,
    server: Server,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Server {
    enabled: bool,
}

impl DerpUrl {
    /// What `settings` ask for, or what is wrong with them.
    pub fn fetched(settings: &Settings) -> PluginResult<Fetched> {
        let Derp {
            urls,
            refresh_interval,
            regions,
            server,
        } = settings.parse::<File>()?.derp;
        let own_relays = !regions.is_empty() || server.enabled;
        let urls = urls.unwrap_or_else(|| match own_relays {
            false => vec![TAILSCALE_DERP_MAP_URL.to_owned()],
            true => Vec::new(),
        });
        for url in &urls {
            crate::check_url(url).map_err(|e| PluginError::Invalid(format!("derp.urls: {e}")))?;
        }
        let every = match refresh_interval {
            None => REFRESH_INTERVAL,
            Some(text) => parse_duration(&text).map_err(|e| {
                PluginError::Invalid(format!(
                    "derp.refresh_interval: invalid duration {text:?} ({e}): \
                     expected e.g. 90s, 30m, 3h or 7d"
                ))
            })?,
        };
        if every < MIN_REFRESH_INTERVAL {
            let error = "derp.refresh_interval must be at least 1m";
            return Err(PluginError::Invalid(error.to_owned()));
        }
        Ok(Fetched { urls, every })
    }
}

impl Plugin for DerpUrl {
    fn name(&self) -> &'static str {
        "derp-url"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn reads(&self) -> &'static [&'static str] {
        &[
            "derp.urls",
            "derp.refresh_interval",
            "derp.regions",
            "derp.server.enabled",
        ]
    }

    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>> {
        let Fetched { urls, every } = Self::fetched(settings)?;
        if urls.is_empty() {
            return Ok(Vec::new());
        }
        let source = UrlDerpSource::new(&urls)
            .map_err(|e| PluginError::Invalid(format!("derp.urls: {e}")))?
            .refresh_every(every);
        let source = Arc::new(source);
        Ok(vec![
            Extension::Relays(source.clone()),
            Extension::Service(source),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fetched(derp: serde_json::Value) -> PluginResult<Fetched> {
        let settings = serde_json::from_value(serde_json::json!({ "derp": derp })).unwrap();
        DerpUrl::fetched(&settings)
    }

    fn region() -> serde_json::Value {
        serde_json::json!({"id": 900, "code": "home", "name": "Home", "nodes": []})
    }

    #[test]
    fn tailscales_relays_are_the_default_only_without_relays_of_your_own() {
        let tailscale = vec![TAILSCALE_DERP_MAP_URL.to_owned()];
        let urls = |derp| fetched(derp).unwrap().urls;
        assert_eq!(urls(serde_json::json!({})), tailscale);
        assert_eq!(
            urls(serde_json::json!({"refresh_interval": "1h"})),
            tailscale
        );
        assert_eq!(
            urls(serde_json::json!({"server": {"enabled": false}})),
            tailscale
        );

        // A server with its own relays announces only those...
        assert!(urls(serde_json::json!({"regions": [region()]})).is_empty());
        assert!(urls(serde_json::json!({"server": {"enabled": true}})).is_empty());
        // ...unless it asks for fetched ones as well.
        for own in [
            serde_json::json!({"urls": tailscale, "regions": [region()]}),
            serde_json::json!({"urls": tailscale, "server": {"enabled": true}}),
        ] {
            assert_eq!(urls(own), tailscale);
        }
    }

    #[test]
    fn fetching_can_be_turned_off_or_pointed_elsewhere() {
        assert!(
            fetched(serde_json::json!({"urls": []}))
                .unwrap()
                .urls
                .is_empty()
        );
        let two = [
            "https://derp.example.com/map.json",
            "http://127.0.0.1:8080/map",
        ];
        assert_eq!(fetched(serde_json::json!({"urls": two})).unwrap().urls, two);
        for (wrong, why) in [
            ("derp.example.com/map", "derp.urls"),
            ("https://user:pw@example.com/map", "user name or password"),
            ("http://derp.example.com/map", "plain http"),
        ] {
            let error = fetched(serde_json::json!({"urls": [wrong]})).unwrap_err();
            assert!(error.to_string().contains(why), "{error}");
        }
        let error = fetched(serde_json::json!({"urls": "https://example.com"})).unwrap_err();
        assert!(error.to_string().contains("derp.urls"), "{error}");
    }

    #[test]
    fn the_interval_is_three_hours_unless_the_settings_say_otherwise() {
        let interval = |text: &str| fetched(serde_json::json!({"refresh_interval": text}));
        assert_eq!(
            fetched(serde_json::json!({})).unwrap().every,
            REFRESH_INTERVAL
        );
        assert_eq!(REFRESH_INTERVAL, Duration::from_secs(3 * 3600));
        assert_eq!(interval("1d").unwrap().every, Duration::from_secs(86_400));
        assert!(interval("1m").is_ok());
        let error = interval("59s").unwrap_err().to_string();
        assert!(error.contains("at least 1m"), "{error}");
        let error = interval("3 hours").unwrap_err().to_string();
        assert!(error.contains("invalid duration"), "{error}");
        // Also for a server that fetches nothing.
        assert!(fetched(serde_json::json!({"urls": [], "refresh_interval": "1s"})).is_err());
    }

    #[test]
    fn a_server_that_fetches_nothing_gets_nothing_added() {
        let build = |derp: serde_json::Value| {
            let settings = serde_json::from_value(serde_json::json!({ "derp": derp })).unwrap();
            DerpUrl.build(&settings).unwrap()
        };
        assert!(build(serde_json::json!({"urls": []})).is_empty());
        let added = build(serde_json::json!({"urls": ["https://example.com/map"]}));
        assert!(matches!(
            added[..],
            [Extension::Relays(_), Extension::Service(_)]
        ));
        // A setting of the server's that the plugin was not told it may
        // read is not taken silently.
        let settings = serde_json::from_value(serde_json::json!({"dns": {}})).unwrap();
        assert!(DerpUrl.build(&settings).is_err());
    }
}

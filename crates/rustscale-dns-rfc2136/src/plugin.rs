//! The provider of `[dns.certificates.provider]` as a plugin of the
//! server.

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use rustscale_plugin_api::{Extension, Plugin, PluginError, PluginResult, Settings};
use serde::Deserialize;

use crate::Rfc2136;

const SETTING: &str = "dns.certificates.provider";

/// Writes the DNS records for nodes' certificates with signed dynamic
/// updates, for a server whose `[dns.certificates.provider]` has
/// `name = "rfc2136"`. It is the one provider rustscale has itself, so
/// any other name there is a mistake.
#[derive(Debug, Clone, Copy, Default)]
pub struct Rfc2136Plugin;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct File {
    dns: Dns,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Dns {
    certificates: Certificates,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Certificates {
    enabled: bool,
    provider: Option<Provider>,
}

/// A DNS provider, chosen by `name`.
#[derive(Deserialize)]
#[serde(tag = "name", rename_all = "lowercase", deny_unknown_fields)]
enum Provider {
    /// Dynamic updates (RFC 2136) signed with a TSIG key.
    Rfc2136 {
        /// The zone's primary nameserver: a host name or an address,
        /// with a port unless it is 53.
        server: String,
        /// The key's name, as the nameserver knows it.
        key_name: String,
        /// `hmac-sha256`, `hmac-sha384` or `hmac-sha512`.
        #[serde(default = "default_key_algorithm")]
        key_algorithm: String,
        /// A file holding the key in base64, as in the nameserver's
        /// own configuration.
        key_path: PathBuf,
    },
}

fn default_key_algorithm() -> String {
    "hmac-sha256".to_owned()
}

impl Plugin for Rfc2136Plugin {
    fn name(&self) -> &'static str {
        "dns-rfc2136"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn reads(&self) -> &'static [&'static str] {
        &["dns.certificates.enabled", SETTING]
    }

    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>> {
        let certificates = settings.parse::<File>()?.dns.certificates;
        // A server without certificates has its provider's settings
        // looked at and nothing more: the key need not be there.
        let (true, Some(provider)) = (certificates.enabled, certificates.provider) else {
            return Ok(Vec::new());
        };
        let Provider::Rfc2136 {
            server,
            key_name,
            key_algorithm,
            key_path,
        } = provider;
        let invalid = |what: String| PluginError::Invalid(what);
        let algorithm = key_algorithm
            .parse()
            .map_err(|e| invalid(format!("{SETTING}.key_algorithm: {e}")))?;
        // Never the file's contents in an error: they are the key.
        let text = std::fs::read_to_string(&key_path).map_err(|e| {
            let path = key_path.display();
            invalid(format!("reading {SETTING}.key_path {path}: {e}"))
        })?;
        let key = base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .map_err(|_| {
                let path = key_path.display();
                invalid(format!("{SETTING}.key_path {path} is not base64"))
            })?;
        let provider = Rfc2136::new(&server, &key_name, algorithm, key)
            .map_err(|e| invalid(format!("{SETTING}: {e}")))?;
        Ok(vec![Extension::Dns(Arc::new(provider))])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(certificates: serde_json::Value) -> PluginResult<Vec<Extension>> {
        let file = serde_json::json!({"dns": {"certificates": certificates}});
        Rfc2136Plugin.build(&serde_json::from_value(file).unwrap())
    }

    fn provider(key_path: &std::path::Path) -> serde_json::Value {
        serde_json::json!({
            "name": "rfc2136", "server": "ns1.example.com", "key_name": "rustscale",
            "key_path": key_path,
        })
    }

    #[test]
    fn a_server_with_certificates_gets_the_provider_its_settings_describe() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("tsig.key");
        std::fs::write(&key_path, "c2VjcmV0\n").unwrap();
        let on = |provider| build(serde_json::json!({"enabled": true, "provider": provider}));

        let added = on(provider(&key_path)).unwrap();
        assert!(matches!(added[..], [Extension::Dns(_)]));
        let mut other_algorithm = provider(&key_path);
        other_algorithm["key_algorithm"] = "hmac-sha512".into();
        assert_eq!(on(other_algorithm).unwrap().len(), 1);

        // Without a provider there is nothing to add; the server says
        // that it needs one.
        assert!(
            build(serde_json::json!({"enabled": true}))
                .unwrap()
                .is_empty()
        );
        assert!(build(serde_json::json!({})).unwrap().is_empty());
    }

    #[test]
    fn settings_the_provider_cannot_work_with_are_refused_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("tsig.key");
        std::fs::write(&key_path, "c2VjcmV0\n").unwrap();
        let on = |provider| build(serde_json::json!({"enabled": true, "provider": provider}));
        let refused = |result: PluginResult<Vec<Extension>>, why: &str| {
            let error = result.unwrap_err().to_string();
            assert!(error.contains(why), "{error}");
            error
        };

        let mut algorithm = provider(&key_path);
        algorithm["key_algorithm"] = "md5".into();
        refused(on(algorithm), "dns.certificates.provider.key_algorithm");
        let missing = dir.path().join("missing.key");
        refused(
            on(provider(&missing)),
            "reading dns.certificates.provider.key_path",
        );
        // The key is never shown.
        std::fs::write(&key_path, "not base64, but a secret!").unwrap();
        let error = refused(on(provider(&key_path)), "is not base64");
        assert!(!error.contains("a secret"), "{error}");
        std::fs::write(&key_path, "").unwrap();
        refused(on(provider(&key_path)), "dns.certificates.provider: ");

        // Only this provider, and only its own settings, also in a
        // server without certificates.
        for enabled in [true, false] {
            let with =
                |provider| build(serde_json::json!({"enabled": enabled, "provider": provider}));
            let other = serde_json::json!({"name": "cloudflare", "api_token": "t"});
            refused(with(other), "unknown variant");
            let mut more = provider(&key_path);
            more["key"] = "c2VjcmV0".into();
            refused(with(more), "unknown field");
            refused(
                with(serde_json::json!({"name": "rfc2136"})),
                "missing field",
            );
        }
        // Such a server does not need the key to be there.
        let off = build(serde_json::json!({"enabled": false, "provider": provider(&missing)}));
        assert!(off.unwrap().is_empty());
    }
}

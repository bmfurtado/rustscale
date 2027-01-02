//! The look at a zone's own nameservers as a plugin of the server.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rustscale_plugin_api::{Extension, Plugin, PluginError, PluginResult, Settings};
use serde::Deserialize;

use crate::AuthoritativeCheck;

/// Tells a server with `dns.certificates` when a record shows on every
/// nameserver of its zone, finding them through
/// `dns.certificates.resolvers` or, left out, the resolvers of the
/// machine.
#[derive(Debug, Clone, Copy, Default)]
pub struct Propagation;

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
    resolvers: Vec<String>,
}

impl Plugin for Propagation {
    fn name(&self) -> &'static str {
        "dns-propagation"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn reads(&self) -> &'static [&'static str] {
        &["dns.certificates.enabled", "dns.certificates.resolvers"]
    }

    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>> {
        let Certificates { enabled, resolvers } = settings.parse::<File>()?.dns.certificates;
        if !enabled {
            return Ok(Vec::new());
        }
        for resolver in &resolvers {
            let ok = resolver.parse::<IpAddr>().is_ok() || resolver.parse::<SocketAddr>().is_ok();
            if !ok {
                return Err(PluginError::Invalid(format!(
                    "dns.certificates.resolvers has {resolver:?}, which is not an IP address \
                     with an optional port"
                )));
            }
        }
        // Also with no wait for records to show: it is what tells
        // whether a node's name is in use already.
        let check = match resolvers.is_empty() {
            // Not a wrong setting: the machine names no resolvers. A
            // server whose plugin tells when records can be seen does
            // without this check, and starts all the same.
            true => AuthoritativeCheck::with_system_resolvers().map_err(|e| {
                let what = "finding resolvers for dns.certificates \
                            (set dns.certificates.resolvers)";
                PluginError::Backend {
                    plugin: "dns-propagation",
                    source: format!("{what}: {e}").into(),
                }
            })?,
            false => AuthoritativeCheck::new(&resolvers)
                .map_err(|e| PluginError::Invalid(format!("dns.certificates.resolvers: {e}")))?,
        };
        Ok(vec![Extension::DnsPropagation(Arc::new(check))])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(certificates: serde_json::Value) -> PluginResult<Vec<Extension>> {
        let file = serde_json::json!({"dns": {"certificates": certificates}});
        Propagation.build(&serde_json::from_value(file).unwrap())
    }

    #[test]
    fn a_server_with_certificates_gets_a_look_at_the_zones_nameservers() {
        let resolvers = ["9.9.9.9", "[2620:fe::fe]:5353", "10.0.0.53:5353"];
        let added = build(serde_json::json!({"enabled": true, "resolvers": resolvers})).unwrap();
        assert!(matches!(added[..], [Extension::DnsPropagation(_)]));
        // A server without them gets none, whatever its settings say.
        for off in [
            serde_json::json!({}),
            serde_json::json!({"enabled": false, "resolvers": resolvers}),
            serde_json::json!({"enabled": false, "resolvers": ["dns.example.com"]}),
        ] {
            assert!(build(off).unwrap().is_empty());
        }
    }

    #[test]
    fn a_resolver_is_an_address() {
        let wrong = serde_json::json!({"enabled": true, "resolvers": ["dns.example.com"]});
        let error = build(wrong).unwrap_err().to_string();
        assert!(error.contains("not an IP address"), "{error}");
        let wrong = serde_json::json!({"enabled": true, "resolvers": "9.9.9.9"});
        let error = build(wrong).unwrap_err().to_string();
        assert!(error.contains("dns.certificates.resolvers"), "{error}");
    }
}

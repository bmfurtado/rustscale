//! The DNS plugins against a real nameserver, held to what the plugin API
//! asks of every plugin of their kind.

#![cfg(feature = "certificates")]

use std::net::IpAddr;
use std::sync::Arc;

use rustscale_dns_propagation::AuthoritativeCheck;
use rustscale_dns_rfc2136::{KeyAlgorithm, Rfc2136};
use rustscale_harness::{Network, UpdatableZone};
use rustscale_plugin_api::testing::dns_propagation::PublicZone;
use rustscale_plugin_api::testing::dns_provider::WritableZone;
use rustscale_plugin_api::{DnsPropagation, DnsProvider, async_trait};

const ZONE: &str = "example.test";

/// A BIND with one zone, and a plugin that is to work with it.
struct Bind<P> {
    plugin: P,
    zone: UpdatableZone,
    /// Last, so that it goes after the container on it.
    _net: Network,
}

fn bind<P>(plugin: impl FnOnce(&UpdatableZone) -> P) -> Arc<Bind<P>> {
    let net = Network::create().unwrap();
    let zone = UpdatableZone::start(&net, ZONE).unwrap();
    Arc::new(Bind {
        plugin: plugin(&zone),
        zone,
        _net: net,
    })
}

fn rfc2136(zone: &UpdatableZone) -> Rfc2136 {
    use base64::Engine;
    let key = std::fs::read_to_string(zone.key_file()).unwrap();
    let key = base64::engine::general_purpose::STANDARD
        .decode(key.trim())
        .unwrap();
    let server = zone.ip().to_string();
    Rfc2136::new(
        &server,
        UpdatableZone::KEY_NAME,
        KeyAlgorithm::HmacSha256,
        key,
    )
    .unwrap()
}

fn authoritative(zone: &UpdatableZone) -> AuthoritativeCheck {
    AuthoritativeCheck::new(&[zone.ip().to_string()]).unwrap()
}

#[async_trait]
impl WritableZone for Bind<Rfc2136> {
    fn provider(&self) -> &dyn DnsProvider {
        &self.plugin
    }

    fn zone(&self) -> &str {
        self.zone.zone()
    }

    async fn txt(&self, name: &str) -> Vec<String> {
        self.zone.txt(name).unwrap()
    }
}

#[async_trait]
impl PublicZone for Bind<AuthoritativeCheck> {
    fn propagation(&self) -> &dyn DnsPropagation {
        &self.plugin
    }

    fn zone(&self) -> &str {
        self.zone.zone()
    }

    async fn add_txt(&self, name: &str, value: &str) {
        self.zone.add(name, "TXT", value).unwrap();
    }

    async fn add_address(&self, name: &str, address: IpAddr) {
        let kind = if address.is_ipv4() { "A" } else { "AAAA" };
        self.zone.add(name, kind, &address.to_string()).unwrap();
    }
}

rustscale_plugin_api::dns_provider_tests!(
    bind(rfc2136),
    #[ignore = "needs Docker"]
);
rustscale_plugin_api::dns_propagation_tests!(
    bind(authoritative),
    #[ignore = "needs Docker"]
);

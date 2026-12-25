//! Server configuration, read from a TOML file.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use ipnet::{Ipv4Net, Ipv6Net};
use rustscale_types::DerpRegion;
use serde::Deserialize;

/// Where the admin socket lives unless the config says otherwise.
pub const DEFAULT_ADMIN_SOCKET: &str = "/var/run/rustscale/rustscale.sock";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// URL clients use to reach this server (`tailscale up --login-server`).
    pub server_url: String,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: SocketAddr,
    /// The server's Noise private key. Created on first start. Clients pin
    /// the matching public key, so losing it forces every node to log in again.
    #[serde(default = "default_noise_key_path")]
    pub noise_private_key_path: PathBuf,
    /// Unix socket of the admin API used by the CLI. Anyone who can open
    /// it administers the server.
    #[serde(default = "default_admin_socket")]
    pub admin_socket: PathBuf,
    #[serde(default)]
    pub prefixes: Prefixes,
    #[serde(default)]
    pub dns: Dns,
    #[serde(default)]
    pub derp: Derp,
    #[serde(default)]
    pub store: StoreConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// What nodes may do while no policy has been set. Once one is set
    /// (`rustscale policy set`), only that policy counts.
    #[serde(default)]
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

/// Address ranges nodes are allocated from. They have to lie inside the
/// ranges Tailscale itself uses (100.64.0.0/10 and fd7a:115c:a1e0::/48):
/// clients treat only those as tailnet addresses, and `*` in a policy
/// means exactly those ranges.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prefixes {
    #[serde(default = "default_v4")]
    pub v4: Ipv4Net,
    #[serde(default = "default_v6")]
    pub v6: Ipv6Net,
}

impl Default for Prefixes {
    fn default() -> Self {
        Self {
            v4: default_v4(),
            v6: default_v6(),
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
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    /// Whether clients are told to resolve node names themselves (MagicDNS).
    #[serde(default = "default_magic_dns")]
    pub magic_dns: bool,
    /// Domain node names live under: `<name>.<base_domain>`.
    #[serde(default = "default_base_domain")]
    pub base_domain: String,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            magic_dns: default_magic_dns(),
            base_domain: default_base_domain(),
        }
    }
}

impl Dns {
    fn validate(&self, server_url: &str) -> anyhow::Result<()> {
        let domain = &self.base_domain;
        let label_ok = |label: &str| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        // A node name is a label of up to 63 bytes and a dot in front of
        // the domain, and a full name may not exceed 253.
        anyhow::ensure!(
            domain.len() <= 253 - 64 && domain.split('.').all(label_ok),
            "dns.base_domain = {domain:?} is not a domain name: use lowercase letters, digits \
             and hyphens in labels separated by dots, without a trailing dot, at most 189 \
             characters"
        );
        if !self.magic_dns {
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
}

/// DERP relays clients are told to use. Clients need at least one region:
/// they relay through it until a direct path is found, and do not report
/// themselves as running before they have a home relay.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Derp {
    /// URLs of DERP maps to fetch, by default the public relays Tailscale
    /// runs. Empty to use only `regions`, which is also the default of a
    /// build without the `derp-url` feature.
    #[serde(default = "default_derp_urls")]
    pub urls: Vec<String>,
    /// How often the URLs are fetched again.
    #[serde(
        default = "default_derp_refresh_interval",
        deserialize_with = "duration"
    )]
    pub refresh_interval: Duration,
    /// Relays of your own. A region here replaces a fetched one with the
    /// same id.
    #[serde(default)]
    pub regions: Vec<DerpRegion>,
}

impl Default for Derp {
    fn default() -> Self {
        Self {
            urls: default_derp_urls(),
            refresh_interval: default_derp_refresh_interval(),
            regions: Vec::new(),
        }
    }
}

impl Derp {
    /// The shortest `refresh_interval`: the maps are other people's
    /// servers, and relay lists change a few times a year.
    const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

    fn validate(&self) -> anyhow::Result<()> {
        #[cfg(feature = "derp-url")]
        for url in &self.urls {
            rustscale_derp_url::check_url(url).context("derp.urls")?;
        }
        #[cfg(not(feature = "derp-url"))]
        anyhow::ensure!(
            self.urls.is_empty(),
            "derp.urls is set, but this rustscale was built without the `derp-url` feature \
             and cannot fetch DERP maps"
        );
        anyhow::ensure!(
            self.refresh_interval >= Self::MIN_REFRESH_INTERVAL,
            "derp.refresh_interval must be at least 1m"
        );
        Ok(())
    }
}

/// Seconds in a duration written as a whole number and a unit: `s`, `m`,
/// `h`, `d` or `w`.
pub fn parse_duration_secs(text: &str) -> anyhow::Result<u64> {
    let unit_at = text
        .find(|c: char| !c.is_ascii_digit())
        .context("missing unit")?;
    let (count, unit) = text.split_at(unit_at);
    let count: u64 = count.parse().context("missing number")?;
    let unit_secs = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => anyhow::bail!("unknown unit {unit:?}"),
    };
    count.checked_mul(unit_secs).context("duration too long")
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
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "backend", rename_all = "lowercase", deny_unknown_fields)]
pub enum StoreConfig {
    /// A SQLite database file, created on first start.
    Sqlite {
        #[serde(default = "default_sqlite_path")]
        path: PathBuf,
    },
    /// State is lost on restart. For tests and throwaway setups.
    Memory {},
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self::Sqlite {
            path: default_sqlite_path(),
        }
    }
}

fn default_sqlite_path() -> PathBuf {
    PathBuf::from("/var/lib/rustscale/db.sqlite")
}

fn default_listen_addr() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

fn default_noise_key_path() -> PathBuf {
    PathBuf::from("/var/lib/rustscale/noise_private.key")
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

fn default_derp_urls() -> Vec<String> {
    #[cfg(feature = "derp-url")]
    return vec![rustscale_derp_url::TAILSCALE_DERP_MAP_URL.into()];
    #[cfg(not(feature = "derp-url"))]
    Vec::new()
}

fn default_derp_refresh_interval() -> Duration {
    Duration::from_secs(3 * 3600)
}

fn default_magic_dns() -> bool {
    true
}

fn default_base_domain() -> String {
    "rustscale.internal".into()
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let config: Self = toml::from_str(text)?;
        config.prefixes.validate()?;
        config.dns.validate(&config.server_url)?;
        config.derp.validate()?;
        Ok(config)
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::from_toml(&text).with_context(|| format!("parsing config {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_config_uses_defaults() {
        let cfg = Config::from_toml(r#"server_url = "https://ts.example.com""#).unwrap();
        assert_eq!(cfg.listen_addr, default_listen_addr());
        let default_db = Path::new("/var/lib/rustscale/db.sqlite").to_owned();
        assert_eq!(cfg.store, StoreConfig::Sqlite { path: default_db });
        assert_eq!(cfg.admin_socket, Path::new(DEFAULT_ADMIN_SOCKET));
        assert_eq!(cfg.prefixes.v4.to_string(), "100.64.0.0/10");
        assert_eq!(cfg.dns.base_domain, "rustscale.internal");
        assert!(cfg.dns.magic_dns);
        #[cfg(feature = "derp-url")]
        assert_eq!(
            cfg.derp.urls,
            ["https://controlplane.tailscale.com/derpmap/default"]
        );
        assert_eq!(cfg.derp.refresh_interval, Duration::from_secs(3 * 3600));
        assert!(cfg.derp.regions.is_empty());
        assert_eq!(cfg.policy.default, DefaultPolicy::AllowAll);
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
        assert_eq!(cfg.store, StoreConfig::Memory {});
        assert!(cfg.derp.urls.is_empty());
        assert_eq!(cfg.derp.refresh_interval, Duration::from_secs(1800));
        let node = &cfg.derp.regions[0].nodes[0];
        assert_eq!(
            (node.derp_port, node.stun_port, node.ipv4),
            (443, Some(3478), None)
        );
        assert_eq!(cfg.prefixes.v4.to_string(), "100.80.0.0/16");
        assert_eq!(cfg.prefixes.v6, default_v6());
        assert_eq!(cfg.dns.base_domain, "ts.example.com");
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
    }

    #[test]
    fn magic_dns_can_be_turned_off() {
        let cfg =
            Config::from_toml("server_url = \"https://ts.example.com\"\n[dns]\nmagic_dns = false")
                .unwrap();
        assert!(!cfg.dns.magic_dns);
        assert_eq!(cfg.dns.base_domain, "rustscale.internal");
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

        // The relay of your own that the example shows commented out.
        let uncommented: String = example
            .split_inclusive('\n')
            .skip_while(|line| !line.starts_with("# [[derp.regions]]"))
            .map(|line| line.strip_prefix("# ").unwrap_or(line))
            .collect();
        let with_relay = Config::from_toml(&format!("{example}\n{uncommented}")).unwrap();
        assert_eq!(with_relay.derp.regions.len(), 1);
        let node = &with_relay.derp.regions[0].nodes[0];
        assert_eq!(node.host_name, "derp.example.com");
        assert_eq!(node.ipv4, Some("203.0.113.10".parse().unwrap()));
    }

    #[test]
    #[cfg(feature = "derp-url")]
    fn fetching_derp_maps_can_be_turned_off_or_pointed_elsewhere() {
        let with = |derp: &str| {
            Config::from_toml(&format!(
                "server_url = \"https://ts.example.com\"\n[derp]\n{derp}"
            ))
        };
        assert!(with("urls = []").unwrap().derp.urls.is_empty());
        let two = r#"urls = ["https://derp.example.com/map.json", "http://10.0.0.1:8080/map"]"#;
        assert_eq!(with(two).unwrap().derp.urls.len(), 2);
        let err = with(r#"urls = ["derp.example.com/map"]"#).unwrap_err();
        assert!(format!("{err:#}").contains("derp.urls"), "{err:#}");
        assert!(with(r#"urls = ["https://user:pw@example.com/map"]"#).is_err());

        let interval = |text: &str| with(&format!("refresh_interval = \"{text}\""));
        assert_eq!(
            interval("1d").unwrap().derp.refresh_interval,
            Duration::from_secs(86_400)
        );
        assert!(interval("1m").is_ok());
        let err = interval("59s").unwrap_err().to_string();
        assert!(err.contains("at least 1m"), "{err}");
        let err = interval("3 hours").unwrap_err().to_string();
        assert!(err.contains("invalid duration"), "{err}");
    }

    #[test]
    #[cfg(not(feature = "derp-url"))]
    fn a_build_that_cannot_fetch_derp_maps_refuses_urls() {
        let cfg = Config::from_toml(r#"server_url = "https://ts.example.com""#).unwrap();
        assert!(cfg.derp.urls.is_empty());
        let err = Config::from_toml(
            "server_url = \"https://ts.example.com\"\n[derp]\nurls = [\"https://example.com/map\"]",
        )
        .unwrap_err();
        assert!(err.to_string().contains("derp-url"), "{err}");
    }

    #[test]
    fn store_backends_parse() {
        let with_store = |store: &str| {
            Config::from_toml(&format!("server_url = \"x\"\n[store]\n{store}")).map(|c| c.store)
        };
        assert_eq!(
            with_store("backend = \"sqlite\"\npath = \"/data/rs.db\"").unwrap(),
            StoreConfig::Sqlite {
                path: "/data/rs.db".into()
            }
        );
        assert_eq!(
            with_store("backend = \"sqlite\"").unwrap(),
            StoreConfig::default()
        );
        assert_eq!(
            with_store("backend = \"memory\"").unwrap(),
            StoreConfig::Memory {}
        );
        // A path only makes sense for a backend that has a file.
        assert!(with_store("backend = \"memory\"\npath = \"/data/rs.db\"").is_err());
        assert!(with_store("backend = \"postgres\"").is_err());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = Config::from_toml("server_url = \"x\"\nlisten_adr = \"0.0.0.0:1\"").unwrap_err();
        assert!(err.to_string().contains("listen_adr"), "{err}");
    }
}

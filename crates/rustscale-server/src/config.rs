//! Server configuration, read from a TOML file.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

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
    /// Domain node names live under: `<hostname>.<base_domain>`.
    #[serde(default = "default_base_domain")]
    pub base_domain: String,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            base_domain: default_base_domain(),
        }
    }
}

/// DERP relays clients are told to use. Clients need at least one region:
/// they relay through it until a direct path is found, and do not report
/// themselves as running before they have a home relay.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Derp {
    #[serde(default)]
    pub regions: Vec<DerpRegion>,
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

fn default_base_domain() -> String {
    "rustscale.internal".into()
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let config: Self = toml::from_str(text)?;
        config.prefixes.validate()?;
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
    fn example_config_parses_and_documents_the_defaults() {
        let example = include_str!("../../../config-example.toml");
        let cfg = Config::from_toml(example).unwrap();
        let mut defaults =
            Config::from_toml(r#"server_url = "https://rustscale.example.com""#).unwrap();
        assert_eq!(cfg.derp.regions.len(), 1);
        defaults.derp = cfg.derp.clone();
        assert_eq!(cfg, defaults);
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

//! Server configuration, read from a TOML file.

use std::net::SocketAddr;
use std::path::Path;

use anyhow::Context;
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// URL clients use to reach this server (`tailscale up --login-server`).
    pub server_url: String,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: SocketAddr,
    #[serde(default)]
    pub store: StoreConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(tag = "backend", rename_all = "lowercase", deny_unknown_fields)]
pub enum StoreConfig {
    /// State is lost on restart.
    #[default]
    Memory,
}

fn default_listen_addr() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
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
        assert_eq!(cfg.store, StoreConfig::Memory);
    }

    #[test]
    fn full_config_parses() {
        let cfg = Config::from_toml(
            r#"
            server_url = "http://127.0.0.1:9000"
            listen_addr = "127.0.0.1:9000"
            [store]
            backend = "memory"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.listen_addr.port(), 9000);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = Config::from_toml("server_url = \"x\"\nlisten_adr = \"0.0.0.0:1\"").unwrap_err();
        assert!(err.to_string().contains("listen_adr"), "{err}");
    }
}

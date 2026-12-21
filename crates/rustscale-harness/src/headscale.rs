//! A reference Headscale in a container, for differential tests.

use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::docker::{Container, Network, unique_name};

/// Pinned so differential results don't move under us; bump deliberately.
pub(crate) const DEFAULT_IMAGE: &str = "headscale/headscale:0.29.8";

const CONFIG: &str = r#"
server_url: http://@HOST@:8080
listen_addr: 0.0.0.0:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: true
    region_id: 999
    region_code: hs
    region_name: Embedded
    stun_listen_addr: 0.0.0.0:3478
    private_key_path: /var/lib/headscale/derp_server_private.key
    verify_clients: @VERIFY@
    automatically_add_embedded_derp_region: true
  urls: []
  paths: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  magic_dns: true
  base_domain: ts.test
  override_local_dns: false
  nameservers:
    global: []
unix_socket: /var/run/headscale/headscale.sock
unix_socket_permission: "0770"
policy:
  mode: file
  path: ""
"#;

/// Headscale config with `host` as its network alias. `verify_clients`
/// limits the embedded relay to nodes registered with this Headscale.
pub(crate) fn config(host: &str, verify_clients: bool) -> String {
    CONFIG
        .replace("@HOST@", host)
        .replace("@VERIFY@", &verify_clients.to_string())
}

pub(crate) fn wait_ready(container: &Container) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if container
            .exec(&["headscale", "users", "list"])?
            .status
            .success()
        {
            return Ok(());
        }
        sleep(Duration::from_millis(250));
    }
    bail!("headscale did not become ready:\n{}", container.logs())
}

#[derive(Debug)]
pub struct Headscale {
    container: Container,
    _config_dir: tempfile::TempDir,
}

impl Headscale {
    /// Start Headscale on `net`, reachable by other containers as
    /// `http://headscale:8080`.
    pub fn start(net: &Network) -> anyhow::Result<Self> {
        let image =
            std::env::var("RUSTSCALE_HEADSCALE_IMAGE").unwrap_or_else(|_| DEFAULT_IMAGE.into());
        let config_dir = tempfile::tempdir()?;
        std::fs::write(
            config_dir.path().join("config.yaml"),
            config("headscale", true),
        )?;
        let mount = format!("{}:/etc/headscale:ro", config_dir.path().display());
        let container = Container::run(
            unique_name("headscale"),
            &[
                "--network",
                net.name(),
                "--network-alias",
                "headscale",
                "-v",
                &mount,
                &image,
                "serve",
            ],
        )?;
        let hs = Self {
            container,
            _config_dir: config_dir,
        };
        wait_ready(&hs.container)?;
        Ok(hs)
    }

    pub fn login_server(&self) -> &'static str {
        "http://headscale:8080"
    }

    /// Create a user and return its numeric id.
    pub fn create_user(&self, name: &str) -> anyhow::Result<u64> {
        self.container
            .exec_ok(&["headscale", "users", "create", name])?;
        let users: serde_json::Value = serde_json::from_str(&self.container.exec_ok(&[
            "headscale",
            "users",
            "list",
            "-o",
            "json",
        ])?)?;
        users
            .as_array()
            .and_then(|a| a.iter().find(|u| u["name"] == name))
            .and_then(|u| u["id"].as_u64())
            .context("new user not listed")
    }

    /// Create a reusable pre-auth key for `user_id`.
    pub fn create_auth_key(&self, user_id: u64) -> anyhow::Result<String> {
        let out = self.container.exec_ok(&[
            "headscale",
            "preauthkeys",
            "create",
            "--user",
            &user_id.to_string(),
            "--reusable",
            "--expiration",
            "1h",
        ])?;
        out.lines()
            .last()
            .map(|l| l.trim().to_owned())
            .context("no key printed")
    }

    pub fn logs(&self) -> String {
        self.container.logs()
    }
}

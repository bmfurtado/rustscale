//! A DNS server in a container, for tests of the nameservers clients
//! are told to use.

use std::net::IpAddr;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::docker::{Container, Network, docker, unique_name};

/// Pinned so results don't move under us; bump deliberately.
const DEFAULT_IMAGE: &str = "coredns/coredns:1.12.0";

/// A [CoreDNS](https://coredns.io) that answers for a fixed list of
/// names and for nothing else.
#[derive(Debug)]
pub struct Nameserver {
    container: Container,
    ip: IpAddr,
    _config_dir: tempfile::TempDir,
}

impl Nameserver {
    /// Start a nameserver on `net` that answers each `(name, address)`
    /// of `records`. Any other name fails to resolve.
    pub fn start(net: &Network, records: &[(&str, &str)]) -> anyhow::Result<Self> {
        let image =
            std::env::var("RUSTSCALE_COREDNS_IMAGE").unwrap_or_else(|_| DEFAULT_IMAGE.into());
        let hosts: String = records
            .iter()
            .map(|(name, addr)| format!("    {addr} {name}\n"))
            .collect();
        let config_dir = tempfile::tempdir()?;
        std::fs::write(
            config_dir.path().join("Corefile"),
            format!(". {{\n  hosts {{\n{hosts}  }}\n}}\n"),
        )?;
        let mount = format!("{}:/etc/coredns:ro", config_dir.path().display());
        let container = Container::run(
            unique_name("dns"),
            &[
                "--network",
                net.name(),
                "-v",
                &mount,
                &image,
                "-conf",
                "/etc/coredns/Corefile",
            ],
        )?;
        let out = docker([
            "inspect",
            "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            container.name(),
        ])?;
        let ip = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .context("reading the nameserver's address")?;
        let server = Self {
            container,
            ip,
            _config_dir: config_dir,
        };
        server.wait_ready()?;
        Ok(server)
    }

    fn wait_ready(&self) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if self.logs().contains("CoreDNS-") {
                return Ok(());
            }
            sleep(Duration::from_millis(250));
        }
        bail!("the nameserver did not start:\n{}", self.logs())
    }

    /// The address other containers on the network send queries to.
    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    pub fn logs(&self) -> String {
        self.container.logs()
    }
}

use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::docker::{Container, Network, unique_name};

/// The Tailscale client image tag under test.
pub fn tailscale_version() -> String {
    std::env::var("RUSTSCALE_TS_VERSION").unwrap_or_else(|_| "stable".into())
}

/// An official `tailscaled` in a container, using userspace networking so it
/// needs no extra privileges.
#[derive(Debug)]
pub struct TailscaleNode {
    container: Container,
    hostname: String,
}

/// Result of `tailscale up`.
#[derive(Debug)]
pub struct UpOutcome {
    pub success: bool,
    pub output: String,
}

impl TailscaleNode {
    pub fn start(net: &Network, hostname: &str) -> anyhow::Result<Self> {
        let image = format!("tailscale/tailscale:{}", tailscale_version());
        let container = Container::run(
            unique_name(hostname),
            &[
                "--network",
                net.name(),
                "--hostname",
                hostname,
                // Lets the client reach a control server running on the host.
                "--add-host=host.docker.internal:host-gateway",
                // Test relays speak DERP over plain HTTP.
                "--env",
                "TS_DEBUG_USE_DERP_HTTP=true",
                "--entrypoint",
                "tailscaled",
                &image,
                "--tun=userspace-networking",
                "--state=mem:",
            ],
        )?;
        let node = Self {
            container,
            hostname: hostname.to_owned(),
        };
        node.wait_for_daemon()?;
        Ok(node)
    }

    fn wait_for_daemon(&self) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            let out = self.container.exec(&["tailscale", "status", "--json"])?;
            if out.stdout.starts_with(b"{") {
                return Ok(());
            }
            sleep(Duration::from_millis(250));
        }
        bail!(
            "tailscaled in {} did not start:\n{}",
            self.container.name(),
            self.container.logs()
        )
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub fn container(&self) -> &Container {
        &self.container
    }

    /// `tailscale up --login-server <url> --authkey <key>`.
    pub fn up(
        &self,
        login_server: &str,
        auth_key: &str,
        timeout: Duration,
    ) -> anyhow::Result<UpOutcome> {
        let timeout = format!("{}s", timeout.as_secs());
        let out = self.container.exec(&[
            "tailscale",
            "up",
            "--login-server",
            login_server,
            "--authkey",
            auth_key,
            "--hostname",
            &self.hostname,
            "--timeout",
            &timeout,
        ])?;
        Ok(UpOutcome {
            success: out.status.success(),
            output: format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        })
    }

    /// `tailscale status --json`, parsed.
    pub fn status(&self) -> anyhow::Result<serde_json::Value> {
        let text = self.container.exec_ok(&["tailscale", "status", "--json"])?;
        serde_json::from_str(&text).context("parsing tailscale status --json")
    }

    /// This node's first Tailscale IPv4 address.
    pub fn ipv4(&self) -> anyhow::Result<String> {
        Ok(self
            .container
            .exec_ok(&["tailscale", "ip", "-4"])?
            .trim()
            .to_owned())
    }

    /// Wait until `tailscale status` lists `count` online peers.
    pub fn wait_for_peers(&self, count: usize, timeout: Duration) -> anyhow::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let status = self.status()?;
            let online = status["Peer"]
                .as_object()
                .map(|peers| peers.values().filter(|p| p["Online"] == true).count())
                .unwrap_or(0);
            if online >= count {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "{} sees {online} online peers, wanted {count}: {status:#}",
                    self.hostname
                );
            }
            sleep(Duration::from_millis(500));
        }
    }

    /// The host names of the peers this node has been told about, sorted.
    pub fn peer_names(&self) -> anyhow::Result<Vec<String>> {
        let status = self.status()?;
        let mut names: Vec<String> = status["Peer"]
            .as_object()
            .into_iter()
            .flat_map(|peers| peers.values())
            .filter_map(|p| p["HostName"].as_str().map(str::to_owned))
            .collect();
        names.sort();
        Ok(names)
    }

    /// Wait until this node's peers are exactly `names`, in any order.
    pub fn wait_for_peer_names(&self, names: &[&str], timeout: Duration) -> anyhow::Result<()> {
        let mut want: Vec<&str> = names.to_vec();
        want.sort_unstable();
        let deadline = Instant::now() + timeout;
        loop {
            let have = self.peer_names()?;
            if have == want {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("{} has peers {have:?}, wanted {want:?}", self.hostname);
            }
            sleep(Duration::from_millis(500));
        }
    }

    /// Whether an ICMP echo to `target` is answered. Unlike
    /// [`TailscaleNode::ping`], the echo is ordinary traffic, so the
    /// target's packet filter decides whether it gets through.
    pub fn icmp_reaches(&self, target: &str) -> anyhow::Result<bool> {
        let out = self.container.exec(&[
            "tailscale",
            "ping",
            "--icmp",
            "-c",
            "3",
            "--timeout",
            "3s",
            target,
        ])?;
        Ok(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("pong"))
    }

    /// `tailscale ping` (disco-level ping); returns its output on success.
    /// Disco pings are not subject to the packet filter.
    pub fn ping(&self, target: &str) -> anyhow::Result<String> {
        self.container
            .exec_ok(&["tailscale", "ping", "-c", "5", target])
    }
}

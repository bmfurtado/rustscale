use std::path::Path;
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
        Self::start_with_env(net, hostname, &[])
    }

    /// A client that never talks to its peers directly: everything goes
    /// through a relay, as between two networks that let nothing else
    /// through.
    pub fn start_relay_only(net: &Network, hostname: &str) -> anyhow::Result<Self> {
        Self::start_with_env(net, hostname, &["TS_DEBUG_ALWAYS_USE_DERP=true"])
    }

    /// Like [`start`](Self::start), with extra `NAME=value` environment
    /// variables for `tailscaled`.
    pub fn start_with_env(net: &Network, hostname: &str, env: &[&str]) -> anyhow::Result<Self> {
        Self::run(&[net], hostname, env, &[])
    }

    /// Like [`start`](Self::start), on every network of `nets` from the
    /// moment `tailscaled` starts. A network joined later would change
    /// the client's default route under it; the client then drops its
    /// connection to the control server and, having just used the Noise
    /// port, redials on port 443 only, where a test server does not
    /// listen.
    pub fn start_on_networks(nets: &[&Network], hostname: &str) -> anyhow::Result<Self> {
        Self::run(nets, hostname, &[], &[])
    }

    /// Like [`start`](Self::start), trusting only the certificate
    /// authorities in the PEM file `ca_file` for HTTPS, as a machine with
    /// that file as its system roots would.
    pub fn start_trusting(net: &Network, hostname: &str, ca_file: &Path) -> anyhow::Result<Self> {
        let ca_file = ca_file.to_str().context("CA path is not UTF-8")?;
        let mount = format!("{ca_file}:/test-ca.pem:ro");
        Self::run(
            &[net],
            hostname,
            &["SSL_CERT_FILE=/test-ca.pem"],
            &["--volume", &mount],
        )
    }

    /// A client as it runs outside tests where relays are concerned: it
    /// speaks DERP over TLS only, checking the relay's certificate
    /// against the authorities in `ca_file`. It never talks to its peers
    /// directly, so everything it reaches, it reaches through the relay.
    pub fn start_relay_only_over_tls(
        net: &Network,
        hostname: &str,
        ca_file: &Path,
    ) -> anyhow::Result<Self> {
        let ca_file = ca_file.to_str().context("CA path is not UTF-8")?;
        let mount = format!("{ca_file}:/test-ca.pem:ro");
        Self::run_with_relays(
            &[net],
            hostname,
            &[
                "SSL_CERT_FILE=/test-ca.pem",
                "TS_DEBUG_ALWAYS_USE_DERP=true",
            ],
            &["--volume", &mount],
            false,
        )
    }

    fn run(
        nets: &[&Network],
        hostname: &str,
        env: &[&str],
        docker: &[&str],
    ) -> anyhow::Result<Self> {
        Self::run_with_relays(nets, hostname, env, docker, true)
    }

    /// `plain_http_relays`: speak DERP over plain HTTP, which is what
    /// relays in tests offer unless the server under test serves TLS.
    fn run_with_relays(
        nets: &[&Network],
        hostname: &str,
        env: &[&str],
        docker: &[&str],
        plain_http_relays: bool,
    ) -> anyhow::Result<Self> {
        let image = format!("tailscale/tailscale:{}", tailscale_version());
        let mut args = Vec::new();
        for net in nets {
            args.extend_from_slice(&["--network", net.name()]);
        }
        args.extend_from_slice(&[
            "--hostname",
            hostname,
            // Lets the client reach a control server running on the host.
            "--add-host=host.docker.internal:host-gateway",
        ]);
        if plain_http_relays {
            args.extend_from_slice(&["--env", "TS_DEBUG_USE_DERP_HTTP=true"]);
        }
        for var in env {
            args.extend_from_slice(&["--env", var]);
        }
        args.extend_from_slice(docker);
        args.extend_from_slice(&[
            "--entrypoint",
            "tailscaled",
            &image,
            "--tun=userspace-networking",
            "--state=mem:",
            // Where files received by Taildrop wait to be picked up.
            "--statedir=/var/lib/tailscale",
        ]);
        let container = Container::run(unique_name(hostname), &args)?;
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

    /// `tailscale down`: the client stays logged in but disconnects from
    /// the tailnet and closes its map stream.
    pub fn down(&self) -> anyhow::Result<()> {
        self.container.exec_ok(&["tailscale", "down"]).map(drop)
    }

    /// `tailscale up` after [`down`](Self::down): the client connects
    /// again as the node it is logged in as.
    pub fn reconnect(&self, login_server: &str) -> anyhow::Result<()> {
        self.container
            .exec_ok(&[
                "tailscale",
                "up",
                "--login-server",
                login_server,
                "--hostname",
                &self.hostname,
                "--timeout",
                "30s",
            ])
            .map(drop)
    }

    /// `tailscale up` with a key and `--advertise-tags`: join with a
    /// credential while asking for `tags`.
    pub fn up_asking_for_tags(
        &self,
        login_server: &str,
        auth_key: &str,
        tags: &[&str],
        timeout: Duration,
    ) -> anyhow::Result<UpOutcome> {
        let timeout = format!("{}s", timeout.as_secs());
        let tags = tags.join(",");
        let out = self.container.exec(&[
            "tailscale",
            "up",
            "--login-server",
            login_server,
            "--authkey",
            auth_key,
            "--advertise-tags",
            &tags,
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

    /// `tailscale up --force-reauth` with a key: log in anew on a client
    /// that may be logged in already.
    pub fn up_again(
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
            "--force-reauth",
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

    /// `tailscale logout`.
    pub fn logout(&self) -> anyhow::Result<()> {
        self.container.exec_ok(&["tailscale", "logout"]).map(drop)
    }

    /// How this client lists the peer named `hostname`, if it does.
    pub fn peer(&self, hostname: &str) -> anyhow::Result<Option<serde_json::Value>> {
        let status = self.status()?;
        Ok(status["Peer"]
            .as_object()
            .into_iter()
            .flat_map(|peers| peers.values())
            .find(|peer| peer["HostName"] == hostname)
            .cloned())
    }

    /// `tailscale up --login-server <url>` with no key: the client asks
    /// to log in interactively. Returns the login URL it shows the user.
    /// `tailscale up` itself keeps waiting in the background until the
    /// login completes; follow up with [`wait_running`](Self::wait_running).
    pub fn start_login(&self, login_server: &str, timeout: Duration) -> anyhow::Result<String> {
        self.login_url_from(&["up", "--force-reauth"], login_server, timeout)
    }

    /// Like [`start_login`](Self::start_login), asking for `tags` with
    /// `--advertise-tags`.
    pub fn start_login_asking_for_tags(
        &self,
        login_server: &str,
        tags: &[&str],
        timeout: Duration,
    ) -> anyhow::Result<String> {
        let tags = tags.join(",");
        self.login_url_from(
            &["up", "--force-reauth", "--advertise-tags", &tags],
            login_server,
            timeout,
        )
    }

    /// `tailscale login`: log in as one more account beside those the
    /// client has, as someone else using the machine does. Returns the
    /// login URL, like [`start_login`](Self::start_login).
    pub fn start_login_as_another_account(
        &self,
        login_server: &str,
        timeout: Duration,
    ) -> anyhow::Result<String> {
        self.login_url_from(&["login"], login_server, timeout)
    }

    /// `tailscale switch`: go back to an account the client is logged in
    /// as, named as `tailscale switch --list` names it.
    pub fn switch_account(&self, account: &str) -> anyhow::Result<()> {
        self.container
            .exec_ok(&["tailscale", "switch", account])
            .map(drop)
    }

    fn login_url_from(
        &self,
        command: &[&str],
        login_server: &str,
        timeout: Duration,
    ) -> anyhow::Result<String> {
        // Any URL from an earlier login must not be mistaken for the new one.
        let before = self.status()?["AuthURL"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let mut args = vec!["exec", "-d", self.container.name(), "tailscale"];
        args.extend_from_slice(command);
        args.extend_from_slice(&["--login-server", login_server, "--hostname", &self.hostname]);
        crate::docker::docker(args)?;
        let deadline = Instant::now() + timeout;
        loop {
            let status = self.status()?;
            match status["AuthURL"].as_str() {
                Some(url) if !url.is_empty() && url != before => return Ok(url.to_owned()),
                _ if Instant::now() >= deadline => {
                    bail!("{} showed no login URL: {status:#}", self.hostname)
                }
                _ => sleep(Duration::from_millis(250)),
            }
        }
    }

    /// The client's `BackendState`: `NeedsLogin`, `Running`, ...
    pub fn backend_state(&self) -> anyhow::Result<String> {
        Ok(self.status()?["BackendState"]
            .as_str()
            .unwrap_or_default()
            .to_owned())
    }

    /// Wait until the client reports `state`.
    pub fn wait_for_state(&self, state: &str, timeout: Duration) -> anyhow::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let current = self.backend_state()?;
            if current == state {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "{} is {current}, wanted {state}:\n{}",
                    self.hostname,
                    self.container.logs()
                );
            }
            sleep(Duration::from_millis(250));
        }
    }

    /// Wait until the client is logged in and connected.
    pub fn wait_running(&self, timeout: Duration) -> anyhow::Result<()> {
        self.wait_for_state("Running", timeout)
    }

    /// The account this client is logged in as: its `LoginName` and
    /// `DisplayName` from `tailscale status`.
    pub fn account(&self) -> anyhow::Result<(String, String)> {
        let status = self.status()?;
        let user = &status["User"][status["Self"]["UserID"].to_string()];
        let text = |field: &str| user[field].as_str().unwrap_or_default().to_owned();
        Ok((text("LoginName"), text("DisplayName")))
    }

    /// The login names of the accounts this client shows its peers
    /// under, by peer hostname, from `tailscale status`.
    pub fn peer_accounts(&self) -> anyhow::Result<std::collections::BTreeMap<String, String>> {
        let status = self.status()?;
        Ok(status["Peer"]
            .as_object()
            .into_iter()
            .flat_map(|peers| peers.values())
            .map(|peer| {
                let user = &status["User"][peer["UserID"].to_string()];
                let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
                (text(&peer["HostName"]), text(&user["LoginName"]))
            })
            .collect())
    }

    /// `tailscale set <args>`: change this client's preferences, such as
    /// `--advertise-routes=10.0.0.0/24` or `--exit-node=100.64.0.1`.
    pub fn set(&self, args: &[&str]) -> anyhow::Result<()> {
        let mut cmd = vec!["tailscale", "set"];
        cmd.extend_from_slice(args);
        self.container.exec_ok(&cmd).map(drop)
    }

    /// What `tailscale status --json` says about the peer whose device
    /// is called `hostname`, which it must list.
    pub fn known_peer(&self, hostname: &str) -> anyhow::Result<serde_json::Value> {
        let status = self.status()?;
        status["Peer"]
            .as_object()
            .and_then(|peers| peers.values().find(|p| p["HostName"] == hostname))
            .cloned()
            .with_context(|| format!("{} has no peer {hostname}: {status:#}", self.hostname))
    }

    /// `tailscale status --json`, parsed.
    pub fn status(&self) -> anyhow::Result<serde_json::Value> {
        let text = self.container.exec_ok(&["tailscale", "status", "--json"])?;
        serde_json::from_str(&text).context("parsing tailscale status --json")
    }

    /// `tailscale whois --json <ip>`: what this node knows about the peer
    /// with that address, including the capabilities the peer holds
    /// towards this node (`CapMap`).
    pub fn whois(&self, ip: &str) -> anyhow::Result<serde_json::Value> {
        let text = self
            .container
            .exec_ok(&["tailscale", "whois", "--json", ip])?;
        serde_json::from_str(&text).context("parsing tailscale whois --json")
    }

    /// `tailscale debug netmap`: the network map the client holds, built
    /// from everything the control server has sent it so far.
    pub fn netmap(&self) -> anyhow::Result<serde_json::Value> {
        let text = self.container.exec_ok(&["tailscale", "debug", "netmap"])?;
        serde_json::from_str(&text).context("parsing tailscale debug netmap")
    }

    /// `tailscale dns status --json`: the DNS settings the client took
    /// from the control server.
    pub fn dns_status(&self) -> anyhow::Result<serde_json::Value> {
        let text = self
            .container
            .exec_ok(&["tailscale", "dns", "status", "--json"])?;
        serde_json::from_str(&text).context("parsing tailscale dns status --json")
    }

    /// Ask this node's own resolver (the one behind 100.100.100.100) for
    /// the IPv4 addresses of `name`. A name that does not exist gives an
    /// empty list; any other failure to answer is an error.
    pub fn resolve(&self, name: &str) -> anyhow::Result<Vec<String>> {
        let out = self
            .container
            .exec_ok(&["tailscale", "dns", "query", name, "a"])?;
        // The command prints a response code and a table of answers,
        // whose last column is the address.
        let code = out
            .lines()
            .find_map(|l| l.strip_prefix("Response code:"))
            .map(str::trim)
            .with_context(|| format!("no response code in dns query output:\n{out}"))?;
        match code {
            "RCodeSuccess" => Ok(out
                .lines()
                .filter(|l| l.split_whitespace().any(|w| w == "TypeA"))
                .filter_map(|l| l.split_whitespace().last())
                .map(str::to_owned)
                .collect()),
            "RCodeNameError" => Ok(Vec::new()),
            other => bail!("{} could not resolve {name}: {other}", self.hostname),
        }
    }

    /// Give the device another hostname, as `tailscale set --hostname`.
    pub fn set_hostname(&self, hostname: &str) -> anyhow::Result<()> {
        let flag = format!("--hostname={hostname}");
        self.container
            .exec_ok(&["tailscale", "set", &flag])
            .map(drop)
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

    /// Wait until `tailscale status` lists exactly the peers named
    /// `hostnames`, online or not.
    pub fn wait_for_peer_names(&self, hostnames: &[&str], timeout: Duration) -> anyhow::Result<()> {
        let mut want: Vec<&str> = hostnames.to_vec();
        want.sort_unstable();
        let deadline = Instant::now() + timeout;
        loop {
            let status = self.status()?;
            let mut seen: Vec<String> = status["Peer"]
                .as_object()
                .into_iter()
                .flat_map(|peers| peers.values())
                .filter_map(|peer| peer["HostName"].as_str().map(str::to_owned))
                .collect();
            seen.sort_unstable();
            if seen == want {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("{} sees peers {seen:?}, wanted {want:?}", self.hostname);
            }
            sleep(Duration::from_millis(500));
        }
    }

    /// Answer every TCP connection to `port` on this node's Tailscale
    /// addresses with `greeting`, until the container stops.
    pub fn serve_greeting(&self, port: u16, greeting: &str) -> anyhow::Result<()> {
        // In userspace mode tailscaled hands inbound connections to the
        // same port on localhost. `nc` serves one connection, so loop.
        let script =
            format!("(while true; do echo {greeting} | nc -l -p {port}; done) >/dev/null 2>&1 &");
        self.container.exec_ok(&["sh", "-c", &script]).map(drop)
    }

    /// Open a TCP connection to `port` on the Tailscale address or node
    /// name `ip` through this node's tailscaled and return what the other side
    /// sends first. Fails if nothing arrives within `timeout`.
    pub fn read_greeting(&self, ip: &str, port: u16, timeout: Duration) -> anyhow::Result<String> {
        let secs = timeout.as_secs().max(1);
        // `sleep` keeps stdin open so `tailscale nc` waits for the reply.
        let script = format!("sleep {secs} | timeout {secs} tailscale nc {ip} {port}");
        let out = self.container.exec(&["sh", "-c", &script])?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if text.is_empty() {
            bail!(
                "{} got nothing from {ip}:{port}: {}",
                self.hostname,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(text)
    }

    /// `tailscale netcheck --format=json`: what the client finds out
    /// about its network from the relays' STUN servers.
    pub fn netcheck(&self) -> anyhow::Result<serde_json::Value> {
        let text = self
            .container
            .exec_ok(&["tailscale", "netcheck", "--format=json"])?;
        serde_json::from_str(&text).context("parsing tailscale netcheck --format=json")
    }

    /// The hostnames of the nodes this one may send files to, as
    /// `tailscale file cp --targets` lists them.
    pub fn file_targets(&self) -> anyhow::Result<Vec<String>> {
        let out = self
            .container
            .exec_ok(&["tailscale", "file", "cp", "--targets"])?;
        // One line per target: its address, then its name.
        Ok(out
            .lines()
            .filter_map(|line| line.split_whitespace().nth(1))
            .map(str::to_owned)
            .collect())
    }

    /// Send a file called `name` holding `contents` to the node `target`
    /// with `tailscale file cp`.
    pub fn send_file(&self, name: &str, contents: &str, target: &str) -> anyhow::Result<()> {
        let script = format!(
            "mkdir -p /tmp/out && printf %s '{contents}' > /tmp/out/{name} && \
             tailscale file cp /tmp/out/{name} {target}:"
        );
        self.container.exec_ok(&["sh", "-c", &script]).map(drop)
    }

    /// Pick up the file called `name` that another node sent here, with
    /// `tailscale file get`, and return its contents. Fails if no file
    /// arrives within half a minute.
    pub fn receive_file(&self, name: &str) -> anyhow::Result<String> {
        let script = format!(
            "mkdir -p /tmp/in && timeout 30 tailscale file get --wait /tmp/in && \
             cat /tmp/in/{name}"
        );
        self.container.exec_ok(&["sh", "-c", &script])
    }

    /// `tailscale ping` (disco-level ping); returns its output on success.
    pub fn ping(&self, target: &str) -> anyhow::Result<String> {
        self.container
            .exec_ok(&["tailscale", "ping", "-c", "5", target])
    }
}

/// A machine that is not on the tailnet: it answers every TCP connection
/// to one port with a greeting. Tests put it on a network of its own to
/// stand for a device behind a subnet router.
#[derive(Debug)]
pub struct GreetingHost {
    container: Container,
    port: u16,
}

impl GreetingHost {
    pub fn start(net: &Network, port: u16, greeting: &str) -> anyhow::Result<Self> {
        // The Tailscale image is already there and has `nc`.
        let image = format!("tailscale/tailscale:{}", tailscale_version());
        let script = format!("while true; do echo {greeting} | nc -l -p {port}; done");
        let container = Container::run(
            unique_name("host"),
            &[
                "--network",
                net.name(),
                "--entrypoint",
                "sh",
                &image,
                "-c",
                &script,
            ],
        )?;
        Ok(Self { container, port })
    }

    /// The host's address on `net`, which it was started on.
    pub fn ip_on(&self, net: &Network) -> anyhow::Result<String> {
        self.container.ip_on(net)
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

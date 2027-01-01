use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::docker::{Container, Network, unique_name};

/// The Tailscale client image tag under test.
pub fn tailscale_version() -> String {
    std::env::var("RUSTSCALE_TS_VERSION").unwrap_or_else(|_| "stable".into())
}

/// Whether the client under test is release `1.<minor>` or later, going
/// by its image tag. A tag that names no release (`stable`, `unstable`)
/// is a later one.
pub fn tailscale_is_at_least(minor: u32) -> bool {
    release_is_at_least(&tailscale_version(), minor)
}

fn release_is_at_least(tag: &str, minor: u32) -> bool {
    tag.trim_start_matches('v')
        .strip_prefix("1.")
        .and_then(|rest| rest.split('.').next())
        .and_then(|own| own.parse::<u32>().ok())
        .is_none_or(|own| own >= minor)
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

/// The client image with an OpenSSH client and a Debian userland added,
/// for tests of Tailscale SSH: `tailscale ssh` runs the system's `ssh`,
/// and the SSH server logs people in as local users. Built on first use
/// from images only, so it needs no package mirror.
fn ssh_image() -> anyhow::Result<String> {
    static BUILT: OnceLock<Result<String, String>> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let version = tailscale_version();
            let tag = format!("rustscale-harness/tailscale-ssh:{version}");
            let dockerfile = format!(
                "FROM tailscale/tailscale:{version} AS tailscale\n\
                 FROM buildpack-deps:bookworm-scm\n\
                 COPY --from=tailscale /usr/local/bin/tailscale /usr/local/bin/tailscaled \
                 /usr/local/bin/\n"
            );
            let mut build = Command::new("docker")
                .args(["build", "--quiet", "--tag", &tag, "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("running docker build: {e}"))?;
            build
                .stdin
                .take()
                .expect("stdin is piped")
                .write_all(dockerfile.as_bytes())
                .map_err(|e| format!("writing the Dockerfile: {e}"))?;
            let out = build
                .wait_with_output()
                .map_err(|e| format!("waiting for docker build: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "docker build failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(tag)
        })
        .clone()
        .map_err(anyhow::Error::msg)
}

/// What Tailscale's SSH server says, in every message with which it
/// turns a session away because the policy it was sent has no rule for
/// it.
const SSH_DENIAL: &str = "tailnet policy does not permit you to SSH";

/// How an attempt to open an SSH session ended, when the other side's
/// SSH server answered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshLogin {
    /// The session ran the command, which printed this.
    In(String),
    /// The SSH server turned the session away under the tailnet policy,
    /// with this complaint.
    Refused(String),
}

/// How an SSH session ended that the other side may have held for a
/// check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldSsh {
    /// Whether the command ran.
    pub success: bool,
    /// What the command printed.
    pub stdout: String,
    /// Everything the session was shown besides.
    pub shown: String,
    /// The link the session was shown, if it was held.
    pub link: Option<String>,
}

impl SshLogin {
    /// What the command printed, if the session was let in.
    pub fn output(&self) -> Option<&str> {
        match self {
            Self::In(output) => Some(output),
            Self::Refused(_) => None,
        }
    }
}

impl TailscaleNode {
    pub fn start(net: &Network, hostname: &str) -> anyhow::Result<Self> {
        Self::start_with_env(net, hostname, &[])
    }

    /// The official container as people deploy it: it is given an auth
    /// key in `TS_AUTHKEY`, keeps its state in `TS_STATE_DIR`, and joins
    /// by itself each time it starts. Returns once the client runs,
    /// which may be before it has joined.
    pub fn start_joining_by_itself(
        net: &Network,
        hostname: &str,
        login_server: &str,
        auth_key: &str,
    ) -> anyhow::Result<Self> {
        let image = format!("tailscale/tailscale:{}", tailscale_version());
        let env = [
            format!("TS_AUTHKEY={auth_key}"),
            format!("TS_HOSTNAME={hostname}"),
            format!("TS_EXTRA_ARGS=--login-server={login_server}"),
            "TS_STATE_DIR=/var/lib/tailscale".to_owned(),
            "TS_SOCKET=/var/run/tailscale/tailscaled.sock".to_owned(),
            "TS_USERSPACE=true".to_owned(),
            "TS_DEBUG_USE_DERP_HTTP=true".to_owned(),
        ];
        let mut args = vec!["--network", net.name(), "--hostname", hostname];
        for var in &env {
            args.extend_from_slice(&["--env", var]);
        }
        args.push(&image);
        let container = Container::run(unique_name(hostname), &args)?;
        let node = Self {
            container,
            hostname: hostname.to_owned(),
        };
        node.wait_for_daemon()?;
        Ok(node)
    }

    /// A client that never talks to its peers directly: everything goes
    /// through a relay, as between two networks that let nothing else
    /// through.
    pub fn start_relay_only(net: &Network, hostname: &str) -> anyhow::Result<Self> {
        Self::start_with_env(net, hostname, &["TS_DEBUG_ALWAYS_USE_DERP=true"])
    }

    /// Like [`start`](Self::start), for the release `version` (an image
    /// tag such as `v1.84`) whatever version the tests run with.
    pub fn start_version(net: &Network, hostname: &str, version: &str) -> anyhow::Result<Self> {
        let image = format!("tailscale/tailscale:{version}");
        Self::start_image(&[net], hostname, &image, &[], &[], true)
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

    /// A client that gets certificates from the ACME server at
    /// `directory_url` instead of Let's Encrypt, trusting the
    /// authorities in the PEM file `ca_file` for HTTPS. For a control
    /// server that serves HTTPS itself, relay included.
    ///
    /// A client sends its request for a DNS record to the control
    /// server's host without the port of the URL it logged in at, on a
    /// connection of its own; one opened soon after the first is tried
    /// over HTTPS only. A server on plain HTTP and a port of its own, as
    /// tests otherwise run it, is not found that way.
    pub fn start_with_acme(
        net: &Network,
        hostname: &str,
        directory_url: &str,
        ca_file: &Path,
    ) -> anyhow::Result<Self> {
        let ca_file = ca_file.to_str().context("CA path is not UTF-8")?;
        let mount = format!("{ca_file}:/test-ca.pem:ro");
        let directory = format!("TS_DEBUG_ACME_DIRECTORY_URL={directory_url}");
        Self::run_with_relays(
            &[net],
            hostname,
            &[
                "SSL_CERT_FILE=/test-ca.pem",
                &directory,
                // A client waits half a minute between being told its
                // record is published and asking the authority to look,
                // for the sake of DNS providers with servers around the
                // world. The test's zone has one server.
                "TS_DEBUG_ACME_DNS_SETTLE=1s",
            ],
            &["--volume", &mount],
            false,
        )
    }

    /// A client in a container that has `curl`, which reaches the
    /// tailnet through the client's SOCKS5 proxy on
    /// [`SOCKS5_PROXY`](Self::SOCKS5_PROXY). `ca_file` is mounted at
    /// `/test-ca.pem` and holds the authorities the client trusts for
    /// HTTPS. For a control server that serves HTTPS itself.
    pub fn start_with_curl(net: &Network, hostname: &str, ca_file: &Path) -> anyhow::Result<Self> {
        let ca_file = ca_file.to_str().context("CA path is not UTF-8")?;
        let mount = format!("{ca_file}:/test-ca.pem:ro");
        let proxy = format!("--socks5-server={}", Self::SOCKS5_PROXY);
        Self::start_daemon(
            &[net],
            hostname,
            &ssh_image()?,
            &["SSL_CERT_FILE=/test-ca.pem"],
            &["--volume", &mount],
            false,
            &[&proxy],
        )
    }

    /// Where a client started by [`start_with_curl`](Self::start_with_curl)
    /// offers its SOCKS5 proxy, inside its container.
    pub const SOCKS5_PROXY: &str = "localhost:1055";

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
        Self::start_image(nets, hostname, &image, env, docker, plain_http_relays)
    }

    /// Like [`start`](Self::start), in a container that can also be an
    /// SSH client and has local users to log in as.
    pub fn start_with_ssh(net: &Network, hostname: &str) -> anyhow::Result<Self> {
        Self::start_image(&[net], hostname, &ssh_image()?, &[], &[], true)
    }

    /// A client that handles the whole device's traffic and changes its
    /// DNS settings, as one installed on a computer does, so that every
    /// program in the container looks names up through it.
    pub fn start_for_whole_device(net: &Network, hostname: &str) -> anyhow::Result<Self> {
        let image = format!("tailscale/tailscale:{}", tailscale_version());
        let docker = ["--cap-add=NET_ADMIN", "--device=/dev/net/tun"];
        // The image's own `iptables` needs kernel tables that newer hosts
        // no longer load. Without them clients of the oldest supported
        // version leave the device's DNS alone too (tailscale/tailscale#20447).
        let env = ["TS_DEBUG_FIREWALL_MODE=nftables"];
        // Of two values for one option, `tailscaled` takes the last.
        let daemon = ["--tun=tailscale0"];
        Self::start_daemon(&[net], hostname, &image, &env, &docker, true, &daemon)
    }

    /// The address a program on the device gets for `name`, or `None` if
    /// there is no such name. Unlike [`resolve`](Self::resolve) this asks
    /// the operating system, which tries a bare name under the search
    /// domains.
    pub fn resolve_as_program(&self, name: &str) -> anyhow::Result<Option<String>> {
        let out = self.container.exec(&["getent", "hosts", name])?;
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.split_whitespace().next().map(str::to_owned))
    }

    fn start_image(
        nets: &[&Network],
        hostname: &str,
        image: &str,
        env: &[&str],
        docker: &[&str],
        plain_http_relays: bool,
    ) -> anyhow::Result<Self> {
        Self::start_daemon(nets, hostname, image, env, docker, plain_http_relays, &[])
    }

    /// `daemon`: further arguments for `tailscaled`.
    fn start_daemon(
        nets: &[&Network],
        hostname: &str,
        image: &str,
        env: &[&str],
        docker: &[&str],
        plain_http_relays: bool,
        daemon: &[&str],
    ) -> anyhow::Result<Self> {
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
            image,
            "--tun=userspace-networking",
            "--state=mem:",
            // Where files received by Taildrop wait to be picked up, and
            // where the SSH server keeps its host keys.
            "--statedir=/var/lib/tailscale",
        ]);
        args.extend_from_slice(daemon);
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

    /// `url` with its host replaced by the address this node finds for it.
    pub fn with_address(&self, url: &str) -> anyhow::Result<String> {
        let rest = url.strip_prefix("http://").context("not an http URL")?;
        let host = rest.split([':', '/']).next().unwrap_or_default();
        let found = self.container.exec_ok(&["getent", "hosts", host])?;
        let address = found
            .split_whitespace()
            .next()
            .with_context(|| format!("{} finds no address for {host}", self.hostname))?;
        Ok(url.replacen(host, address, 1))
    }

    /// Keep the client from reaching `host`: the name resolves to the
    /// container itself, where nothing answers.
    pub fn block_host(&self, host: &str) -> anyhow::Result<()> {
        let line = format!("echo '127.0.0.1 {host}' >> /etc/hosts");
        self.container.exec_ok(&["sh", "-c", &line]).map(drop)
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
        let before = self.login_url()?;
        let mut args = vec!["exec", "-d", self.container.name(), "tailscale"];
        args.extend_from_slice(command);
        args.extend_from_slice(&["--login-server", login_server, "--hostname", &self.hostname]);
        crate::docker::docker(args)?;
        let deadline = Instant::now() + timeout;
        loop {
            match self.login_url()? {
                Some(url) if Some(&url) != before.as_ref() => return Ok(url),
                _ if Instant::now() >= deadline => {
                    bail!(
                        "{} showed no login URL: {:#}",
                        self.hostname,
                        self.status()?
                    )
                }
                _ => sleep(Duration::from_millis(250)),
            }
        }
    }

    /// The login URL the client shows its user now, if any.
    ///
    /// Before 1.90 a client that was connected forgets the URL right
    /// after it is given one, whatever the server, and shows none. For
    /// such a client it is the last one in its log.
    fn login_url(&self) -> anyhow::Result<Option<String>> {
        let url = if tailscale_is_at_least(90) {
            self.status()?["AuthURL"].as_str().map(str::to_owned)
        } else {
            self.container
                .logs()
                .lines()
                .rev()
                .find_map(|line| line.split_once("control: AuthURL is "))
                .map(|(_, url)| url.trim().to_owned())
        };
        Ok(url.filter(|url| !url.is_empty()))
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

    /// What `tailscale status` prints for a person to read, whether or
    /// not it reports the client as working.
    pub fn status_text(&self) -> anyhow::Result<String> {
        let out = self.container.exec(&["tailscale", "status"])?;
        Ok(format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ))
    }

    /// `tailscale exit-node suggest`: the exit node the client would
    /// pick by itself, as the command prints it, or an error when it has
    /// none to suggest.
    pub fn suggested_exit_node(&self) -> anyhow::Result<String> {
        let text = self
            .container
            .exec_ok(&["tailscale", "exit-node", "suggest"])?;
        text.lines()
            .find_map(|line| line.trim().strip_prefix("Suggested exit node: "))
            .map(|name| name.trim().trim_end_matches('.').to_owned())
            .with_context(|| format!("{} suggests no exit node: {text}", self.hostname))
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
    ///
    /// The flag came with 1.96. The command prints parts of what the
    /// client's status, network map and preferences say, so for an older
    /// client the same parts are taken from there. How the machine's own
    /// DNS is set up (`SystemDNS`) is then left out.
    pub fn dns_status(&self) -> anyhow::Result<serde_json::Value> {
        if !tailscale_is_at_least(96) {
            return self.dns_status_from_its_parts();
        }
        let text = self
            .container
            .exec_ok(&["tailscale", "dns", "status", "--json"])?;
        serde_json::from_str(&text).context("parsing tailscale dns status --json")
    }

    fn dns_status_from_its_parts(&self) -> anyhow::Result<serde_json::Value> {
        let prefs = self.container.exec_ok(&["tailscale", "debug", "prefs"])?;
        let prefs: serde_json::Value =
            serde_json::from_str(&prefs).context("parsing tailscale debug prefs")?;
        let status = self.status()?;
        let mut dns = self.netmap()?["DNS"].take();
        let mut out = serde_json::json!({
            "TailscaleDNS": prefs["CorpDNS"],
            "CurrentTailnet": {
                "MagicDNSEnabled": status["CurrentTailnet"]["MagicDNSEnabled"],
                "MagicDNSSuffix": status["CurrentTailnet"]["MagicDNSSuffix"],
                "SelfDNSName": status["Self"]["DNSName"],
            },
        });
        // Routes the client answers itself have no resolvers, and the
        // command leaves them out.
        let mut routes = dns["Routes"].take();
        if let Some(routes) = routes.as_object_mut() {
            routes.retain(|_, to| to.as_array().is_some_and(|to| !to.is_empty()));
        }
        out["SplitDNSRoutes"] = match routes {
            serde_json::Value::Null => serde_json::json!({}),
            routes => routes,
        };
        if let Some(domains) = dns["Domains"].as_array_mut() {
            domains.sort_by_key(ToString::to_string);
        }
        for (field, printed_as) in [
            ("Resolvers", "Resolvers"),
            ("FallbackResolvers", "FallbackResolvers"),
            ("Domains", "SearchDomains"),
            ("Nameservers", "Nameservers"),
            ("CertDomains", "CertDomains"),
            ("ExtraRecords", "ExtraRecords"),
            ("ExitNodeFilteredSet", "ExitNodeFilteredSet"),
        ] {
            let value = dns[field].take();
            if !value.is_null() {
                out[printed_as] = value;
            }
        }
        Ok(out)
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

    /// Ask the peer `exit_node` to look up `name` as a client using it
    /// as an exit node does, at the DNS endpoint peers serve for each
    /// other. Gives the whole HTTP answer, status line first.
    pub fn ask_exit_node_for_name(&self, exit_node: &str, name: &str) -> anyhow::Result<String> {
        self.ask_peer(exit_node, "GET", &format!("/dns-query?q={name}&t=A"), "")
    }

    /// Read (`GET`) or write (`PUT`, with `contents`) the file at `path`,
    /// which starts with the share's name, in a folder the peer `sharer`
    /// shares with Taildrive. This is the request a client's own
    /// Taildrive makes of the sharing peer when a program opens the file.
    /// Gives the whole HTTP answer, status line first.
    pub fn taildrive(
        &self,
        sharer: &str,
        method: &str,
        path: &str,
        contents: &str,
    ) -> anyhow::Result<String> {
        self.ask_peer(sharer, method, &format!("/v0/drive/{path}"), contents)
    }

    /// `tailscale drive share`: share the folder `path` under `name`,
    /// with `file` in it holding `contents`.
    pub fn share_folder(
        &self,
        name: &str,
        path: &str,
        file: &str,
        contents: &str,
    ) -> anyhow::Result<()> {
        let script = format!(
            "mkdir -p {path} && printf %s '{contents}' > {path}/{file} \
             && tailscale drive share {name} {path}"
        );
        self.container.exec_ok(&["sh", "-c", &script]).map(drop)
    }

    /// One HTTP request to the endpoint the peer `hostname` serves for
    /// its peers. Gives the whole answer, status line first.
    fn ask_peer(
        &self,
        hostname: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> anyhow::Result<String> {
        let peer = self.known_peer(hostname)?;
        let url = peer["PeerAPIURL"][0]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("{hostname} serves nothing to peers: {peer:#}"))?;
        let (ip, port) = url
            .strip_prefix("http://")
            .and_then(|at| at.rsplit_once(':'))
            .ok_or_else(|| anyhow::anyhow!("unexpected peer URL {url}"))?;
        // Userspace networking: only tailscaled itself reaches peers.
        // The pause keeps the connection open for the answer.
        let length = body.len();
        let script = format!(
            "(printf '{method} {path} HTTP/1.0\\r\\nHost: {ip}:{port}\\r\\nContent-Length: {length}\\r\\n\\r\\n%s' '{body}'; sleep 5) \
             | timeout 15 tailscale nc {ip} {port}"
        );
        let out = self.container.exec(&["sh", "-c", &script])?;
        let answer = String::from_utf8_lossy(&out.stdout).into_owned();
        anyhow::ensure!(
            answer.starts_with("HTTP/"),
            "no answer from {hostname}: {answer}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(answer)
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

    /// Turn on this node's Tailscale SSH server.
    pub fn enable_ssh(&self) -> anyhow::Result<()> {
        self.container
            .exec_ok(&["tailscale", "set", "--ssh"])
            .map(drop)
    }

    /// Create a local user to log in as. Needs
    /// [`start_with_ssh`](Self::start_with_ssh).
    pub fn add_local_user(&self, name: &str) -> anyhow::Result<()> {
        self.container
            .exec_ok(&["useradd", "--create-home", name])
            .map(drop)
    }

    /// `tailscale ssh <user>@<host> <command>` from this node, which
    /// needs [`start_with_ssh`](Self::start_with_ssh). Tells a session
    /// the other side let in from one its SSH server turned away under
    /// the tailnet policy; anything else (nothing answering within
    /// `timeout`, a name that does not resolve, no SSH server) is an
    /// error, so a test never takes a broken connection for a refusal.
    pub fn ssh(
        &self,
        user: &str,
        host: &str,
        command: &str,
        timeout: Duration,
    ) -> anyhow::Result<SshLogin> {
        let target = format!("{user}@{host}");
        let out = self.ssh_output(user, host, command, timeout)?;
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if out.status.success() {
            return Ok(SshLogin::In(stdout));
        }
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if stderr.contains(SSH_DENIAL) {
            return Ok(SshLogin::Refused(stderr));
        }
        bail!(
            "{} could not ssh to {target} ({}): {stdout}{stderr}",
            self.hostname,
            out.status
        );
    }

    /// `tailscale ssh <user>@<host> <command>` from this node, as it
    /// ended: what the command and the SSH server printed, and the exit
    /// status. For sessions where what the person is shown matters;
    /// [`ssh`](Self::ssh) reads a login or a refusal out of it.
    pub fn ssh_output(
        &self,
        user: &str,
        host: &str,
        command: &str,
        timeout: Duration,
    ) -> anyhow::Result<Output> {
        let secs = timeout.as_secs().max(1).to_string();
        let target = format!("{user}@{host}");
        self.container
            .exec(&["timeout", &secs, "tailscale", "ssh", &target, command])
    }

    /// `tailscale ssh <user>@<host> <command>` from this node, for a
    /// login the other side may hold until someone has decided it. As
    /// soon as the session is shown a link, `decide` is called with it,
    /// while the session waits. Gives how the session ended and whether
    /// it was held.
    pub fn ssh_held(
        &self,
        user: &str,
        host: &str,
        command: &str,
        timeout: Duration,
        decide: &dyn Fn(&str),
    ) -> anyhow::Result<HeldSsh> {
        static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // What the session is shown goes to a file, so that it can be
        // read while the session still waits.
        let shown = format!("/tmp/ssh-shown-{n}");
        let script = format!(
            "timeout {} tailscale ssh \"$1\" \"$2\" 2>{shown}",
            timeout.as_secs().max(1)
        );
        let target = format!("{user}@{host}");
        let read = || {
            self.container
                .exec(&["cat", &shown])
                .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
                .unwrap_or_default()
        };
        let link_in = |text: &str| {
            text.split_whitespace()
                .find(|word| word.starts_with("http://") || word.starts_with("https://"))
                .map(str::to_owned)
        };
        std::thread::scope(|scope| {
            let session = scope.spawn(|| {
                self.container
                    .exec(&["sh", "-c", &script, "sh", &target, command])
            });
            let link = loop {
                if let Some(link) = link_in(&read()) {
                    break Some(link);
                }
                if session.is_finished() {
                    break link_in(&read());
                }
                std::thread::sleep(Duration::from_millis(200));
            };
            if let Some(link) = &link
                && !session.is_finished()
            {
                decide(link);
            }
            let out = session
                .join()
                .map_err(|_| anyhow::anyhow!("the ssh session panicked"))??;
            Ok(HeldSsh {
                success: out.status.success(),
                stdout: String::from_utf8_lossy(&out.stdout).trim().to_owned(),
                shown: read(),
                link,
            })
        })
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

    /// The path one `tailscale ping` to `target` was answered over, as
    /// the client words it: `DERP(test)`, `peer-relay(ip:port:vni:1)` or
    /// a direct address. `None` when no answer came.
    pub fn ping_path(&self, target: &str) -> anyhow::Result<Option<String>> {
        // The command fails when the path is not a direct one; what it
        // printed is what is wanted.
        let out = self
            .container
            .exec(&["tailscale", "ping", "-c", "1", target])?;
        let printed = String::from_utf8_lossy(&out.stdout);
        Ok(printed
            .lines()
            .find_map(|line| line.strip_prefix("pong from ")?.split_once(" via "))
            .and_then(|(_, rest)| rest.rsplit_once(" in "))
            .map(|(path, _)| path.to_owned()))
    }

    /// `tailscale ping` (disco-level ping); returns its output on success,
    /// which is once `target` answered over a direct path.
    ///
    /// A target that answers through the relay can be reached, and gets
    /// longer to be reached directly: a client tells its address only
    /// when it has finished looking for it, and when that finds nothing it
    /// looks again no sooner than 20 seconds later. One that does not
    /// answer at all is given up on after five tries.
    pub fn ping(&self, target: &str) -> anyhow::Result<String> {
        let ping = |times| {
            self.container
                .exec(&["tailscale", "ping", "-c", times, target])
        };
        let mut out = ping("5")?;
        if !out.status.success() && String::from_utf8_lossy(&out.stdout).contains("pong from") {
            out = ping("40")?;
        }
        let printed = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            bail!(
                "no direct answer from {target} to {}: {printed}{}\nClient log:\n{}",
                self.hostname(),
                String::from_utf8_lossy(&out.stderr),
                self.container.logs()
            );
        }
        Ok(printed)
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

#[cfg(test)]
mod tests {
    use super::release_is_at_least;

    #[test]
    fn image_tags_are_read_as_releases() {
        assert!(!release_is_at_least("v1.86", 96));
        assert!(!release_is_at_least("1.95.9", 96));
        assert!(release_is_at_least("v1.96", 96));
        assert!(release_is_at_least("v1.104.7", 96));
        // Tags that move with the newest releases.
        assert!(release_is_at_least("stable", 96));
        assert!(release_is_at_least("unstable", 96));
    }
}

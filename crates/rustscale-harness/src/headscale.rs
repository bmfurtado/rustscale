//! A reference Headscale in a container, for differential tests.

use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::docker::{Container, Network, docker, unique_name};

/// Pinned so differential results don't move under us; bump deliberately.
pub(crate) const DEFAULT_IMAGE: &str = "headscale/headscale:0.29.8";

const CONFIG: &str = r#"
server_url: http://@HOST@:@PORT@
listen_addr: 0.0.0.0:@PORT@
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
@DNS@
unix_socket: /var/run/headscale/headscale.sock
unix_socket_permission: "0770"
policy:
  mode: file
  path: "@POLICY@"
"#;

/// The rest of the `dns` section when a test asks for nothing else: no
/// nameservers, search domains or records.
const PLAIN_DNS: &str = "  override_local_dns: false\n  nameservers:\n    global: []";

/// The policy file's name in Headscale's config directory.
const POLICY_FILE: &str = "policy.hujson";

/// The extra records file's name in Headscale's config directory.
const EXTRA_RECORDS_FILE: &str = "extra-records.json";

/// Headscale config with `host` as its network alias. `verify_clients`
/// limits the embedded relay to nodes registered with this Headscale.
pub(crate) fn config(host: &str, verify_clients: bool) -> String {
    config_on(host, 8080, verify_clients, PLAIN_DNS, false)
}

/// `dns` is YAML for the `dns` section after `magic_dns` and
/// `base_domain`, indented by two spaces.
fn config_on(host: &str, port: u16, verify_clients: bool, dns: &str, policy: bool) -> String {
    let policy = if policy {
        format!("/etc/headscale/{POLICY_FILE}")
    } else {
        String::new()
    };
    CONFIG
        .replace("@POLICY@", &policy)
        .replace("@HOST@", host)
        .replace("@PORT@", &port.to_string())
        .replace("@VERIFY@", &verify_clients.to_string())
        .replace("@DNS@", dns.trim_end_matches('\n'))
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

/// What [`Headscale::start_with`] sets; a field left out keeps the
/// setting [`Headscale::start`] gives it.
#[derive(Debug, Default, Clone, Copy)]
pub struct HeadscaleSetup<'a> {
    /// The `dns` section, as for [`Headscale::start_with_dns`].
    pub dns: Option<&'a str>,
    /// The policy file Headscale enforces. Without one every node
    /// reaches every other.
    pub policy: Option<&'a str>,
    /// `node.expiry`, as for [`Headscale::start_with_node_expiry`].
    pub node_expiry: Option<&'a str>,
}

#[derive(Debug)]
pub struct Headscale {
    container: Container,
    port: u16,
    _config_dir: tempfile::TempDir,
}

impl Headscale {
    /// Name other containers on the network reach Headscale by.
    pub const ALIAS: &'static str = "headscale";

    /// Start Headscale on `net`, reachable by other containers as
    /// `http://headscale:8080`.
    pub fn start(net: &Network) -> anyhow::Result<Self> {
        Self::run(net, 8080, PLAIN_DNS, "", &[], None)
    }

    /// Start a Headscale whose `dns` section, after `magic_dns: true`
    /// and `base_domain: ts.test`, is `dns`: YAML indented by two
    /// spaces, such as `"  search_domains: [corp.test]"`.
    pub fn start_with_dns(net: &Network, dns: &str) -> anyhow::Result<Self> {
        Self::run(net, 8080, dns, "", &[], None)
    }

    /// Start a Headscale with several of its settings chosen at once.
    pub fn start_with(net: &Network, setup: &HeadscaleSetup<'_>) -> anyhow::Result<Self> {
        let extra = match setup.node_expiry {
            Some(expiry) => format!("node:\n  expiry: {expiry}\n"),
            None => String::new(),
        };
        let dns = setup.dns.unwrap_or(PLAIN_DNS);
        Self::run_with_policy(net, 8080, dns, &extra, &[], None, setup.policy)
    }

    /// Start a Headscale that reads its extra DNS records from a file
    /// holding `records`, a JSON array.
    pub fn start_with_extra_records_file(net: &Network, records: &str) -> anyhow::Result<Self> {
        let dns = format!(
            "  override_local_dns: false\n  nameservers:\n    global: []\n  \
             extra_records_path: /etc/headscale/{EXTRA_RECORDS_FILE}"
        );
        Self::run(net, 8080, &dns, "", &[], Some(records))
    }

    /// Like [`start`](Self::start), with Headscale's `node.expiry` set to
    /// `expiry`, e.g. `180d`: how long a node's key lasts.
    pub fn start_with_node_expiry(net: &Network, expiry: &str) -> anyhow::Result<Self> {
        Self::run(
            net,
            8080,
            PLAIN_DNS,
            &format!("node:\n  expiry: {expiry}\n"),
            &[],
            None,
        )
    }

    /// Start a Headscale that logs users in through `dex`, which must
    /// have been started with [`Dex::ALIAS`](crate::Dex::ALIAS) as its
    /// issuer host and [`oidc_callback`](Self::oidc_callback) of `port`
    /// as its redirect URI. The port is also published on this machine,
    /// so a [`Browser`](crate::Browser) can open its login pages.
    pub fn start_with_oidc(net: &Network, port: u16, dex: &crate::Dex) -> anyhow::Result<Self> {
        Self::start_with_oidc_and_policy(net, port, dex, None)
    }

    /// Like [`start_with_oidc`](Self::start_with_oidc), enforcing
    /// `policy` if one is given.
    pub fn start_with_oidc_and_policy(
        net: &Network,
        port: u16,
        dex: &crate::Dex,
        policy: Option<&str>,
    ) -> anyhow::Result<Self> {
        // Headscale's nodes do not expire by default; rustscale's logins
        // do, after Tailscale's 180 days. Set here so both are alike.
        let oidc = format!(
            "node:\n  expiry: 180d\noidc:\n  only_start_if_oidc_is_available: true\n  issuer: {}\n  client_id: {}\n  \
             client_secret: {}\n  scope: [openid, profile, email]\n",
            dex.issuer(),
            crate::Dex::CLIENT_ID,
            crate::Dex::CLIENT_SECRET,
        );
        let publish = format!("127.0.0.1:{port}:{port}");
        Self::run_with_policy(net, port, PLAIN_DNS, &oidc, &["-p", &publish], None, policy)
    }

    /// A port for [`start_with_oidc`](Self::start_with_oidc): free on
    /// this machine, and below the range the kernel takes source ports
    /// from. Headscale connects to the provider before it listens, and
    /// inside its container such a connection can be given the very
    /// port it is about to listen on, which then fails with "address
    /// already in use".
    pub fn oidc_port() -> anyhow::Result<u16> {
        use std::hash::{BuildHasher, Hasher};
        const RANGE: std::ops::Range<u16> = 20000..30000;
        let random = std::collections::hash_map::RandomState::new();
        for attempt in 0..100u64 {
            let mut hasher = random.build_hasher();
            hasher.write_u64(attempt);
            let span = u64::from(RANGE.end - RANGE.start);
            let port = RANGE.start + u16::try_from(hasher.finish() % span)?;
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return Ok(port);
            }
        }
        bail!("no free port between {} and {}", RANGE.start, RANGE.end)
    }

    /// The redirect URI of a Headscale started on `port`.
    pub fn oidc_callback(port: u16) -> String {
        format!("http://{}:{port}/oidc/callback", Self::ALIAS)
    }

    fn run(
        net: &Network,
        port: u16,
        dns: &str,
        extra_config: &str,
        docker_args: &[&str],
        extra_records: Option<&str>,
    ) -> anyhow::Result<Self> {
        Self::run_with_policy(
            net,
            port,
            dns,
            extra_config,
            docker_args,
            extra_records,
            None,
        )
    }

    fn run_with_policy(
        net: &Network,
        port: u16,
        dns: &str,
        extra_config: &str,
        docker_args: &[&str],
        extra_records: Option<&str>,
        policy: Option<&str>,
    ) -> anyhow::Result<Self> {
        let image =
            std::env::var("RUSTSCALE_HEADSCALE_IMAGE").unwrap_or_else(|_| DEFAULT_IMAGE.into());
        let config_dir = tempfile::tempdir()?;
        std::fs::write(
            config_dir.path().join("config.yaml"),
            format!(
                "{}{extra_config}",
                config_on(Self::ALIAS, port, true, dns, policy.is_some())
            ),
        )?;
        if let Some(policy) = policy {
            std::fs::write(config_dir.path().join(POLICY_FILE), policy)?;
        }
        if let Some(records) = extra_records {
            std::fs::write(config_dir.path().join(EXTRA_RECORDS_FILE), records)?;
        }
        let mount = format!("{}:/etc/headscale:ro", config_dir.path().display());
        let mut args = vec!["--network", net.name(), "--network-alias", Self::ALIAS];
        args.extend_from_slice(docker_args);
        args.extend_from_slice(&["-v", &mount, &image, "serve"]);
        let container = Container::run(unique_name("headscale"), &args)?;
        let hs = Self {
            container,
            port,
            _config_dir: config_dir,
        };
        wait_ready(&hs.container)?;
        Ok(hs)
    }

    /// Put Headscale on `net` as well, under the same name as on the
    /// network it was started on.
    pub fn join_network(&self, net: &Network) -> anyhow::Result<()> {
        docker([
            "network",
            "connect",
            "--alias",
            Self::ALIAS,
            net.name(),
            self.container.name(),
        ])
        .map(drop)
    }

    /// Replace the policy file of a Headscale started with a policy,
    /// and have Headscale read it again.
    pub fn set_policy(&self, policy: &str) -> anyhow::Result<()> {
        std::fs::write(self._config_dir.path().join(POLICY_FILE), policy)?;
        // Headscale reads its policy file again when it is told to
        // reload.
        docker(["kill", "--signal=HUP", self.container.name()]).map(drop)
    }

    pub fn login_server(&self) -> String {
        format!("http://{}:{}", Self::ALIAS, self.port)
    }

    /// Press the button on Headscale's "Confirm node registration" page.
    pub fn confirm_device(
        &self,
        browser: &crate::Browser,
        page: &crate::Page,
    ) -> anyhow::Result<crate::Page> {
        if !page.url.contains("/register/confirm/") {
            bail!(
                "not Headscale's confirmation page: {} ({})\n{}",
                page.url,
                page.status,
                page.body
            );
        }
        let token = page.field("headscale_register_confirm")?;
        browser.post_form(&page.url, &[("headscale_register_confirm", &token)])
    }

    /// The users Headscale knows, as its CLI reports them.
    pub fn users(&self) -> anyhow::Result<Vec<serde_json::Value>> {
        let out = self
            .container
            .exec_ok(&["headscale", "users", "list", "-o", "json"])?;
        match serde_json::from_str(&out)? {
            serde_json::Value::Array(users) => Ok(users),
            serde_json::Value::Null => Ok(Vec::new()),
            other => bail!("unexpected users list output: {other}"),
        }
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
        self.create_tagged_auth_key(user_id, &[])
    }

    /// Create a reusable pre-auth key for `user_id` whose nodes get
    /// `tags`, e.g. `tag:server`.
    pub fn create_tagged_auth_key(&self, user_id: u64, tags: &[&str]) -> anyhow::Result<String> {
        self.create_key(user_id, &["--reusable"], tags)
    }

    /// Create a pre-auth key for `user_id` that one node can use, once.
    pub fn create_single_use_auth_key(&self, user_id: u64) -> anyhow::Result<String> {
        self.create_key(user_id, &[], &[])
    }

    fn create_key(&self, user_id: u64, options: &[&str], tags: &[&str]) -> anyhow::Result<String> {
        let user = user_id.to_string();
        let tags = tags.join(",");
        let mut args = vec![
            "headscale",
            "preauthkeys",
            "create",
            "--user",
            &user,
            "--expiration",
            "1h",
        ];
        args.extend_from_slice(options);
        if !tags.is_empty() {
            args.extend_from_slice(&["--tags", &tags]);
        }
        let out = self.container.exec_ok(&args)?;
        out.lines()
            .last()
            .map(|l| l.trim().to_owned())
            .context("no key printed")
    }

    /// The id of the node whose device is called `hostname`.
    pub fn node_id(&self, hostname: &str) -> anyhow::Result<u64> {
        let out = self
            .container
            .exec_ok(&["headscale", "nodes", "list", "-o", "json"])?;
        let nodes: serde_json::Value = serde_json::from_str(&out)?;
        nodes
            .as_array()
            .and_then(|nodes| nodes.iter().find(|n| n["name"] == hostname))
            .and_then(|n| n["id"].as_u64())
            .with_context(|| format!("headscale lists no node {hostname}: {nodes}"))
    }

    /// Set the routes node `id` is approved to serve, through `headscale
    /// nodes approve-routes`.
    pub fn approve_routes(&self, id: u64, routes: &[&str]) -> anyhow::Result<()> {
        let (id, routes) = (id.to_string(), routes.join(","));
        self.container
            .exec_ok(&[
                "headscale",
                "nodes",
                "approve-routes",
                "--identifier",
                &id,
                "--routes",
                &routes,
            ])
            .map(drop)
    }

    /// Approve the node waiting at `login_url` and give it to the user
    /// named `user`, as an administrator does without a provider.
    pub fn register_node(&self, user: &str, login_url: &str) -> anyhow::Result<()> {
        let id = login_url.rsplit('/').next().unwrap_or_default();
        self.container
            .exec_ok(&[
                "headscale",
                "auth",
                "register",
                "--auth-id",
                id,
                "--user",
                user,
            ])
            .map(drop)
    }

    /// Approve or reject what waits behind `link`, the URL a held SSH
    /// session is shown, as an administrator does without a provider.
    pub fn decide_auth(&self, link: &str, approve: bool) -> anyhow::Result<()> {
        let id = link.rsplit('/').next().unwrap_or_default();
        let verb = if approve { "approve" } else { "reject" };
        self.container
            .exec_ok(&["headscale", "auth", verb, "--auth-id", id])
            .map(drop)
    }

    /// The nodes Headscale knows, as its CLI reports them.
    pub fn nodes(&self) -> anyhow::Result<Vec<serde_json::Value>> {
        let out = self
            .container
            .exec_ok(&["headscale", "nodes", "list", "-o", "json"])?;
        match serde_json::from_str(&out)? {
            serde_json::Value::Array(nodes) => Ok(nodes),
            serde_json::Value::Null => Ok(Vec::new()),
            other => bail!("unexpected nodes list output: {other}"),
        }
    }

    /// `headscale nodes expire`: end the login of node `id` now.
    pub fn expire_node(&self, id: u64) -> anyhow::Result<()> {
        self.container
            .exec_ok(&["headscale", "nodes", "expire", "-i", &id.to_string()])
            .map(drop)
    }

    /// `headscale nodes delete`: remove node `id` for good.
    pub fn delete_node(&self, id: u64) -> anyhow::Result<()> {
        self.container
            .exec_ok(&[
                "headscale",
                "nodes",
                "delete",
                "-i",
                &id.to_string(),
                "--force",
            ])
            .map(drop)
    }

    pub fn logs(&self) -> String {
        self.container.logs()
    }
}

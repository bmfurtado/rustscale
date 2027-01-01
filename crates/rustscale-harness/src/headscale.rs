//! A reference Headscale in a container, for differential tests.

use std::path::PathBuf;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::certs::TestCa;
use crate::docker::{Container, Network, docker, unique_name};
use crate::rustscale::free_port;

/// Pinned so differential results don't move under us; bump deliberately.
pub(crate) const DEFAULT_IMAGE: &str = "headscale/headscale:0.29.8";

/// Pinned likewise. For features [`DEFAULT_IMAGE`] does not have yet.
const BETA_IMAGE: &str = "headscale/headscale:0.30.0-beta.1";

const CONFIG: &str = r#"
server_url: @URL@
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
  base_domain: @BASE@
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

const BASE_DOMAIN: &str = "ts.test";

/// The names of the certificate files in Headscale's config directory.
const CA_FILE: &str = "ca.pem";
const CERT_FILE: &str = "cert.pem";
const KEY_FILE: &str = "key.pem";

/// The policy file's name in Headscale's config directory.
const POLICY_FILE: &str = "policy.hujson";

/// The extra records file's name in Headscale's config directory.
const EXTRA_RECORDS_FILE: &str = "extra-records.json";

/// Makes Headscale serve HTTPS with the certificate in its config
/// directory.
const TLS: &str =
    "tls:\n  cert_path: /etc/headscale/cert.pem\n  key_path: /etc/headscale/key.pem\n";

/// Headscale config with `host` as its network alias. `verify_clients`
/// limits the embedded relay to nodes registered with this Headscale.
pub(crate) fn config(host: &str, verify_clients: bool) -> String {
    config_on(
        &format!("http://{host}:8080"),
        8080,
        verify_clients,
        BASE_DOMAIN,
        PLAIN_DNS,
        false,
    )
}

/// `dns` is YAML for the `dns` section after `magic_dns` and
/// `base_domain`, indented by two spaces.
fn config_on(
    url: &str,
    port: u16,
    verify_clients: bool,
    base_domain: &str,
    dns: &str,
    policy: bool,
) -> String {
    let policy = if policy {
        format!("/etc/headscale/{POLICY_FILE}")
    } else {
        String::new()
    };
    CONFIG
        .replace("@POLICY@", &policy)
        .replace("@URL@", url)
        .replace("@PORT@", &port.to_string())
        .replace("@VERIFY@", &verify_clients.to_string())
        .replace("@BASE@", base_domain)
        .replace("@DNS@", dns.trim_end_matches('\n'))
}

/// `config` as the beta takes it, which refuses settings that 0.30
/// renamed or dropped. Adds [`TLS`].
fn for_beta(config: &str) -> String {
    let mut config = config.replace(
        "automatically_add_embedded_derp_region",
        "add_region_to_map",
    );
    for dropped in [
        "grpc_listen_addr: 127.0.0.1:50443\n",
        "  auto_update_enabled: false\n",
    ] {
        config = config.replace(dropped, "");
    }
    config + TLS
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
    /// Have nodes get certificates for names under a domain in a zone,
    /// and serve HTTPS, without which clients do not ask for any:
    /// they have to trust [`Headscale::ca_file`].
    /// Runs the 0.30 beta, the first version that can.
    pub certificates: Option<HeadscaleCertificates<'a>>,
}

/// `dns.certificates` of a Headscale that writes to `zone`.
#[derive(Debug, Clone, Copy)]
pub struct HeadscaleCertificates<'a> {
    /// The base domain of node names, in `zone`.
    pub base_domain: &'a str,
    pub zone: &'a crate::UpdatableZone,
}

impl HeadscaleCertificates<'_> {
    /// More lines for the `dns` section.
    fn dns(&self) -> anyhow::Result<String> {
        let key = std::fs::read_to_string(self.zone.key_file())?;
        Ok(format!(
            "\n  certificates:\n    enabled: true\n    zone: {zone}\n  \
             challenge:\n    resolvers: [\"{ip}:53\"]\n    provider:\n      \
             name: rfc2136\n      server: \"{ip}:53\"\n      key_name: {name}\n      \
             key_alg: hmac-sha256\n      key: \"{key}\"",
            zone = self.zone.zone(),
            ip = self.zone.ip(),
            name = crate::UpdatableZone::KEY_NAME,
            key = key.trim(),
        ))
    }
}

/// How one Headscale is run; the default is [`Headscale::start`]'s.
struct Run<'a> {
    port: u16,
    base_domain: &'a str,
    /// As [`config_on`] takes it.
    dns: &'a str,
    /// Sections after those of [`CONFIG`].
    extra_config: &'a str,
    docker_args: &'a [&'a str],
    extra_records: Option<&'a str>,
    policy: Option<&'a str>,
    /// Run [`BETA_IMAGE`], serving HTTPS.
    beta: bool,
}

impl Default for Run<'_> {
    fn default() -> Self {
        Self {
            port: 8080,
            base_domain: BASE_DOMAIN,
            dns: PLAIN_DNS,
            extra_config: "",
            docker_args: &[],
            extra_records: None,
            policy: None,
            beta: false,
        }
    }
}

#[derive(Debug)]
pub struct Headscale {
    container: Container,
    port: u16,
    /// Runs [`BETA_IMAGE`], whose command line differs, over HTTPS.
    beta: bool,
    _config_dir: tempfile::TempDir,
}

impl Headscale {
    /// Name other containers on the network reach Headscale by.
    pub const ALIAS: &'static str = "headscale";

    /// Start Headscale on `net`, reachable by other containers as
    /// `http://headscale:8080`.
    pub fn start(net: &Network) -> anyhow::Result<Self> {
        Self::run(net, &Run::default())
    }

    /// Start a Headscale whose `dns` section, after `magic_dns: true`
    /// and `base_domain: ts.test`, is `dns`: YAML indented by two
    /// spaces, such as `"  search_domains: [corp.test]"`.
    pub fn start_with_dns(net: &Network, dns: &str) -> anyhow::Result<Self> {
        Self::run(
            net,
            &Run {
                dns,
                ..Run::default()
            },
        )
    }

    /// Start a Headscale with several of its settings chosen at once.
    pub fn start_with(net: &Network, setup: &HeadscaleSetup<'_>) -> anyhow::Result<Self> {
        let extra = match setup.node_expiry {
            Some(expiry) => format!("node:\n  expiry: {expiry}\n"),
            None => String::new(),
        };
        let mut dns = setup.dns.unwrap_or(PLAIN_DNS).to_owned();
        let mut run = Run {
            extra_config: &extra,
            policy: setup.policy,
            ..Run::default()
        };
        if let Some(certificates) = &setup.certificates {
            dns += &certificates.dns()?;
            run.beta = true;
            run.base_domain = certificates.base_domain;
        }
        Self::run(net, &Run { dns: &dns, ..run })
    }

    /// Start a Headscale that reads its extra DNS records from a file
    /// holding `records`, a JSON array.
    pub fn start_with_extra_records_file(net: &Network, records: &str) -> anyhow::Result<Self> {
        let dns = format!(
            "  override_local_dns: false\n  nameservers:\n    global: []\n  \
             extra_records_path: /etc/headscale/{EXTRA_RECORDS_FILE}"
        );
        Self::run(
            net,
            &Run {
                dns: &dns,
                extra_records: Some(records),
                ..Run::default()
            },
        )
    }

    /// Like [`start`](Self::start), with Headscale's `node.expiry` set to
    /// `expiry`, e.g. `180d`: how long a node's key lasts.
    pub fn start_with_node_expiry(net: &Network, expiry: &str) -> anyhow::Result<Self> {
        Self::run(
            net,
            &Run {
                extra_config: &format!("node:\n  expiry: {expiry}\n"),
                ..Run::default()
            },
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
        Self::run(
            net,
            &Run {
                port,
                extra_config: &oidc,
                docker_args: &["-p", &publish],
                policy,
                ..Run::default()
            },
        )
    }

    /// A port for [`start_with_oidc`](Self::start_with_oidc). Headscale
    /// connects to the provider before it listens, and inside its
    /// container the kernel can give such a connection the very port it
    /// is about to listen on, so this is not one the kernel picks.
    pub fn oidc_port() -> anyhow::Result<u16> {
        free_port()
    }

    /// The redirect URI of a Headscale started on `port`.
    pub fn oidc_callback(port: u16) -> String {
        format!("http://{}:{port}/oidc/callback", Self::ALIAS)
    }

    fn run(net: &Network, run: &Run<'_>) -> anyhow::Result<Self> {
        let (variable, default) = if run.beta {
            ("RUSTSCALE_HEADSCALE_BETA_IMAGE", BETA_IMAGE)
        } else {
            ("RUSTSCALE_HEADSCALE_IMAGE", DEFAULT_IMAGE)
        };
        let image = std::env::var(variable).unwrap_or_else(|_| default.into());
        let config_dir = tempfile::tempdir()?;
        let mut config = config_on(
            &Self::url(run.port, run.beta),
            run.port,
            true,
            run.base_domain,
            run.dns,
            run.policy.is_some(),
        );
        config += run.extra_config;
        if run.beta {
            config = for_beta(&config);
        }
        std::fs::write(config_dir.path().join("config.yaml"), config)?;
        if let Some(policy) = run.policy {
            std::fs::write(config_dir.path().join(POLICY_FILE), policy)?;
        }
        if let Some(records) = run.extra_records {
            std::fs::write(config_dir.path().join(EXTRA_RECORDS_FILE), records)?;
        }
        if run.beta {
            let ca = TestCa::new()?;
            let issued = ca.issue(&[Self::ALIAS])?;
            std::fs::write(config_dir.path().join(CA_FILE), ca.ca_pem())?;
            std::fs::write(config_dir.path().join(CERT_FILE), issued.cert_pem)?;
            std::fs::write(config_dir.path().join(KEY_FILE), issued.key_pem)?;
        }
        let mount = format!("{}:/etc/headscale:ro", config_dir.path().display());
        let mut args = vec!["--network", net.name(), "--network-alias", Self::ALIAS];
        args.extend_from_slice(run.docker_args);
        args.extend_from_slice(&["-v", &mount, &image, "serve"]);
        let container = Container::run(unique_name("headscale"), &args)?;
        let hs = Self {
            container,
            port: run.port,
            beta: run.beta,
            _config_dir: config_dir,
        };
        wait_ready(&hs.container)?;
        Ok(hs)
    }

    /// Put Headscale on `net` as well, under the same name as on the
    /// network it was started on.
    pub fn join_network(&self, net: &Network) -> anyhow::Result<()> {
        net.connect(&self.container, Self::ALIAS)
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
        Self::url(self.port, self.beta)
    }

    fn url(port: u16, tls: bool) -> String {
        let scheme = if tls { "https" } else { "http" };
        format!("{scheme}://{}:{port}", Self::ALIAS)
    }

    /// The root certificate (PEM) clients must trust, when serving HTTPS.
    pub fn ca_file(&self) -> Option<PathBuf> {
        self.beta.then(|| self._config_dir.path().join(CA_FILE))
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

    /// Delete a user, as an administrator with `headscale users destroy`.
    pub fn delete_user(&self, id: u64) -> anyhow::Result<()> {
        let id = id.to_string();
        self.container.exec_ok(&[
            "headscale",
            "users",
            "destroy",
            "--identifier",
            &id,
            "--force",
        ])?;
        Ok(())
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
            // The beta prints ids as strings.
            .and_then(|u| u["id"].as_u64().or_else(|| u["id"].as_str()?.parse().ok()))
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
        let mut args = vec!["headscale"];
        if self.beta {
            // A key is a user's or for tags, not both.
            let owner = if tags.is_empty() { &user } else { &tags };
            args.extend_from_slice(&["auth", "keys", "create", owner, "--expiry", "1h"]);
        } else {
            args.extend_from_slice(&["preauthkeys", "create", "--user", &user]);
            args.extend_from_slice(&["--expiration", "1h"]);
            if !tags.is_empty() {
                args.extend_from_slice(&["--tags", &tags]);
            }
        }
        args.extend_from_slice(options);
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

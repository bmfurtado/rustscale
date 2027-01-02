//! [Dex](https://dexidp.io), a real OpenID Connect provider, with two
//! built-in users. Login tests run against it so that the OIDC flow is
//! checked against an implementation that is not ours.

use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::browser::{Browser, Page};
use crate::docker::{Container, Network, unique_name};
use crate::rustscale::free_port;

/// Pinned so results don't move under us; bump deliberately.
const DEFAULT_IMAGE: &str = "dexidp/dex:v2.45.0";

/// bcrypt of [`Dex::PASSWORD`], from Dex's own example configuration.
const PASSWORD_HASH: &str = "$2a$10$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W";

#[derive(Debug)]
pub struct Dex {
    container: Container,
    issuer: String,
    /// Where it listens, inside and outside Docker.
    port: u16,
    _config_dir: tempfile::TempDir,
}

impl Dex {
    pub const CLIENT_ID: &'static str = "control-server";
    pub const CLIENT_SECRET: &'static str = "dex-test-client-secret";
    /// Users `alice@example.com` and `bob@example.com` share it.
    pub const PASSWORD: &'static str = "password";
    /// The one group `alice@example.com` is in; bob is in none. Dex
    /// reports groups to a client that asks for the `groups` scope.
    pub const ALICE_GROUP: &'static str = "netops";
    /// Name other containers on the network reach Dex by.
    pub const ALIAS: &'static str = "dex";

    /// Start Dex on `net` with one client whose redirect URI is
    /// `redirect_uri`.
    ///
    /// Everyone who talks to an OIDC provider has to use the same issuer
    /// URL. `issuer_host` picks it: `127.0.0.1` for a control server
    /// running on this machine, [`Dex::ALIAS`] for one in a container.
    /// Either way Dex listens on the same port inside and outside
    /// Docker, so the test's [`Browser`] can follow the URL too.
    pub fn start(net: &Network, issuer_host: &str, redirect_uri: &str) -> anyhow::Result<Self> {
        let image = std::env::var("RUSTSCALE_DEX_IMAGE").unwrap_or_else(|_| DEFAULT_IMAGE.into());
        let port = free_port()?;
        let issuer = format!("http://{issuer_host}:{port}/dex");
        let config = format!(
            r#"issuer: {issuer}
storage:
  type: memory
web:
  http: 0.0.0.0:{port}
oauth2:
  skipApprovalScreen: true
staticClients:
  - id: {client_id}
    secret: {client_secret}
    name: Control server
    redirectURIs:
      - {redirect_uri}
enablePasswordDB: true
staticPasswords:
  - email: alice@example.com
    hash: "{hash}"
    username: alice
    userID: 08a8684b-db88-4b73-90a9-3cd1661f5466
    groups:
      - {alice_group}
  - email: bob@example.com
    hash: "{hash}"
    username: bob
    userID: 41331323-6f44-45e6-b3b9-2c4b60c02be5
"#,
            client_id = Self::CLIENT_ID,
            client_secret = Self::CLIENT_SECRET,
            hash = PASSWORD_HASH,
            alice_group = Self::ALICE_GROUP,
        );
        let config_dir = tempfile::tempdir()?;
        std::fs::write(config_dir.path().join("config.yaml"), config)?;
        // Dex does not run as root: let its user read the mounted config.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let open = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(config_dir.path(), open)?;
        }
        let mount = format!("{}:/etc/dex/test:ro", config_dir.path().display());
        let publish = format!("127.0.0.1:{port}:{port}");
        let container = Container::run(
            unique_name("dex"),
            &[
                "--network",
                net.name(),
                "--network-alias",
                Self::ALIAS,
                "-p",
                &publish,
                "-v",
                &mount,
                &image,
                "dex",
                "serve",
                "/etc/dex/test/config.yaml",
            ],
        )?;
        let dex = Self {
            container,
            issuer,
            port,
            _config_dir: config_dir,
        };
        dex.wait_ready()?;
        Ok(dex)
    }

    /// Take Dex down, as a provider is that has not started yet or is
    /// being restarted: nobody listens at its address.
    pub fn stop(&self) -> anyhow::Result<()> {
        self.container.stop()
    }

    /// Bring Dex back at the same address after [`stop`](Self::stop). It
    /// keeps nothing from before: its storage is memory.
    pub fn start_again(&self) -> anyhow::Result<()> {
        self.container.start()?;
        self.wait_ready()
    }

    fn wait_ready(&self) -> anyhow::Result<()> {
        let port = self.port;
        let url = format!("http://127.0.0.1:{port}/dex/.well-known/openid-configuration");
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if reqwest::blocking::get(&url).is_ok_and(|r| r.status().is_success()) {
                return Ok(());
            }
            sleep(Duration::from_millis(250));
        }
        bail!("dex did not become ready:\n{}", self.container.logs())
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The `[oidc]` section that points rustscale at this Dex. `extra`
    /// is appended to it, e.g. `allowed_users = [...]`.
    pub fn rustscale_config(&self, extra: &str) -> String {
        self.config_section("[oidc]", extra)
    }

    /// As [`rustscale_config`](Self::rustscale_config), as one of
    /// several providers, called `name`. Its redirect URI is
    /// `<server_url>/login/<name>/callback`.
    pub fn rustscale_named_config(&self, name: &str, extra: &str) -> String {
        self.config_section(&format!("[[oidc_providers]]\nname = {name:?}"), extra)
    }

    fn config_section(&self, heading: &str, extra: &str) -> String {
        format!(
            "{heading}\n\
             issuer = \"{}\"\n\
             client_id = \"{}\"\n\
             client_secret = \"{}\"\n\
             {extra}\n",
            self.issuer,
            Self::CLIENT_ID,
            Self::CLIENT_SECRET,
        )
    }

    /// Open a control server's login URL in `browser` and sign in at
    /// Dex as `email`. Returns the page the browser lands on afterwards,
    /// back at the control server.
    pub fn log_in(&self, browser: &Browser, login_url: &str, email: &str) -> anyhow::Result<Page> {
        let form = browser.get(login_url)?;
        if !form.url.starts_with(&self.issuer) || !form.body.contains("name=\"password\"") {
            bail!(
                "expected Dex's login form, got {} ({}):\n{}",
                form.url,
                form.status,
                form.body
            );
        }
        let page = browser
            .post_form(&form.url, &[("login", email), ("password", Self::PASSWORD)])
            .context("submitting Dex's login form")?;
        if page.url.starts_with(&self.issuer) {
            bail!("Dex did not accept the login for {email}:\n{}", page.body);
        }
        Ok(page)
    }

    pub fn logs(&self) -> String {
        self.container.logs()
    }
}

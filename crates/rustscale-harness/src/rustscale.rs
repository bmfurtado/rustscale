//! rustscale running as a local process, reachable from client containers
//! via `host.docker.internal`.

use crate::certs::TestCa;
use crate::tailscale::TailscaleNode;
use crate::wait::eventually;

use std::hash::{BuildHasher, RandomState};
use std::io::{BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::{JoinHandle, sleep};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

/// A port nothing is using right now, over TCP or UDP, for a server to
/// listen on here or inside a container. Never the same one twice in a
/// process, so a port may be chosen before it is used.
///
/// It is below the range, from 32768, that the kernel picks ports from.
/// Those can be taken before the server gets to them, by any connection
/// this machine makes, and inside a container also where this cannot see
/// it: by Docker's DNS resolver, which listens in every container on a
/// network of its own.
pub fn free_port() -> anyhow::Result<u16> {
    const PORTS: std::ops::Range<u16> = 20000..30000;
    // Starts anywhere, to keep apart from tests in other processes.
    static NEXT: LazyLock<AtomicU64> =
        LazyLock::new(|| AtomicU64::new(RandomState::new().hash_one(()) >> 1));
    for _ in PORTS {
        let nth = NEXT.fetch_add(1, Ordering::Relaxed) % u64::from(PORTS.end - PORTS.start);
        let port = PORTS.start + u16::try_from(nth)?;
        // On every address, as the servers listen: that fails too if the
        // port is taken on one of them.
        let any = ("0.0.0.0", port);
        if TcpListener::bind(any).is_ok() && UdpSocket::bind(any).is_ok() {
            return Ok(port);
        }
    }
    bail!("no free port in {PORTS:?}")
}

/// The URL containers reach a rustscale on `port` of the host at.
pub fn server_url(port: u16) -> String {
    format!("http://host.docker.internal:{port}")
}

#[derive(Debug)]
pub struct RustscaleProcess {
    child: Child,
    bin: PathBuf,
    config_path: PathBuf,
    socket: PathBuf,
    port: u16,
    /// The URL clients are told to reach the server at.
    url: String,
    /// The root certificate clients must trust, when serving HTTPS.
    ca_file: Option<PathBuf>,
    log: Arc<Mutex<String>>,
    /// The threads that copy what the running process says to `log`.
    readers: Vec<JoinHandle<()>>,
    /// How much of `log` is from processes before this one.
    earlier_log: usize,
    _config_dir: tempfile::TempDir,
}

impl RustscaleProcess {
    /// Start the `rustscale` binary at `bin` on a free port. `extra_config`
    /// is appended to the generated config file, e.g.
    /// [`DerpRelay::rustscale_config`](crate::DerpRelay::rustscale_config).
    pub fn start(bin: &Path, extra_config: &str) -> anyhow::Result<Self> {
        Self::start_on(bin, free_port()?, extra_config)
    }

    /// Like [`start`](Self::start), on a port chosen beforehand with
    /// [`free_port`], for when something else has to know the server's
    /// URL before it starts (an identity provider's redirect URI).
    pub fn start_on(bin: &Path, port: u16, extra_config: &str) -> anyhow::Result<Self> {
        Self::start_inner(bin, port, extra_config, false, None)
    }

    /// Like [`start`](Self::start), telling clients to reach the server
    /// at `host`, an address or name of this machine, for clients that
    /// do not know `host.docker.internal`: pods of a cluster.
    pub fn start_at(bin: &Path, host: &str, extra_config: &str) -> anyhow::Result<Self> {
        Self::start_inner(bin, free_port()?, extra_config, false, Some(host))
    }

    /// Like [`start`](Self::start), serving HTTPS itself with a certificate
    /// for `host.docker.internal` from a certificate authority made for
    /// this server. Clients have to trust [`ca_file`](Self::ca_file).
    pub fn start_with_tls(bin: &Path, extra_config: &str) -> anyhow::Result<Self> {
        Self::start_inner(bin, free_port()?, extra_config, true, None)
    }

    fn start_inner(
        bin: &Path,
        port: u16,
        extra_config: &str,
        tls: bool,
        host: Option<&str>,
    ) -> anyhow::Result<Self> {
        let config_dir = tempfile::tempdir()?;
        let config_path = config_dir.path().join("config.toml");
        let socket = config_dir.path().join("admin.sock");
        let mut url = match host {
            Some(host) => format!("http://{host}:{port}"),
            None => server_url(port),
        };
        let mut tls_config = String::new();
        let mut ca_file = None;
        if tls {
            let ca = TestCa::new()?;
            let issued = ca.issue(&["host.docker.internal"])?;
            let path = |name: &str| config_dir.path().join(name);
            std::fs::write(path("ca.pem"), ca.ca_pem())?;
            std::fs::write(path("cert.pem"), issued.cert_pem)?;
            std::fs::write(path("key.pem"), issued.key_pem)?;
            url = format!("https://host.docker.internal:{port}");
            tls_config = format!(
                "tls_cert_path = {:?}\ntls_key_path = {:?}\n",
                path("cert.pem"),
                path("key.pem")
            );
            ca_file = Some(path("ca.pem"));
        }
        let extra_config = with_test_defaults(extra_config);
        std::fs::write(
            &config_path,
            format!(
                "server_url = \"{url}\"\n\
                 listen_addr = \"0.0.0.0:{port}\"\n\
                 noise_private_key_path = {key:?}\n\
                 admin_socket = {socket:?}\n\
                 {tls_config}\
                 {extra_config}\n\
                 [store]\n\
                 backend = \"sqlite\"\n\
                 path = {db:?}\n",
                key = config_dir.path().join("noise.key"),
                db = config_dir.path().join("db.sqlite"),
            ),
        )?;

        let log = Arc::new(Mutex::new(String::new()));
        let (child, readers) = spawn(bin, &config_path, &log)?;
        let mut process = Self {
            child,
            bin: bin.to_owned(),
            config_path,
            socket,
            port,
            url,
            ca_file,
            log,
            readers,
            earlier_log: 0,
            _config_dir: config_dir,
        };
        process.wait_healthy()?;
        Ok(process)
    }

    /// Kill the server and start it again with the same config, key and
    /// database, as after a crash.
    pub fn restart(&mut self) -> anyhow::Result<()> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.read_to_the_end();
        self.earlier_log = self.logs().len();
        (self.child, self.readers) = spawn(&self.bin, &self.config_path, &self.log)?;
        self.wait_healthy()
    }

    /// Ask the server to stop, as `systemctl stop` does, and wait until
    /// it has. [`restart`](Self::restart) starts it again.
    pub fn stop(&mut self) -> anyhow::Result<()> {
        self.ask_to_stop()?;
        self.wait_stopped(Duration::from_secs(30)).map(drop)
    }

    /// Send the server the signal to stop (SIGTERM) and do not wait.
    pub fn ask_to_stop(&self) -> anyhow::Result<()> {
        let pid = self.child.id().to_string();
        let status = Command::new("kill").args(["-TERM", &pid]).status()?;
        anyhow::ensure!(status.success(), "could not signal the server");
        Ok(())
    }

    /// Wait until the server has exited, and return how.
    pub fn wait_stopped(&mut self, limit: Duration) -> anyhow::Result<ExitStatus> {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() > deadline {
                bail!("rustscale did not stop:\n{}", self.logs());
            }
            sleep(Duration::from_millis(50));
        }
    }

    /// Wait until `log` holds all a process that has exited said.
    fn read_to_the_end(&mut self) {
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }

    /// Wait until the server has said that it listens, which it does once
    /// it holds its ports and has loaded its certificate, and answers.
    /// That it says so itself matters: what answers on the port may be
    /// another server, which this one is about to fail over.
    fn wait_healthy(&mut self) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait()? {
                self.read_to_the_end();
                bail!("rustscale stopped at start, {status}:\n{}", self.logs());
            }
            let listens = self.logs()[self.earlier_log..].contains("listening");
            // HTTPS is left to the clients of the test to speak.
            let answers =
                || self.ca_file.is_some() || http_get_status(self.port, "/health") == Some(200);
            if listens && answers() {
                return Ok(());
            }
            sleep(Duration::from_millis(100));
        }
        bail!("rustscale did not become healthy:\n{}", self.logs())
    }

    /// The port of this machine the server listens on for clients.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// URL for clients inside containers.
    pub fn login_server(&self) -> String {
        self.url.clone()
    }

    /// The root certificate (PEM file) of a server started with
    /// [`start_with_tls`](Self::start_with_tls).
    pub fn ca_file(&self) -> Option<&Path> {
        self.ca_file.as_deref()
    }

    /// The admin socket's path.
    pub fn admin_socket(&self) -> &Path {
        &self.socket
    }

    /// The server's config file.
    pub fn config_file(&self) -> &Path {
        &self.config_path
    }

    /// The server's SQLite database.
    pub fn database(&self) -> PathBuf {
        self.config_path.with_file_name("db.sqlite")
    }

    /// Approve the node waiting at `login_url` and give it to `user`.
    pub fn register_node(&self, user: &str, login_url: &str) -> anyhow::Result<serde_json::Value> {
        let key = login_url.rsplit('/').next().unwrap_or_default();
        self.admin(&["nodes", "register", "--user", user, "--key", key])
    }

    /// The users the server knows, as the admin API reports them.
    pub fn users(&self) -> anyhow::Result<Vec<serde_json::Value>> {
        match self.admin(&["users", "list"])? {
            serde_json::Value::Array(users) => Ok(users),
            other => bail!("unexpected users list output: {other}"),
        }
    }

    /// Run an admin CLI command against this server and return its JSON output.
    pub fn admin(&self, args: &[&str]) -> anyhow::Result<serde_json::Value> {
        let out = Command::new(&self.bin)
            .arg("--socket")
            .arg(&self.socket)
            .args(["--output", "json"])
            .args(args)
            .output()
            .with_context(|| format!("running {}", self.bin.display()))?;
        if !out.status.success() {
            bail!(
                "rustscale {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if out.stdout.iter().all(u8::is_ascii_whitespace) {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_slice(&out.stdout)
            .with_context(|| format!("parsing output of rustscale {args:?}"))
    }

    /// Run an admin CLI command and return what it prints for a person
    /// to read.
    pub fn admin_text(&self, args: &[&str]) -> anyhow::Result<String> {
        let out = Command::new(&self.bin)
            .arg("--socket")
            .arg(&self.socket)
            .args(args)
            .output()
            .with_context(|| format!("running {}", self.bin.display()))?;
        if !out.status.success() {
            bail!(
                "rustscale {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn create_user(&self, name: &str) -> anyhow::Result<()> {
        self.admin(&["users", "create", name]).map(drop)
    }

    /// Create a pre-auth key for `user`. `flags` are extra CLI flags such
    /// as `--reusable` or `--ephemeral`.
    pub fn create_auth_key(&self, user: &str, flags: &[&str]) -> anyhow::Result<String> {
        let mut args = vec!["preauthkeys", "create", "--user", user];
        args.extend_from_slice(flags);
        let out = self.admin(&args)?;
        out["key"]
            .as_str()
            .map(str::to_owned)
            .context("no key in preauthkeys create output")
    }

    /// Create a pre-auth key that gives `tags` and belongs to no user.
    pub fn create_tagged_auth_key(&self, tags: &[&str]) -> anyhow::Result<String> {
        let tags = tags.join(",");
        let out = self.admin(&["preauthkeys", "create", "--tag", &tags])?;
        out["key"]
            .as_str()
            .map(str::to_owned)
            .context("no key in preauthkeys create output")
    }

    /// Create an OAuth client of the API with `scopes` that holds
    /// `tags`. Returns its id and its secret.
    pub fn create_oauth_client(
        &self,
        scopes: &[&str],
        tags: &[&str],
    ) -> anyhow::Result<(String, String)> {
        let mut args = vec!["oauth-clients", "create"];
        for scope in scopes {
            args.extend_from_slice(&["--scope", scope]);
        }
        for tag in tags {
            args.extend_from_slice(&["--tag", tag]);
        }
        let out = self.admin(&args)?;
        let text = |field: &str| {
            out[field]
                .as_str()
                .map(str::to_owned)
                .with_context(|| format!("no {field} in oauth-clients create output"))
        };
        Ok((text("client_id")?, text("secret")?))
    }

    /// An access token of the API for an OAuth client's id and secret.
    pub fn api_token(&self, client_id: &str, secret: &str) -> anyhow::Result<String> {
        let form =
            format!("grant_type=client_credentials&client_id={client_id}&client_secret={secret}");
        let answer = reqwest::blocking::Client::builder()
            .no_proxy()
            .build()?
            .post(format!("http://127.0.0.1:{}/api/v2/oauth/token", self.port))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form)
            .send()?
            .error_for_status()?
            .text()?;
        let answer: serde_json::Value = serde_json::from_str(&answer)?;
        answer["access_token"]
            .as_str()
            .map(str::to_owned)
            .context("no access_token in the answer")
    }

    /// Expire a device's key through the API, with an access token of it.
    /// Tailscale's Go library has no call for this endpoint.
    pub fn api_expire_device(&self, token: &str, device: &str) -> anyhow::Result<()> {
        reqwest::blocking::Client::builder()
            .no_proxy()
            .build()?
            .post(format!(
                "http://127.0.0.1:{}/api/v2/device/{device}/expire",
                self.port
            ))
            .bearer_auth(token)
            .send()?
            .error_for_status()?;
        Ok(())
    }

    /// The nodes the server knows, as the admin API reports them.
    pub fn nodes(&self) -> anyhow::Result<Vec<serde_json::Value>> {
        match self.admin(&["nodes", "list"])? {
            serde_json::Value::Array(nodes) => Ok(nodes),
            other => bail!("unexpected nodes list output: {other}"),
        }
    }

    /// Set the routes node `id` is approved to serve, through `rustscale
    /// nodes approve-routes`, and return the node as listed afterwards.
    pub fn approve_routes(&self, id: u64, routes: &[&str]) -> anyhow::Result<serde_json::Value> {
        let (id, routes) = (id.to_string(), routes.join(","));
        self.admin(&["nodes", "approve-routes", "--id", &id, "--routes", &routes])
    }

    /// `rustscale nodes delete`: remove node `id` for good.
    pub fn delete_node(&self, id: u64) -> anyhow::Result<serde_json::Value> {
        self.admin(&["nodes", "delete", &id.to_string()])
    }

    /// `rustscale nodes expire`: end the login of node `id` now.
    pub fn expire_node(&self, id: u64) -> anyhow::Result<serde_json::Value> {
        self.admin(&["nodes", "expire", &id.to_string()])
    }

    /// Replace the policy with `text` through `rustscale policy set`.
    pub fn set_policy(&self, text: &str) -> anyhow::Result<()> {
        let file = self.config_path.with_file_name("policy.hujson");
        std::fs::write(&file, text)?;
        let file = file.to_str().context("policy path is not UTF-8")?;
        self.admin(&["policy", "set", "--file", file]).map(drop)
    }

    /// The policy in force, as `rustscale policy get` reports it.
    pub fn policy(&self) -> anyhow::Result<Option<String>> {
        let out = self.admin(&["policy", "get"])?;
        Ok(out["policy"].as_str().map(str::to_owned))
    }

    pub fn logs(&self) -> String {
        self.log.lock().map(|l| l.clone()).unwrap_or_default()
    }

    /// Have `node` join with an auth key, which must succeed.
    #[track_caller]
    pub fn join(&self, node: &TailscaleNode, key: &str) {
        self.join_at(&self.login_server(), node, key);
    }

    /// Like [`join`](Self::join), for tests in which the client dials the
    /// server again. Returns the login server to give it from then on.
    ///
    /// A client that dialled a server by name less than two minutes
    /// before redials it on port 443 only, where the test servers do not
    /// listen. Waiting is not enough: `tailscale up` may itself dial
    /// twice. Servers with a private address are exempt.
    #[track_caller]
    pub fn join_by_address(&self, node: &TailscaleNode, key: &str) -> String {
        let login_server = node.with_address(&self.login_server()).unwrap();
        self.join_at(&login_server, node, key);
        login_server
    }

    /// Like [`join`](Self::join), with the server at `login_server`.
    #[track_caller]
    pub fn join_at(&self, login_server: &str, node: &TailscaleNode, key: &str) {
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(
            up.success,
            "{} failed to join: {}\nServer log:\n{}\nClient log:\n{}",
            node.hostname(),
            up.output,
            self.logs(),
            node.container().logs()
        );
    }

    /// [`eventually`] with this server's log.
    #[track_caller]
    pub fn eventually<T>(&self, limit: Duration, check: impl FnMut() -> Result<T, String>) -> T {
        eventually(limit, || format!("Server log:\n{}", self.logs()), check)
    }

    /// Wait until `done`, which `what` says in words, for `limit` at
    /// most.
    #[track_caller]
    pub fn wait_until(&self, what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
        self.eventually(limit, || {
            done()
                .then_some(())
                .ok_or_else(|| format!("still waiting until {what}"))
        });
    }
}

impl Drop for RustscaleProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start the server, with the threads that copy what it says to `log`.
fn spawn(
    bin: &Path,
    config_path: &Path,
    log: &Arc<Mutex<String>>,
) -> anyhow::Result<(Child, Vec<JoinHandle<()>>)> {
    let mut child = Command::new(bin)
        .arg("--config")
        .arg(config_path)
        .arg("serve")
        .env(
            "RUST_LOG",
            "info,rustscale_server=debug,rustscale_core=debug",
        )
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {}", bin.display()))?;
    let readers = [
        child.stdout.take().map(|out| capture(out, log)),
        child.stderr.take().map(|err| capture(err, log)),
    ];
    Ok((child, readers.into_iter().flatten().collect()))
}

fn capture(stream: impl Read + Send + 'static, log: &Arc<Mutex<String>>) -> JoinHandle<()> {
    let log = Arc::clone(log);
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            if let Ok(mut l) = log.lock() {
                l.push_str(&line);
                l.push('\n');
            }
        }
    })
}

/// Minimal HTTP/1.0 GET returning the status code, to avoid an HTTP client
/// dependency in the harness.
fn http_get_status(port: u16, path: &str) -> Option<u16> {
    http_get(port, path).ok().map(|(status, _)| status)
}

/// GET `path` from a server on `port` of this machine: the status code
/// and the body.
pub fn http_get(port: u16, path: &str) -> anyhow::Result<(u16, String)> {
    use std::io::Write;
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut response = String::new();
    BufReader::new(stream).read_to_string(&mut response)?;
    let (head, body) = response
        .split_once("\r\n\r\n")
        .context("no end of headers in the response")?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .with_context(|| format!("no status code in {head:?}"))?;
    Ok((status, body.to_owned()))
}

/// Configuration text for a test of how the server picks addresses when
/// its configuration does not say: `prefixes.allocation` stays unset.
pub const SERVERS_OWN_ALLOCATION: &str = "# prefixes.allocation is left to the server\n";

/// `extra_config` with the settings every test server has unless its test
/// sets them itself:
///
/// - No server asks Tailscale which clients are newest, and only a test
///   that says where to ask has its server ask at all.
/// - Nodes get addresses in the order they join, so a test knows them.
///   With [`SERVERS_OWN_ALLOCATION`] in it, the server decides.
fn with_test_defaults(extra_config: &str) -> String {
    let config = with_default(
        extra_config,
        "auto_update",
        "check_client_versions",
        "false",
    );
    if config.contains(SERVERS_OWN_ALLOCATION) {
        return config;
    }
    with_default(&config, "prefixes", "allocation", "\"sequential\"")
}

/// `config` with `key` set to `value` in `[table]`, unless it sets that
/// key itself. Text that is not TOML is left for the server to refuse.
fn with_default(config: &str, table: &str, key: &str, value: &str) -> String {
    let sets_it = |config: toml::Table| config.get(table).is_some_and(|t| t.get(key).is_some());
    if config.parse().map_or(true, sets_it) {
        return config.to_owned();
    }
    let header = format!("[{table}]");
    if !config.lines().any(|l| l.trim() == header) {
        return format!("{config}\n{header}\n{key} = {value}\n");
    }
    // The key goes into the table the test wrote: a second table of the
    // same name is not valid TOML.
    config
        .lines()
        .map(|line| match line.trim() == header {
            true => format!("{line}\n{key} = {value}\n"),
            false => format!("{line}\n"),
        })
        .collect()
}

#[cfg(test)]
mod test_defaults_tests {
    use super::{SERVERS_OWN_ALLOCATION, with_test_defaults};

    #[test]
    fn nodes_get_addresses_in_order_unless_the_config_says_otherwise() {
        let allocation = |config: &str| {
            let table: toml::Table = with_test_defaults(config).parse().expect("valid TOML");
            let value = table.get("prefixes")?.get("allocation")?;
            Some(value.as_str().unwrap().to_owned())
        };
        let sequential = Some("sequential".to_owned());
        assert_eq!(allocation(""), sequential);
        assert_eq!(allocation("[prefixes]\nv4 = \"100.72.0.0/16\""), sequential);
        // The word elsewhere is not the setting.
        assert_eq!(
            allocation("# allocation\n[dns]\nallocation = 1"),
            sequential
        );
        assert_eq!(
            allocation("[prefixes]\nallocation = \"random\""),
            Some("random".to_owned())
        );
        assert_eq!(allocation(SERVERS_OWN_ALLOCATION), None);
    }

    #[test]
    fn a_test_server_asks_for_newer_clients_only_when_its_config_says_so() {
        let lookup = |config: &str| {
            let table: toml::Table = with_test_defaults(config).parse().expect("valid TOML");
            table["auto_update"]["check_client_versions"].as_bool()
        };
        assert_eq!(lookup(""), Some(false));
        assert_eq!(lookup("[derp]\nregion_id = 900"), Some(false));
        // A table written for another setting keeps it and gains the key.
        let other = "[auto_update]\nenabled = true\n[derp]\nregion_id = 900";
        assert_eq!(lookup(other), Some(false));
        let table: toml::Table = with_test_defaults(other).parse().unwrap();
        assert_eq!(table["auto_update"]["enabled"].as_bool(), Some(true));
        assert_eq!(table["derp"]["region_id"].as_integer(), Some(900));
        assert_eq!(table["prefixes"]["allocation"].as_str(), Some("sequential"));
        // Only naming the key leaves the choice to the test.
        assert_eq!(
            lookup("[auto_update]\ncheck_client_versions = true"),
            Some(true)
        );
        assert_eq!(
            lookup("[auto_update]\ncheck_client_versions = false"),
            Some(false)
        );
    }
}

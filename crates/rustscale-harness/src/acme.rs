//! What a node needs to get a certificate in a test: a public DNS zone
//! that takes signed updates, and a certificate authority that checks
//! the zone before it signs.

use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use base64::Engine;

use crate::certs::TestCa;
use crate::docker::{Container, Network, unique_name};

/// Pinned so results don't move under us; bump deliberately.
const DEFAULT_BIND_IMAGE: &str = "internetsystemsconsortium/bind9:9.20";
const DEFAULT_PEBBLE_IMAGE: &str = "ghcr.io/letsencrypt/pebble:2.10.3";
const DEFAULT_NGINX_IMAGE: &str = "nginx:1.29-alpine";

/// A directory containers started as another user can read.
fn shared_dir() -> anyhow::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;
    Ok(dir)
}

fn write(dir: &Path, name: &str, text: &str, mode: u32) -> anyhow::Result<PathBuf> {
    let path = dir.join(name);
    std::fs::write(&path, text)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    Ok(path)
}

/// A [BIND](https://www.isc.org/bind/) that is the only nameserver of
/// one zone and changes it for whoever signs an RFC 2136 update with the
/// zone's TSIG key.
#[derive(Debug)]
pub struct UpdatableZone {
    container: Container,
    ip: IpAddr,
    zone: String,
    key_file: PathBuf,
    _dir: tempfile::TempDir,
    _key_dir: tempfile::TempDir,
}

impl UpdatableZone {
    /// The name of the key updates are signed with.
    pub const KEY_NAME: &str = "rustscale-test";

    /// Start a nameserver on `net` for `zone`, which starts out with
    /// nothing but the records a zone must have.
    pub fn start(net: &Network, zone: &str) -> anyhow::Result<Self> {
        Self::start_with(net, zone, "")
    }

    /// As [`start`](Self::start), for a zone that also holds `records`:
    /// lines of a zone file, such as `www IN A 192.0.2.80`.
    pub fn start_with(net: &Network, zone: &str, records: &str) -> anyhow::Result<Self> {
        let image =
            std::env::var("RUSTSCALE_BIND_IMAGE").unwrap_or_else(|_| DEFAULT_BIND_IMAGE.into());
        let mut key = [0u8; 32];
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut key)
            .context("making a TSIG key")?;
        let key = base64::engine::general_purpose::STANDARD.encode(key);

        let dir = shared_dir()?;
        let name = Self::KEY_NAME;
        write(
            dir.path(),
            "named.conf",
            &format!(
                "options {{\n  directory \"/var/cache/bind\";\n  recursion no;\n  \
                 listen-on {{ any; }};\n  listen-on-v6 {{ none; }};\n  allow-query {{ any; }};\n\
                 }};\n\
                 key \"{name}.\" {{ algorithm hmac-sha256; secret \"{key}\"; }};\n\
                 zone \"{zone}\" {{\n  type primary;\n  file \"/var/lib/bind/zone.db\";\n  \
                 allow-update {{ key \"{name}.\"; }};\n}};\n"
            ),
            0o644,
        )?;
        // The zone names its nameserver by the container's own address,
        // which is known only once it runs.
        write(
            dir.path(),
            "start.sh",
            &format!(
                "set -e\nip=$(hostname -i | cut -d' ' -f1)\n\
                 cat > /var/lib/bind/zone.db <<END\n\
                 \\$TTL 60\n\
                 @ IN SOA ns.{zone}. admin.{zone}. 1 3600 600 86400 60\n\
                 @ IN NS ns.{zone}.\n\
                 ns IN A $ip\n\
                 {records}\n\
                 END\n\
                 chown -R bind /var/lib/bind /var/cache/bind\n\
                 exec named -u bind -g -c /cfg/named.conf\n"
            ),
            0o644,
        )?;
        // What rustscale is given: the key alone, for its owner alone.
        let key_dir = tempfile::tempdir()?;
        let key_file = write(key_dir.path(), "tsig.key", &format!("{key}\n"), 0o600)?;

        let mount = format!("{}:/cfg:ro", dir.path().display());
        let container = Container::run(
            unique_name("zone"),
            &[
                "--network",
                net.name(),
                "-v",
                &mount,
                "--entrypoint",
                "sh",
                &image,
                "/cfg/start.sh",
            ],
        )?;
        let ip = container
            .ip_on(net)?
            .parse()
            .context("reading the nameserver's address")?;
        let server = Self {
            container,
            ip,
            zone: zone.to_owned(),
            key_file,
            _dir: dir,
            _key_dir: key_dir,
        };
        server.wait_ready()?;
        Ok(server)
    }

    fn wait_ready(&self) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            let soa = self.lookup("SOA", &self.zone);
            if soa.is_ok_and(|answers| !answers.is_empty()) {
                return Ok(());
            }
            sleep(Duration::from_millis(250));
        }
        bail!("the nameserver did not start:\n{}", self.logs())
    }

    fn lookup(&self, kind: &str, name: &str) -> anyhow::Result<Vec<String>> {
        let out = self
            .container
            .exec_ok(&["dig", "+short", "+tcp", "@127.0.0.1", name, kind])?;
        Ok(out.lines().map(|line| line.trim().to_owned()).collect())
    }

    /// The values of the TXT records the zone holds at `name` now.
    pub fn txt(&self, name: &str) -> anyhow::Result<Vec<String>> {
        let answers = self.lookup("TXT", name)?;
        Ok(answers
            .iter()
            .map(|answer| answer.trim_matches('"').to_owned())
            .collect())
    }

    /// Add a record to the zone with BIND's own client, beside what
    /// `name` holds: `kind` is its type, such as `A`, and `data` what a
    /// zone file has after it.
    pub fn add(&self, name: &str, kind: &str, data: &str) -> anyhow::Result<()> {
        let key = std::fs::read_to_string(&self.key_file)?;
        let script = format!(
            "nsupdate -v -y 'hmac-sha256:{}:{}' <<'END'\n\
             server 127.0.0.1\nzone {}.\nupdate add {name}. 60 {kind} {data}\nsend\nEND\n",
            Self::KEY_NAME,
            key.trim(),
            self.zone
        );
        self.container.exec_ok(&["sh", "-c", &script])?;
        Ok(())
    }

    /// The address the nameserver answers at, on port 53, for other
    /// containers and for the machine running the tests.
    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    pub fn zone(&self) -> &str {
        &self.zone
    }

    /// A file holding the zone's TSIG key in base64.
    pub fn key_file(&self) -> &Path {
        &self.key_file
    }

    pub fn logs(&self) -> String {
        self.container.logs()
    }
}

/// [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's own
/// small certificate authority for tests. It speaks ACME as Let's
/// Encrypt does and really checks every challenge, by asking the
/// nameserver it is given.
///
/// Clients reach it through a proxy that adds the one thing Pebble
/// leaves out and Let's Encrypt sends: the order's address, as
/// `Location`, in the answer to a finalize request. A client that is
/// told the certificate is still being made asks there for it, and
/// without the address it fails whenever Pebble is not done at once.
#[derive(Debug)]
pub struct AcmeServer {
    container: Container,
    front: Container,
    directory_url: String,
    ca_file: PathBuf,
    _dir: tempfile::TempDir,
}

impl AcmeServer {
    /// Start a certificate authority on `net` that looks DNS records up
    /// at `nameserver`.
    pub fn start(net: &Network, nameserver: IpAddr) -> anyhow::Result<Self> {
        let image =
            std::env::var("RUSTSCALE_PEBBLE_IMAGE").unwrap_or_else(|_| DEFAULT_PEBBLE_IMAGE.into());
        // Clients reach it by its container name, over HTTPS, with a
        // certificate from an authority made for this test.
        let name = unique_name("acme");
        let pebble = unique_name("pebble");
        let ca = TestCa::new()?;
        let cert = ca.issue(&[&name, &pebble])?;
        let dir = shared_dir()?;
        let ca_file = write(dir.path(), "ca.pem", ca.ca_pem(), 0o644)?;
        write(dir.path(), "cert.pem", &cert.cert_pem, 0o644)?;
        write(dir.path(), "key.pem", &cert.key_pem, 0o644)?;
        let config = serde_json::json!({
            "pebble": {
                "listenAddress": "0.0.0.0:14000",
                "managementListenAddress": "0.0.0.0:15000",
                "certificate": "/cfg/cert.pem",
                "privateKey": "/cfg/key.pem",
                "httpPort": 5002,
                "tlsPort": 5001,
                "ocspResponderURL": "",
                "externalAccountBindingRequired": false,
                "retryAfter": { "authz": 1, "order": 1 },
                "keyAlgorithm": "ecdsa",
            }
        });
        write(dir.path(), "pebble.json", &config.to_string(), 0o644)?;

        let mount = format!("{}:/cfg:ro", dir.path().display());
        let dns = format!("{nameserver}:53");
        let container = Container::run(
            pebble.clone(),
            &[
                "--network",
                net.name(),
                "-v",
                &mount,
                // Without the pauses and the refused requests Pebble
                // adds at random to exercise clients' retries.
                "--env",
                "PEBBLE_VA_NOSLEEP=1",
                "--env",
                "PEBBLE_WFE_NONCEREJECT=0",
                &image,
                "-config",
                "/cfg/pebble.json",
                "-dnsserver",
                &dns,
            ],
        )?;
        let pebble_ready = Instant::now() + Duration::from_secs(30);
        while !container.logs().contains("Listening on") {
            if Instant::now() > pebble_ready {
                bail!(
                    "the certificate authority did not start:\n{}",
                    container.logs()
                );
            }
            sleep(Duration::from_millis(250));
        }
        let upstream = format!(
            "proxy_set_header Host $http_host;\n      proxy_ssl_verify on;\n      \
             proxy_ssl_trusted_certificate /cfg/ca.pem;\n      proxy_ssl_name {pebble};\n"
        );
        write(
            dir.path(),
            "nginx.conf",
            &format!(
                "events {{}}\nhttp {{\n  access_log off;\n  \
                 ssl_certificate /cfg/cert.pem;\n  ssl_certificate_key /cfg/key.pem;\n  \
                 server {{\n    listen 14000 ssl;\n    \
                 location / {{\n      proxy_pass https://{pebble}:14000;\n      {upstream}    }}\n    \
                 location ~ ^/finalize-order/(.+)$ {{\n      \
                 proxy_pass https://{pebble}:14000;\n      {upstream}      \
                 add_header Location https://$http_host/my-order/$1 always;\n    }}\n  }}\n  \
                 server {{\n    listen 15000 ssl;\n    \
                 location / {{\n      proxy_pass https://{pebble}:15000;\n      {upstream}    }}\n  }}\n}}\n"
            ),
            0o644,
        )?;
        let nginx =
            std::env::var("RUSTSCALE_NGINX_IMAGE").unwrap_or_else(|_| DEFAULT_NGINX_IMAGE.into());
        let front = Container::run(
            name.clone(),
            &[
                "--network",
                net.name(),
                "-v",
                &mount,
                &nginx,
                "nginx",
                "-c",
                "/cfg/nginx.conf",
                "-g",
                "daemon off;",
            ],
        )?;
        let server = Self {
            container,
            front,
            directory_url: format!("https://{name}:14000/dir"),
            ca_file,
            _dir: dir,
        };
        server.wait_ready()?;
        Ok(server)
    }

    /// Wait until the proxy in front answers.
    fn wait_ready(&self) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            let asked = self.front.exec(&[
                "wget",
                "-q",
                "-O",
                "/dev/null",
                "--no-check-certificate",
                "https://127.0.0.1:14000/dir",
            ])?;
            if asked.status.success() {
                return Ok(());
            }
            sleep(Duration::from_millis(250));
        }
        bail!(
            "the certificate authority's proxy did not start:\n{}\n{}",
            self.front.logs(),
            self.logs()
        )
    }

    /// The ACME directory clients are pointed at.
    pub fn directory_url(&self) -> &str {
        &self.directory_url
    }

    /// The root (PEM) of the certificate the authority serves HTTPS
    /// with. Not the root of the certificates it issues.
    pub fn ca_file(&self) -> &Path {
        &self.ca_file
    }

    pub fn logs(&self) -> String {
        self.container.logs()
    }
}

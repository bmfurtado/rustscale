//! The reverse proxy that serves HTTPS in front of a rustscale.

use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::bail;

use crate::certs::TestCa;
use crate::docker::{Container, shared_dir, unique_name, write_shared};

/// Pinned so results don't move under us; bump deliberately.
const DEFAULT_NGINX_IMAGE: &str = "nginx:1.29-alpine";

pub(crate) fn nginx_image() -> String {
    std::env::var("RUSTSCALE_NGINX_IMAGE").unwrap_or_else(|_| DEFAULT_NGINX_IMAGE.into())
}

/// An nginx that serves HTTPS for `host.docker.internal`, set up as
/// `docs/install.md` tells people to, with a certificate from an
/// authority of its own.
#[derive(Debug)]
pub(crate) struct TlsProxy {
    container: Container,
    ca_file: PathBuf,
    _dir: tempfile::TempDir,
}

impl TlsProxy {
    /// Serve HTTPS on `port` of this machine and pass requests on to
    /// `backend`, a port of this machine too. Nothing has to listen
    /// there yet.
    pub(crate) fn start(port: u16, backend: u16) -> anyhow::Result<Self> {
        let dir = shared_dir()?;
        let ca = TestCa::new()?;
        let issued = ca.issue(&["host.docker.internal"])?;
        let ca_file = write_shared(dir.path(), "ca.pem", ca.ca_pem(), 0o644)?;
        write_shared(dir.path(), "cert.pem", &issued.cert_pem, 0o644)?;
        write_shared(dir.path(), "key.pem", &issued.key_pem, 0o644)?;
        // Keep the `map` and `location` blocks as in docs/install.md.
        write_shared(
            dir.path(),
            "nginx.conf",
            &format!(
                "error_log /dev/stderr notice;
events {{}}
http {{
    access_log off;
    map $http_upgrade $connection_upgrade {{
        default upgrade;
        ''      close;
    }}
    server {{
        listen 443 ssl;
        ssl_certificate     /cfg/cert.pem;
        ssl_certificate_key /cfg/key.pem;
        location / {{
            proxy_pass http://host.docker.internal:{backend};
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_buffering off;
            proxy_read_timeout 1d;
        }}
    }}
}}
"
            ),
            0o644,
        )?;
        let container = Container::run(
            unique_name("proxy"),
            &[
                "--add-host=host.docker.internal:host-gateway",
                "-p",
                &format!("{port}:443"),
                "-v",
                &format!("{}:/cfg:ro", dir.path().display()),
                &nginx_image(),
                "nginx",
                "-c",
                "/cfg/nginx.conf",
                "-g",
                "daemon off;",
            ],
        )?;
        let proxy = Self {
            container,
            ca_file,
            _dir: dir,
        };
        proxy.wait_ready()?;
        Ok(proxy)
    }

    /// Wait until nginx listens. It says so once it has its port.
    fn wait_ready(&self) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.container.logs().contains("start worker process") {
            if Instant::now() > deadline {
                bail!("the TLS proxy did not start:\n{}", self.container.logs());
            }
            sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    /// The root certificate (PEM file) clients have to trust.
    pub(crate) fn ca_file(&self) -> &Path {
        &self.ca_file
    }
}

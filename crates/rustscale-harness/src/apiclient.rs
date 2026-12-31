//! Tailscale's own Go API client (`tailscale.com/client/tailscale/v2`,
//! the library its Kubernetes operator and Terraform provider use),
//! pointed at a control server's `/api/v2`.
//!
//! The client is a small Go program in this crate's `apiclient`
//! directory, built with the `go` on the `PATH` the first time a test
//! asks for it. It runs on this machine, not in a container: it only
//! speaks HTTP to the server.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use anyhow::{Context, bail};

/// The program, and the directory that keeps it for the test run.
static BUILT: OnceLock<Result<(PathBuf, tempfile::TempDir), String>> = OnceLock::new();

fn build() -> anyhow::Result<PathBuf> {
    let built = BUILT.get_or_init(|| {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let bin = dir.path().join("apiclient");
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("apiclient");
        let out = Command::new("go")
            .args(["build", "-o"])
            .arg(&bin)
            .arg(".")
            .current_dir(&source)
            .output()
            .map_err(|e| format!("running `go build` (is Go installed?): {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "building {} failed: {}",
                source.display(),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok((bin, dir))
    });
    match built {
        Ok((bin, _)) => Ok(bin.clone()),
        Err(e) => bail!("{e}"),
    }
}

/// What the API refused a request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The HTTP status.
    pub status: u16,
    pub message: String,
}

/// Tailscale's Go API client, authenticating as one OAuth client or with
/// one person's access token.
#[derive(Debug, Clone)]
pub struct ApiClient {
    bin: PathBuf,
    url: String,
    client_id: String,
    client_secret: String,
    scopes: Vec<String>,
    access_token: String,
}

impl ApiClient {
    /// A client that calls the server on `port` of this machine with an
    /// OAuth client's id and secret.
    pub fn new(port: u16, client_id: &str, client_secret: &str) -> anyhow::Result<Self> {
        Ok(Self {
            bin: build()?,
            url: format!("http://127.0.0.1:{port}"),
            client_id: client_id.to_owned(),
            client_secret: client_secret.to_owned(),
            scopes: Vec::new(),
            access_token: String::new(),
        })
    }

    /// A client that calls the server on `port` of this machine with a
    /// person's access token.
    pub fn with_token(port: u16, access_token: &str) -> anyhow::Result<Self> {
        Ok(Self {
            access_token: access_token.to_owned(),
            ..Self::new(port, "", "")?
        })
    }

    /// The same client, asking for tokens that carry only `scopes`.
    pub fn with_scopes(mut self, scopes: &[&str]) -> Self {
        self.scopes = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        self
    }

    /// Run one command of the program (see its `main.go`). Returns what
    /// the API answered, as the Go client decoded and printed it, or
    /// what the API refused the request with. Anything else, such as no
    /// token being issued, is an error.
    pub fn call(&self, args: &[&str]) -> anyhow::Result<Result<serde_json::Value, Refusal>> {
        let out = Command::new(&self.bin)
            .args(args)
            .env("API_URL", &self.url)
            .env("OAUTH_CLIENT_ID", &self.client_id)
            .env("OAUTH_CLIENT_SECRET", &self.client_secret)
            .env("OAUTH_SCOPES", self.scopes.join(","))
            .env("API_KEY", &self.access_token)
            // The server is on this machine, whatever proxy the
            // environment names for the rest.
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .output()
            .with_context(|| format!("running {}", self.bin.display()))?;
        let printed = || -> anyhow::Result<serde_json::Value> {
            serde_json::from_slice(&out.stdout)
                .with_context(|| format!("parsing the output of apiclient {args:?}"))
        };
        match out.status.code() {
            Some(0) => Ok(Ok(printed()?)),
            Some(2) => {
                let refused = printed()?;
                Ok(Err(Refusal {
                    status: refused["status"]
                        .as_u64()
                        .and_then(|status| u16::try_from(status).ok())
                        .context("no status in a refusal")?,
                    message: refused["message"].as_str().unwrap_or_default().to_owned(),
                }))
            }
            _ => bail!(
                "apiclient {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ),
        }
    }

    /// [`call`](Self::call), for a request that must be accepted.
    pub fn ok(&self, args: &[&str]) -> anyhow::Result<serde_json::Value> {
        match self.call(args)? {
            Ok(value) => Ok(value),
            Err(refusal) => bail!("apiclient {args:?} was refused: {refusal:?}"),
        }
    }
}

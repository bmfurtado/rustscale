//! rustscale running as a local process, reachable from client containers
//! via `host.docker.internal`.

use std::io::{BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

#[derive(Debug)]
pub struct RustscaleProcess {
    child: Child,
    port: u16,
    log: Arc<Mutex<String>>,
    _config_dir: tempfile::TempDir,
}

impl RustscaleProcess {
    /// Start the `rustscale` binary at `bin` on a free port.
    pub fn start(bin: &Path) -> anyhow::Result<Self> {
        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let config_dir = tempfile::tempdir()?;
        let config_path = config_dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                "server_url = \"http://host.docker.internal:{port}\"\nlisten_addr = \"0.0.0.0:{port}\"\n"
            ),
        )?;

        let mut child = Command::new(bin)
            .args(["serve", "--config"])
            .arg(&config_path)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("starting {}", bin.display()))?;

        let log = Arc::new(Mutex::new(String::new()));
        capture(child.stdout.take(), &log);
        capture(child.stderr.take(), &log);

        let process = Self {
            child,
            port,
            log,
            _config_dir: config_dir,
        };
        process.wait_healthy()?;
        Ok(process)
    }

    fn wait_healthy(&self) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if http_get_status(self.port, "/health") == Some(200) {
                return Ok(());
            }
            sleep(Duration::from_millis(100));
        }
        bail!("rustscale did not become healthy:\n{}", self.logs())
    }

    /// URL for clients inside containers.
    pub fn login_server(&self) -> String {
        format!("http://host.docker.internal:{}", self.port)
    }

    pub fn logs(&self) -> String {
        self.log.lock().map(|l| l.clone()).unwrap_or_default()
    }
}

impl Drop for RustscaleProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn capture(stream: Option<impl Read + Send + 'static>, log: &Arc<Mutex<String>>) {
    let Some(stream) = stream else { return };
    let log = Arc::clone(log);
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            if let Ok(mut l) = log.lock() {
                l.push_str(&line);
                l.push('\n');
            }
        }
    });
}

/// Minimal HTTP/1.0 GET returning the status code, to avoid an HTTP client
/// dependency in the harness.
fn http_get_status(port: u16, path: &str) -> Option<u16> {
    use std::io::Write;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").ok()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).ok()?;
    line.split_whitespace().nth(1)?.parse().ok()
}

//! Relays for tests.
//!
//! [`EmbeddedRelay`] turns on the relay and STUN server of the rustscale
//! under test, which is what most tests use. [`DerpRelay`] is a relay
//! that is not rustscale's: the embedded relay of a Headscale container
//! no client registers with, for tests of relays rustscale only
//! announces, such as a DERP map fetched from a URL.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use anyhow::bail;

use crate::docker::{Container, Network, unique_name};
use crate::headscale::{DEFAULT_IMAGE, config, wait_ready};

/// Region id the relay is announced under.
pub const REGION_ID: u32 = 900;

/// The relay and STUN server inside the rustscale under test, announced
/// to clients as region 999 with the code `test`. Clients reach the
/// relay at the server's own address and STUN on a UDP port of the host.
#[derive(Debug)]
pub struct EmbeddedRelay {
    stun_port: u16,
    key_dir: tempfile::TempDir,
}

impl EmbeddedRelay {
    /// Region id of rustscale's own relay unless the config changes it.
    pub const REGION_ID: u32 = 999;
    /// Region code [`rustscale_config`](Self::rustscale_config) sets,
    /// which clients show as their relay.
    pub const REGION_CODE: &'static str = "test";

    /// Pick a free UDP port for STUN and a place for the relay's key.
    pub fn new() -> anyhow::Result<Self> {
        let stun_port = std::net::UdpSocket::bind("0.0.0.0:0")?.local_addr()?.port();
        Ok(Self {
            stun_port,
            key_dir: tempfile::tempdir()?,
        })
    }

    /// The `[derp]` config that makes rustscale run its relay, as the
    /// only relay it announces.
    pub fn rustscale_config(&self) -> String {
        format!(
            "[derp]\n\
             urls = []\n\
             [derp.server]\n\
             enabled = true\n\
             region_code = \"{}\"\n\
             stun_listen_addr = \"0.0.0.0:{}\"\n\
             private_key_path = {:?}\n",
            Self::REGION_CODE,
            self.stun_port,
            self.key_dir.path().join("derp.key"),
        )
    }

    /// The UDP port the STUN server listens on.
    pub fn stun_port(&self) -> u16 {
        self.stun_port
    }
}

#[derive(Debug)]
pub struct DerpRelay {
    container: Container,
    _config_dir: tempfile::TempDir,
}

impl DerpRelay {
    /// Start the relay on `net`, reachable by other containers as `derp`:
    /// DERP over plain HTTP on port 8080, STUN on UDP 3478.
    pub fn start(net: &Network) -> anyhow::Result<Self> {
        let image =
            std::env::var("RUSTSCALE_HEADSCALE_IMAGE").unwrap_or_else(|_| DEFAULT_IMAGE.into());
        let config_dir = tempfile::tempdir()?;
        // Relay for any client: none of them are this Headscale's nodes.
        std::fs::write(config_dir.path().join("config.yaml"), config("derp", false))?;
        let mount = format!("{}:/etc/headscale:ro", config_dir.path().display());
        let container = Container::run(
            unique_name("derp"),
            &[
                "--network",
                net.name(),
                "--network-alias",
                "derp",
                "-v",
                &mount,
                &image,
                "serve",
            ],
        )?;
        if let Err(e) = wait_ready(&container) {
            bail!("DERP relay did not start: {e}");
        }
        Ok(Self {
            container,
            _config_dir: config_dir,
        })
    }

    /// The `[derp]` config that makes this relay the only one rustscale
    /// announces.
    pub fn rustscale_config(&self) -> String {
        format!(
            "[derp]\n\
             urls = []\n\
             [[derp.regions]]\n\
             id = {REGION_ID}\n\
             code = \"test\"\n\
             name = \"Test relay\"\n\
             [[derp.regions.nodes]]\n\
             name = \"{REGION_ID}a\"\n\
             host_name = \"derp\"\n\
             derp_port = 8080\n\
             stun_port = 3478\n"
        )
    }

    /// Serve a DERP map that holds only this relay, in the JSON form
    /// Tailscale's control plane serves its own, on a local port.
    /// `region_code` is the name clients show for the relay.
    pub fn serve_map(&self, region_code: &str) -> anyhow::Result<DerpMapServer> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}/derpmap/default", listener.local_addr()?);
        let body = Arc::new(Mutex::new(map_json(region_code)));
        let served = Arc::clone(&body);
        // The thread ends with the test process.
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let body = served.lock().map(|b| b.clone()).unwrap_or_default();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                // Read the request up to the blank line that ends it.
                while matches!(reader.read_line(&mut line), Ok(n) if n > 2) {
                    line.clear();
                }
                let _ = write!(
                    reader.get_mut(),
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Ok(DerpMapServer { url, body })
    }

    pub fn logs(&self) -> String {
        self.container.logs()
    }
}

/// The relay as a `tailcfg.DERPMap` document.
fn map_json(region_code: &str) -> String {
    serde_json::json!({
        "Regions": {
            REGION_ID.to_string(): {
                "RegionID": REGION_ID,
                "RegionCode": region_code,
                "RegionName": "Test relay",
                "Nodes": [{
                    "Name": format!("{REGION_ID}a"),
                    "RegionID": REGION_ID,
                    "HostName": "derp",
                    "DERPPort": 8080,
                    "STUNPort": 3478,
                }],
            },
        },
    })
    .to_string()
}

/// A DERP map served over HTTP by the test process; see
/// [`DerpRelay::serve_map`].
#[derive(Debug)]
pub struct DerpMapServer {
    url: String,
    body: Arc<Mutex<String>>,
}

impl DerpMapServer {
    /// The `[derp]` config that makes rustscale fetch this map, and fetch
    /// it again every `refresh_interval`, with no relays of its own.
    pub fn rustscale_config(&self, refresh_interval: &str) -> String {
        format!(
            "[derp]\nurls = [{:?}]\nrefresh_interval = {refresh_interval:?}\n",
            self.url
        )
    }

    /// Serve the same relay under another region code from now on.
    pub fn set_region_code(&self, region_code: &str) {
        if let Ok(mut body) = self.body.lock() {
            *body = map_json(region_code);
        }
    }
}

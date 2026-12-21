//! A DERP relay and STUN server for tests of rustscale, which has no
//! relay of its own yet.
//!
//! This is the embedded relay of a Headscale container used purely as a
//! relay: no client registers with that Headscale.
//!
//! TODO(#12): use rustscale's embedded relay instead.

use anyhow::bail;

use crate::docker::{Container, Network, unique_name};
use crate::headscale::{DEFAULT_IMAGE, config, wait_ready};

/// Region id the relay is announced under.
pub const REGION_ID: u32 = 900;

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

    /// The `[[derp.regions]]` config that points rustscale at this relay.
    pub fn rustscale_config(&self) -> String {
        format!(
            "[[derp.regions]]\n\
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

    pub fn logs(&self) -> String {
        self.container.logs()
    }
}

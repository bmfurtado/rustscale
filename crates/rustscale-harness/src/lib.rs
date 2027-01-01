//! Conformance harness (testing-strategy layers 1 and 2).
//!
//! Runs official, unmodified `tailscaled` clients in Docker containers and
//! points them at a control server: either rustscale, running as a local
//! process, or a reference Headscale in a container. Tests then assert on
//! what users and tools observe (`tailscale status`, `tailscale ping`),
//! and compare the network maps clients hold under each server
//! ([`netmap`]).
//!
//! The harness drives the `docker` CLI directly rather than a Docker API
//! client, to keep its dependencies small and its behaviour easy to
//! reproduce by hand.
//!
//! Environment variables:
//! - `RUSTSCALE_TS_VERSION`: Tailscale image tag (default `stable`).
//! - `RUSTSCALE_HEADSCALE_IMAGE`: reference Headscale image.
//! - `RUSTSCALE_HEADSCALE_BETA_IMAGE`: the one for features only 0.30 has,
//!   configured as that version wants it.
//! - `RUSTSCALE_DEX_IMAGE`: the Dex identity provider image.
//! - `RUSTSCALE_COREDNS_IMAGE`: the CoreDNS image for test nameservers.
//! - `RUSTSCALE_BIND_IMAGE`: the BIND image for zones that take updates.
//! - `RUSTSCALE_PEBBLE_IMAGE`: the Pebble image, Let's Encrypt's test
//!   certificate authority.
//! - `RUSTSCALE_NGINX_IMAGE`: the nginx image for the proxies in front of
//!   Pebble and of a rustscale reached over HTTPS.
//! - `RUSTSCALE_REQUIRE_DOCKER`: when set, tests that need Docker fail
//!   rather than skip where it is not reachable.
//! - `RUSTSCALE_SHOW_NETMAP_DIFFERENCES`: when set, the netmap comparison
//!   in `rustscale-server` prints every difference it finds.

mod acme;
mod apiclient;
mod browser;
mod certs;
mod derp;
mod dex;
mod docker;
mod headscale;
mod kind;
mod logsink;
mod nameserver;
pub mod netmap;
mod proxy;
mod rustscale;
mod tailscale;
mod terraform;
mod wait;

pub use acme::{AcmeServer, UpdatableZone};
pub use apiclient::{ApiClient, Refusal};
pub use browser::{Browser, Page};
pub use certs::{IssuedCert, TestCa};
pub use derp::{DerpMapServer, DerpRelay, EmbeddedRelay, Relay};
pub use dex::Dex;
pub use docker::{Container, Network, docker_missing, unique_name};
pub use headscale::{Headscale, HeadscaleCertificates, HeadscaleSetup};
pub use kind::KindCluster;
pub use logsink::LogSink;
pub use nameserver::Nameserver;
pub use rustscale::{RustscaleProcess, SERVERS_OWN_ALLOCATION, free_port, http_get};
pub use tailscale::{
    GreetingHost, HeldSsh, SshLogin, TailscaleNode, UpOutcome, tailscale_is_at_least,
    tailscale_version,
};
pub use terraform::provider_acceptance_tests;
pub use wait::eventually;

/// Skip a test with a message when Docker is not reachable, or fail it
/// where `RUSTSCALE_REQUIRE_DOCKER` is set, as it is in CI: a skipped test
/// counts as passed. Integration tests are `#[ignore]`d by default; the skip
/// keeps a local `--ignored` run from failing confusingly.
#[macro_export]
macro_rules! require_docker {
    () => {
        if let Some(why) = $crate::docker_missing() {
            if std::env::var_os("RUSTSCALE_REQUIRE_DOCKER").is_some() {
                panic!("this test needs Docker: {why}");
            }
            eprintln!("skipping: {why}");
            return;
        }
    };
}

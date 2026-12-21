//! Layer 1 smoke test: an official client pointed at rustscale.
//!
//! The client cannot register yet. This test pins down that the harness
//! wiring works end to end: the client reaches our server and asks for the
//! Noise key first.
//!
//! TODO(#2): replace with a test that the Noise handshake completes.
//!
//! Run with: cargo test -p rustscale-server -- --ignored

use std::path::Path;
use std::time::Duration;

use rustscale_harness::{Network, RustscaleProcess, TailscaleNode, require_docker};

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn official_client_reaches_server_and_requests_noise_key() {
    require_docker!();
    let server = RustscaleProcess::start(Path::new(env!("CARGO_BIN_EXE_rustscale"))).unwrap();
    let net = Network::create().unwrap();
    let node = TailscaleNode::start(&net, "node-a").unwrap();

    let up = node
        .up(
            &server.login_server(),
            "unused-key",
            Duration::from_secs(10),
        )
        .unwrap();
    assert!(
        !up.success,
        "registration cannot succeed without the Noise transport: {}",
        up.output
    );

    let logs = server.logs();
    assert!(
        logs.lines()
            .any(|l| l.contains("unimplemented control endpoint") && l.contains("path=/key")),
        "client never asked for the Noise key. Server log:\n{logs}\nClient output:\n{}",
        up.output
    );
}

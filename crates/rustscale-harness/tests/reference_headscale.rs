//! Validates the harness itself against the reference implementation: if
//! this fails, the harness is broken, not rustscale.
//!
//! Run with: cargo test -p rustscale-harness -- --ignored

use std::time::Duration;

use rustscale_harness::{Headscale, Network, TailscaleNode, require_docker};

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn headscale_two_nodes_register_and_ping() {
    require_docker!();
    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    let user = hs.create_user("alice").unwrap();
    let key = hs.create_auth_key(user).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    for node in [&a, &b] {
        let up = node
            .up(hs.login_server(), &key, Duration::from_secs(60))
            .unwrap();
        assert!(
            up.success,
            "{} failed to join: {}\n{}",
            node.hostname(),
            up.output,
            hs.logs()
        );
    }

    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let out = a.ping(&b.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");
}

//! Official Tailscale clients against a running rustscale server.
//!
//! Run with: cargo test -p rustscale-server -- --ignored

use std::path::Path;
use std::time::{Duration, Instant};

use rustscale_harness::{DerpRelay, Network, RustscaleProcess, TailscaleNode, require_docker};

/// A network with a relay on it, and a rustscale server announcing that relay.
fn setup() -> (Network, DerpRelay, RustscaleProcess) {
    let net = Network::create().unwrap();
    let relay = DerpRelay::start(&net).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    (net, relay, server)
}

fn join(server: &RustscaleProcess, node: &TailscaleNode, key: &str) {
    let up = node
        .up(&server.login_server(), key, Duration::from_secs(60))
        .unwrap();
    assert!(
        up.success,
        "{} failed to join: {}\nServer log:\n{}\nClient log:\n{}",
        node.hostname(),
        up.output,
        server.logs(),
        node.container().logs()
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn two_nodes_register_with_preauth_key_and_ping() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    join(&server, &a, &key);
    join(&server, &b, &key);

    // Addresses come from the configured prefix, in registration order.
    assert_eq!(a.ipv4().unwrap(), "100.64.0.1");
    assert_eq!(b.ipv4().unwrap(), "100.64.0.2");

    // Each client learns about the other from its map stream.
    a.wait_for_peers(1, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let status = a.status().unwrap();
    assert_eq!(status["Self"]["DNSName"], "node-a.rustscale.internal.");
    assert_eq!(status["User"].as_object().unwrap().len(), 1, "{status:#}");
    // The relay from the server's DERP map became this node's home relay.
    assert_eq!(status["Self"]["Relay"], "test", "{status:#}");

    let out = a
        .ping(&b.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert!(out.contains("pong"), "{out}");
    let out = b.ping(&a.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");

    // The server agrees both are registered and connected.
    let nodes = server.nodes().unwrap();
    let names: Vec<_> = nodes
        .iter()
        .map(|n| n["hostname"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["node-a", "node-b"]);
    assert!(nodes.iter().all(|n| n["online"] == true), "{nodes:?}");
    assert!(nodes.iter().all(|n| n["user"] == "alice"), "{nodes:?}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn invalid_and_spent_keys_are_rejected() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let single_use = server.create_auth_key("alice", &[]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    let c = TailscaleNode::start(&net, "node-c").unwrap();

    join(&server, &a, &single_use);

    // A single-use key registers exactly one node.
    let up = b
        .up(&server.login_server(), &single_use, Duration::from_secs(15))
        .unwrap();
    assert!(!up.success, "a spent key was accepted: {}", up.output);

    let up = c
        .up(
            &server.login_server(),
            "rskey-auth-000000000000-0000000000000000000000000000000000000000000000000000000000000000",
            Duration::from_secs(15),
        )
        .unwrap();
    assert!(!up.success, "an unknown key was accepted: {}", up.output);

    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    assert_eq!(nodes[0]["hostname"], "node-a");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn peer_goes_offline_and_ephemeral_node_is_removed() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &[]).unwrap();
    let ephemeral_key = server.create_auth_key("alice", &["--ephemeral"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    join(&server, &a, &key);
    join(&server, &b, &ephemeral_key);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    // Stopping the ephemeral client closes its map stream; the server
    // removes it and the other client's peer list empties.
    drop(b);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let status = a.status().unwrap();
        let peers = status["Peer"].as_object().map_or(0, |p| p.len());
        if peers == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "node-a still lists the removed peer: {status:#}\nServer log:\n{}",
            server.logs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn nodes_survive_a_server_restart() {
    require_docker!();
    let (net, _relay, mut server) = setup();
    server.create_user("alice").unwrap();
    let key_a = server.create_auth_key("alice", &[]).unwrap();
    let key_b = server.create_auth_key("alice", &[]).unwrap();
    let key_c = server.create_auth_key("alice", &[]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    join(&server, &a, &key_a);
    join(&server, &b, &key_b);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let before = server.nodes().unwrap();

    // A client that has to redial within two minutes of its last dial
    // assumes port 80 is being interfered with and insists on HTTPS on
    // port 443, which this plain-HTTP test server does not offer. Let
    // that window pass so the reconnect is an ordinary one.
    std::thread::sleep(Duration::from_secs(125));
    server.restart().unwrap();

    // Without logging in again, both clients reconnect as the same nodes
    // with the same addresses.
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let nodes = server.nodes().unwrap();
        assert_eq!(nodes.len(), 2, "{nodes:?}");
        if nodes.iter().all(|n| n["online"] == true) {
            let stable = |n: &serde_json::Value| {
                (
                    n["id"].clone(),
                    n["hostname"].clone(),
                    n["ipv4"].clone(),
                    n["ipv6"].clone(),
                )
            };
            let was: Vec<_> = before.iter().map(stable).collect();
            let is: Vec<_> = nodes.iter().map(stable).collect();
            assert_eq!(was, is);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "clients did not reconnect: {nodes:?}\nServer log:\n{}\nClient log:\n{}",
            server.logs(),
            a.container().logs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(a.ipv4().unwrap(), "100.64.0.1");
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let out = a.ping(&b.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");

    // Keys spent before the restart stay spent; unused ones still work,
    // and the new node gets the next free address.
    let c = TailscaleNode::start(&net, "node-c").unwrap();
    let up = c
        .up(&server.login_server(), &key_a, Duration::from_secs(15))
        .unwrap();
    assert!(
        !up.success,
        "a spent key was accepted after restart: {}",
        up.output
    );
    let d = TailscaleNode::start(&net, "node-d").unwrap();
    join(&server, &d, &key_c);
    assert_eq!(d.ipv4().unwrap(), "100.64.0.3");
}

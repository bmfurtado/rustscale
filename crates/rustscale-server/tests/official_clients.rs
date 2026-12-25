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

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn the_policy_decides_who_reaches_what() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();

    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let phone = TailscaleNode::start(&net, "phone").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    join(&server, &laptop, &alice);
    join(&server, &phone, &bob);
    join(&server, &web, &tagged);
    let web_ip = web.ipv4().unwrap();
    web.serve_greeting(8080, "open").unwrap();
    web.serve_greeting(9090, "closed").unwrap();
    let wait = Duration::from_secs(30);
    let reach = |from: &TailscaleNode, port: u16| {
        from.read_greeting(&web_ip, port, Duration::from_secs(10))
    };
    let context = || {
        format!(
            "Server log:\n{}\nweb log:\n{}",
            server.logs(),
            web.container().logs()
        )
    };

    // Without a policy everyone reaches everything.
    assert_eq!(server.policy().unwrap(), None);
    for node in [&laptop, &phone, &web] {
        node.wait_for_peers(2, wait).unwrap();
    }
    assert_eq!(
        reach(&laptop, 8080).unwrap_or_else(|e| panic!("{e}\n{}", context())),
        "open"
    );
    assert_eq!(reach(&phone, 9090).unwrap(), "closed");

    // Alice's devices may use one port of the web server; nothing else is
    // allowed.
    let policy = r#"{
        // Tailscale's policy file format.
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [
            {"action": "accept", "src": ["alice@"], "dst": ["tag:web:8080"]},
        ],
    }"#;
    server.set_policy(policy).unwrap();
    assert_eq!(server.policy().unwrap().as_deref(), Some(policy));

    // Each client is told only about the peers it has business with.
    laptop.wait_for_peer_names(&["web"], wait).unwrap();
    web.wait_for_peer_names(&["laptop"], wait).unwrap();
    phone
        .wait_for_peer_names(&[], wait)
        .unwrap_or_else(|e| panic!("{e}\n{}", context()));

    assert_eq!(
        reach(&laptop, 8080).unwrap_or_else(|e| panic!("{e}\n{}", context())),
        "open"
    );
    let other_port = reach(&laptop, 9090);
    assert!(other_port.is_err(), "laptop reached 9090: {other_port:?}");
    let other_user = reach(&phone, 8080);
    assert!(other_user.is_err(), "phone reached 8080: {other_user:?}");

    // A policy with a mistake is refused and the one in force stays.
    let err = server
        .set_policy(r#"{"acls": [{"action": "accept", "src": ["tag:nope"], "dst": ["*:*"]}]}"#)
        .unwrap_err();
    assert!(err.to_string().contains("tag not found"), "{err}");
    assert_eq!(server.policy().unwrap().as_deref(), Some(policy));
    assert_eq!(reach(&laptop, 8080).unwrap(), "open");

    // Taking the rule away cuts the last connection.
    server
        .set_policy(r#"{"tagOwners": {"tag:web": ["alice@"]}, "acls": []}"#)
        .unwrap();
    laptop.wait_for_peer_names(&[], wait).unwrap();
    web.wait_for_peer_names(&[], wait).unwrap();
    assert!(reach(&laptop, 8080).is_err());
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_deny_all_default_isolates_nodes_until_a_policy_is_set() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = DerpRelay::start(&net).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!(
        "{}\n[policy]\ndefault = \"deny-all\"\n",
        relay.rustscale_config()
    );
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    join(&server, &a, &key);
    join(&server, &b, &key);
    let b_ip = b.ipv4().unwrap();
    b.serve_greeting(8080, "hello").unwrap();

    // Both are registered, but neither is told about the other, and
    // nothing gets through.
    assert_eq!(server.policy().unwrap(), None);
    assert_eq!(server.nodes().unwrap().len(), 2);
    std::thread::sleep(Duration::from_secs(5));
    let wait = Duration::from_secs(30);
    a.wait_for_peer_names(&[], wait).unwrap();
    b.wait_for_peer_names(&[], wait).unwrap();
    let blocked = a.read_greeting(&b_ip, 8080, Duration::from_secs(5));
    assert!(blocked.is_err(), "node-a reached node-b: {blocked:?}");

    // A policy opens what it accepts.
    server
        .set_policy(
            r#"{"acls": [{"action": "accept", "src": ["alice@"], "dst": ["alice@:8080"]}]}"#,
        )
        .unwrap();
    a.wait_for_peer_names(&["node-b"], wait)
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert_eq!(
        a.read_greeting(&b_ip, 8080, Duration::from_secs(10))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs())),
        "hello"
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn keys_for_tags_the_policy_does_not_define_register_nothing() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server
        .set_policy(r#"{"tagOwners": {"tag:web": [], "tag:old": []}, "acls": []}"#)
        .unwrap();

    // A tag the policy does not define is refused when the key is made.
    let err = server
        .create_auth_key("alice", &["--tag", "tag:db"])
        .unwrap_err();
    assert!(err.to_string().contains("tag:db is not defined"), "{err}");
    let web_key = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();
    let old_key = server
        .create_auth_key("alice", &["--tag", "tag:old"])
        .unwrap();

    // The policy drops a tag after a key for it was handed out.
    server
        .set_policy(r#"{"tagOwners": {"tag:web": []}, "acls": []}"#)
        .unwrap();

    let web = TailscaleNode::start(&net, "web").unwrap();
    let old = TailscaleNode::start(&net, "old").unwrap();
    join(&server, &web, &web_key);
    let up = old
        .up(&server.login_server(), &old_key, Duration::from_secs(15))
        .unwrap();
    assert!(
        !up.success,
        "a key for a tag the policy no longer defines was accepted: {}",
        up.output
    );

    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    assert_eq!(nodes[0]["hostname"], "web");
    assert_eq!(nodes[0]["tags"], serde_json::json!(["tag:web"]));

    // The refusal did not use up the single-use key: once the policy
    // defines the tag again, a client registers with it. The refused
    // client is stopped first, because it keeps retrying with the key.
    drop(old);
    server
        .set_policy(r#"{"tagOwners": {"tag:web": [], "tag:old": []}, "acls": []}"#)
        .unwrap();
    let old_again = TailscaleNode::start(&net, "old-again").unwrap();
    join(&server, &old_again, &old_key);
    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 2, "{nodes:?}");
    assert_eq!(nodes[1]["tags"], serde_json::json!(["tag:old"]));
}

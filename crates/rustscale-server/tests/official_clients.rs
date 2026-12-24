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

/// Wait for `reaches()` to become `want`: a client applies a new packet
/// filter a moment after the server sends it.
fn wait_for_reach(what: &str, want: bool, server: &RustscaleProcess, reaches: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while reaches() != want {
        assert!(
            Instant::now() < deadline,
            "{what}: expected reachable={want}\nServer log:\n{}",
            server.logs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn policy_decides_which_peers_a_client_sees_and_what_reaches_it() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let alice_key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let bob_key = server.create_auth_key("bob", &[]).unwrap();

    // Alice's devices may reach Bob's; nothing else is allowed.
    server
        .set_policy(
            r#"{
                // one direction only
                "acls": [{"action": "accept", "src": ["alice@"], "dst": ["bob@:*"]}],
            }"#,
        )
        .unwrap();

    let a1 = TailscaleNode::start(&net, "alice-1").unwrap();
    let a2 = TailscaleNode::start(&net, "alice-2").unwrap();
    let b = TailscaleNode::start(&net, "bob-1").unwrap();
    join(&server, &a1, &alice_key);
    join(&server, &a2, &alice_key);
    join(&server, &b, &bob_key);
    let wait = Duration::from_secs(30);
    let peers = |node: &TailscaleNode, names: &[&str]| {
        node.wait_for_peer_names(names, wait)
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    };

    // Each client is told only about the nodes it has a rule with:
    // Alice's two devices have none with each other.
    peers(&a1, &["bob-1"]);
    peers(&a2, &["bob-1"]);
    peers(&b, &["alice-1", "alice-2"]);

    // Bob's client enforces the filter it was sent: Alice gets through,
    // and Alice's client drops what Bob sends the other way.
    let (a1_ip, b_ip) = (a1.ipv4().unwrap(), b.ipv4().unwrap());
    wait_for_reach("alice-1 to bob-1", true, &server, || {
        a1.icmp_reaches(&b_ip).unwrap()
    });
    assert!(
        !b.icmp_reaches(&a1_ip).unwrap(),
        "bob-1 reached alice-1 although no rule allows it"
    );

    // An empty rule list allows nothing: everyone loses their peers.
    server.set_policy(r#"{"acls": []}"#).unwrap();
    peers(&a1, &[]);
    peers(&a2, &[]);
    peers(&b, &[]);

    // A policy with errors is refused and changes nothing.
    let err = server
        .set_policy(r#"{"acls": [{"action": "deny", "src": ["*"], "dst": ["*:*"]}]}"#)
        .unwrap_err();
    assert!(err.to_string().contains("not supported"), "{err}");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(b.peer_names().unwrap(), Vec::<String>::new());

    // Without a policy the default applies, which allows everything.
    server.remove_policy().unwrap();
    peers(&a1, &["alice-2", "bob-1"]);
    peers(&b, &["alice-1", "alice-2"]);
    wait_for_reach("bob-1 to alice-1", true, &server, || {
        b.icmp_reaches(&a1_ip).unwrap()
    });
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn policy_and_tags_survive_a_restart_and_tagged_nodes_follow_tag_rules() {
    require_docker!();
    let (net, _relay, mut server) = setup();
    server.create_user("alice").unwrap();
    server
        .set_policy(
            r#"{
                "tagOwners": {"tag:web": ["alice@"]},
                "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web:*"]}],
            }"#,
        )
        .unwrap();

    // Tags have to be defined by the policy and owned by the key's user.
    let err = server
        .create_auth_key("alice", &["--tag", "tag:db"])
        .unwrap_err();
    assert!(err.to_string().contains("tag:db is not defined"), "{err}");
    let web_key = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();
    let user_key = server.create_auth_key("alice", &[]).unwrap();

    // The policy is in the database, so it is still in force after a restart.
    server.restart().unwrap();

    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    join(&server, &laptop, &user_key);
    join(&server, &web, &web_key);
    let wait = Duration::from_secs(30);
    laptop
        .wait_for_peer_names(&["web"], wait)
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    web.wait_for_peer_names(&["laptop"], wait).unwrap();

    // The tagged node is no longer one of alice's devices: it is reached
    // as tag:web, and has no rule letting it reach her laptop.
    let (laptop_ip, web_ip) = (laptop.ipv4().unwrap(), web.ipv4().unwrap());
    wait_for_reach("laptop to web", true, &server, || {
        laptop.icmp_reaches(&web_ip).unwrap()
    });
    assert!(
        !web.icmp_reaches(&laptop_ip).unwrap(),
        "web reached the laptop although no rule allows it"
    );
}

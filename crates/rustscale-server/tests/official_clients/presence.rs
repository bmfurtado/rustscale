//! Clients that come and go.

use super::*;

/// A server that removes ephemeral nodes after `timeout` of inactivity.
fn setup_with_ephemeral_timeout(timeout: &str) -> (Network, EmbeddedRelay, RustscaleProcess) {
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!(
        "{}\n[node.ephemeral]\ninactivity_timeout = \"{timeout}\"\n",
        relay.rustscale_config()
    );
    let server = RustscaleProcess::start(bin, &config).unwrap();
    (net, relay, server)
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn peer_goes_offline_and_ephemeral_node_is_removed() {
    require_docker!();
    let (net, _relay, server) = setup_with_ephemeral_timeout("20s");
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &[]).unwrap();
    let ephemeral_key = server.create_auth_key("alice", &["--ephemeral"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    server.join(&a, &key);
    server.join(&b, &ephemeral_key);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    // Stopping the ephemeral client closes its map stream. The server
    // keeps the node for the inactivity timeout, and the other client
    // sees it offline meanwhile.
    drop(b);
    server.wait_until("node-b is offline", Duration::from_secs(15), || {
        listed(&server, "node-b").unwrap()["online"] == false
    });
    let offline_since = Instant::now();
    server.wait_until(
        "node-a sees its peer offline",
        Duration::from_secs(10),
        || {
            let status = a.status().unwrap();
            let peers = status["Peer"].as_object().unwrap();
            assert_eq!(peers.len(), 1, "{status:#}");
            peers.values().all(|p| p["Online"] == false)
        },
    );
    while offline_since.elapsed() < Duration::from_secs(12) {
        assert!(
            listed(&server, "node-b").is_some(),
            "node-b was removed before its timeout\nServer log:\n{}",
            server.logs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }

    // Then it removes the node, and the other client's peer list empties.
    server.wait_until(
        "node-a no longer lists the removed peer",
        Duration::from_secs(30),
        || {
            let status = a.status().unwrap();
            status["Peer"].as_object().map_or(0, |p| p.len()) == 0
        },
    );
    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
}

/// A client shows when a peer that is offline was last connected, also
/// after the server has restarted, and whether the peer left or the
/// server stopped under it.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_show_when_a_peer_was_last_seen() {
    require_docker!();
    let (net, _relay, mut server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let watcher = TailscaleNode::start(&net, "watcher").unwrap();
    let leaver = TailscaleNode::start(&net, "leaver").unwrap();
    let stayer = TailscaleNode::start(&net, "stayer").unwrap();
    for node in [&watcher, &leaver, &stayer] {
        server.join_by_address(node, &key);
    }
    watcher.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    let time = |text: &serde_json::Value| {
        let text = text.as_str().unwrap_or_default();
        rustscale_server::tailcfg::parse_time(text)
    };
    // When the watcher's client says it last saw `name`, once that is
    // offline.
    let wait_for_last_seen = |server: &RustscaleProcess, name: &str| {
        let mut seen = None;
        server.wait_until(
            "the watcher sees the peer offline",
            Duration::from_secs(90),
            || {
                let status = watcher.status().unwrap();
                let peers = status["Peer"].as_object().cloned().unwrap_or_default();
                let peer = peers.values().find(|peer| peer["HostName"] == name);
                let peer = peer.filter(|peer| peer["Online"] == false);
                seen = peer.and_then(|peer| time(&peer["LastSeen"]));
                seen.is_some()
            },
        );
        seen.unwrap()
    };

    // Older clients get the time, but leave it out of this text.
    let text = if tailscale_is_at_least(90) {
        "offline, last seen"
    } else {
        "offline"
    };
    let before = SystemTime::now();
    drop(leaver);
    let left = wait_for_last_seen(&server, "leaver");
    assert!(left >= before && left <= SystemTime::now(), "{left:?}");
    let shown = watcher.status_text().unwrap();
    let line = shown.lines().find(|line| line.contains("leaver")).unwrap();
    assert!(line.contains(text), "{shown}");
    let listed_at = |server: &RustscaleProcess, name: &str| {
        let node = listed(server, name).unwrap();
        (node["online"].clone(), time(&node["last_seen"]))
    };
    assert_eq!(listed_at(&server, "leaver"), (false.into(), Some(left)));
    assert_eq!(listed_at(&server, "stayer"), (true.into(), None));

    // The watcher is frozen across the restart, so that it does not dial
    // while the server is down.
    watcher.container().pause().unwrap();
    let before = SystemTime::now();
    server.stop().unwrap();
    let stopped = SystemTime::now();
    drop(stayer);
    server.restart().unwrap();
    watcher.container().unpause().unwrap();
    let seen = wait_for_last_seen(&server, "stayer");
    assert!(seen >= before && seen <= stopped, "{seen:?}");
    assert_eq!(wait_for_last_seen(&server, "leaver"), left);
    assert_eq!(listed_at(&server, "leaver"), (false.into(), Some(left)));
}

/// A suspended client: its machine still answers for the connection, so
/// only the client's own silence shows that it is gone.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_frozen_client_goes_offline_until_it_runs_again() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    server.join_by_address(&a, &key);
    server.join_by_address(&b, &key);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let online = |name: &str| listed(&server, name).unwrap()["online"] == true;
    assert!(online("node-a") && online("node-b"));

    // Asked every 50 seconds, with 20 to answer.
    b.container().pause().unwrap();
    let frozen_at = Instant::now();
    server.wait_until(
        "the frozen node-b is offline",
        Duration::from_secs(90),
        || !online("node-b"),
    );
    // A client that runs answers, and stays online with nothing to say.
    while frozen_at.elapsed() < Duration::from_secs(80) {
        assert!(online("node-a"), "{}", server.logs());
        std::thread::sleep(Duration::from_secs(1));
    }

    b.container().unpause().unwrap();
    server.wait_until("node-b is back online", Duration::from_secs(90), || {
        online("node-b")
    });
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn an_ephemeral_node_that_reconnects_in_time_keeps_its_node() {
    require_docker!();
    let (net, _relay, mut server) = setup_with_ephemeral_timeout("40s");
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &[]).unwrap();
    let ephemeral_key = server.create_auth_key("alice", &["--ephemeral"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    server.join_by_address(&a, &key);
    let login_server = server.join_by_address(&b, &ephemeral_key);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let before = listed(&server, "node-b").unwrap();

    assert_eq!(listed(&server, "node-b").unwrap()["online"], true);

    // The ephemeral client drops its connection to a server that keeps
    // running, and is back before the timeout ends.
    b.down().unwrap();
    server.wait_until("node-b is offline", Duration::from_secs(15), || {
        listed(&server, "node-b").unwrap()["online"] == false
    });
    let offline_since = Instant::now();
    std::thread::sleep(Duration::from_secs(15));
    b.reconnect(&login_server).unwrap();
    server.wait_until("node-b is back online", Duration::from_secs(20), || {
        listed(&server, "node-b").is_some_and(|n| n["online"] == true)
    });

    // Long after the timeout would have ended it is the same node, with
    // the same addresses, and reachable.
    while offline_since.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_secs(1));
    }
    let after = listed(&server, "node-b").unwrap();
    for field in ["id", "ipv4", "ipv6", "name", "online"] {
        assert_eq!(after[field], before[field], "{field}: {after}");
    }
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let pong = a.ping(&b.ipv4().unwrap()).unwrap();
    assert!(pong.contains("pong"), "unexpected ping output: {pong}");

    // An ephemeral node that is gone when the server comes back is
    // removed once the timeout has passed since the restart, or the
    // minute every stored node is given to come back if that is longer.
    // The other client is frozen across the restart so that it does not
    // dial while the server is down.
    drop(b);
    a.container().pause().unwrap();
    server.restart().unwrap();
    let restarted = Instant::now();
    a.container().unpause().unwrap();
    while restarted.elapsed() < Duration::from_secs(25) {
        assert!(
            listed(&server, "node-b").is_some(),
            "node-b was removed before its timeout\nServer log:\n{}",
            server.logs()
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    server.wait_until("node-b is removed", Duration::from_secs(60), || {
        listed(&server, "node-b").is_none()
    });
    server.wait_until(
        "node-a no longer lists the removed peer",
        Duration::from_secs(60),
        || {
            let status = a.status().unwrap();
            status["Peer"].as_object().map_or(0, |p| p.len()) == 0
        },
    );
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
    server.join_by_address(&a, &key_a);
    server.join_by_address(&b, &key_b);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let before = server.nodes().unwrap();

    // The clients are frozen across the restart, and find their
    // connection broken only once the server is listening again.
    for node in [&a, &b] {
        node.container().pause().unwrap();
    }
    server.restart().unwrap();
    for node in [&a, &b] {
        node.container().unpause().unwrap();
    }

    // Without logging in again, both clients reconnect as the same nodes
    // with the same addresses.
    let logs = || {
        let (server, client) = (server.logs(), a.container().logs());
        format!("Server log:\n{server}\nClient log:\n{client}")
    };
    eventually(Duration::from_secs(90), logs, || {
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
            return Ok(());
        }
        Err(format!("clients did not reconnect: {nodes:?}"))
    });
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
    server.join(&d, &key_c);
    assert_eq!(d.ipv4().unwrap(), "100.64.0.3");
}

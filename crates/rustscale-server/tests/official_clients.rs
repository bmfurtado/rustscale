//! Official Tailscale clients against a running rustscale server.
//!
//! Run with: cargo test -p rustscale-server -- --ignored

// The clients relay through the server's own relay.
#![cfg(feature = "derp-server")]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustscale_harness::{
    DerpRelay, EmbeddedRelay, GreetingHost, Headscale, HeadscaleSetup, LogSink, Nameserver,
    Network, RustscaleProcess, SERVERS_OWN_ALLOCATION, SshLogin, TailscaleNode, UpOutcome,
    require_docker, tailscale_is_at_least,
};

/// A network, and a rustscale server that relays for its nodes itself.
fn setup() -> (Network, EmbeddedRelay, RustscaleProcess) {
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!("{}\n{}", nameserver_if_needed(), relay.rustscale_config());
    let server = RustscaleProcess::start(bin, &config).unwrap();
    (net, relay, server)
}

/// Whether the client under test looks names up when the server gives it
/// no nameserver. Before 1.96 a client in a container like the tests'
/// then drops all its DNS settings, whatever the server, because it
/// cannot read how the machine itself looks names up.
fn needs_no_nameserver() -> bool {
    tailscale_is_at_least(96)
}

/// Configuration for tests that look up the tailnet's own names: for a
/// client that needs one, a nameserver, at an address where there is
/// none since it has nothing to answer.
fn nameserver_if_needed() -> &'static str {
    if needs_no_nameserver() {
        ""
    } else {
        "[dns.nameservers]\nglobal = [\"192.0.2.53\"]"
    }
}

fn join(server: &RustscaleProcess, node: &TailscaleNode, key: &str) {
    join_at(&server.login_server(), server, node, key);
}

/// Like [`join`], for tests in which the client dials the server again.
/// Returns the login server to give it from then on.
///
/// A client that dialled a server by name less than two minutes before
/// redials it on port 443 only, where the test servers do not listen.
/// Waiting is not enough: `tailscale up` may itself dial twice. Servers
/// with a private address are exempt.
fn join_by_address(server: &RustscaleProcess, node: &TailscaleNode, key: &str) -> String {
    let login_server = node.with_address(&server.login_server()).unwrap();
    join_at(&login_server, server, node, key);
    login_server
}

fn join_at(login_server: &str, server: &RustscaleProcess, node: &TailscaleNode, key: &str) {
    let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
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
    assert!(
        nodes.iter().all(|n| n["user"] == "alice@local"),
        "{nodes:?}"
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn nodes_with_randomly_allocated_addresses_reach_each_other() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    // Random is what a server does that is not told how to pick.
    let config = format!(
        "{SERVERS_OWN_ALLOCATION}{}\n[prefixes]\nv4 = \"100.72.0.0/16\"\n",
        relay.rustscale_config()
    );
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    join(&server, &a, &key);
    join(&server, &b, &key);
    let (ip_a, ip_b) = (a.ipv4().unwrap(), b.ipv4().unwrap());
    assert!(ip_a.starts_with("100.72.") && ip_b.starts_with("100.72."));
    assert_ne!(ip_a, ip_b);
    // Sequential allocation gives exactly these two, in this order; two
    // random picks out of 65534 match them once in billions of runs.
    assert_ne!((ip_a.as_str(), ip_b.as_str()), ("100.72.0.1", "100.72.0.2"));

    a.wait_for_peers(1, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let out = a
        .ping(&ip_b)
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert!(out.contains("pong"), "{out}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_register_and_ping_through_a_server_serving_https_itself() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start_with_tls(bin, &relay.rustscale_config()).unwrap();
    assert!(server.login_server().starts_with("https://"));
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    // A client that does not know the server's certificate authority
    // refuses to talk to it, so the ones below do check the certificate.
    let stranger = TailscaleNode::start(&net, "stranger").unwrap();
    let up = stranger
        .up(&server.login_server(), &key, Duration::from_secs(20))
        .unwrap();
    assert!(!up.success, "{}", up.output);
    assert!(server.nodes().unwrap().is_empty());

    let ca = server.ca_file().unwrap();
    let a = TailscaleNode::start_trusting(&net, "node-a", ca).unwrap();
    let b = TailscaleNode::start_trusting(&net, "node-b", ca).unwrap();
    join(&server, &a, &key);
    join(&server, &b, &key);
    a.wait_for_peers(1, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let out = a
        .ping(&b.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert!(out.contains("pong"), "{out}");
    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 2, "{nodes:?}");
    assert!(nodes.iter().all(|n| n["online"] == true), "{nodes:?}");
}

#[test]
#[cfg(feature = "derp-url")]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_use_relays_from_a_fetched_derp_map_and_follow_its_changes() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = DerpRelay::start(&net).unwrap();
    // The server is told no relay itself, only where to read the list.
    let map = relay.serve_map("fetched").unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &map.rustscale_config("1m")).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    // Clients do not finish `tailscale up` without a home relay, so
    // joining shows the fetched map reached them in a form they accept.
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    join(&server, &a, &key);
    join(&server, &b, &key);
    let home_relay = |node: &TailscaleNode| node.status().unwrap()["Self"]["Relay"].clone();
    assert_eq!(home_relay(&a), "fetched");
    a.wait_for_peers(1, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let out = a
        .ping(&b.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert!(out.contains("pong"), "{out}");

    // The list changes: connected clients learn it at the next refresh,
    // without reconnecting.
    map.set_region_code("renamed");
    let deadline = Instant::now() + Duration::from_secs(100);
    while home_relay(&a) != "renamed" || home_relay(&b) != "renamed" {
        assert!(
            Instant::now() < deadline,
            "clients kept the old relay list: {} and {}\nServer log:\n{}",
            home_relay(&a),
            home_relay(&b),
            server.logs()
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    let out = b.ping(&a.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");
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

/// The official container sends its auth key each time it starts. A
/// single-use key is spent by then, and the container comes back as the
/// device it was all the same.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_container_restarted_with_a_spent_auth_key_comes_back() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let peer = TailscaleNode::start(&net, "peer").unwrap();
    let key = server.create_auth_key("alice", &[]).unwrap();
    // By address, because the container dials the server again soon
    // after it did before.
    let login_server = join_by_address(&server, &peer, &key);

    let key = server.create_auth_key("alice", &[]).unwrap();
    let container =
        TailscaleNode::start_joining_by_itself(&net, "container", &login_server, &key).unwrap();
    let shown = || {
        format!(
            "Server log:\n{}\nClient log:\n{}",
            server.logs(),
            container.container().logs()
        )
    };
    container
        .wait_for_peers(1, Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\n{}", shown()));
    let id = node_id(&server, "container");
    let address = container.ipv4().unwrap();

    container.container().restart().unwrap();
    wait_until(
        "the container is back",
        Duration::from_secs(60),
        &server,
        || {
            // While the client starts there is nothing to ask yet.
            container
                .status()
                .is_ok_and(|status| status["BackendState"] == "Running")
        },
    );
    container
        .wait_for_peers(1, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\n{}", shown()));
    let out = container
        .ping(&peer.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{e}\n{}", shown()));
    assert!(out.contains("pong"), "{out}");

    // The device it was, and no second one.
    assert_eq!(node_id(&server, "container"), id);
    assert_eq!(container.ipv4().unwrap(), address);
    assert_eq!(server.nodes().unwrap().len(), 2);
}

/// As on Tailscale: `tailscale up` with another auth key leaves a device
/// that has joined as it is and the key unused, and `--force-reauth`
/// applies the key.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_joined_client_applies_a_new_auth_key_only_when_forced_to_log_in_again() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server
        .set_policy(r#"{"tagOwners": {"tag:web": []}, "acls": []}"#)
        .unwrap();
    let node = TailscaleNode::start(&net, "node-a").unwrap();
    let key = server.create_auth_key("alice", &[]).unwrap();
    let login_server = join_by_address(&server, &node, &key);
    let joined = listed(&server, "node-a").unwrap();
    assert_eq!(joined["tags"], serde_json::json!([]));

    let tagged = server.create_tagged_auth_key(&["tag:web"]).unwrap();
    let wait = Duration::from_secs(60);
    let up = node.up(&login_server, &tagged, wait).unwrap();
    assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());
    let after = listed(&server, "node-a").unwrap();
    for field in ["id", "user", "tags", "key_expiry", "ipv4"] {
        assert_eq!(after[field], joined[field], "{field}");
    }

    // The key works once, so it was not used up before.
    let up = node.up_again(&login_server, &tagged, wait).unwrap();
    assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());
    wait_until("the login applies the key's tags", wait, &server, || {
        listed(&server, "node-a").unwrap()["tags"] == serde_json::json!(["tag:web"])
    });
    assert_eq!(listed(&server, "node-a").unwrap()["id"], joined["id"]);
    assert_eq!(server.nodes().unwrap().len(), 1);
}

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

/// The server's entry for the node called `hostname`, if it has one.
fn listed(server: &RustscaleProcess, hostname: &str) -> Option<serde_json::Value> {
    let nodes = server.nodes().unwrap();
    nodes.into_iter().find(|n| n["hostname"] == hostname)
}

fn wait_until(what: &str, timeout: Duration, server: &RustscaleProcess, done: impl Fn() -> bool) {
    let deadline = Instant::now() + timeout;
    while !done() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting until {what}\nServer log:\n{}",
            server.logs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn expired_and_deleted_keys_register_nothing_more() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let to_expire = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let to_delete = server.create_auth_key("alice", &["--reusable"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    let c = TailscaleNode::start(&net, "node-c").unwrap();
    let d = TailscaleNode::start(&net, "node-d").unwrap();
    join(&server, &a, &to_expire);
    join(&server, &b, &to_delete);

    let keys = server.admin(&["preauthkeys", "list"]).unwrap();
    let id_of = |key: &str| {
        let listed = keys.as_array().unwrap().iter();
        let prefix = key.trim_start_matches("rskey-auth-").split('-').next();
        let found = listed.clone().find(|k| k["prefix"].as_str() == prefix);
        found.unwrap()["id"].to_string()
    };
    server
        .admin(&["preauthkeys", "expire", "--id", &id_of(&to_expire)])
        .unwrap();
    server
        .admin(&["preauthkeys", "delete", "--id", &id_of(&to_delete)])
        .unwrap();

    for (node, key) in [(&c, &to_expire), (&d, &to_delete)] {
        let up = node
            .up(&server.login_server(), key, Duration::from_secs(15))
            .unwrap();
        assert!(
            !up.success,
            "{} joined with a key that was withdrawn: {}",
            node.hostname(),
            up.output
        );
    }
    let left = server.admin(&["preauthkeys", "list"]).unwrap();
    assert_eq!(left.as_array().unwrap().len(), 1, "{left}");

    // The nodes the keys registered before are still on the tailnet.
    let nodes = server.nodes().unwrap();
    let names: Vec<_> = nodes.iter().map(|n| n["hostname"].clone()).collect();
    assert_eq!(names, ["node-a", "node-b"], "{nodes:?}");
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let out = a.ping(&b.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");
}

/// The login names `node` shows for itself and for its peers, sorted.
fn login_names(node: &TailscaleNode) -> Vec<String> {
    let status = node.status().unwrap();
    let users = status["User"].as_object().cloned().unwrap_or_default();
    let mut names: Vec<String> = users
        .values()
        .filter_map(|user| user["LoginName"].as_str().map(str::to_owned))
        .collect();
    names.sort();
    names
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_show_the_profile_a_user_was_created_with() {
    require_docker!();
    let (net, _relay, server) = setup();
    let picture = "https://example.com/alice.png";
    let created = server
        .admin(&[
            "users",
            "create",
            "alice",
            "--display-name",
            "Alice Example",
            "--email",
            "alice@example.com",
            "--picture-url",
            picture,
        ])
        .unwrap();
    assert_eq!(created["display_name"], "Alice Example");
    server.create_user("bob").unwrap();
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    join(&server, &a, &server.create_auth_key("alice", &[]).unwrap());
    join(&server, &b, &server.create_auth_key("bob", &[]).unwrap());
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    // The login is the name; the display name and picture are the ones
    // given, to the user's own client and to a peer's.
    assert_eq!(
        a.account().unwrap(),
        ("alice@local".to_owned(), "Alice Example".to_owned())
    );
    let status = b.status().unwrap();
    let users = status["User"].as_object().unwrap();
    let alice = users
        .values()
        .find(|u| u["LoginName"] == "alice@local")
        .unwrap();
    assert_eq!(alice["DisplayName"], "Alice Example");
    assert_eq!(alice["ProfilePicURL"], picture);
    // A user created with a name only is shown by it.
    assert_eq!(
        b.account().unwrap(),
        ("bob@local".to_owned(), "bob".to_owned())
    );

    let named = |filter: &[&str]| {
        let mut args = vec!["users", "list"];
        args.extend_from_slice(filter);
        let users = server.admin(&args).unwrap();
        let names = users.as_array().unwrap().iter().map(|u| u["name"].clone());
        names.collect::<Vec<_>>()
    };
    assert_eq!(named(&[]), ["alice", "bob"]);
    assert_eq!(named(&["--email", "alice@example.com"]), ["alice"]);
    assert_eq!(named(&["--name", "bob"]), ["bob"]);
    assert_eq!(named(&["--identifier", "2"]), ["bob"]);
    assert!(named(&["--name", "bob", "--identifier", "1"]).is_empty());
    assert!(named(&["--name", "bob", "--email", "alice@example.com"]).is_empty());
    assert!(named(&["--email", "nobody@example.com"]).is_empty());
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_node_renamed_by_an_administrator_is_found_under_that_name() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    join(&server, &laptop, &key);
    join(&server, &web, &key);
    let wait = Duration::from_secs(30);
    laptop.wait_for_peers(1, wait).unwrap();
    let web_ip = web.ipv4().unwrap();
    assert_eq!(
        laptop.resolve("web.rustscale.internal").unwrap(),
        [web_ip.as_str()]
    );
    let id = node_id(&server, "web").to_string();

    // Names that cannot be used are refused and change nothing.
    for (bad, why) in [
        ("Web Server", "not a DNS label"),
        ("laptop", "another node"),
    ] {
        let err = server
            .admin(&["nodes", "rename", "--identifier", &id, bad])
            .unwrap_err();
        assert!(err.to_string().contains(why), "{bad}: {err}");
    }
    let renamed = server
        .admin(&["nodes", "rename", "--identifier", &id, "intranet"])
        .unwrap();
    assert_eq!(renamed["name"], "intranet");
    assert_eq!(renamed["name_chosen"], true);
    assert_eq!(renamed["hostname"], "web");

    // The peer finds the node under the new name and no longer under the
    // old one, and the node itself reports the new name.
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + wait;
        while !done() {
            assert!(
                Instant::now() < deadline,
                "{what}\nServer log:\n{}",
                server.logs()
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    };
    until("the new name does not resolve", &|| {
        laptop.resolve("intranet.rustscale.internal").unwrap() == [web_ip.as_str()]
    });
    assert_eq!(
        laptop.resolve("web.rustscale.internal").unwrap(),
        [] as [&str; 0]
    );
    until("the node does not report its new name", &|| {
        web.status().unwrap()["Self"]["DNSName"] == "intranet.rustscale.internal."
    });

    // The device changing its hostname does not undo the administrator's
    // choice: the server records the hostname and keeps the name.
    web.set_hostname("build-box").unwrap();
    until("the server did not learn the new hostname", &|| {
        let nodes = server.nodes().unwrap();
        nodes.iter().any(|n| n["hostname"] == "build-box")
    });
    let nodes = server.nodes().unwrap();
    let node = nodes.iter().find(|n| n["hostname"] == "build-box").unwrap();
    assert_eq!(node["name"], "intranet", "{nodes:?}");
    assert_eq!(
        laptop.resolve("intranet.rustscale.internal").unwrap(),
        [web_ip.as_str()]
    );
    assert_eq!(
        laptop.resolve("build-box.rustscale.internal").unwrap(),
        [] as [&str; 0]
    );

    // Handed back to the device, the node is named after it again.
    let auto = server
        .admin(&["nodes", "rename", "--identifier", &id, "--from-hostname"])
        .unwrap();
    assert_eq!(auto["name"], "build-box");
    assert_eq!(auto["name_chosen"], false);
    until("the name made from the hostname does not resolve", &|| {
        laptop.resolve("build-box.rustscale.internal").unwrap() == [web_ip.as_str()]
    });
    assert_eq!(
        laptop.resolve("intranet.rustscale.internal").unwrap(),
        [] as [&str; 0]
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn tags_set_by_an_administrator_decide_what_the_policy_allows() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    join(
        &server,
        &laptop,
        &server.create_auth_key("alice", &[]).unwrap(),
    );
    let bob = server.create_auth_key("bob", &[]).unwrap();
    let login_server = join_by_address(&server, &web, &bob);
    let web_ip = web.ipv4().unwrap();
    web.serve_greeting(8080, "open").unwrap();
    let wait = Duration::from_secs(30);
    let reach = |from: &TailscaleNode| from.read_greeting(&web_ip, 8080, Duration::from_secs(10));

    // Only nodes tagged as web servers may be reached, and bob's node is
    // not tagged: alice's laptop is told about nobody.
    server
        .set_policy(
            r#"{
                "tagOwners": {"tag:web": ["alice@"], "tag:prod": ["alice@"]},
                "acls": [{"action": "accept", "src": ["alice@local"], "dst": ["tag:web:8080"]}],
            }"#,
        )
        .unwrap();
    laptop.wait_for_peer_names(&[], wait).unwrap();
    assert!(reach(&laptop).is_err());
    let id = node_id(&server, "web").to_string();
    let tag = |tags: &str| server.admin(&["nodes", "tag", "--identifier", &id, "--tags", tags]);

    // A tag the policy does not define, or no tag at all, is refused.
    let err = tag("tag:web,tag:nope").unwrap_err();
    assert!(err.to_string().contains("tag:nope is not defined"), "{err}");
    let err = tag("web").unwrap_err();
    assert!(err.to_string().contains("tag:name"), "{err}");
    assert_eq!(server.nodes().unwrap()[1]["tags"], serde_json::json!([]));

    // Tagged, the node is what the rule is about: the laptop sees it and
    // gets through, and the node reports its own tags.
    let tagged = tag("tag:web,tag:prod").unwrap();
    assert_eq!(tagged["tags"], serde_json::json!(["tag:prod", "tag:web"]));
    laptop
        .wait_for_peer_names(&["web"], wait)
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert_eq!(
        reach(&laptop).unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs())),
        "open"
    );
    let deadline = Instant::now() + wait;
    let own_tags = || web.status().unwrap()["Self"]["Tags"].clone();
    while own_tags() != serde_json::json!(["tag:prod", "tag:web"]) {
        assert!(Instant::now() < deadline, "web reports tags {}", own_tags());
        std::thread::sleep(Duration::from_millis(500));
    }
    let peer_tags = laptop.status().unwrap()["Peer"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()["Tags"]
        .clone();
    assert_eq!(peer_tags, serde_json::json!(["tag:prod", "tag:web"]));

    // Tags are replaced, not added to: without the web tag the rule no
    // longer covers the node.
    let retagged = tag("tag:prod").unwrap();
    assert_eq!(retagged["tags"], serde_json::json!(["tag:prod"]));
    laptop.wait_for_peer_names(&[], wait).unwrap();
    assert!(reach(&laptop).is_err());

    // Someone logging in on the node again makes it that user's node:
    // the tags an administrator set do not outlast the login.
    let key = server.create_auth_key("bob", &[]).unwrap();
    let up = web
        .up_again(&login_server, &key, Duration::from_secs(60))
        .unwrap();
    assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());
    // The command can return while the client still says "running" from
    // before, a moment ahead of the new login.
    wait_until("the login takes the tags away", wait, &server, || {
        let nodes = server.nodes().unwrap();
        let node = nodes.iter().find(|n| n["hostname"] == "web").unwrap();
        assert_eq!(node["user"], "bob@local");
        node["tags"] == serde_json::json!([])
    });
    let deadline = Instant::now() + wait;
    while !own_tags().is_null() {
        assert!(Instant::now() < deadline, "web reports tags {}", own_tags());
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_renamed_user_is_renamed_on_clients_and_a_user_with_nodes_is_not_destroyed() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    join(&server, &a, &server.create_auth_key("alice", &[]).unwrap());
    join(&server, &b, &server.create_auth_key("bob", &[]).unwrap());
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    assert_eq!(a.account().unwrap().0, "alice@local");
    assert_eq!(login_names(&b), ["alice@local", "bob@local"]);

    // Connected clients learn the new name, the user's own and its peers.
    let renamed = server
        .admin(&["users", "rename", "--name", "alice", "--new-name", "alicia"])
        .unwrap();
    assert_eq!(renamed["name"], "alicia");
    let deadline = Instant::now() + Duration::from_secs(30);
    while a.account().unwrap().0 != "alicia@local"
        || login_names(&b) != ["alicia@local", "bob@local"]
    {
        assert!(
            Instant::now() < deadline,
            "clients still show the old name: {:?} and {:?}",
            a.account().unwrap(),
            login_names(&b)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    let nodes = server.nodes().unwrap();
    let owners: Vec<_> = nodes.iter().map(|n| n["user"].clone()).collect();
    assert_eq!(owners, ["alicia@local", "bob@local"], "{nodes:?}");
    let out = a.ping(&b.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");

    // Not without a yes, and not while the user has a node.
    server.create_auth_key("bob", &["--reusable"]).unwrap();
    let unconfirmed = server
        .admin(&["users", "destroy", "--name", "bob"])
        .unwrap_err();
    assert!(
        unconfirmed.to_string().contains("not confirmed"),
        "{unconfirmed}"
    );
    let refused = server
        .admin(&["users", "destroy", "--name", "bob", "--force"])
        .unwrap_err();
    assert!(refused.to_string().contains("1 node"), "{refused}");
    assert_eq!(server.users().unwrap().len(), 2);
    assert_eq!(login_names(&a), ["alicia@local", "bob@local"]);

    let node_b = nodes.iter().find(|n| n["hostname"] == "node-b").unwrap();
    server
        .admin(&["nodes", "delete", &node_b["id"].to_string()])
        .unwrap();
    server
        .admin(&["users", "destroy", "--name", "bob", "--force"])
        .unwrap();
    let users = server.users().unwrap();
    let names: Vec<_> = users.iter().map(|u| u["name"].clone()).collect();
    assert_eq!(names, ["alicia"], "{users:?}");
    // Bob's key went with bob.
    let keys = server.admin(&["preauthkeys", "list"]).unwrap();
    let key_owners: Vec<_> = keys
        .as_array()
        .unwrap()
        .iter()
        .map(|k| &k["user"])
        .collect();
    assert_eq!(key_owners, ["alicia@local"], "{keys}");

    // The node left over stays connected, alone.
    a.wait_for_peer_names(&[], Duration::from_secs(30)).unwrap();
    assert_eq!(a.backend_state().unwrap(), "Running");
    assert_eq!(a.account().unwrap().0, "alicia@local");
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
    join(&server, &a, &key);
    join(&server, &b, &ephemeral_key);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    // Stopping the ephemeral client closes its map stream. The server
    // keeps the node for the inactivity timeout, and the other client
    // sees it offline meanwhile.
    drop(b);
    wait_until(
        "node-b is offline",
        Duration::from_secs(15),
        &server,
        || listed(&server, "node-b").unwrap()["online"] == false,
    );
    let offline_since = Instant::now();
    wait_until(
        "node-a sees its peer offline",
        Duration::from_secs(10),
        &server,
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
    wait_until(
        "node-a no longer lists the removed peer",
        Duration::from_secs(30),
        &server,
        || {
            let status = a.status().unwrap();
            status["Peer"].as_object().map_or(0, |p| p.len()) == 0
        },
    );
    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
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
    join_by_address(&server, &a, &key);
    join_by_address(&server, &b, &key);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let online = |name: &str| listed(&server, name).unwrap()["online"] == true;
    assert!(online("node-a") && online("node-b"));

    // Asked every 50 seconds, with 20 to answer.
    b.container().pause().unwrap();
    let frozen_at = Instant::now();
    wait_until(
        "the frozen node-b is offline",
        Duration::from_secs(90),
        &server,
        || !online("node-b"),
    );
    // A client that runs answers, and stays online with nothing to say.
    while frozen_at.elapsed() < Duration::from_secs(80) {
        assert!(online("node-a"), "{}", server.logs());
        std::thread::sleep(Duration::from_secs(1));
    }

    b.container().unpause().unwrap();
    wait_until(
        "node-b is back online",
        Duration::from_secs(90),
        &server,
        || online("node-b"),
    );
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
    join_by_address(&server, &a, &key);
    let login_server = join_by_address(&server, &b, &ephemeral_key);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let before = listed(&server, "node-b").unwrap();

    assert_eq!(listed(&server, "node-b").unwrap()["online"], true);

    // The ephemeral client drops its connection to a server that keeps
    // running, and is back before the timeout ends.
    b.down().unwrap();
    wait_until(
        "node-b is offline",
        Duration::from_secs(15),
        &server,
        || listed(&server, "node-b").unwrap()["online"] == false,
    );
    let offline_since = Instant::now();
    std::thread::sleep(Duration::from_secs(15));
    b.reconnect(&login_server).unwrap();
    wait_until(
        "node-b is back online",
        Duration::from_secs(20),
        &server,
        || listed(&server, "node-b").is_some_and(|n| n["online"] == true),
    );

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
    wait_until(
        "node-b is removed",
        Duration::from_secs(60),
        &server,
        || listed(&server, "node-b").is_none(),
    );
    wait_until(
        "node-a no longer lists the removed peer",
        Duration::from_secs(60),
        &server,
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
    join_by_address(&server, &a, &key_a);
    join_by_address(&server, &b, &key_b);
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
fn grants_open_ports_and_hand_out_capabilities() {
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
    let laptop_ip = laptop.ipv4().unwrap();
    let phone_ip = phone.ipv4().unwrap();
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

    // Alice may use one port of the web server and is a reader of the
    // application on it. Bob holds a capability there but may not connect.
    server
        .set_policy(
            r#"{
            "tagOwners": {"tag:web": ["alice@"]},
            "grants": [
                {"src": ["alice@"], "dst": ["tag:web"], "ip": ["tcp:8080"],
                 "app": {"example.com/cap/notes": [{"role": "reader"}]}},
                {"src": ["bob@"], "dst": ["tag:web"],
                 "app": {"example.com/cap/audit": [{}]}},
            ],
        }"#,
        )
        .unwrap();

    laptop.wait_for_peer_names(&["web"], wait).unwrap();
    phone.wait_for_peer_names(&["web"], wait).unwrap();
    web.wait_for_peer_names(&["laptop", "phone"], wait)
        .unwrap_or_else(|e| panic!("{e}\n{}", context()));

    assert_eq!(
        reach(&laptop, 8080).unwrap_or_else(|e| panic!("{e}\n{}", context())),
        "open"
    );
    let other_port = reach(&laptop, 9090);
    assert!(other_port.is_err(), "laptop reached 9090: {other_port:?}");
    let no_ports = reach(&phone, 8080);
    assert!(no_ports.is_err(), "phone reached 8080: {no_ports:?}");

    // The web server's own client reports who holds what, which is how an
    // application on it finds out.
    let caps = |ip: &str| web.whois(ip).unwrap()["CapMap"].clone();
    assert_eq!(
        caps(&laptop_ip)["example.com/cap/notes"],
        serde_json::json!([{"role": "reader"}]),
        "{}",
        caps(&laptop_ip)
    );
    assert!(caps(&laptop_ip).get("example.com/cap/audit").is_none());
    assert_eq!(
        caps(&phone_ip)["example.com/cap/audit"],
        serde_json::json!([{}]),
        "{}",
        caps(&phone_ip)
    );
    assert!(caps(&phone_ip).get("example.com/cap/notes").is_none());

    // A grant that cannot be enforced as written is refused, and the
    // policy in force stays.
    let err = server
        .set_policy(r#"{"grants": [{"src": ["*"], "dst": ["*"]}]}"#)
        .unwrap_err();
    assert!(
        err.to_string().contains("ip and app can not both be empty"),
        "{err}"
    );
    assert_eq!(reach(&laptop, 8080).unwrap(), "open");

    // Taking the grants away takes the access and the capabilities.
    server
        .set_policy(r#"{"tagOwners": {"tag:web": ["alice@"]}, "grants": []}"#)
        .unwrap();
    web.wait_for_peer_names(&[], wait).unwrap();
    assert!(reach(&laptop, 8080).is_err());
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_check_rule_holds_an_ssh_login_until_an_administrator_vouches_for_it() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let policy = |period: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": ["alice@"]}},
                "acls": [{{"action": "accept", "src": ["*"], "dst": ["tag:web:*"]}}],
                "ssh": [
                    {{"action": "check", "src": ["alice@"], "dst": ["tag:web"],
                      "users": ["root"]{period}}},
                    {{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                      "users": ["deploy"]}},
                ],
            }}"#
        )
    };
    server.set_policy(&policy("")).unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();
    let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
    let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
    join(&server, &laptop, &alice);
    join(&server, &web, &tagged);
    web.add_local_user("deploy").unwrap();
    web.enable_ssh()
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let wait = Duration::from_secs(30);
    laptop.wait_for_peer_names(&["web"], wait).unwrap();
    let context = || {
        format!(
            "Server log:\n{}\nweb log:\n{}",
            server.logs(),
            web.container().logs()
        )
    };

    // The rule without a check lets the laptop in as soon as the web
    // server's SSH server is up and has its rules.
    let deadline = Instant::now() + wait;
    loop {
        match laptop.ssh("deploy", "web", "whoami", Duration::from_secs(20)) {
            Ok(SshLogin::In(name)) => break assert_eq!(name, "deploy"),
            other if Instant::now() >= deadline => panic!("{other:?}\n{}", context()),
            _ => std::thread::sleep(Duration::from_millis(500)),
        }
    }

    let waiting = || -> Vec<serde_json::Value> {
        let listed = server.admin(&["ssh-checks", "list"]).unwrap();
        listed.as_array().cloned().unwrap_or_default()
    };
    // Log in as root, and decide the connection once the web server has
    // asked about it. Gives how the login ended.
    let login_as_root = |decision: &str| {
        std::thread::scope(|scope| {
            let login =
                scope.spawn(|| laptop.ssh_output("root", "web", "whoami", Duration::from_secs(60)));
            let deadline = Instant::now() + wait;
            let check = loop {
                if let [check] = waiting().as_slice() {
                    break check.clone();
                }
                assert!(
                    Instant::now() < deadline && !login.is_finished(),
                    "the web server never asked about the connection\n{}",
                    context()
                );
                std::thread::sleep(Duration::from_millis(200));
            };
            assert_eq!(
                (&check["user"], &check["source"], &check["destination"]),
                (
                    &serde_json::json!("alice@local"),
                    &serde_json::json!("laptop"),
                    &serde_json::json!("web")
                ),
                "{check}"
            );
            assert_eq!(check["local_user"], "root");
            let id = check["id"].as_str().unwrap().to_owned();
            // The page the person is sent to tells them what to ask an
            // administrator for.
            let (status, page) =
                rustscale_harness::http_get(server.port(), &format!("/ssh/check/{id}")).unwrap();
            assert_eq!(status, 200, "{page}");
            assert!(
                page.contains(&format!("rustscale ssh-checks approve {id}")),
                "{page}"
            );
            // Held means held: the login has not gone through yet.
            assert!(!login.is_finished());
            server.admin(&["ssh-checks", decision, &id]).unwrap();
            let out = login.join().unwrap().unwrap();
            (
                id,
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).trim().to_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        })
    };

    // Root needs a check. The person connecting is shown where to go,
    // and gets in once an administrator has vouched for them.
    let (id, success, stdout, stderr) = login_as_root("approve");
    assert!(success, "{stderr}\n{}", context());
    assert_eq!(stdout, "root");
    let link = format!("{}/ssh/check/{id}", server.login_server());
    assert!(stderr.contains(&link), "{stderr:?} does not show {link}");

    // Within the rule's period the laptop is let in without being asked
    // again.
    assert_eq!(
        laptop
            .ssh("root", "web", "whoami", Duration::from_secs(20))
            .unwrap_or_else(|e| panic!("{e}\n{}", context())),
        SshLogin::In("root".to_owned())
    );
    assert_eq!(waiting(), Vec::<serde_json::Value>::new());

    // A rule that asks every time does, and a connection the
    // administrator turns away is refused.
    server
        .set_policy(&policy(r#", "checkPeriod": "always""#))
        .unwrap();
    let (_, success, stdout, stderr) = login_as_root("deny");
    assert!(!success, "logged in as {stdout:?}\n{}", context());
    assert!(
        stderr.contains("The connection was not approved."),
        "{stderr:?}"
    );
    // The login without a check still works.
    assert_eq!(
        laptop
            .ssh("deploy", "web", "whoami", Duration::from_secs(20))
            .unwrap_or_else(|e| panic!("{e}\n{}", context())),
        SshLogin::In("deploy".to_owned())
    );
}

/// A person who proved themselves is not asked again because the server
/// was restarted: the proof is in the database.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn an_ssh_check_approval_outlasts_a_server_restart() {
    require_docker!();
    let (net, _relay, mut server) = setup();
    server.create_user("alice").unwrap();
    server
        .set_policy(
            r#"{
                "tagOwners": {"tag:web": ["alice@"]},
                "acls": [{"action": "accept", "src": ["*"], "dst": ["tag:web:*"]}],
                "ssh": [
                    {"action": "check", "src": ["alice@"], "dst": ["tag:web"], "users": ["root"]},
                    {"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                     "users": ["deploy"]},
                ],
            }"#,
        )
        .unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();
    let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
    let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
    join_by_address(&server, &laptop, &alice);
    join_by_address(&server, &web, &tagged);
    web.add_local_user("deploy").unwrap();
    web.enable_ssh()
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let wait = Duration::from_secs(30);
    laptop.wait_for_peer_names(&["web"], wait).unwrap();
    // The login nobody is asked about tells when the web server's SSH
    // server is up and has its rules.
    let deadline = Instant::now() + wait;
    loop {
        match laptop.ssh("deploy", "web", "whoami", Duration::from_secs(20)) {
            Ok(SshLogin::In(_)) => break,
            other if Instant::now() >= deadline => {
                panic!("{other:?}\nServer log:\n{}", server.logs())
            }
            _ => std::thread::sleep(Duration::from_millis(500)),
        }
    }

    // Root is held, and let in once an administrator vouches.
    let approve = |link: &str| {
        let id = link.rsplit('/').next().unwrap();
        server.admin(&["ssh-checks", "approve", id]).unwrap();
    };
    let held = laptop
        .ssh_held("root", "web", "whoami", Duration::from_secs(60), &approve)
        .unwrap();
    assert!(held.link.is_some(), "the login was not held: {held:?}");
    assert!(held.success, "{held:?}\nServer log:\n{}", server.logs());

    // See `nodes_survive_a_server_restart` for why the clients are
    // frozen across the restart.
    for node in [&laptop, &web] {
        node.container().pause().unwrap();
    }
    server.restart().unwrap();
    for node in [&laptop, &web] {
        node.container().unpause().unwrap();
    }

    // Once both are back, root gets in without anyone being asked.
    let waiting = || -> Vec<serde_json::Value> {
        let listed = server.admin(&["ssh-checks", "list"]).unwrap();
        listed.as_array().cloned().unwrap_or_default()
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let login = laptop.ssh("root", "web", "whoami", Duration::from_secs(20));
        assert_eq!(
            waiting(),
            Vec::<serde_json::Value>::new(),
            "the person was asked again after the restart"
        );
        match login {
            Ok(SshLogin::In(name)) => break assert_eq!(name, "root"),
            other if Instant::now() >= deadline => panic!(
                "{other:?}\nServer log:\n{}\nweb log:\n{}",
                server.logs(),
                web.container().logs()
            ),
            _ => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn ssh_rules_decide_who_logs_in_as_whom() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    // Everyone may reach the web server on every port. Whether its SSH
    // server lets them in is a separate matter.
    let policy = |ssh: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": ["alice@"]}},
                "acls": [{{"action": "accept", "src": ["*"], "dst": ["tag:web:*"]}}],
                {ssh}
            }}"#
        )
    };
    server.set_policy(&policy("")).unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();

    let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
    let phone = TailscaleNode::start_with_ssh(&net, "phone").unwrap();
    let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
    join(&server, &laptop, &alice);
    join(&server, &phone, &bob);
    join(&server, &web, &tagged);
    web.add_local_user("deploy").unwrap();
    // The server lets every node run an SSH server; a client refuses to
    // turn it on otherwise.
    web.enable_ssh()
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let wait = Duration::from_secs(30);
    laptop.wait_for_peer_names(&["web"], wait).unwrap();
    phone.wait_for_peer_names(&["web"], wait).unwrap();

    let context = || {
        format!(
            "Server log:\n{}\nweb log:\n{}",
            server.logs(),
            web.container().logs()
        )
    };
    let login =
        |from: &TailscaleNode, user: &str| from.ssh(user, "web", "whoami", Duration::from_secs(20));
    // Rules reach the web server a moment after the policy is set. Either
    // way its SSH server must answer: an attempt that fails for any other
    // reason than the policy is neither a login nor a refusal, and is
    // repeated until the server answers or the test fails.
    let attempt = |from: &TailscaleNode, user: &str| {
        let deadline = Instant::now() + wait;
        loop {
            match login(from, user) {
                Ok(answer) => return answer,
                Err(e) if Instant::now() >= deadline => panic!("{e}\n{}", context()),
                Err(_) => std::thread::sleep(Duration::from_millis(500)),
            }
        }
    };
    let eventually = |from: &TailscaleNode, user: &str| {
        let deadline = Instant::now() + wait;
        loop {
            match attempt(from, user) {
                SshLogin::In(name) => return name,
                SshLogin::Refused(why) => {
                    assert!(Instant::now() < deadline, "{why}\n{}", context());
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
    };
    let refused = |from: &TailscaleNode, user: &str| {
        let deadline = Instant::now() + wait;
        while let SshLogin::In(name) = attempt(from, user) {
            assert!(
                Instant::now() < deadline,
                "{} still logs in as {name}\n{}",
                from.hostname(),
                context()
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    };

    // Reaching port 22 is not enough: with no SSH rule nobody gets in.
    refused(&laptop, "deploy");
    refused(&laptop, "root");

    // Alice's devices may log in as deploy, and only as deploy.
    server
        .set_policy(&policy(
            r#""ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                        "users": ["deploy"]}],"#,
        ))
        .unwrap();
    assert_eq!(eventually(&laptop, "deploy"), "deploy");
    refused(&laptop, "root");
    refused(&phone, "deploy");

    // The rule now names root instead: the login as deploy stops working.
    server
        .set_policy(&policy(
            r#""ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                        "users": ["root"]}],"#,
        ))
        .unwrap();
    assert_eq!(eventually(&laptop, "root"), "root");
    refused(&laptop, "deploy");
    refused(&phone, "root");

    // autogroup:nonroot lets a member in under any name but root's.
    server
        .set_policy(&policy(
            r#""ssh": [{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:web"],
                        "users": ["autogroup:nonroot"]}],"#,
        ))
        .unwrap();
    assert_eq!(eventually(&phone, "deploy"), "deploy");
    refused(&phone, "root");
    // Nor under a number: the web server looks a name up with `getent`,
    // which reads a number as a user id, and zero is root's. The server
    // refuses the name `0`. Every other spelling is the client's to
    // refuse, and it does since 1.104 (see note 0010).
    let numbers: &[&str] = if tailscale_is_at_least(104) {
        &["0", "00", "000", "+0"]
    } else {
        &["0"]
    };
    for number in numbers {
        refused(&phone, number);
    }

    // Taking the rules out of the policy shuts everyone out again.
    server.set_policy(&policy("")).unwrap();
    refused(&phone, "deploy");
    refused(&laptop, "root");
}

/// Check rules hold the same logins on each server, and the answer an
/// administrator gives decides them the same way.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn ssh_check_rules_hold_and_let_in_the_same_logins_as_on_headscale() {
    require_docker!();
    // Root is checked for the default period, builder every time, and
    // deploy not at all.
    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
        "ssh": [
            {"action": "check", "src": ["alice@"], "dst": ["tag:web"], "users": ["root"]},
            {"action": "check", "src": ["alice@"], "dst": ["tag:web"], "users": ["builder"],
             "checkPeriod": "always"},
            {"action": "accept", "src": ["alice@"], "dst": ["tag:web"], "users": ["deploy"]},
        ],
    }"#;

    // Each login tried, as (user, what the administrator answers if
    // asked), and what came of it: whether the login was held for an
    // answer, and who it ran as if it went through.
    type Outcomes = Vec<((&'static str, bool), (bool, Option<String>))>;
    let outcomes = |laptop: &TailscaleNode,
                    web: &TailscaleNode,
                    decide: &dyn Fn(&str, bool),
                    context: &dyn Fn() -> String|
     -> Outcomes {
        let wait = Duration::from_secs(30);
        web.add_local_user("deploy").unwrap();
        web.add_local_user("builder").unwrap();
        web.enable_ssh()
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
        laptop
            .wait_for_peer_names(&["web"], wait)
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
        // The login nobody is asked about goes through once the SSH
        // server is up and has its rules.
        let deadline = Instant::now() + wait;
        loop {
            match laptop.ssh("deploy", "web", "whoami", Duration::from_secs(20)) {
                Ok(SshLogin::In(_)) => break,
                other if Instant::now() >= deadline => panic!("{other:?}\n{}", context()),
                _ => std::thread::sleep(Duration::from_millis(500)),
            }
        }
        let mut seen = Vec::new();
        for (user, approve) in [
            // Held, then let in.
            ("root", true),
            // Within the period: not asked again.
            ("root", true),
            // Asked every time, whatever was answered before.
            ("builder", true),
            ("builder", false),
            ("deploy", true),
        ] {
            let login = laptop
                .ssh_held(user, "web", "whoami", Duration::from_secs(60), &|link| {
                    decide(link, approve)
                })
                .unwrap_or_else(|e| panic!("{e}\n{}", context()));
            let held = login.link.is_some();
            assert!(
                login.success || held,
                "a login that neither ran nor was held: {login:?}\n{}",
                context()
            );
            seen.push((
                (user, approve),
                (held, login.success.then_some(login.stdout)),
            ));
        }
        seen
    };

    let on_rustscale = {
        let (net, _relay, server) = setup();
        server.set_policy(policy).unwrap();
        server.create_user("alice").unwrap();
        let alice = server.create_auth_key("alice", &[]).unwrap();
        let tagged = server
            .create_auth_key("alice", &["--tag", "tag:web"])
            .unwrap();
        let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
        let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
        join(&server, &laptop, &alice);
        join(&server, &web, &tagged);
        outcomes(
            &laptop,
            &web,
            &|link, approve| {
                let id = link.rsplit('/').next().unwrap();
                let verb = if approve { "approve" } else { "deny" };
                server.admin(&["ssh-checks", verb, id]).unwrap();
            },
            &|| format!("Server log:\n{}", server.logs()),
        )
    };

    let on_headscale = {
        let net = Network::create().unwrap();
        let headscale = Headscale::start_with(
            &net,
            &HeadscaleSetup {
                policy: Some(policy),
                ..Default::default()
            },
        )
        .unwrap();
        let alice = headscale.create_user("alice").unwrap();
        let alice_key = headscale.create_auth_key(alice).unwrap();
        let tagged = headscale
            .create_tagged_auth_key(alice, &["tag:web"])
            .unwrap();
        let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
        let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
        for (node, key) in [(&laptop, &alice_key), (&web, &tagged)] {
            let up = node
                .up(&headscale.login_server(), key, Duration::from_secs(60))
                .unwrap();
            assert!(up.success, "{}\n{}", up.output, headscale.logs());
        }
        outcomes(
            &laptop,
            &web,
            &|link, approve| {
                headscale
                    .decide_auth(link, approve)
                    .unwrap_or_else(|e| panic!("{e}\n{}", headscale.logs()));
            },
            &|| format!("Headscale log:\n{}", headscale.logs()),
        )
    };

    assert_eq!(on_rustscale, on_headscale);
    // And what both did is what the policy says.
    let ran_as = |user: &str| Some(user.to_owned());
    assert_eq!(
        on_rustscale,
        [
            (("root", true), (true, ran_as("root"))),
            (("root", true), (false, ran_as("root"))),
            (("builder", true), (true, ran_as("builder"))),
            (("builder", false), (true, None)),
            (("deploy", true), (false, ran_as("deploy"))),
        ]
    );
}

/// One policy, the same three clients on each server: who gets in as
/// whom must not depend on which server handed out the rules.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn ssh_rules_let_in_the_same_logins_as_on_headscale() {
    require_docker!();
    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "groups": {"group:ops": ["alice@"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
        "ssh": [
            {"action": "accept", "src": ["group:ops"], "dst": ["tag:web"], "users": ["root"]},
            {"action": "accept", "src": ["autogroup:member"], "dst": ["tag:web"],
             "users": ["autogroup:nonroot"]},
            {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self"],
             "users": ["deploy"]},
        ],
    }"#;

    // Every login tried, as (from, to, user), and what came of it.
    type Outcomes = Vec<((&'static str, &'static str, &'static str), Option<String>)>;
    let outcomes = |nodes: &[&TailscaleNode], context: &dyn Fn() -> String| -> Outcomes {
        let wait = Duration::from_secs(30);
        for node in nodes {
            node.add_local_user("deploy").unwrap();
            node.add_local_user("builder").unwrap();
            node.enable_ssh()
                .unwrap_or_else(|e| panic!("{e}\n{}", context()));
            node.wait_for_peers(nodes.len() - 1, wait)
                .unwrap_or_else(|e| panic!("{e}\n{}", context()));
        }
        let by_name = |name: &str| {
            *nodes
                .iter()
                .find(|node| node.hostname() == name)
                .expect("a node of that name")
        };
        // A node learns its peers' SSH host keys a moment after the peers
        // themselves, and until then no session starts. So an attempt is
        // repeated until the other side's SSH server answers it, with a
        // login or with a refusal under the policy; a connection that
        // never happens fails the test instead of counting as a refusal.
        let answer = |from: &str, to: &str, user: &str| {
            let deadline = Instant::now() + wait;
            loop {
                match by_name(from).ssh(user, to, "whoami", Duration::from_secs(20)) {
                    Ok(login) => return login,
                    Err(e) if Instant::now() >= deadline => panic!("{e}\n{}", context()),
                    Err(_) => std::thread::sleep(Duration::from_millis(500)),
                }
            }
        };
        // The rules arrive with the netmap, a moment after the peers.
        let deadline = Instant::now() + wait;
        while let SshLogin::Refused(why) = answer("laptop", "web", "root") {
            assert!(
                Instant::now() < deadline,
                "no login yet: {why}\n{}",
                context()
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        let mut seen = Vec::new();
        for (from, to) in [
            ("laptop", "web"),
            ("phone", "web"),
            ("web", "laptop"),
            ("laptop", "phone"),
            ("laptop", "desktop"),
        ] {
            for user in ["root", "deploy", "builder"] {
                // Only an answer from the SSH server counts, so that two
                // servers never agree by both failing to connect.
                let login = answer(from, to, user);
                seen.push(((from, to, user), login.output().map(str::to_owned)));
            }
        }
        seen
    };

    let on_rustscale = {
        let (net, _relay, server) = setup();
        server.set_policy(policy).unwrap();
        server.create_user("alice").unwrap();
        server.create_user("bob").unwrap();
        let alice = server.create_auth_key("alice", &["--reusable"]).unwrap();
        let bob = server.create_auth_key("bob", &[]).unwrap();
        let tagged = server
            .create_auth_key("alice", &["--tag", "tag:web"])
            .unwrap();
        let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
        let desktop = TailscaleNode::start_with_ssh(&net, "desktop").unwrap();
        let phone = TailscaleNode::start_with_ssh(&net, "phone").unwrap();
        let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
        join(&server, &laptop, &alice);
        join(&server, &desktop, &alice);
        join(&server, &phone, &bob);
        join(&server, &web, &tagged);
        outcomes(&[&laptop, &desktop, &phone, &web], &|| {
            format!("Server log:\n{}", server.logs())
        })
    };

    let on_headscale = {
        let net = Network::create().unwrap();
        let headscale = Headscale::start_with(
            &net,
            &HeadscaleSetup {
                policy: Some(policy),
                ..Default::default()
            },
        )
        .unwrap();
        let alice = headscale.create_user("alice").unwrap();
        let bob = headscale.create_user("bob").unwrap();
        let alice_key = headscale.create_auth_key(alice).unwrap();
        let bob_key = headscale.create_auth_key(bob).unwrap();
        let tagged = headscale
            .create_tagged_auth_key(alice, &["tag:web"])
            .unwrap();
        let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
        let desktop = TailscaleNode::start_with_ssh(&net, "desktop").unwrap();
        let phone = TailscaleNode::start_with_ssh(&net, "phone").unwrap();
        let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
        for (node, key) in [
            (&laptop, &alice_key),
            (&desktop, &alice_key),
            (&phone, &bob_key),
            (&web, &tagged),
        ] {
            let up = node
                .up(&headscale.login_server(), key, Duration::from_secs(60))
                .unwrap();
            assert!(up.success, "{}\n{}", up.output, headscale.logs());
        }
        outcomes(&[&laptop, &desktop, &phone, &web], &|| {
            format!("Headscale log:\n{}", headscale.logs())
        })
    };

    assert_eq!(on_rustscale, on_headscale);
    // And they are the logins the policy describes.
    let let_in: Vec<_> = on_rustscale
        .iter()
        .filter_map(|(login, user)| Some((*login, user.as_deref()?)))
        .collect();
    assert_eq!(
        let_in,
        [
            (("laptop", "web", "root"), "root"),
            (("laptop", "web", "deploy"), "deploy"),
            (("laptop", "web", "builder"), "builder"),
            (("phone", "web", "deploy"), "deploy"),
            (("phone", "web", "builder"), "builder"),
            (("laptop", "desktop", "deploy"), "deploy"),
        ]
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_deny_all_default_isolates_nodes_until_a_policy_is_set() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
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
fn clients_resolve_each_other_by_magic_dns_name() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    // Two of the three devices call themselves `web`.
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    let twin = TailscaleNode::start(&net, "web").unwrap();
    join(&server, &laptop, &key);
    join(&server, &web, &key);
    join(&server, &twin, &key);
    let wait = Duration::from_secs(30);
    laptop
        .wait_for_peers(2, wait)
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let (web_ip, twin_ip) = (web.ipv4().unwrap(), twin.ipv4().unwrap());

    // The client reports MagicDNS as on, under the server's base domain.
    let dns = laptop.dns_status().unwrap();
    assert_eq!(dns["CurrentTailnet"]["MagicDNSEnabled"], true, "{dns:#}");
    assert_eq!(
        dns["CurrentTailnet"]["MagicDNSSuffix"],
        "rustscale.internal"
    );
    assert_eq!(
        dns["SearchDomains"],
        serde_json::json!(["rustscale.internal"])
    );
    assert_eq!(
        twin.status().unwrap()["Self"]["DNSName"],
        "web-1.rustscale.internal."
    );

    // Its own resolver answers for each node by name, the second `web`
    // under the name the server gave it. The resolver is asked for full
    // names: applying the search domain to a bare one is the job of
    // whatever asks it, and clients differ on whether it also does so.
    let resolve = |name: &str| {
        laptop
            .resolve(name)
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()))
    };
    assert_eq!(resolve("web.rustscale.internal"), [web_ip.as_str()]);
    assert_eq!(resolve("web-1.rustscale.internal"), [twin_ip.as_str()]);
    assert_eq!(
        resolve("laptop.rustscale.internal"),
        [laptop.ipv4().unwrap().as_str()]
    );
    // A name nobody has does not exist, rather than being asked elsewhere.
    assert_eq!(resolve("nobody.rustscale.internal"), [] as [&str; 0]);

    // The name is usable as an address, in full or bare: a connection
    // to it arrives.
    twin.serve_greeting(8080, "twin").unwrap();
    for name in ["web-1.rustscale.internal", "web-1"] {
        let greeting = laptop
            .read_greeting(name, 8080, Duration::from_secs(10))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
        assert_eq!(greeting, "twin", "{name}");
    }

    // Renaming the device on the device moves its DNS name. The old name
    // is gone, and a freed `web` is not handed to the remaining twin.
    web.set_hostname("Build Box").unwrap();
    let deadline = Instant::now() + wait;
    while laptop.resolve("build-box.rustscale.internal").unwrap() != [web_ip.as_str()] {
        assert!(
            Instant::now() < deadline,
            "laptop never learned the new name\nServer log:\n{}",
            server.logs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(resolve("web.rustscale.internal"), [] as [&str; 0]);
    assert_eq!(resolve("web-1.rustscale.internal"), [twin_ip.as_str()]);
    let names: Vec<_> = server
        .nodes()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["laptop", "build-box", "web-1"]);
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn without_magic_dns_clients_are_told_it_is_off() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!("[dns]\nmagic_dns = false\n{}", relay.rustscale_config());
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    join(&server, &a, &key);
    join(&server, &b, &key);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    let dns = a.dns_status().unwrap();
    assert_eq!(dns["CurrentTailnet"]["MagicDNSEnabled"], false, "{dns:#}");
    assert_eq!(dns.get("SearchDomains"), None, "{dns:#}");
    // Nodes still have names, and still reach each other by address.
    assert_eq!(
        a.status().unwrap()["Self"]["DNSName"],
        "node-a.rustscale.internal."
    );
    let out = a.ping(&b.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");
}

/// The DNS settings a client under rustscale reports, as a client under
/// the Headscale release compared with would report them: without the
/// names an exit node refuses to look up, which that release does not
/// send yet. Tailscale's service and Headscale's development branch
/// send them as rustscale does, and they have to be there.
fn but_for_the_exit_node_filter(mut dns: serde_json::Value) -> serde_json::Value {
    let filter = dns.as_object_mut().unwrap().remove("ExitNodeFilteredSet");
    assert_eq!(filter, Some(serde_json::json!([".ts.test"])), "{dns:#}");
    dns
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_report_the_same_dns_settings_as_under_headscale() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    // Headscale in the harness uses this base domain.
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!(
        "[dns]\nbase_domain = \"ts.test\"\n{}",
        relay.rustscale_config()
    );
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let headscale = Headscale::start(&net).unwrap();
    let hs_user = headscale.create_user("alice").unwrap();
    let hs_key = headscale.create_auth_key(hs_user).unwrap();

    // The same two devices, with one hostname between them, on each server.
    let ours = [
        TailscaleNode::start(&net, "box").unwrap(),
        TailscaleNode::start(&net, "box").unwrap(),
    ];
    let theirs = [
        TailscaleNode::start(&net, "box").unwrap(),
        TailscaleNode::start(&net, "box").unwrap(),
    ];
    for node in &ours {
        join(&server, node, &key);
    }
    for node in &theirs {
        let up = node
            .up(&headscale.login_server(), &hs_key, Duration::from_secs(60))
            .unwrap();
        assert!(up.success, "{}\n{}", up.output, headscale.logs());
    }
    let wait = Duration::from_secs(30);
    ours[0].wait_for_peers(1, wait).unwrap();
    theirs[0].wait_for_peers(1, wait).unwrap();

    // What the first device is told about DNS is identical.
    assert_eq!(
        but_for_the_exit_node_filter(ours[0].dns_status().unwrap()),
        theirs[0].dns_status().unwrap()
    );
    // Both servers keep the first device's name and give the second
    // another, and each resolves the other's.
    for (first, second) in [(&ours[0], &ours[1]), (&theirs[0], &theirs[1])] {
        let name = |node: &TailscaleNode| {
            let status = node.status().unwrap();
            status["Self"]["DNSName"].as_str().unwrap().to_owned()
        };
        assert_eq!(name(first), "box.ts.test.");
        let second_name = name(second);
        assert_ne!(second_name, "box.ts.test.");
        assert!(second_name.ends_with(".ts.test."), "{second_name}");
        if needs_no_nameserver() {
            assert_eq!(
                first.resolve(&second_name).unwrap(),
                [second.ipv4().unwrap().as_str()]
            );
        }
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_ask_the_configured_nameservers_and_answer_extra_records() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    // Two nameservers that disagree about one name, so that the answer
    // shows which of them was asked.
    let everything = Nameserver::start(
        &net,
        &[
            ("www.example.test", "10.1.1.1"),
            ("db.corp.test", "10.6.6.6"),
        ],
    )
    .unwrap();
    let corp = Nameserver::start(&net, &[("db.corp.test", "10.9.8.7")]).unwrap();
    let dns = format!(
        r#"
        [dns]
        search_domains = ["corp.test"]
        extra_records = [
            {{ name = "grafana.rustscale.internal", type = "A", value = "100.64.0.9" }},
            {{ name = "wiki.elsewhere.test", value = "10.2.2.2" }},
        ]
        [dns.nameservers]
        global = ["{}"]
        [dns.nameservers.split]
        "corp.test" = ["{}"]
        "#,
        everything.ip(),
        corp.ip(),
    );
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!("{dns}\n{}", relay.rustscale_config());
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    join(&server, &laptop, &key);
    join(&server, &web, &key);
    laptop.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    // The client reports each setting as the server's.
    let status = laptop.dns_status().unwrap();
    assert_eq!(
        status["Resolvers"],
        serde_json::json!([{"Addr": everything.ip().to_string()}]),
        "{status:#}"
    );
    assert_eq!(
        status["SplitDNSRoutes"]["corp.test"],
        serde_json::json!([{"Addr": corp.ip().to_string()}]),
        "{status:#}"
    );
    // The report lists search domains in its own order.
    let mut search: Vec<&str> = status["SearchDomains"]
        .as_array()
        .unwrap_or_else(|| panic!("{status:#}"))
        .iter()
        .filter_map(|d| d.as_str())
        .collect();
    search.sort_unstable();
    assert_eq!(search, ["corp.test", "rustscale.internal"], "{status:#}");

    let resolve = |name: &str| {
        laptop.resolve(name).unwrap_or_else(|e| {
            panic!(
                "{e}\nServer log:\n{}\nNameservers:\n{}\n{}",
                server.logs(),
                everything.logs(),
                corp.logs()
            )
        })
    };
    // A name under the split domain is asked at that domain's
    // nameserver, any other at the global one.
    assert_eq!(resolve("db.corp.test"), ["10.9.8.7"]);
    assert_eq!(resolve("www.example.test"), ["10.1.1.1"]);
    // Extra records are answered by the client itself, under the base
    // domain and outside it, and peers still resolve by name.
    assert_eq!(resolve("grafana.rustscale.internal"), ["100.64.0.9"]);
    assert_eq!(resolve("wiki.elsewhere.test"), ["10.2.2.2"]);
    assert_eq!(
        resolve("web.rustscale.internal"),
        [web.ipv4().unwrap().as_str()]
    );

    // A device that calls itself what a record is called does not get
    // the record's name, and so none of what is sent to it.
    let impostor = TailscaleNode::start(&net, "grafana").unwrap();
    join(&server, &impostor, &key);
    laptop.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    assert_eq!(
        impostor.status().unwrap()["Self"]["DNSName"],
        "grafana-1.rustscale.internal."
    );
    assert_eq!(resolve("grafana.rustscale.internal"), ["100.64.0.9"]);
    assert_eq!(
        resolve("grafana-1.rustscale.internal"),
        [impostor.ipv4().unwrap().as_str()]
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_answer_records_from_a_file_and_follow_its_changes() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("records.json");
    let write = |addr: &str| {
        let records = serde_json::json!([
            {"name": "grafana.rustscale.internal", "type": "A", "value": addr},
        ]);
        std::fs::write(&path, records.to_string()).unwrap();
    };
    write("100.64.0.9");
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!(
        "[dns]\nextra_records_path = {path:?}\n{}\n{}",
        nameserver_if_needed(),
        relay.rustscale_config()
    );
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &[]).unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    join(&server, &laptop, &key);
    assert_eq!(
        laptop.resolve("grafana.rustscale.internal").unwrap(),
        ["100.64.0.9"]
    );

    // The file changes while the server runs and the client is
    // connected: the client answers with the new address.
    write("100.64.0.10");
    let deadline = Instant::now() + Duration::from_secs(30);
    while laptop.resolve("grafana.rustscale.internal").unwrap() != ["100.64.0.10"] {
        assert!(
            Instant::now() < deadline,
            "laptop never learned the new record\nServer log:\n{}",
            server.logs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_report_the_same_records_from_a_file_as_under_headscale() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    // One file for both servers, with keys in the case Headscale's
    // documentation uses, in the case a Go program writes, and with a
    // key neither server knows.
    let records = r#"[
        {"name": "grafana.ts.test", "type": "A", "value": "100.64.0.9"},
        {"Name": "grafana.ts.test", "Type": "AAAA", "Value": "fd7a:115c:a1e0::9"},
        {"name": "wiki.elsewhere.test", "type": "A", "value": "10.2.2.2", "note": "wiki"}
    ]"#;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("records.json");
    std::fs::write(&path, records).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!(
        "[dns]\nbase_domain = \"ts.test\"\nextra_records_path = {path:?}\n{}",
        relay.rustscale_config()
    );
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &[]).unwrap();
    let headscale = Headscale::start_with_extra_records_file(&net, records).unwrap();
    let hs_user = headscale.create_user("alice").unwrap();
    let hs_key = headscale.create_auth_key(hs_user).unwrap();

    let our_node = TailscaleNode::start(&net, "box").unwrap();
    let their_node = TailscaleNode::start(&net, "box").unwrap();
    join(&server, &our_node, &key);
    let up = their_node
        .up(&headscale.login_server(), &hs_key, Duration::from_secs(60))
        .unwrap();
    assert!(up.success, "{}\n{}", up.output, headscale.logs());

    // Headscale keeps a file's records as a set and sends them in no
    // particular order; rustscale sends them in the file's order. The
    // records are compared whatever their order.
    let dns_status = |node: &TailscaleNode| {
        let mut status = node.dns_status().unwrap();
        if let Some(records) = status["ExtraRecords"].as_array_mut() {
            records.sort_by_key(|record| record.to_string());
        }
        status
    };
    let (our_dns, their_dns) = (
        but_for_the_exit_node_filter(dns_status(&our_node)),
        dns_status(&their_node),
    );
    assert_eq!(our_dns, their_dns);
    // All three records arrived, rather than neither client having any.
    assert_eq!(
        our_dns["ExtraRecords"].as_array().map(Vec::len),
        Some(3),
        "{our_dns:#}"
    );
    if needs_no_nameserver() {
        for node in [&our_node, &their_node] {
            assert_eq!(node.resolve("grafana.ts.test").unwrap(), ["100.64.0.9"]);
            assert_eq!(node.resolve("wiki.elsewhere.test").unwrap(), ["10.2.2.2"]);
        }
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_report_the_same_nameservers_and_records_as_under_headscale() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    // Once with nameservers that replace the device's own, once with
    // nameservers that only stand in for missing ones.
    for override_local_dns in [true, false] {
        let ours = format!(
            r#"
            [dns]
            base_domain = "ts.test"
            override_local_dns = {override_local_dns}
            search_domains = ["corp.test", "lab.test"]
            extra_records = [
                {{ name = "grafana.ts.test", type = "A", value = "100.64.0.9" }},
                {{ name = "grafana.ts.test", type = "AAAA", value = "fd7a:115c:a1e0::9" }},
                {{ name = "wiki.elsewhere.test", type = "A", value = "10.2.2.2" }},
            ]
            [dns.nameservers]
            global = ["192.0.2.53", "2001:db8::53", "https://dns.example.test/dns-query"]
            [dns.nameservers.split]
            "corp.test" = ["192.0.2.54", "192.0.2.55"]
            "lab.test" = ["https://dns.example.test/lab"]
            "#
        );
        let theirs = format!(
            r#"  override_local_dns: {override_local_dns}
  nameservers:
    global: [192.0.2.53, "2001:db8::53", "https://dns.example.test/dns-query"]
    split:
      corp.test: [192.0.2.54, 192.0.2.55]
      lab.test: ["https://dns.example.test/lab"]
  search_domains: [corp.test, lab.test]
  extra_records:
    - {{ name: grafana.ts.test, type: A, value: 100.64.0.9 }}
    - {{ name: grafana.ts.test, type: AAAA, value: "fd7a:115c:a1e0::9" }}
    - {{ name: wiki.elsewhere.test, type: A, value: 10.2.2.2 }}
"#
        );
        let config = format!("{ours}\n{}", relay.rustscale_config());
        let server = RustscaleProcess::start(bin, &config).unwrap();
        server.create_user("alice").unwrap();
        let key = server.create_auth_key("alice", &[]).unwrap();
        let headscale = Headscale::start_with_dns(&net, &theirs).unwrap();
        let hs_user = headscale.create_user("alice").unwrap();
        let hs_key = headscale.create_auth_key(hs_user).unwrap();

        let our_node = TailscaleNode::start(&net, "box").unwrap();
        let their_node = TailscaleNode::start(&net, "box").unwrap();
        join(&server, &our_node, &key);
        let up = their_node
            .up(&headscale.login_server(), &hs_key, Duration::from_secs(60))
            .unwrap();
        assert!(up.success, "{}\n{}", up.output, headscale.logs());

        let (our_dns, their_dns) = (
            but_for_the_exit_node_filter(our_node.dns_status().unwrap()),
            their_node.dns_status().unwrap(),
        );
        assert_eq!(
            our_dns, their_dns,
            "override_local_dns = {override_local_dns}"
        );
        // The comparison is of settings that arrived, not of two
        // clients that were both told nothing.
        let nameservers = if override_local_dns {
            "Resolvers"
        } else {
            "FallbackResolvers"
        };
        assert_eq!(
            our_dns[nameservers].as_array().map(Vec::len),
            Some(3),
            "{our_dns:#}"
        );
        assert_eq!(
            our_dns["ExtraRecords"].as_array().map(Vec::len),
            Some(3),
            "{our_dns:#}"
        );
        // Nameservers that only stand in for missing ones count as none.
        if override_local_dns || needs_no_nameserver() {
            for node in [&our_node, &their_node] {
                assert_eq!(node.resolve("grafana.ts.test").unwrap(), ["100.64.0.9"]);
                assert_eq!(node.resolve("wiki.elsewhere.test").unwrap(), ["10.2.2.2"]);
            }
        }
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_ask_nextdns_as_the_policy_says_and_as_under_headscale() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let ours = r#"
        [dns]
        base_domain = "ts.test"
        [dns.nameservers]
        global = ["192.0.2.53", "https://dns.nextdns.io/abc123"]
        [dns.nameservers.split]
        "corp.test" = ["https://dns.nextdns.io/abc123"]
        "#;
    let theirs = r#"  nameservers:
    global: [192.0.2.53, "https://dns.nextdns.io/abc123"]
    split:
      corp.test: ["https://dns.nextdns.io/abc123"]
"#;
    let config = format!("{ours}\n{}", relay.rustscale_config());
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &[]).unwrap();
    let headscale = Headscale::start_with_dns(&net, theirs).unwrap();
    let hs_user = headscale.create_user("alice").unwrap();
    let hs_key = headscale.create_auth_key(hs_user).unwrap();

    let our_node = TailscaleNode::start(&net, "box").unwrap();
    let their_node = TailscaleNode::start(&net, "box").unwrap();
    join(&server, &our_node, &key);
    let up = their_node
        .up(&headscale.login_server(), &hs_key, Duration::from_secs(60))
        .unwrap();
    assert!(up.success, "{}\n{}", up.output, headscale.logs());

    // The client holds a NextDNS address that names it, the same one
    // under both servers, wherever the nameserver is set.
    let our_dns = our_node.dns_status().unwrap();
    let told = "https://dns.nextdns.io/abc123?device_id=1&device_ip=100.64.0.1\
                &device_model=linux&device_name=box";
    // Tailscale also tells NextDNS the node's id, and so does rustscale.
    // The Headscale release compared with does not yet, so the id is
    // left out of the comparison, and only the id.
    let without_id = our_dns.to_string().replace("?device_id=1&", "?");
    assert_eq!(without_id.matches("device_").count(), 6, "{our_dns:#}");
    let without_id: serde_json::Value = serde_json::from_str(&without_id).unwrap();
    assert_eq!(
        but_for_the_exit_node_filter(without_id),
        their_node.dns_status().unwrap()
    );
    let nextdns = |dns: &serde_json::Value| {
        assert_eq!(dns["Resolvers"][0]["Addr"], "192.0.2.53", "{dns:#}");
        let global = dns["Resolvers"][1]["Addr"].clone();
        assert_eq!(dns["SplitDNSRoutes"]["corp.test"][0]["Addr"], global);
        global
    };
    assert_eq!(nextdns(&our_dns), told, "{our_dns:#}");

    // The policy names another profile for the device; then it also
    // keeps the device's details from NextDNS.
    let policy = |attributes: &str| {
        format!(
            r#"{{
                "acls": [{{"action": "accept", "src": ["*"], "dst": ["*:*"]}}],
                "nodeAttrs": [{{"target": ["autogroup:member"], "attr": [{attributes}]}}],
            }}"#
        )
    };
    for (attributes, sent) in [
        (
            r#""nextdns:def456""#,
            "https://dns.nextdns.io/def456?device_id=1&device_ip=100.64.0.1\
             &device_model=linux&device_name=box",
        ),
        (
            r#""nextdns:def456", "nextdns:no-device-info""#,
            "https://dns.nextdns.io/def456",
        ),
        (
            r#""nextdns:no-device-info""#,
            "https://dns.nextdns.io/abc123",
        ),
    ] {
        server.set_policy(&policy(attributes)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let dns = our_node.dns_status().unwrap();
            if nextdns(&dns) == sent {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "with {attributes} the client holds {dns:#}\nServer log:\n{}",
                server.logs()
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }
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

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_key_carries_a_tag_only_while_its_creator_may_apply_it() {
    require_docker!();
    let (net, _relay, server) = setup();
    for user in ["alice", "bob"] {
        server.create_user(user).unwrap();
    }
    let owned_by = |owner: &str| {
        format!(r#"{{"tagOwners": {{"tag:web": ["{owner}"], "tag:db": []}}, "acls": []}}"#)
    };
    server.set_policy(&owned_by("alice@")).unwrap();

    // Made on a user's behalf, a key may carry only that user's tags.
    for (user, tag) in [("bob", "tag:web"), ("alice", "tag:db")] {
        let err = server
            .create_auth_key("alice", &["--as", user, "--tag", tag])
            .unwrap_err();
        assert!(
            err.to_string().contains("are invalid or not permitted"),
            "{err}"
        );
    }
    let flags = ["--as", "alice", "--tag", "tag:web", "--reusable"];
    let key = server.create_auth_key("bob", &flags).unwrap();
    let keys = server.admin(&["preauthkeys", "list"]).unwrap();
    assert_eq!(keys[0]["user"], "bob@local");
    assert_eq!(keys[0]["created_by"], "alice@local");

    let first = TailscaleNode::start(&net, "first").unwrap();
    join(&server, &first, &key);

    // The tag goes to someone else: the same key registers nothing more,
    // and the client is told why.
    server.set_policy(&owned_by("bob@")).unwrap();
    let second = TailscaleNode::start(&net, "second").unwrap();
    let up = second
        .up(&server.login_server(), &key, Duration::from_secs(15))
        .unwrap();
    assert!(
        !up.success,
        "a key whose creator lost the tag was accepted: {}",
        up.output
    );
    assert!(
        up.output
            .contains("requested tags [tag:web] are invalid or not permitted"),
        "the client was not told why: {}",
        up.output
    );
    drop(second);

    // A role that applies any tag gives it back, for as long as it is
    // held.
    let role = |role: &str| {
        let user = server.admin(&["users", "set-role", "alice", role]).unwrap();
        assert_eq!(user["role"], role);
    };
    role("network-admin");
    let third = TailscaleNode::start(&net, "third").unwrap();
    join(&server, &third, &key);
    role("auditor");
    let fourth = TailscaleNode::start(&net, "fourth").unwrap();
    let up = fourth
        .up(&server.login_server(), &key, Duration::from_secs(15))
        .unwrap();
    assert!(
        !up.success,
        "a key whose creator was demoted was accepted: {}",
        up.output
    );

    // The nodes registered while the creator had the tag keep it.
    let nodes = server.nodes().unwrap();
    let registered: Vec<_> = nodes
        .iter()
        .map(|n| (n["hostname"].as_str().unwrap(), n["tags"].clone()))
        .collect();
    let web = serde_json::json!(["tag:web"]);
    assert_eq!(registered, [("first", web.clone()), ("third", web)]);
}

/// Poll until `check` passes, panicking with its last complaint and the
/// server log after `timeout`.
fn eventually(
    server: &RustscaleProcess,
    timeout: Duration,
    check: impl Fn() -> Result<(), String>,
) {
    let deadline = Instant::now() + timeout;
    loop {
        match check() {
            Ok(()) => return,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(500)),
            Err(why) => panic!("{why}\nServer log:\n{}", server.logs()),
        }
    }
}

/// A router's id on the server, by the name of its device.
fn node_id(server: &RustscaleProcess, hostname: &str) -> u64 {
    let nodes = server.nodes().unwrap();
    let node = nodes.iter().find(|n| n["hostname"] == hostname);
    node.unwrap_or_else(|| panic!("no node {hostname}: {nodes:?}"))["id"]
        .as_u64()
        .unwrap()
}

/// A node as a control server's administrator sees it listed.
#[derive(Debug, Clone)]
struct Listed {
    hostname: String,
    id: u64,
    ipv4: String,
    /// Its key has expired.
    expired: bool,
}

/// A control server as the scenario below drives it: rustscale or the
/// reference Headscale.
struct Control<'a> {
    login_server: String,
    /// A reusable pre-auth key.
    key: String,
    nodes: Box<dyn Fn() -> Vec<Listed> + 'a>,
    /// The administrator's `nodes expire`.
    expire: Box<dyn Fn(u64) + 'a>,
    logs: Box<dyn Fn() -> String + 'a>,
}

impl Control<'_> {
    fn node(&self, hostname: &str) -> Listed {
        let nodes = (self.nodes)();
        let found = nodes.iter().find(|node| node.hostname == hostname);
        found
            .unwrap_or_else(|| panic!("no {hostname} in {nodes:?}"))
            .clone()
    }
}

fn rustscale_nodes(server: &RustscaleProcess) -> Vec<Listed> {
    let listed = |node: &serde_json::Value| {
        Some(Listed {
            hostname: node["hostname"].as_str()?.to_owned(),
            id: node["id"].as_u64()?,
            ipv4: node["ipv4"].as_str()?.to_owned(),
            expired: node["expired"].as_bool()?,
        })
    };
    let nodes = server.nodes().unwrap();
    nodes
        .iter()
        .map(|node| listed(node).unwrap_or_else(|| panic!("{node:#}")))
        .collect()
}

fn headscale_nodes(hs: &Headscale) -> Vec<Listed> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let listed = |node: &serde_json::Value| {
        // A node that never expires has no expiry, or the year 1.
        let expiry = node["expiry"]["seconds"].as_i64();
        Some(Listed {
            hostname: node["name"].as_str()?.to_owned(),
            id: node["id"].as_u64()?,
            ipv4: node["ip_addresses"][0].as_str()?.to_owned(),
            expired: expiry.is_some_and(|at| at > 0 && at.unsigned_abs() <= now),
        })
    };
    let nodes = hs.nodes().unwrap();
    nodes
        .iter()
        .map(|node| listed(node).unwrap_or_else(|| panic!("{node:#}")))
        .collect()
}

/// Wait until `observer` no longer lists `hostname` as a peer it can
/// use: gone from its list, or listed as expired. Says which, and for
/// an expired one whether it is shown online.
fn wait_cut_off(observer: &TailscaleNode, hostname: &str, logs: &dyn Fn() -> String) -> String {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        match observer.peer(hostname).unwrap() {
            None => return "not listed".into(),
            Some(peer) if peer["Expired"] == true => {
                let online = if peer["Online"] == true {
                    "online"
                } else {
                    "offline"
                };
                return format!("listed as expired, {online}");
            }
            Some(peer) => assert!(
                Instant::now() < deadline,
                "{} still lists {hostname}: {peer:#}\nServer log:\n{}",
                observer.hostname(),
                logs()
            ),
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// A user logs a node out, an administrator expires another, and both
/// log in again. Returns what could be observed, for comparing servers.
fn log_out_expire_and_return(net: &Network, control: &Control<'_>) -> serde_json::Value {
    let logs = &control.logs;
    let a = TailscaleNode::start(net, "node-a").unwrap();
    let b = TailscaleNode::start(net, "node-b").unwrap();
    let c = TailscaleNode::start(net, "node-c").unwrap();
    // By address, so that the clients can log in again right away: they
    // redial a server with a name on port 443 only if they dialled it
    // less than two minutes before, and the test servers do not listen
    // there. Waiting is not enough. A client of 1.86 may dial twice for
    // one login.
    let login_server = a.with_address(&control.login_server).unwrap();
    for node in [&a, &b, &c] {
        let up = node
            .up(&login_server, &control.key, Duration::from_secs(60))
            .unwrap();
        assert!(up.success, "{}\nServer log:\n{}", up.output, logs());
    }
    c.wait_for_peers(2, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let (a_first, b_first) = (control.node("node-a"), control.node("node-b"));
    assert!(
        !a_first.expired && !b_first.expired,
        "{a_first:?} {b_first:?}"
    );

    // The user of node-b logs out. The node stays, expired, and the
    // others are cut off from it.
    b.logout().unwrap();
    b.wait_for_state("NeedsLogin", Duration::from_secs(30))
        .unwrap();
    let after_logout = wait_cut_off(&c, "node-b", logs);
    let b_logged_out = control.node("node-b");

    // An administrator expires node-a: its client is told at once and
    // asks to log in.
    (control.expire)(a_first.id);
    a.wait_for_state("NeedsLogin", Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let after_expire = wait_cut_off(&c, "node-a", logs);
    let a_expired = control.node("node-a");
    assert_eq!(c.backend_state().unwrap(), "Running");
    let listed_while_out = (control.nodes)().len();

    // Both log in again and are the nodes they were.
    for node in [&a, &b] {
        let up = node
            .up_again(&login_server, &control.key, Duration::from_secs(60))
            .unwrap();
        assert!(up.success, "{}\nServer log:\n{}", up.output, logs());
    }
    c.wait_for_peers(2, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let (a_back, b_back) = (control.node("node-a"), control.node("node-b"));
    let out = c
        .ping(&b.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    assert!(out.contains("pong"), "{out}");

    serde_json::json!({
        "peer after logout": after_logout,
        "peer after nodes expire": after_expire,
        "logged-out node kept": b_logged_out.id == b_first.id,
        "logged-out node expired": b_logged_out.expired,
        "expired node expired": a_expired.expired,
        "nodes while both are out": listed_while_out,
        "nodes after both returned": (control.nodes)().len(),
        "same nodes after logging in again": (a_back.id, b_back.id) == (a_first.id, b_first.id),
        "same addresses after logging in again":
            (&a_back.ipv4, &b_back.ipv4) == (&a_first.ipv4, &b_first.ipv4)
            && a.ipv4().unwrap() == a_first.ipv4
            && b.ipv4().unwrap() == b_first.ipv4,
        "expired after logging in again": a_back.expired || b_back.expired,
    })
}

/// A client of release `version` tries to join with a single-use key,
/// and then a client under test does with the same key. Returns what the
/// first was told, the nodes there were after it, and whether the second
/// got in.
fn join_after_a_client_of(
    version: &str,
    net: &Network,
    login_server: &str,
    key: &str,
    nodes: &dyn Fn() -> Vec<Listed>,
) -> (UpOutcome, usize, UpOutcome) {
    let old = TailscaleNode::start_version(net, "old", version).unwrap();
    let refused = old.up(login_server, key, Duration::from_secs(20)).unwrap();
    let nodes = nodes().len();
    let current = TailscaleNode::start(net, "current").unwrap();
    let joined = current
        .up(login_server, key, Duration::from_secs(60))
        .unwrap();
    (refused, nodes, joined)
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_older_than_the_oldest_supported_are_refused_as_on_headscale() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let headscale = Headscale::start(&net).unwrap();
    let hs_user = headscale.create_user("alice").unwrap();

    // The last release before the oldest supported one, and one that the
    // Headscale release compared with refuses too: its own window starts
    // at 1.80.
    for version in ["v1.84", "v1.78"] {
        let before = server.nodes().unwrap().len();
        let key = server.create_auth_key("alice", &[]).unwrap();
        let (refused, nodes, joined) =
            join_after_a_client_of(version, &net, &server.login_server(), &key, &|| {
                rustscale_nodes(&server)
            });
        assert!(!refused.success, "{version}: {}", refused.output);
        assert!(
            refused.output.contains("needs Tailscale 1.86 or newer"),
            "{version} was told: {}\nServer log:\n{}",
            refused.output,
            server.logs()
        );
        assert_eq!(nodes, before, "{version}");
        assert!(joined.success, "{}\n{}", joined.output, server.logs());
    }

    let key = headscale.create_single_use_auth_key(hs_user).unwrap();
    let (refused, nodes, joined) =
        join_after_a_client_of("v1.78", &net, &headscale.login_server(), &key, &|| {
            headscale_nodes(&headscale)
        });
    assert!(!refused.success, "{}", refused.output);
    assert_eq!(nodes, 0);
    assert!(joined.success, "{}\n{}", joined.output, headscale.logs());
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn role_autogroups_follow_the_roles_users_hold() {
    require_docker!();
    let (net, _relay, server) = setup();
    for user in ["alice", "bob"] {
        server.create_user(user).unwrap();
    }
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    server
        .set_policy(
            r#"{
                "tagOwners": {"tag:web": []},
                "acls": [
                    {"action": "accept", "src": ["autogroup:admin"], "dst": ["tag:web:8080"]},
                ],
            }"#,
        )
        .unwrap();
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
    let wait = Duration::from_secs(30);
    let reach = |from: &TailscaleNode| from.read_greeting(&web_ip, 8080, Duration::from_secs(10));
    let context = || format!("Server log:\n{}", server.logs());
    let role = |user: &str, role: &str| {
        server
            .admin(&["users", "set-role", user, role])
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    };

    // Everyone is a member: nobody is in autogroup:admin.
    for node in [&laptop, &phone, &web] {
        node.wait_for_peer_names(&[], wait)
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    }
    assert!(reach(&laptop).is_err());

    // Alice becomes an admin: her laptop, and only hers, gets through,
    // without anyone reconnecting.
    role("alice", "admin");
    laptop
        .wait_for_peer_names(&["web"], wait)
        .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    web.wait_for_peer_names(&["laptop"], wait).unwrap();
    assert_eq!(
        reach(&laptop).unwrap_or_else(|e| panic!("{e}\n{}", context())),
        "open"
    );
    phone.wait_for_peer_names(&[], wait).unwrap();
    assert!(reach(&phone).is_err());

    // An Owner is an admin to the policy, as on Tailscale: alice's
    // laptop still gets through once bob's phone does too.
    role("alice", "owner");
    role("bob", "admin");
    phone
        .wait_for_peer_names(&["web"], wait)
        .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    web.wait_for_peer_names(&["laptop", "phone"], wait).unwrap();
    laptop.wait_for_peer_names(&["web"], wait).unwrap();
    assert_eq!(reach(&phone).unwrap(), "open");
    assert_eq!(reach(&laptop).unwrap(), "open");

    // The Owner's role moves to bob: his phone stays, and alice's
    // laptop, a member's again, is shut out.
    role("bob", "owner");
    role("alice", "member");
    laptop.wait_for_peer_names(&[], wait).unwrap();
    web.wait_for_peer_names(&["phone"], wait).unwrap();
    assert_eq!(reach(&phone).unwrap(), "open");
    assert!(reach(&laptop).is_err());

    let users = server.users().unwrap();
    let roles: Vec<_> = users.iter().map(|u| u["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["member", "owner"]);
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn logout_and_nodes_expire_keep_the_node_as_headscale_does() {
    require_docker!();
    let ours = std::thread::spawn(|| {
        let (net, _relay, server) = setup();
        server.create_user("alice").unwrap();
        let control = Control {
            login_server: server.login_server(),
            key: server.create_auth_key("alice", &["--reusable"]).unwrap(),
            nodes: Box::new(|| rustscale_nodes(&server)),
            expire: Box::new(|id| {
                server.expire_node(id).unwrap();
            }),
            logs: Box::new(|| server.logs()),
        };
        log_out_expire_and_return(&net, &control)
    });

    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    let user = hs.create_user("alice").unwrap();
    let control = Control {
        login_server: hs.login_server(),
        key: hs.create_auth_key(user).unwrap(),
        nodes: Box::new(|| headscale_nodes(&hs)),
        expire: Box::new(|id| hs.expire_node(id).unwrap()),
        logs: Box::new(|| hs.logs()),
    };
    let theirs = log_out_expire_and_return(&net, &control);
    let ours = ours.join().unwrap();

    assert_eq!(ours, theirs);
    assert_eq!(
        ours,
        serde_json::json!({
            // Peers go on being told about a node whose key expired, and
            // their clients stop talking to it.
            "peer after logout": "listed as expired, offline",
            "peer after nodes expire": "listed as expired, offline",
            "logged-out node kept": true,
            "logged-out node expired": true,
            "expired node expired": true,
            "nodes while both are out": 3,
            "nodes after both returned": 3,
            "same nodes after logging in again": true,
            "same addresses after logging in again": true,
            "expired after logging in again": false,
        })
    );
}

/// `tailscale up --force-reauth` on a node that is logged in, with
/// nobody there to approve it at first. Returns what could be observed.
fn force_a_new_login(
    net: &Network,
    login_server: &str,
    approve: &dyn Fn(&str),
    nodes: &dyn Fn() -> Vec<Listed>,
    logs: &dyn Fn() -> String,
) -> serde_json::Value {
    let a = TailscaleNode::start(net, "node-a").unwrap();
    // By address, as in `join_by_address`: the client logs in twice.
    let login_server = &a.with_address(login_server).unwrap();
    let login = || {
        a.start_login(login_server, Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()))
    };
    let first_url = login();
    approve(&first_url);
    a.wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let first = nodes();
    let address = a.ipv4().unwrap();

    // Asked to log in again, the client is given a new login URL
    // rather than being let through on the strength of its old key.
    let second_url = login();
    assert_ne!(second_url, first_url);
    // Before 1.90 a client is on its way between two states here, so
    // there is no one state to compare.
    let state_while_waiting = tailscale_is_at_least(90).then(|| a.backend_state().unwrap());
    let nodes_while_waiting = nodes();

    approve(&second_url);
    a.wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let after = nodes();
    serde_json::json!({
        "state while waiting for the new login": state_while_waiting,
        "nodes before, while waiting, after":
            (first.len(), nodes_while_waiting.len(), after.len()),
        "same node": first[0].id == after[0].id,
        "same address": first[0].ipv4 == after[0].ipv4 && a.ipv4().unwrap() == address,
        "expired": (first[0].expired, nodes_while_waiting[0].expired, after[0].expired),
    })
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn forcing_a_new_login_goes_through_the_login_page_as_on_headscale() {
    require_docker!();
    let ours = std::thread::spawn(|| {
        // No expiry, as Headscale has by default.
        let net = Network::create().unwrap();
        let relay = EmbeddedRelay::new().unwrap();
        let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
        let config = format!("[node]\nexpiry = \"0\"\n{}", relay.rustscale_config());
        let server = RustscaleProcess::start(bin, &config).unwrap();
        server.create_user("alice").unwrap();
        force_a_new_login(
            &net,
            &server.login_server(),
            &|url| {
                server.register_node("alice", url).unwrap();
            },
            &|| rustscale_nodes(&server),
            &|| server.logs(),
        )
    });

    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    hs.create_user("alice").unwrap();
    let theirs = force_a_new_login(
        &net,
        &hs.login_server(),
        &|url| hs.register_node("alice", url).unwrap(),
        &|| headscale_nodes(&hs),
        &|| hs.logs(),
    );
    let ours = ours.join().unwrap();
    assert_eq!(ours, theirs);
    assert_eq!(
        ours,
        serde_json::json!({
            // Not checked before 1.90.
            "state while waiting for the new login": tailscale_is_at_least(90).then_some("Running"),
            "nodes before, while waiting, after": [1, 1, 1],
            "same node": true,
            "same address": true,
            "expired": [false, false, false],
        })
    );
}

/// How many batches of log lines a client that has joined
/// `login_server` uploads to Tailscale's log server, here a stand-in,
/// over half a minute in which it keeps doing things it logs. That half
/// minute begins 10 seconds after it has joined.
fn log_uploads_after_joining(net: &Network, login_server: &str, key: &str) -> usize {
    let sink = LogSink::start().unwrap();
    let node = TailscaleNode::start_with_env(net, "node-a", &[&sink.client_env()]).unwrap();
    let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
    assert!(up.success, "{}", up.output);
    // What the client logged before its first map may still be on its way.
    std::thread::sleep(Duration::from_secs(10));
    let before = sink.uploads();
    for round in 0..15 {
        node.set_hostname(&format!("node-a-{round}")).unwrap();
        std::thread::sleep(Duration::from_secs(2));
    }
    sink.uploads() - before
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_subnet_router_and_exit_node_carry_traffic_once_approved() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    // A machine on a network of its own: only the router is on both.
    let lan = Network::create().unwrap();
    let subnet = lan.subnet().unwrap();
    let host = GreetingHost::start(&lan, 8080, "hello-from-the-lan").unwrap();
    let host_ip = host.ip_on(&lan).unwrap();

    let router = TailscaleNode::start_on_networks(&[&net, &lan], "router").unwrap();
    let client = TailscaleNode::start(&net, "client").unwrap();
    join(&server, &router, &key);
    join(&server, &client, &key);
    client.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let router_id = node_id(&server, "router");
    let greeting = || client.read_greeting(&host_ip, host.port(), Duration::from_secs(5));
    let wait = Duration::from_secs(30);

    // Advertised and accepted, but not approved: nothing is routed, and
    // the client does not see an exit node.
    let advertise = format!("--advertise-routes={subnet}");
    router.set(&[&advertise, "--advertise-exit-node"]).unwrap();
    client.set(&["--accept-routes"]).unwrap();
    eventually(&server, wait, || {
        let nodes = server.nodes().unwrap();
        let routes = nodes[0]["advertised_routes"].as_array().unwrap().len();
        (routes == 3)
            .then_some(())
            .ok_or(format!("not advertised yet: {nodes:?}"))
    });
    let peer = client.known_peer("router").unwrap();
    assert_eq!(peer["ExitNodeOption"], false, "{peer:#}");
    assert!(peer["PrimaryRoutes"].is_null(), "{peer:#}");
    assert!(greeting().is_err());
    let listed = server.admin(&["nodes", "list-routes"]).unwrap();
    assert_eq!(listed[0]["approved_routes"], serde_json::json!([]));
    assert_eq!(listed[0]["serving_routes"], serde_json::json!([]));

    // The subnet is approved: the client reaches the machine behind the
    // router.
    let node = server.approve_routes(router_id, &[&subnet]).unwrap();
    assert_eq!(node["serving_routes"], serde_json::json!([subnet]));
    eventually(&server, wait, || {
        greeting().map(drop).map_err(|e| e.to_string())
    });
    assert_eq!(greeting().unwrap(), "hello-from-the-lan");
    let peer = client.known_peer("router").unwrap();
    assert_eq!(
        peer["PrimaryRoutes"],
        serde_json::json!([subnet]),
        "{peer:#}"
    );
    assert_eq!(peer["ExitNodeOption"], false, "{peer:#}");

    // Approval withdrawn: the machine is out of reach again.
    server.approve_routes(router_id, &[]).unwrap();
    eventually(&server, wait, || match greeting() {
        Err(_) => Ok(()),
        Ok(text) => Err(format!("still routed: {text}")),
    });

    // Approved as an exit node only, by naming one of the two exit
    // routes: the client may pick it, and through it reaches the machine
    // although its subnet is not approved.
    let node = server.approve_routes(router_id, &["0.0.0.0/0"]).unwrap();
    assert_eq!(
        node["approved_routes"],
        serde_json::json!(["0.0.0.0/0", "::/0"])
    );
    eventually(&server, wait, || {
        let peer = client.known_peer("router").unwrap();
        (peer["ExitNodeOption"] == true)
            .then_some(())
            .ok_or(format!("not offered as an exit node: {peer:#}"))
    });
    assert!(greeting().is_err());
    // It is also the one the client suggests when asked to choose.
    eventually(&server, wait, || {
        let suggested = client.suggested_exit_node().map_err(|e| e.to_string())?;
        suggested
            .starts_with("router.")
            .then_some(())
            .ok_or(format!("suggested {suggested}"))
    });
    let exit_node = format!("--exit-node={}", router.ipv4().unwrap());
    client.set(&[&exit_node]).unwrap();
    eventually(&server, wait, || {
        greeting().map(drop).map_err(|e| e.to_string())
    });
    assert_eq!(client.known_peer("router").unwrap()["ExitNode"], true);
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_subnet_two_routers_share_fails_over_when_one_disconnects() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let lan = Network::create().unwrap();
    let subnet = lan.subnet().unwrap();
    let host = GreetingHost::start(&lan, 8080, "hello-from-the-lan").unwrap();
    let host_ip = host.ip_on(&lan).unwrap();

    let routers = [
        TailscaleNode::start_on_networks(&[&net, &lan], "router-1").unwrap(),
        TailscaleNode::start_on_networks(&[&net, &lan], "router-2").unwrap(),
    ];
    let client = TailscaleNode::start(&net, "client").unwrap();
    let advertise = format!("--advertise-routes={subnet}");
    for router in &routers {
        join(&server, router, &key);
        router.set(&[&advertise]).unwrap();
    }
    join(&server, &client, &key);
    client.set(&["--accept-routes"]).unwrap();
    client.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    let wait = Duration::from_secs(30);
    eventually(&server, wait, || {
        let nodes = server.nodes().unwrap();
        let advertising =
            |n: &&serde_json::Value| n["advertised_routes"] == serde_json::json!([subnet]);
        (nodes.iter().filter(advertising).count() == 2)
            .then_some(())
            .ok_or(format!("not advertised yet: {nodes:?}"))
    });
    for router in ["router-1", "router-2"] {
        server
            .approve_routes(node_id(&server, router), &[&subnet])
            .unwrap();
    }

    // The router approved first serves the subnet; the other stands by.
    let serving = |hostname: &str| {
        client.known_peer(hostname).unwrap()["PrimaryRoutes"] == serde_json::json!([subnet])
    };
    let greeting = || client.read_greeting(&host_ip, host.port(), Duration::from_secs(5));
    eventually(&server, wait, || {
        greeting().map(drop).map_err(|e| e.to_string())
    });
    assert!(serving("router-1") && !serving("router-2"));

    // It goes away: the other takes the subnet over and traffic flows on.
    let [first, _second] = routers;
    drop(first);
    eventually(&server, Duration::from_secs(60), || {
        serving("router-2")
            .then_some(())
            .ok_or("router-2 has not taken over".to_owned())
    });
    eventually(&server, wait, || {
        greeting().map(drop).map_err(|e| e.to_string())
    });
    let listed = server.admin(&["nodes", "list-routes"]).unwrap();
    assert_eq!(
        listed[0]["serving_routes"],
        serde_json::json!([]),
        "{listed:#}"
    );
    assert_eq!(
        listed[1]["serving_routes"],
        serde_json::json!([subnet]),
        "{listed:#}"
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_shared_subnet_moves_off_a_router_that_stays_connected_but_stops_answering() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!(
        "{}\n[node.routes.ha]\nprobe_interval = \"2s\"\nprobe_timeout = \"1s\"\n",
        relay.rustscale_config()
    );
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let lan = Network::create().unwrap();
    let subnet = lan.subnet().unwrap();
    let host = GreetingHost::start(&lan, 8080, "hello-from-the-lan").unwrap();
    let host_ip = host.ip_on(&lan).unwrap();

    let routers = [
        TailscaleNode::start_on_networks(&[&net, &lan], "router-1").unwrap(),
        TailscaleNode::start_on_networks(&[&net, &lan], "router-2").unwrap(),
    ];
    let client = TailscaleNode::start(&net, "client").unwrap();
    let advertise = format!("--advertise-routes={subnet}");
    for router in &routers {
        join(&server, router, &key);
        router.set(&[&advertise]).unwrap();
    }
    join(&server, &client, &key);
    client.set(&["--accept-routes"]).unwrap();
    client.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    let wait = Duration::from_secs(30);
    eventually(&server, wait, || {
        let nodes = server.nodes().unwrap();
        let advertising =
            |n: &&serde_json::Value| n["advertised_routes"] == serde_json::json!([subnet]);
        (nodes.iter().filter(advertising).count() == 2)
            .then_some(())
            .ok_or(format!("not advertised yet: {nodes:?}"))
    });
    for router in ["router-1", "router-2"] {
        server
            .approve_routes(node_id(&server, router), &[&subnet])
            .unwrap();
    }
    let serving = |hostname: &str| {
        client.known_peer(hostname).unwrap()["PrimaryRoutes"] == serde_json::json!([subnet])
    };
    let greeting = || client.read_greeting(&host_ip, host.port(), Duration::from_secs(5));
    let on_server = |hostname: &str| listed(&server, hostname).unwrap();
    eventually(&server, wait, || {
        greeting().map(drop).map_err(|e| e.to_string())
    });
    assert!(serving("router-1") && !serving("router-2"));

    // Both routers are probed every two seconds from here on. Were their
    // answers not coming in, both would have lost the subnet by now.
    std::thread::sleep(Duration::from_secs(10));
    for router in ["router-1", "router-2"] {
        assert_eq!(on_server(router)["unresponsive"], false, "{router}");
    }
    assert!(serving("router-1") && !serving("router-2"));
    greeting().unwrap();

    // The serving router freezes. Its connection to the server stays
    // open, so it still counts as connected, but it answers nothing:
    // the other takes the subnet over and traffic flows on.
    let [first, _second] = &routers;
    first.container().pause().unwrap();
    eventually(&server, wait, || {
        serving("router-2")
            .then_some(())
            .ok_or("router-2 has not taken over".to_owned())
    });
    let frozen = on_server("router-1");
    assert_eq!(frozen["online"], true, "{frozen:#}");
    assert_eq!(frozen["unresponsive"], true, "{frozen:#}");
    assert_eq!(
        frozen["serving_routes"],
        serde_json::json!([]),
        "{frozen:#}"
    );
    assert_eq!(
        on_server("router-2")["serving_routes"],
        serde_json::json!([subnet])
    );
    assert!(!serving("router-1"));
    eventually(&server, wait, || {
        greeting().map(drop).map_err(|e| e.to_string())
    });

    // It thaws and answers again: it stands by, and the subnet stays
    // with the router that took it over.
    first.container().unpause().unwrap();
    eventually(&server, wait, || {
        (on_server("router-1")["unresponsive"] == false)
            .then_some(())
            .ok_or("router-1 still counts as not answering".to_owned())
    });
    std::thread::sleep(Duration::from_secs(5));
    assert!(serving("router-2") && !serving("router-1"));
    assert_eq!(
        on_server("router-1")["serving_routes"],
        serde_json::json!([])
    );
    greeting().unwrap();
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_see_a_router_the_same_as_under_headscale() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let headscale = Headscale::start(&net).unwrap();
    let hs_user = headscale.create_user("alice").unwrap();
    let hs_key = headscale.create_auth_key(hs_user).unwrap();

    // The same router and client on each server. The router offers two
    // subnets and to be an exit node.
    let ours = [
        TailscaleNode::start(&net, "router").unwrap(),
        TailscaleNode::start(&net, "client").unwrap(),
    ];
    let theirs = [
        TailscaleNode::start(&net, "router").unwrap(),
        TailscaleNode::start(&net, "client").unwrap(),
    ];
    for node in &ours {
        join(&server, node, &key);
    }
    for node in &theirs {
        let up = node
            .up(&headscale.login_server(), &hs_key, Duration::from_secs(60))
            .unwrap();
        assert!(up.success, "{}\n{}", up.output, headscale.logs());
    }
    for [router, client] in [&ours, &theirs] {
        router
            .set(&[
                "--advertise-routes=10.33.0.0/16,192.168.77.0/24,fd00:33::/64",
                "--advertise-exit-node",
            ])
            .unwrap();
        client.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    }

    // What a client's `tailscale status` says about the router, and the
    // router's about itself, apart from what differs between any two
    // tailnets: the addresses, which are compared by family.
    let seen = |[router, client]: &[TailscaleNode; 2]| {
        let peer = client.known_peer("router").unwrap();
        let own = router.status().unwrap()["Self"].clone();
        let routes = |node: &serde_json::Value| {
            let allowed = node["AllowedIPs"].as_array().cloned().unwrap_or_default();
            // Sorted: Headscale sorts the routes in among the addresses,
            // while rustscale lists the addresses first, as Tailscale's
            // own service does. The order means nothing to a client.
            let mut allowed: Vec<String> = allowed
                .iter()
                .map(|ip| ip.as_str().unwrap().to_owned())
                .map(|ip| match ip.as_str() {
                    ip if ip.ends_with("/32") => "v4-address".to_owned(),
                    ip if ip.ends_with("/128") => "v6-address".to_owned(),
                    route => route.to_owned(),
                })
                .collect();
            allowed.sort();
            serde_json::json!({
                "AllowedIPs": allowed,
                "PrimaryRoutes": node["PrimaryRoutes"],
                "ExitNodeOption": node["ExitNodeOption"],
            })
        };
        serde_json::json!({"peer": routes(&peer), "self": routes(&own)})
    };
    // Compared at each step: nothing approved, a subnet approved ahead
    // of one advertised and one not, an exit node by one route, and
    // everything withdrawn.
    let steps: [&[&str]; 4] = [
        &[],
        &["10.33.0.0/16", "172.30.0.0/24"],
        &["192.168.77.0/24", "fd00:33::/64", "::/0"],
        &[],
    ];
    let hs_router = headscale.node_id("router").unwrap();
    let our_router = node_id(&server, "router");
    for approved in steps {
        server.approve_routes(our_router, approved).unwrap();
        headscale.approve_routes(hs_router, approved).unwrap();
        eventually(&server, Duration::from_secs(30), || {
            let (ours, theirs) = (seen(&ours), seen(&theirs));
            (ours == theirs).then_some(()).ok_or(format!(
                "with {approved:?} approved, rustscale's clients see {ours:#} and Headscale's {theirs:#}"
            ))
        });
        // And the comparison was of something: the approved routes that
        // are advertised reached the client.
        let peer = seen(&ours)["peer"].clone();
        for route in approved.iter().filter(|r| !r.starts_with("172.30.")) {
            let allowed = peer["AllowedIPs"].as_array().unwrap();
            assert!(
                allowed.iter().any(|ip| ip == route),
                "{route} missing: {peer:#}"
            );
        }
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_upload_no_logs_to_tailscale_unless_the_server_leaves_them_on() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let join_rustscale = |config: &str| {
        let config = format!("{config}\n{}", relay.rustscale_config());
        let server = RustscaleProcess::start(bin, &config).unwrap();
        server.create_user("alice").unwrap();
        let key = server.create_auth_key("alice", &[]).unwrap();
        log_uploads_after_joining(&net, &server.login_server(), &key)
    };

    // Left on, the client keeps uploading, which also shows that this
    // test would see uploads if there were any.
    assert!(join_rustscale("[logtail]\nenabled = true") > 0);
    assert_eq!(join_rustscale(""), 0);

    // Headscale's clients are as quiet by default.
    let hs = Headscale::start(&net).unwrap();
    let user = hs.create_user("alice").unwrap();
    let key = hs.create_auth_key(user).unwrap();
    assert_eq!(log_uploads_after_joining(&net, &hs.login_server(), &key), 0);
}

/// What two clients that may only talk through a relay report.
#[derive(Debug, PartialEq, Eq)]
struct Relayed {
    /// The relay each client calls home is the server's own.
    home_is_the_servers_relay: bool,
    /// STUN told the client its address (`UDP` in `tailscale netcheck`).
    udp: bool,
    /// The client measured its latency to the server's relay region.
    measured_latency: bool,
    /// Pings are answered, every one of them through the relay.
    pings_through_relay: usize,
    /// What a TCP connection to the peer read: WireGuard through the relay.
    greeting: String,
}

/// Join two clients that never talk directly and see what they make of
/// the relay with region `id` and `code`.
fn relayed(net: &Network, id: u32, code: &str, join: &dyn Fn(&TailscaleNode)) -> Relayed {
    let a = TailscaleNode::start_relay_only(net, "node-a").unwrap();
    let b = TailscaleNode::start_relay_only(net, "node-b").unwrap();
    join(&a);
    join(&b);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    let home = |node: &TailscaleNode| node.status().unwrap()["Self"]["Relay"] == code;
    let netcheck = a.netcheck().unwrap();
    let b_ip = b.ipv4().unwrap();
    // The first ping can go out before the peer's relay connection is
    // up; the ones counted below follow that one.
    let ping = [
        "tailscale",
        "ping",
        "--until-direct=false",
        "-c",
        "5",
        &b_ip,
    ];
    a.container().exec(&ping).unwrap();
    let pings = a
        .container()
        .exec_ok(&ping)
        .unwrap_or_else(|e| panic!("{e}\nClient log:\n{}", a.container().logs()));
    let via = format!("via DERP({code})");
    assert!(
        pings.lines().all(|line| line.contains(&via)),
        "a ping took another way:\n{pings}"
    );
    b.serve_greeting(8080, "hello-through-the-relay").unwrap();
    let greeting = a
        .read_greeting(&b_ip, 8080, Duration::from_secs(20))
        .unwrap_or_else(|e| panic!("{e}\nClient log:\n{}", a.container().logs()));
    Relayed {
        home_is_the_servers_relay: home(&a) && home(&b),
        udp: netcheck["UDP"] == true,
        measured_latency: netcheck["PreferredDERP"] == id
            && netcheck["RegionLatency"][id.to_string()].is_number(),
        pings_through_relay: pings.lines().filter(|line| line.contains("pong")).count(),
        greeting,
    }
}

/// With the server serving HTTPS itself, clients use its relay the way
/// they use any relay outside tests: over TLS, checking the server's
/// certificate, with nothing in front of the server.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_use_the_embedded_relay_over_the_servers_own_tls() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start_with_tls(bin, &relay.rustscale_config()).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let ca = server.ca_file().unwrap();

    let a = TailscaleNode::start_relay_only_over_tls(&net, "node-a", ca).unwrap();
    let b = TailscaleNode::start_relay_only_over_tls(&net, "node-b", ca).unwrap();
    join(&server, &a, &key);
    join(&server, &b, &key);
    a.wait_for_peers(1, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    for node in [&a, &b] {
        let status = node.status().unwrap();
        assert_eq!(
            status["Self"]["Relay"],
            EmbeddedRelay::REGION_CODE,
            "{status:#}"
        );
    }

    let b_ip = b.ipv4().unwrap();
    let ping = [
        "tailscale",
        "ping",
        "--until-direct=false",
        "-c",
        "5",
        &b_ip,
    ];
    a.container().exec(&ping).unwrap();
    let pings = a.container().exec_ok(&ping).unwrap_or_else(|e| {
        panic!(
            "{e}\nServer log:\n{}\nClient log:\n{}",
            server.logs(),
            a.container().logs()
        )
    });
    let via = format!("via DERP({})", EmbeddedRelay::REGION_CODE);
    assert_eq!(
        pings.lines().filter(|line| line.contains(&via)).count(),
        5,
        "{pings}"
    );
    b.serve_greeting(8080, "hello-over-tls").unwrap();
    let greeting = a
        .read_greeting(&b_ip, 8080, Duration::from_secs(20))
        .unwrap();
    assert_eq!(greeting, "hello-over-tls");
}

/// The server's own relay and STUN server are all two nodes need: with
/// no other relay announced and no direct path allowed, they find their
/// address, make the relay their home, and reach each other through it,
/// exactly as two nodes of a Headscale with its embedded relay do.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn nodes_reach_each_other_through_the_embedded_relay_as_under_headscale() {
    require_docker!();
    let (net, relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let ours = relayed(
        &net,
        EmbeddedRelay::REGION_ID,
        EmbeddedRelay::REGION_CODE,
        &|node| join(&server, node, &key),
    );
    assert_eq!(
        ours,
        Relayed {
            home_is_the_servers_relay: true,
            udp: true,
            measured_latency: true,
            pings_through_relay: 5,
            greeting: "hello-through-the-relay".into(),
        },
        "STUN port {}\nServer log:\n{}",
        relay.stun_port(),
        server.logs()
    );

    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    let user = hs.create_user("alice").unwrap();
    let key = hs.create_auth_key(user).unwrap();
    let theirs = relayed(&net, 999, "hs", &|node| {
        let up = node
            .up(&hs.login_server(), &key, Duration::from_secs(60))
            .unwrap();
        assert!(up.success, "{}\n{}", up.output, hs.logs());
    });
    assert_eq!(ours, theirs);
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn the_policy_approves_a_tagged_routers_subnet_without_an_administrator() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let lan = Network::create().unwrap();
    let subnet = lan.subnet().unwrap();
    let host = GreetingHost::start(&lan, 8080, "hello-from-the-lan").unwrap();
    let host_ip = host.ip_on(&lan).unwrap();
    let policy = |approvers: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:router": ["alice@"]}},
                "acls": [{{"action": "accept", "src": ["*"], "dst": ["*:*"]}}],
                "autoApprovers": {approvers},
            }}"#
        )
    };
    // Only the subnet at first, and only for routers.
    server
        .set_policy(&policy(&format!(
            r#"{{"routes": {{"{subnet}": ["tag:router"]}}}}"#
        )))
        .unwrap();
    let plain = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:router"])
        .unwrap();

    let router = TailscaleNode::start_on_networks(&[&net, &lan], "router").unwrap();
    let impostor = TailscaleNode::start(&net, "impostor").unwrap();
    let client = TailscaleNode::start(&net, "client").unwrap();
    join(&server, &router, &tagged);
    join(&server, &impostor, &plain);
    join(&server, &client, &plain);
    client.set(&["--accept-routes"]).unwrap();
    client.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    let wait = Duration::from_secs(30);
    let greeting = || client.read_greeting(&host_ip, host.port(), Duration::from_secs(5));
    let routes = |hostname: &str, field: &str| {
        let nodes = server.nodes().unwrap();
        let node = nodes.iter().find(|n| n["hostname"] == hostname).unwrap();
        node[field].clone()
    };

    // Both offer the subnet and to be an exit node. Nobody approves
    // anything by hand.
    let advertise = format!("--advertise-routes={subnet}");
    for node in [&router, &impostor] {
        node.set(&[&advertise, "--advertise-exit-node"]).unwrap();
    }
    eventually(&server, wait, || {
        let advertised = routes("impostor", "advertised_routes");
        (advertised.as_array().unwrap().len() == 3)
            .then_some(())
            .ok_or(format!("the impostor has not advertised: {advertised}"))
    });

    // The router's subnet is approved by the policy and carries traffic;
    // the untagged node's same offer is not, nor is either exit node.
    eventually(&server, wait, || {
        greeting().map(drop).map_err(|e| e.to_string())
    });
    assert_eq!(
        routes("router", "approved_routes"),
        serde_json::json!([subnet])
    );
    assert_eq!(routes("impostor", "approved_routes"), serde_json::json!([]));
    assert_eq!(
        client.known_peer("router").unwrap()["PrimaryRoutes"],
        serde_json::json!([subnet])
    );
    assert!(client.known_peer("impostor").unwrap()["PrimaryRoutes"].is_null());
    assert_eq!(
        client.known_peer("router").unwrap()["ExitNodeOption"],
        false
    );

    // The policy changes to approve routers as exit nodes: the router
    // already offering becomes one without reporting anything again.
    server
        .set_policy(&policy(&format!(
            r#"{{"routes": {{"{subnet}": ["tag:router"]}}, "exitNode": ["tag:router"]}}"#
        )))
        .unwrap();
    eventually(&server, wait, || {
        let peer = client.known_peer("router").unwrap();
        (peer["ExitNodeOption"] == true)
            .then_some(())
            .ok_or(format!("not offered as an exit node: {peer:#}"))
    });
    assert_eq!(
        client.known_peer("impostor").unwrap()["ExitNodeOption"],
        false
    );
    assert_eq!(routes("impostor", "approved_routes"), serde_json::json!([]));
}

/// Join a node with an ordinary pre-auth key and another with a tagged
/// one, and say whether each client is told its key expires.
fn key_expiry_by_kind_of_key(
    net: &Network,
    login_server: &str,
    key: &str,
    tagged_key: &str,
    logs: &dyn Fn() -> String,
) -> serde_json::Value {
    let expires = |hostname: &str, key: &str| {
        let node = TailscaleNode::start(net, hostname).unwrap();
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(up.success, "{}\nServer log:\n{}", up.output, logs());
        let status = node.status().unwrap();
        // Clients report no expiry as none at all or as the year 1.
        let expiry = status["Self"]["KeyExpiry"].as_str().unwrap_or_default();
        !expiry.is_empty() && !expiry.starts_with("0001-")
    };
    serde_json::json!({
        "key of a user's node expires": expires("laptop", key),
        "key of a tagged node expires": expires("server", tagged_key),
    })
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn nodes_joined_with_a_key_expire_unless_tagged_as_on_headscale() {
    require_docker!();
    const POLICY: &str = r#"{
        "tagOwners": {"tag:server": []},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
    }"#;

    // rustscale with its default expiry of 180 days.
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.set_policy(POLICY).unwrap();
    let ours = key_expiry_by_kind_of_key(
        &net,
        &server.login_server(),
        &server.create_auth_key("alice", &[]).unwrap(),
        &server
            .create_auth_key("alice", &["--tag", "tag:server"])
            .unwrap(),
        &|| server.logs(),
    );
    let nodes = server.nodes().unwrap();
    let listed = |hostname: &str| {
        let node = nodes.iter().find(|n| n["hostname"] == hostname);
        node.unwrap_or_else(|| panic!("no {hostname} in {nodes:?}"))
            .clone()
    };
    assert!(listed("laptop")["key_expiry"].is_string(), "{nodes:?}");
    assert!(listed("server").get("key_expiry").is_none(), "{nodes:?}");

    // Headscale told to expire keys after as long.
    let net = Network::create().unwrap();
    let hs = Headscale::start_with_node_expiry(&net, "180d").unwrap();
    let user = hs.create_user("alice").unwrap();
    let theirs = key_expiry_by_kind_of_key(
        &net,
        &hs.login_server(),
        &hs.create_auth_key(user).unwrap(),
        &hs.create_tagged_auth_key(user, &["tag:server"]).unwrap(),
        &|| hs.logs(),
    );

    assert_eq!(ours, theirs);
    assert_eq!(
        ours,
        serde_json::json!({
            "key of a user's node expires": true,
            "key of a tagged node expires": false,
        })
    );
}

/// Two people use one machine: the second logs in beside the first, and
/// the first switches back. Returns what could be observed.
fn two_accounts_on_one_machine(
    net: &Network,
    login_server: &str,
    alices_login: &str,
    approve: &dyn Fn(&str, &str),
    nodes: &dyn Fn() -> Vec<Listed>,
    logs: &dyn Fn() -> String,
) -> serde_json::Value {
    let a = TailscaleNode::start(net, "node-a").unwrap();
    // By address, as in `join_by_address`: the client logs in twice.
    let login_server = &a.with_address(login_server).unwrap();
    let running = || {
        a.wait_running(Duration::from_secs(60))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    };
    let url = a
        .start_login(login_server, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    approve("alice", &url);
    running();
    let alices_address = a.ipv4().unwrap();
    let alices = nodes();

    let url = a
        .start_login_as_another_account(login_server, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    approve("bob", &url);
    running();
    let bobs_address = a.ipv4().unwrap();
    let account_after_second_login = a.account().unwrap().0;
    let both = nodes();

    a.switch_account(alices_login).unwrap();
    running();
    let after_switch = nodes();
    let ids = |listed: &[Listed]| listed.iter().map(|node| node.id).collect::<Vec<_>>();
    let addresses = |listed: &[Listed]| {
        let mut all: Vec<_> = listed.iter().map(|node| node.ipv4.clone()).collect();
        all.sort();
        all
    };
    let mut expected = vec![alices_address.clone(), bobs_address.clone()];
    expected.sort();
    serde_json::json!({
        "nodes after each step": (alices.len(), both.len(), after_switch.len()),
        "the first node is kept": ids(&both).contains(&alices[0].id),
        "each has an address of its own": bobs_address != alices_address,
        "the server lists both addresses": addresses(&both) == expected,
        "account after the second login": account_after_second_login,
        "account after switching back": a.account().unwrap().0,
        "address after switching back is the first": a.ipv4().unwrap() == alices_address,
        "nodes are the same after switching back": ids(&after_switch) == ids(&both),
        "any expired": after_switch.iter().any(|node| node.expired),
    })
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn another_user_on_the_same_machine_gets_a_second_node_as_on_headscale() {
    require_docker!();
    let ours = std::thread::spawn(|| {
        // No expiry, as Headscale has by default.
        let net = Network::create().unwrap();
        let relay = EmbeddedRelay::new().unwrap();
        let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
        let config = format!("[node]\nexpiry = \"0\"\n{}", relay.rustscale_config());
        let server = RustscaleProcess::start(bin, &config).unwrap();
        server.create_user("alice").unwrap();
        server.create_user("bob").unwrap();
        two_accounts_on_one_machine(
            &net,
            &server.login_server(),
            "alice@local",
            &|user, url| {
                server.register_node(user, url).unwrap();
            },
            &|| rustscale_nodes(&server),
            &|| server.logs(),
        )
    });

    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    hs.create_user("alice").unwrap();
    hs.create_user("bob").unwrap();
    let theirs = two_accounts_on_one_machine(
        &net,
        &hs.login_server(),
        "alice",
        &|user, url| hs.register_node(user, url).unwrap(),
        &|| headscale_nodes(&hs),
        &|| hs.logs(),
    );
    let mut ours = ours.join().unwrap();
    // Headscale shows a user it created by the bare name.
    for account in [
        "account after the second login",
        "account after switching back",
    ] {
        let login = ours[account].as_str().unwrap();
        ours[account] = login.strip_suffix("@local").unwrap().into();
    }
    assert_eq!(ours, theirs);
    assert_eq!(
        ours,
        serde_json::json!({
            "nodes after each step": [1, 2, 2],
            "the first node is kept": true,
            "each has an address of its own": true,
            "the server lists both addresses": true,
            "account after the second login": "bob",
            "account after switching back": "alice",
            "address after switching back is the first": true,
            "nodes are the same after switching back": true,
            "any expired": false,
        })
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_client_is_told_only_of_the_routes_the_policy_lets_it_use() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let lan = Network::create().unwrap();
    let subnet = lan.subnet().unwrap();
    let host = GreetingHost::start(&lan, 8080, "hello-from-the-lan").unwrap();
    let host_ip = host.ip_on(&lan).unwrap();
    // The router serves the LAN and a second subnet. Alice may use the
    // LAN; Bob may reach the router itself; nobody may use the second.
    server
        .set_policy(&format!(
            r#"{{
                "tagOwners": {{"tag:router": ["alice@"]}},
                "acls": [
                    {{"action": "accept", "src": ["alice@"], "dst": ["{subnet}:*"]}},
                    {{"action": "accept", "src": ["bob@"], "dst": ["tag:router:*"]}},
                ],
                "autoApprovers": {{"routes": {{"{subnet}": ["tag:router"], "10.99.0.0/16": ["tag:router"]}}}},
            }}"#
        ))
        .unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:router"])
        .unwrap();
    let alices = server.create_auth_key("alice", &[]).unwrap();
    let bobs = server.create_auth_key("bob", &[]).unwrap();

    let router = TailscaleNode::start_on_networks(&[&net, &lan], "router").unwrap();
    let alice = TailscaleNode::start(&net, "alice").unwrap();
    let bob = TailscaleNode::start(&net, "bob").unwrap();
    join(&server, &router, &tagged);
    join(&server, &alice, &alices);
    join(&server, &bob, &bobs);
    for client in [&alice, &bob] {
        client.set(&["--accept-routes"]).unwrap();
    }
    router
        .set(&[&format!("--advertise-routes={subnet},10.99.0.0/16")])
        .unwrap();
    let wait = Duration::from_secs(30);

    // Alice is told of the LAN alone, and reaches a host on it.
    eventually(&server, wait, || {
        alice
            .read_greeting(&host_ip, host.port(), Duration::from_secs(5))
            .map(drop)
            .map_err(|e| e.to_string())
    });
    assert_eq!(
        alice.known_peer("router").unwrap()["PrimaryRoutes"],
        serde_json::json!([subnet])
    );

    // Bob has the router as a peer, with no route through it, and does
    // not reach the host.
    bob.wait_for_peers(1, wait).unwrap();
    let seen = bob.known_peer("router").unwrap();
    assert!(seen["PrimaryRoutes"].is_null(), "{seen:#}");
    let allowed = seen["AllowedIPs"].as_array().unwrap();
    assert!(
        allowed
            .iter()
            .all(|ip| ip.as_str().unwrap().ends_with("/32")
                || ip.as_str().unwrap().ends_with("/128")),
        "{seen:#}"
    );
    assert!(
        bob.read_greeting(&host_ip, host.port(), Duration::from_secs(3))
            .is_err()
    );

    // The router itself serves both.
    let own = router.status().unwrap()["Self"].clone();
    assert_eq!(own["PrimaryRoutes"].as_array().unwrap().len(), 2, "{own:#}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_grant_sends_its_sources_through_the_routers_it_names() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let lan = Network::create().unwrap();
    let subnet = lan.subnet().unwrap();
    let host = GreetingHost::start(&lan, 8080, "hello-from-the-lan").unwrap();
    let host_ip = host.ip_on(&lan).unwrap();
    // Two routers serve the LAN. Bob may use it through whichever serves
    // it; Alice only through the second, which stands by for the first.
    server
        .set_policy(&format!(
            r#"{{
                "tagOwners": {{"tag:first": ["alice@"], "tag:second": ["alice@"]}},
                "grants": [
                    {{"src": ["alice@"], "dst": ["{subnet}"], "ip": ["*"], "via": ["tag:second"]}},
                    {{"src": ["bob@"], "dst": ["{subnet}"], "ip": ["*"]}},
                    {{"src": ["bob@"], "dst": ["tag:first", "tag:second"], "ip": ["*"]}},
                ],
                "autoApprovers": {{"routes": {{"{subnet}": ["tag:first", "tag:second"]}}}},
            }}"#
        ))
        .unwrap();
    let key = |tag: &str| server.create_auth_key("alice", &["--tag", tag]).unwrap();
    let (first_key, second_key) = (key("tag:first"), key("tag:second"));
    let alices = server.create_auth_key("alice", &[]).unwrap();
    let bobs = server.create_auth_key("bob", &[]).unwrap();

    let first = TailscaleNode::start_on_networks(&[&net, &lan], "first").unwrap();
    let second = TailscaleNode::start_on_networks(&[&net, &lan], "second").unwrap();
    let alice = TailscaleNode::start(&net, "alice").unwrap();
    let bob = TailscaleNode::start(&net, "bob").unwrap();
    join(&server, &first, &first_key);
    join(&server, &alice, &alices);
    join(&server, &bob, &bobs);
    for client in [&alice, &bob] {
        client.set(&["--accept-routes"]).unwrap();
    }
    let advertise = format!("--advertise-routes={subnet}");
    first.set(&[&advertise]).unwrap();
    let wait = Duration::from_secs(30);

    // While only the first router is there, Bob uses it and Alice has
    // no way to the LAN: the first router is not even her peer.
    eventually(&server, wait, || {
        bob.read_greeting(&host_ip, host.port(), Duration::from_secs(5))
            .map(drop)
            .map_err(|e| e.to_string())
    });
    assert!(alice.peer("first").unwrap().is_none());
    assert!(
        alice
            .read_greeting(&host_ip, host.port(), Duration::from_secs(3))
            .is_err()
    );

    // The second router joins and stands by. Alice is sent through it;
    // Bob stays with the first.
    join(&server, &second, &second_key);
    second.set(&[&advertise]).unwrap();
    eventually(&server, wait, || {
        alice
            .read_greeting(&host_ip, host.port(), Duration::from_secs(5))
            .map(drop)
            .map_err(|e| e.to_string())
    });
    assert_eq!(
        alice.known_peer("second").unwrap()["PrimaryRoutes"],
        serde_json::json!([subnet])
    );
    assert!(alice.peer("first").unwrap().is_none());
    assert_eq!(
        bob.known_peer("first").unwrap()["PrimaryRoutes"],
        serde_json::json!([subnet])
    );
    bob.wait_for_peers(2, wait).unwrap();
    let seen = bob.known_peer("second").unwrap();
    assert!(seen["PrimaryRoutes"].is_null(), "{seen:#}");
    bob.read_greeting(&host_ip, host.port(), Duration::from_secs(5))
        .unwrap();
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_node_sends_files_to_its_users_other_nodes_with_taildrop() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let alice = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    // No policy is set, so nothing has to define the tag.
    let tagged = server
        .create_auth_key("alice", &["--reusable", "--tag", "tag:web"])
        .unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    let c = TailscaleNode::start(&net, "node-c").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    let web2 = TailscaleNode::start(&net, "web2").unwrap();
    join(&server, &a, &alice);
    join(&server, &b, &alice);
    join(&server, &c, &bob);
    join(&server, &web, &tagged);
    join(&server, &web2, &tagged);
    for node in [&a, &b, &web, &web2] {
        node.wait_for_peers(4, Duration::from_secs(30)).unwrap();
    }

    // Files go to the same user's nodes only, as on Tailscale.
    assert_eq!(a.file_targets().unwrap(), ["node-b"]);
    assert_eq!(c.file_targets().unwrap(), [""; 0]);
    // A tagged node is nobody's own: not the user's who registered it,
    // and not another tagged node's.
    let refused = web.file_targets().unwrap_err().to_string();
    assert!(refused.contains("file sharing not enabled"), "{refused}");
    let refused = a.send_file("hello.txt", "hello", "web").unwrap_err();
    assert!(
        refused.to_string().contains("can't send to web"),
        "{refused}"
    );
    let refused = web.send_file("hello.txt", "hello", "node-a").unwrap_err();
    assert!(
        refused.to_string().contains("can't send to node-a"),
        "{refused}"
    );
    let refused = web.send_file("hello.txt", "hello", "web2").unwrap_err();
    assert!(
        refused.to_string().contains("can't send to web2"),
        "{refused}"
    );

    a.send_file("hello.txt", "hello from node-a", "node-b")
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert_eq!(b.receive_file("hello.txt").unwrap(), "hello from node-a");
    let refused = a.send_file("hello.txt", "hello", "node-c").unwrap_err();
    assert!(
        refused.to_string().contains("can't send to node-c"),
        "{refused}"
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn with_taildrop_turned_off_no_node_can_send_files() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let config = format!("[taildrop]\nenabled = false\n{}", relay.rustscale_config());
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    join(&server, &a, &key);
    join(&server, &b, &key);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    let refused = a.file_targets().unwrap_err().to_string();
    assert!(refused.contains("file sharing not enabled"), "{refused}");
    let refused = a
        .send_file("hello.txt", "hello", "node-b")
        .unwrap_err()
        .to_string();
    assert!(refused.contains("can't send to node-b"), "{refused}");
}

/// What Taildrop looks like to the clients of a server: two nodes of one
/// user and one of another join, and each of the three reports whom it
/// may send files to; then the first sends its user's other node a file.
fn taildrop_as_clients_see_it(
    net: &Network,
    login_server: &str,
    alice: &str,
    bob: &str,
) -> (Vec<Vec<String>>, String) {
    let nodes: Vec<TailscaleNode> = ["node-a", "node-b", "node-c"]
        .iter()
        .map(|name| TailscaleNode::start(net, name).unwrap())
        .collect();
    for (node, key) in nodes.iter().zip([alice, alice, bob]) {
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(up.success, "{}", up.output);
    }
    for node in &nodes {
        node.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    }
    let targets = nodes.iter().map(|n| n.file_targets().unwrap()).collect();
    nodes[0].send_file("hello.txt", "hello", "node-b").unwrap();
    (targets, nodes[1].receive_file("hello.txt").unwrap())
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn taildrop_looks_the_same_to_clients_as_on_headscale() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let alice = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    let ours = taildrop_as_clients_see_it(&net, &server.login_server(), &alice, &bob);

    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    let alice = hs
        .create_auth_key(hs.create_user("alice").unwrap())
        .unwrap();
    let bob = hs.create_auth_key(hs.create_user("bob").unwrap()).unwrap();
    let theirs = taildrop_as_clients_see_it(&net, &hs.login_server(), &alice, &bob);

    assert_eq!(ours, theirs);
    let only = |name: &str| vec![name.to_owned()];
    assert_eq!(ours.0, [only("node-b"), only("node-a"), Vec::new()]);
    assert_eq!(ours.1, "hello");
}

type Accounts = ((String, String), std::collections::BTreeMap<String, String>);

/// The account a tagged node reports for itself, and the accounts its
/// user's laptop shows its peers under, after both join a server.
/// `None` when the laptop is never told its peer's account.
fn accounts_with_a_tagged_node(
    net: &Network,
    login_server: &str,
    user_key: &str,
    tagged_key: &str,
) -> Option<Accounts> {
    let laptop = TailscaleNode::start(net, "laptop").unwrap();
    let web = TailscaleNode::start(net, "web").unwrap();
    for (node, key) in [(&laptop, user_key), (&web, tagged_key)] {
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(up.success, "{}", up.output);
    }
    laptop.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    // A client can know a new peer for a moment before it knows the
    // peer's account, and shows none meanwhile. What is compared is
    // the account once the client has it.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let accounts = laptop.peer_accounts().unwrap();
        if accounts.values().all(|account| !account.is_empty()) {
            return Some((web.account().unwrap(), accounts));
        }
        if Instant::now() >= deadline {
            eprintln!("the laptop never learned its peer's account: {accounts:?}");
            return None;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// [`accounts_with_a_tagged_node`] under Headscale.
///
/// Now and then (about one start in twenty on a busy machine, with
/// Headscale 0.29.8) Headscale gives the laptop its tagged peer but
/// never the account the peer is under, not even after the laptop
/// reconnects. Such a Headscale shows nothing to compare with, so a new
/// one is started. rustscale gets no second try.
fn accounts_with_a_tagged_node_on_headscale() -> Accounts {
    for _ in 0..3 {
        let net = Network::create().unwrap();
        let hs = Headscale::start(&net).unwrap();
        let user = hs.create_user("alice").unwrap();
        let alice = hs.create_auth_key(user).unwrap();
        let tagged = hs.create_tagged_auth_key(user, &["tag:web"]).unwrap();
        if let Some(accounts) =
            accounts_with_a_tagged_node(&net, &hs.login_server(), &alice, &tagged)
        {
            return accounts;
        }
    }
    panic!("three Headscales in a row never told the laptop its tagged peer's account");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_tagged_node_is_shown_to_clients_as_a_tagged_device_as_on_headscale() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();
    let ours = accounts_with_a_tagged_node(&net, &server.login_server(), &alice, &tagged)
        .expect("rustscale never told the laptop its tagged peer's account");

    let theirs = accounts_with_a_tagged_node_on_headscale();

    assert_eq!(ours, theirs);
    // Not alice, whose key registered it.
    let (web, as_laptop_sees) = ours;
    assert_eq!(web.0, "tagged-devices");
    assert_eq!(as_laptop_sees["web"], "tagged-devices");
}

/// A key that gives tags and belongs to no user joins a node that is
/// nobody's: clients see it as Headscale's clients see a tagged node,
/// and the server lists it under no user.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_tagged_key_without_a_user_joins_a_tagged_device_as_on_headscale() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let tagged = server.create_tagged_auth_key(&["tag:web"]).unwrap();
    let ours = accounts_with_a_tagged_node(&net, &server.login_server(), &alice, &tagged)
        .expect("rustscale never told the laptop its tagged peer's account");
    let owners: std::collections::BTreeMap<String, serde_json::Value> = server
        .nodes()
        .unwrap()
        .iter()
        .map(|node| {
            let hostname = node["hostname"].as_str().unwrap().to_owned();
            (hostname, node["user"].clone())
        })
        .collect();

    let theirs = accounts_with_a_tagged_node_on_headscale();

    assert_eq!(ours, theirs);
    let (web, as_laptop_sees) = ours;
    assert_eq!(web.0, "tagged-devices");
    assert_eq!(as_laptop_sees["web"], "tagged-devices");
    assert_eq!(owners["laptop"], "alice@local");
    // The administrator is shown that it has no user at all.
    assert_eq!(owners["web"], serde_json::Value::Null);
}

/// Clients ask for tags with `tailscale up --advertise-tags` and users
/// approve them: one who owns the tag, one who does not, and the owner
/// for a tag the policy does not define. `approve` says whether the
/// server let the user approve the device at the login URL. A last
/// client asks for the tag beside `key`, a pre-auth key without tags
/// of the user who does not own it.
fn ask_for_tags(
    net: &Network,
    login_server: &str,
    key: &str,
    approve: &dyn Fn(&str, &str) -> bool,
    nodes: &dyn Fn() -> Vec<Listed>,
    logs: &dyn Fn() -> String,
) -> serde_json::Value {
    let ask = |hostname: &str, tag: &str, user: &str| {
        let node = TailscaleNode::start(net, hostname).unwrap();
        let url = node
            .start_login_asking_for_tags(login_server, &[tag], Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
        (approve(user, &url), node)
    };

    let (approved, server) = ask("server", "tag:server", "alice");
    assert!(approved, "Server log:\n{}", logs());
    server
        .wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let status = server.status().unwrap();
    let expiry = status["Self"]["KeyExpiry"].as_str().unwrap_or_default();

    let (by_another_user, rogue) = ask("rogue", "tag:server", "bob");
    let (undefined_tag, other) = ask("other", "tag:undefined", "alice");
    // Neither is let in, however long it waits.
    std::thread::sleep(Duration::from_secs(10));
    let states = (
        rogue.backend_state().unwrap(),
        other.backend_state().unwrap(),
    );
    assert!(!states.0.contains("Running") && !states.1.contains("Running"));

    let keyed = TailscaleNode::start(net, "keyed").unwrap();
    let with_key = keyed
        .up_asking_for_tags(login_server, key, &["tag:server"], Duration::from_secs(30))
        .unwrap();
    let listed: Vec<String> = nodes().into_iter().map(|node| node.hostname).collect();
    serde_json::json!({
        "tags the client reports": status["Self"]["Tags"],
        "key of the tagged node expires": !expiry.is_empty() && !expiry.starts_with("0001-"),
        "a user who does not own the tag may approve": by_another_user,
        "a tag the policy does not define is given": undefined_tag,
        "a key without the tag gives it": with_key.success,
        "nodes": listed,
    })
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_get_the_tags_they_ask_for_only_from_an_owner_as_on_headscale() {
    require_docker!();
    const POLICY: &str = r#"{
        "tagOwners": {"tag:server": ["alice@"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
    }"#;

    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    server.set_policy(POLICY).unwrap();
    let ours = ask_for_tags(
        &net,
        &server.login_server(),
        &server.create_auth_key("bob", &[]).unwrap(),
        &|user, url| match server.register_node(user, url) {
            Ok(_) => true,
            Err(e) => {
                let e = format!("{e:#}");
                assert!(e.contains("are invalid or not permitted"), "{e}");
                false
            }
        },
        &|| rustscale_nodes(&server),
        &|| server.logs(),
    );
    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    assert_eq!(nodes[0]["tags"], serde_json::json!(["tag:server"]));
    assert!(nodes[0].get("key_expiry").is_none(), "{nodes:?}");

    // Asking for a tag the key gives anyway is not asking for more. The
    // Headscale release compared with here refuses it; Tailscale and
    // Headscale's development branch let it through, as rustscale does.
    let tagged_key = server
        .create_auth_key("alice", &["--tag", "tag:server"])
        .unwrap();
    let same = TailscaleNode::start(&net, "same").unwrap();
    let up = same
        .up_asking_for_tags(
            &server.login_server(),
            &tagged_key,
            &["tag:server"],
            Duration::from_secs(60),
        )
        .unwrap();
    assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());
    let status = same.status().unwrap();
    assert_eq!(status["Self"]["Tags"], serde_json::json!(["tag:server"]));

    // Tags a key may give take the place of the key's own, as on
    // Tailscale and Headscale's development branch; the Headscale
    // release refuses every one of these. A key without tags gives the
    // tags its user owns, a tagged key the tags its own tags own.
    server
        .set_policy(
            r#"{
                "tagOwners": {
                    "tag:server": ["alice@"],
                    "tag:ci": ["alice@"],
                    "tag:deploy": ["tag:ci"],
                    "tag:shared": ["autogroup:tagged"],
                },
                "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
            }"#,
        )
        .unwrap();
    let alices_key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let ci_key = server
        .create_auth_key("alice", &["--reusable", "--tag", "tag:ci"])
        .unwrap();
    let join = |hostname: &str, key: &str, tag: &str| {
        let node = TailscaleNode::start(&net, hostname).unwrap();
        let up = node
            .up_asking_for_tags(&server.login_server(), key, &[tag], Duration::from_secs(60))
            .unwrap();
        (node, up)
    };
    for (hostname, key, tag) in [
        ("owned", &alices_key, "tag:server"),
        ("deploy", &ci_key, "tag:deploy"),
        // `autogroup:tagged` is a key with any tag.
        ("shared", &ci_key, "tag:shared"),
    ] {
        let (node, up) = join(hostname, key, tag);
        assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());
        let status = node.status().unwrap();
        assert_eq!(status["Self"]["Tags"], serde_json::json!([tag]));
    }
    // What the user behind a tagged key owns does not count: alice owns
    // `tag:server`, `tag:ci` does not. Nor is a user's key without tags
    // one of `autogroup:tagged`.
    for (hostname, key, tag) in [
        ("refused", &ci_key, "tag:server"),
        ("untagged", &alices_key, "tag:shared"),
    ] {
        let (_refused, up) = join(hostname, key, tag);
        assert!(!up.success, "{}", up.output);
        let why = format!("requested tags [{tag}] are invalid or not permitted");
        assert!(up.output.contains(&why), "{}", up.output);
    }
    let tagged: Vec<(String, serde_json::Value)> = server
        .nodes()
        .unwrap()
        .iter()
        .map(|node| {
            (
                node["hostname"].as_str().unwrap().to_owned(),
                node["tags"].clone(),
            )
        })
        .collect();
    assert_eq!(
        tagged,
        [
            ("server".to_owned(), serde_json::json!(["tag:server"])),
            ("same".to_owned(), serde_json::json!(["tag:server"])),
            ("owned".to_owned(), serde_json::json!(["tag:server"])),
            ("deploy".to_owned(), serde_json::json!(["tag:deploy"])),
            ("shared".to_owned(), serde_json::json!(["tag:shared"])),
        ]
    );

    let net = Network::create().unwrap();
    let setup = rustscale_harness::HeadscaleSetup {
        policy: Some(POLICY),
        ..Default::default()
    };
    let hs = Headscale::start_with(&net, &setup).unwrap();
    hs.create_user("alice").unwrap();
    let bob = hs.create_user("bob").unwrap();
    let theirs = ask_for_tags(
        &net,
        &hs.login_server(),
        &hs.create_auth_key(bob).unwrap(),
        &|user, url| match hs.register_node(user, url) {
            Ok(()) => true,
            Err(e) => {
                let e = format!("{e:#}");
                assert!(e.contains("are invalid or not permitted"), "{e}");
                false
            }
        },
        &|| headscale_nodes(&hs),
        &|| hs.logs(),
    );
    assert_eq!(
        ours,
        serde_json::json!({
            "tags the client reports": ["tag:server"],
            "key of the tagged node expires": false,
            "a user who does not own the tag may approve": false,
            "a tag the policy does not define is given": false,
            "a key without the tag gives it": false,
            "nodes": ["server"],
        })
    );
    assert_eq!(
        ours, theirs,
        "rustscale (left) and Headscale (right) differ"
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn an_exit_node_looks_up_none_of_the_tailnets_names_for_its_users() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let router = TailscaleNode::start(&net, "router").unwrap();
    let client = TailscaleNode::start(&net, "client").unwrap();
    join(&server, &router, &key);
    join(&server, &client, &key);
    router.set(&["--advertise-exit-node"]).unwrap();
    eventually(&server, Duration::from_secs(30), || {
        let nodes = server.nodes().unwrap();
        let routes = nodes[0]["advertised_routes"].as_array().unwrap().len();
        (routes == 2)
            .then_some(())
            .ok_or(format!("not advertised yet: {nodes:?}"))
    });
    server
        .approve_routes(node_id(&server, "router"), &["0.0.0.0/0"])
        .unwrap();
    eventually(&server, Duration::from_secs(30), || {
        let peer = client.known_peer("router").unwrap();
        (peer["ExitNodeOption"] == true)
            .then_some(())
            .ok_or(format!("not an exit node yet: {peer:#}"))
    });

    // The exit node answers its users' lookups, but not for a name of
    // the tailnet, its own included.
    let name = router.status().unwrap()["Self"]["DNSName"]
        .as_str()
        .unwrap()
        .trim_end_matches('.')
        .to_owned();
    let ask = |name: &str| client.ask_exit_node_for_name("router", name).unwrap();
    let (ours, other) = (ask(&name), ask("elsewhere.example"));
    assert!(ours.contains("RCodeRefused"), "{name}: {ours}");
    // Any other name it tries to look up; there is nobody here to ask.
    assert!(
        other.contains("RCodeNameError"),
        "elsewhere.example: {other}"
    );
}

/// The policy the Taildrive tests run under: alice's devices may share
/// folders, alice reads and writes the share `docs` on them, bob only
/// reads it, and nobody is given the share `private`.
const DRIVE_POLICY: &str = r#"{
    "nodeAttrs": [
        {"target": ["alice@"], "attr": ["drive:share"]},
        {"target": ["*"], "attr": ["drive:access"]},
    ],
    "grants": [
        {"src": ["*"], "dst": ["*"], "ip": ["*"]},
        {
            "src": ["alice@"],
            "dst": ["alice@"],
            "app": {"tailscale.com/cap/drive": [{"shares": ["docs"], "access": "rw"}]},
        },
        {
            "src": ["bob@"],
            "dst": ["alice@"],
            "app": {"tailscale.com/cap/drive": [{"shares": ["docs"], "access": "ro"}]},
        },
    ],
}"#;

/// Alice's `nas` shares two folders with Taildrive; her `laptop` and
/// bob's `guest` then read and write them. Gives what each attempt came
/// to, by what was attempted.
fn taildrive_as_clients_see_it(
    net: &Network,
    login_server: &str,
    alice: &str,
    bob: &str,
) -> std::collections::BTreeMap<String, String> {
    let nodes: Vec<TailscaleNode> = ["nas", "laptop", "guest"]
        .iter()
        .map(|name| TailscaleNode::start(net, name).unwrap())
        .collect();
    for (node, key) in nodes.iter().zip([alice, alice, bob]) {
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(up.success, "{}", up.output);
    }
    for node in &nodes {
        node.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    }
    let (nas, laptop, guest) = (&nodes[0], &nodes[1], &nodes[2]);
    nas.share_folder("docs", "/srv/docs", "hello.txt", "hello-from-the-nas")
        .unwrap();
    nas.share_folder("private", "/srv/private", "diary.txt", "dear-diary")
        .unwrap();

    // The status of an answer, and what it carried when it was a file.
    let outcome = |answer: anyhow::Result<String>| {
        let answer = answer.unwrap();
        let status = answer.split_whitespace().nth(1).unwrap_or_default();
        match answer.split_once("\r\n\r\n") {
            Some((_, body)) if status == "200" => format!("{status} {body}"),
            _ => status.to_owned(),
        }
    };
    let mut seen = std::collections::BTreeMap::new();
    for (who, node) in [("alice", laptop), ("bob", guest)] {
        let mut attempt = |what: &str, method: &str, path: &str, contents: &str| {
            let came_to = outcome(node.taildrive("nas", method, path, contents));
            seen.insert(format!("{who} {what}"), came_to);
        };
        attempt("reads the shared file", "GET", "docs/hello.txt", "");
        let file = format!("docs/from-{who}.txt");
        attempt("writes a file", "PUT", &file, "written");
        attempt("reads what was written", "GET", &file, "");
        attempt("reads a share not given", "GET", "private/diary.txt", "");
    }
    // Bob's device has no `drive:share` attribute: its client refuses
    // to share a folder at all.
    let shared = guest.share_folder("mine", "/srv/mine", "note.txt", "bobs");
    // In the client's own words, which name the missing attribute.
    const NOT_ENABLED: &str =
        "taildrive sharing not enabled, please add the attribute \"drive:share\"";
    let came_to = match shared {
        Ok(()) => "shared".to_owned(),
        Err(e) if format!("{e:#}").contains(NOT_ENABLED) => {
            "refused for want of drive:share".to_owned()
        }
        Err(e) => format!("{e:#}"),
    };
    seen.insert("bob shares a folder".to_owned(), came_to);
    seen
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn folders_shared_with_taildrive_are_read_and_written_as_the_policy_grants() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    server.set_policy(DRIVE_POLICY).unwrap();
    let alice = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    let ours = taildrive_as_clients_see_it(&net, &server.login_server(), &alice, &bob);

    let net = Network::create().unwrap();
    let setup = rustscale_harness::HeadscaleSetup {
        policy: Some(DRIVE_POLICY),
        ..Default::default()
    };
    let hs = Headscale::start_with(&net, &setup).unwrap();
    let alice = hs.create_user("alice").unwrap();
    let bob = hs.create_user("bob").unwrap();
    let (alice, bob) = (
        hs.create_auth_key(alice).unwrap(),
        hs.create_auth_key(bob).unwrap(),
    );
    let theirs = taildrive_as_clients_see_it(&net, &hs.login_server(), &alice, &bob);
    assert_eq!(
        ours, theirs,
        "rustscale (left) and Headscale (right) differ"
    );
    let expected = [
        ("alice reads the shared file", "200 hello-from-the-nas"),
        ("alice writes a file", "201"),
        ("alice reads what was written", "200 written"),
        ("alice reads a share not given", "404"),
        ("bob reads the shared file", "200 hello-from-the-nas"),
        // Bob's grant is to read: nothing of his is written.
        ("bob writes a file", "403"),
        ("bob reads what was written", "404"),
        ("bob reads a share not given", "404"),
        ("bob shares a folder", "refused for want of drive:share"),
    ];
    let expected = expected
        .iter()
        .map(|(what, came_to)| ((*what).to_owned(), (*came_to).to_owned()))
        .collect();
    assert_eq!(ours, expected);
}

/// The policy of the peer relay tests, with `relay_grant` among its
/// grants or nothing in its place.
fn relay_policy(relay_grant: &str) -> String {
    format!(
        r#"{{
            "tagOwners": {{"tag:relay": ["alice@"]}},
            "grants": [
                {{"src": ["*"], "dst": ["*"], "ip": ["*"]}},
                {relay_grant}
            ],
        }}"#
    )
}

/// The kind of path a `tailscale ping` was answered over: `DERP` for
/// the server's relay, `peer-relay` for a peer's.
fn kind_of(path: &str) -> String {
    path.split('(').next().unwrap_or_default().to_owned()
}

/// Alice's devices `a` and `b` and bob's `c` and `d` sit on two networks
/// that do not reach each other; `between`, on both, offers to relay.
/// Gives the kinds of path each pair talks over, first while no grant
/// lets anyone use the relay, then once `set_policy` has been given the
/// policy that grants it to alice alone.
fn peer_relay_as_clients_see_it(
    (left, right): (&Network, &Network),
    login_server: &str,
    (alice, bob, relay): (&str, &str, &str),
    set_policy: &dyn Fn(&str),
) -> Vec<(String, String)> {
    let a = TailscaleNode::start(left, "a").unwrap();
    let b = TailscaleNode::start(right, "b").unwrap();
    let c = TailscaleNode::start(left, "c").unwrap();
    let d = TailscaleNode::start(right, "d").unwrap();
    let between = TailscaleNode::start_on_networks(&[left, right], "between").unwrap();
    for (node, key) in [
        (&a, alice),
        (&b, alice),
        (&c, bob),
        (&d, bob),
        (&between, relay),
    ] {
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(up.success, "{}", up.output);
    }
    for node in [&a, &b, &c, &d] {
        node.wait_for_peers(4, Duration::from_secs(30)).unwrap();
    }
    let alices = || kind_of(&a.ping_path("b").unwrap().unwrap_or_default());
    let bobs = || kind_of(&c.ping_path("d").unwrap().unwrap_or_default());
    // Both pairs talk in every window below, so bob's has had at least
    // as long as alice's to find the relay when their paths are
    // compared.
    let both_for = |time: Duration| {
        let deadline = Instant::now() + time;
        let mut seen = std::collections::BTreeSet::new();
        while Instant::now() < deadline {
            seen.insert((alices(), bobs()));
            std::thread::sleep(Duration::from_secs(2));
        }
        seen.into_iter().collect::<Vec<_>>()
    };

    // The device between them offers to relay, but no grant lets
    // anyone use it.
    between.set(&["--relay-server-port=40000"]).unwrap();
    let mut seen = both_for(Duration::from_secs(20));

    // With the grant alice's pair finds the peer relay and moves to it.
    let grant =
        r#"{"src": ["alice@"], "dst": ["tag:relay"], "app": {"tailscale.com/cap/relay": []}}"#;
    set_policy(&relay_policy(grant));
    let granted = Instant::now();
    while alices() != "peer-relay" {
        assert!(
            granted.elapsed() < Duration::from_secs(60),
            "alice's devices never moved to the peer relay"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    let took = granted.elapsed();
    // The path is the relay's address at the port it was told to use.
    let relayed = a.ping_path("b").unwrap().unwrap_or_default();
    assert!(relayed.contains(":40000:vni:"), "{relayed}");
    // The grant is alice's alone. Bob's pair is watched for as long
    // again as hers took to move, and then some. (One granted device is
    // enough for a pair: it asks the relay for both.)
    seen.extend(both_for(took + Duration::from_secs(20)));
    seen
}

/// Two devices that cannot reach each other directly talk through a
/// third as a peer relay, once it offers to relay and the policy grants
/// them its use; two that are not granted it keep to the server's relay.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn devices_connect_through_a_peer_relay_the_policy_grants_them() {
    require_docker!();
    let (left, _relay, server) = setup();
    let right = Network::create().unwrap();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    server.set_policy(&relay_policy("")).unwrap();
    let alice = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let bob = server.create_auth_key("bob", &["--reusable"]).unwrap();
    let relay = server
        .create_auth_key("alice", &["--tag", "tag:relay"])
        .unwrap();
    let ours = peer_relay_as_clients_see_it(
        (&left, &right),
        &server.login_server(),
        (&alice, &bob, &relay),
        &|policy| server.set_policy(policy).unwrap(),
    );

    let (left, right) = (Network::create().unwrap(), Network::create().unwrap());
    let without = relay_policy("");
    let setup = rustscale_harness::HeadscaleSetup {
        policy: Some(&without),
        ..Default::default()
    };
    let hs = Headscale::start_with(&left, &setup).unwrap();
    hs.join_network(&right).unwrap();
    let (alice, bob) = (
        hs.create_user("alice").unwrap(),
        hs.create_user("bob").unwrap(),
    );
    let relay = hs.create_tagged_auth_key(alice, &["tag:relay"]).unwrap();
    let (alice, bob) = (
        hs.create_auth_key(alice).unwrap(),
        hs.create_auth_key(bob).unwrap(),
    );
    let theirs = peer_relay_as_clients_see_it(
        (&left, &right),
        &hs.login_server(),
        (&alice, &bob, &relay),
        &|policy| hs.set_policy(policy).unwrap(),
    );

    assert_eq!(
        ours, theirs,
        "rustscale (left) and Headscale (right) differ"
    );
    // Alice's pair, then bob's: both on the server's relay without the
    // grant, and only alice's on the peer's with it.
    let pair = |alices: &str, bobs: &str| (alices.to_owned(), bobs.to_owned());
    assert_eq!(ours, [pair("DERP", "DERP"), pair("peer-relay", "DERP")]);
}

/// The value of one series in a scrape, written as it appears there.
fn sample(scrape: &str, series: &str) -> Option<f64> {
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .map(|value| value.parse().unwrap())
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn metrics_show_what_official_clients_did() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let metrics_port = rustscale_harness::free_port().unwrap();
    let config = format!(
        "metrics_listen_addr = \"127.0.0.1:{metrics_port}\"\n{}",
        relay.rustscale_config()
    );
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &config).unwrap();
    let scrape = || {
        let (status, body) = rustscale_harness::http_get(metrics_port, "/metrics")
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
        assert_eq!(status, 200, "{body}");
        body
    };
    let wait_for_connected = |nodes: f64| {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let body = scrape();
            if sample(&body, "rustscale_nodes_connected") == Some(nodes) {
                return body;
            }
            assert!(
                Instant::now() < deadline,
                "never saw {nodes} connected nodes:\n{body}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    };

    // The port clients use does not serve the metrics.
    let (status, _) = rustscale_harness::http_get(server.port(), "/metrics").unwrap();
    assert_eq!(status, 404);
    assert_eq!(sample(&scrape(), "rustscale_nodes_connected"), Some(0.0));

    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    let c = TailscaleNode::start(&net, "node-c").unwrap();
    join(&server, &a, &key);
    join(&server, &b, &key);
    let up = c
        .up(
            &server.login_server(),
            "rskey-auth-000000000000-0000000000000000000000000000000000000000000000000000000000000000",
            Duration::from_secs(15),
        )
        .unwrap();
    assert!(!up.success, "an unknown key was accepted: {}", up.output);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    let body = wait_for_connected(2.0);
    let count = |series: &str| sample(&body, series).unwrap_or(0.0);
    assert_eq!(
        count("rustscale_registrations_total{outcome=\"authorized\"}"),
        2.0,
        "{body}"
    );
    assert!(
        count("rustscale_registrations_total{outcome=\"denied\"}") >= 1.0,
        "{body}"
    );
    // Each node got its own whole map, and what changed when the other
    // joined.
    assert!(
        count("rustscale_map_responses_sent_total{kind=\"full\"}") >= 2.0,
        "{body}"
    );
    assert!(
        count("rustscale_map_responses_sent_total{kind=\"changes\"}") >= 1.0,
        "{body}"
    );
    // Requests are counted where clients make them: the upgrade on the
    // public listener, the rest inside the Noise session.
    for route in [
        "method=\"POST\",path=\"/ts2021\",code=\"101\"",
        "method=\"POST\",path=\"/machine/register\",code=\"200\"",
        "method=\"POST\",path=\"/machine/map\",code=\"200\"",
    ] {
        assert!(
            count(&format!("rustscale_http_requests_total{{{route}}}")) >= 2.0,
            "{route}:\n{body}"
        );
    }
    // What the store was asked to do was timed: a node created for each
    // client that got in, in a transaction that was committed.
    let timed = |operation: &str| {
        let name = "rustscale_store_operation_duration_seconds_count";
        count(&format!("{name}{{operation=\"{operation}\"}}"))
    };
    assert_eq!(timed("create_node"), 2.0, "{body}");
    assert!(timed("commit") >= 2.0, "{body}");
    assert!(timed("list_nodes") >= 1.0, "{body}");
    // No node's name, address or key is in what is served.
    for secret in ["node-a", "100.64.0.", "nodekey:", "mkey:", "rskey", &key] {
        assert!(!body.contains(secret), "{secret} in:\n{body}");
    }

    // A node that goes offline is no longer counted.
    b.container().exec_ok(&["tailscale", "down"]).unwrap();
    wait_for_connected(1.0);
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_are_given_the_attributes_the_policy_targets_at_them() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server
        .admin(&["users", "set-role", "alice", "owner"])
        .unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    join(&server, &laptop, &alice);
    join(&server, &web, &tagged);
    laptop.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let has = |node: &TailscaleNode, attribute: &str| {
        !node.status().unwrap()["Self"]["CapMap"][attribute].is_null()
    };
    assert!(!has(&web, "drive:share"));
    assert_eq!(web.ipv4().unwrap(), "100.64.0.2");

    server
        .set_policy(
            r#"{
                "tagOwners": {"tag:web": ["alice@"]},
                "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
                "nodeAttrs": [
                    {"target": ["tag:web"], "attr": ["drive:share", "disable-ipv4"]},
                    {"target": ["autogroup:member"], "attr": ["drive:access"]},
                    {"target": ["autogroup:admin"], "attr": ["custom:for-admins"]},
                ],
            }"#,
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !(has(&web, "drive:share") && has(&laptop, "drive:access")) {
        assert!(
            Instant::now() < deadline,
            "attributes did not arrive: {:#}\nServer log:\n{}",
            web.status().unwrap()["Self"],
            server.logs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    // Each client has what the policy aimed at it and no more.
    assert!(!has(&web, "drive:access") && !has(&laptop, "drive:share"));
    assert!(has(&web, "disable-ipv4") && !has(&laptop, "disable-ipv4"));
    // Alice is the tailnet's Owner, and Owners are among the admins.
    assert!(has(&laptop, "custom:for-admins") && !has(&web, "custom:for-admins"));

    // The web server lost its IPv4 address, for itself and for its peer,
    // and stays reachable over IPv6.
    let addresses = |status: &serde_json::Value| status["TailscaleIPs"].clone();
    let web_ips = serde_json::json!(["fd7a:115c:a1e0::2"]);
    assert_eq!(addresses(&web.status().unwrap()["Self"]), web_ips);
    let status = laptop.status().unwrap();
    let peer = status["Peer"].as_object().unwrap().values().next().unwrap();
    assert_eq!(addresses(peer), web_ips);
    assert_eq!(
        addresses(&status["Self"]),
        serde_json::json!(["100.64.0.1", "fd7a:115c:a1e0::1"])
    );
    let out = laptop
        .ping("fd7a:115c:a1e0::2")
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert!(out.contains("pong"), "{out}");

    // The administrator is shown the address the web server keeps, and
    // that it is switched off.
    let nodes = server.nodes().unwrap();
    let listed = |hostname: &str| nodes.iter().find(|n| n["hostname"] == hostname).unwrap();
    assert_eq!(listed("web")["ipv4"], "100.64.0.2");
    assert_eq!(listed("web")["ipv4_disabled"], true);
    assert_eq!(listed("laptop")["ipv4"], "100.64.0.1");
    assert!(listed("laptop").get("ipv4_disabled").is_none());
    let table = server.admin_text(&["nodes", "list"]).unwrap();
    assert!(table.contains("100.64.0.2 (off)"), "{table}");
    assert!(!table.contains("100.64.0.1 (off)"), "{table}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_new_device_waits_until_an_administrator_approves_it() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    // New devices are made to wait while the server runs.
    let shown = server.admin_text(&["settings", "show"]).unwrap();
    assert!(shown.contains("false"), "{shown}");
    let set = ["settings", "set", "--device-approval", "true"];
    let shown = server.admin_text(&set).unwrap();
    assert!(shown.contains("true"), "{shown}");
    server.create_user("alice").unwrap();
    let plain = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let approving = server
        .create_auth_key("alice", &["--reusable", "--preapproved"])
        .unwrap();
    let logs = |why: String| -> String { format!("{why}\nServer log:\n{}", server.logs()) };

    // A device with a pre-approved key joins as usual.
    let member = TailscaleNode::start(&net, "member").unwrap();
    join(&server, &member, &approving);

    // One with an ordinary key registers, and then waits: `tailscale up`
    // does not finish, and says where an administrator approves it.
    let newcomer = TailscaleNode::start(&net, "newcomer").unwrap();
    let up = newcomer
        .up(&server.login_server(), &plain, Duration::from_secs(15))
        .unwrap();
    assert!(!up.success, "{}", up.output);
    let approve_at = format!("{}/admin", server.login_server());
    assert!(
        up.output.contains("To approve your machine") && up.output.contains(&approve_at),
        "{}",
        logs(up.output.clone())
    );
    assert_eq!(newcomer.backend_state().unwrap(), "NeedsMachineAuth");
    let said = newcomer.status_text().unwrap();
    assert!(said.contains("not yet approved"), "{said}");
    // The page the client names says how.
    let (status, page) = rustscale_harness::http_get(server.port(), "/admin").unwrap();
    assert_eq!(status, 200);
    assert!(page.contains("rustscale nodes approve"), "{page}");

    // It is registered and connected, and not part of the tailnet:
    // neither device knows of the other.
    let waiting = server
        .admin(&["nodes", "list", "--approved", "false"])
        .unwrap();
    assert_eq!(waiting.as_array().unwrap().len(), 1, "{waiting}");
    assert_eq!(waiting[0]["hostname"], "newcomer");
    assert_eq!(waiting[0]["online"], true, "{waiting}");
    assert!(newcomer.status().unwrap()["Peer"].is_null());
    member
        .wait_for_peer_names(&[], Duration::from_secs(5))
        .unwrap();
    let member_ip = member.ipv4().unwrap();
    assert!(newcomer.ping(&member_ip).is_err());

    // Approved, it starts working without logging in again.
    let id = node_id(&server, "newcomer").to_string();
    let approved = server.admin(&["nodes", "approve", "--identifier", &id]);
    assert_eq!(approved.unwrap()["approved"], true);
    newcomer
        .wait_running(Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{}", logs(e.to_string())));
    newcomer.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    member.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let out = newcomer
        .ping(&member_ip)
        .unwrap_or_else(|e| panic!("{}", logs(e.to_string())));
    assert!(out.contains("pong"), "{out}");
    let out = member.ping(&newcomer.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");

    // The approval taken back, it waits again and is gone for the other.
    let unapproved = server.admin(&["nodes", "unapprove", "--identifier", &id]);
    assert_eq!(unapproved.unwrap()["approved"], false);
    newcomer
        .wait_for_state("NeedsMachineAuth", Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{}", logs(e.to_string())));
    member
        .wait_for_peer_names(&[], Duration::from_secs(30))
        .unwrap();
    assert!(member.ping(&newcomer.ipv4().unwrap_or_default()).is_err());

    // Approved once more, the two reach each other again.
    let approved = server.admin(&["nodes", "approve", "--identifier", &id]);
    assert_eq!(approved.unwrap()["approved"], true);
    newcomer
        .wait_running(Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{}", logs(e.to_string())));
    member.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let out = member
        .ping(&newcomer.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{}", logs(e.to_string())));
    assert!(out.contains("pong"), "{out}");

    // Switched off while the server runs, the next new device joins at
    // once with the ordinary key.
    let set = ["settings", "set", "--device-approval", "false"];
    let shown = server.admin_text(&set).unwrap();
    assert!(shown.contains("false"), "{shown}");
    let late = TailscaleNode::start(&net, "late").unwrap();
    join(&server, &late, &plain);
    late.wait_for_peers(2, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{}", logs(e.to_string())));
    let out = late
        .ping(&member_ip)
        .unwrap_or_else(|e| panic!("{}", logs(e.to_string())));
    assert!(out.contains("pong"), "{out}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_client_asked_to_update_starts_updating_itself() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let plain = TailscaleNode::start(&net, "plain").unwrap();
    let allows = TailscaleNode::start(&net, "allows").unwrap();
    // The update itself is Tailscale's: the client fetches it from
    // Tailscale's package server. The test is about being asked, so the
    // client is kept from reaching that server and its update fails
    // after it started.
    allows.block_host("pkgs.tailscale.com").unwrap();
    join(&server, &plain, &key);
    join(&server, &allows, &key);
    plain.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let update = |name: &str| {
        let id = node_id(&server, name).to_string();
        server.admin(&["nodes", "update-client", &id])
    };
    let asked = |node: &TailscaleNode| node.container().logs().contains("c2n: POST /update");

    // Both report the version they run; neither is updating.
    for name in ["plain", "allows"] {
        let node = listed(&server, name).unwrap();
        let version = node["client_version"].as_str().unwrap();
        assert!(version.starts_with("1."), "{name} runs {version}");
        assert_eq!(node["client_updating"], false);
    }

    // A device that has not allowed remote updates is not even asked.
    for name in ["plain", "allows"] {
        let refused = update(name).unwrap_err().to_string();
        assert!(
            refused.contains("does not allow remote updates"),
            "{refused}"
        );
    }
    assert!(!asked(&plain) && !asked(&allows));

    // Its owner allows them on the device; the server learns of it from
    // the client and then asks.
    allows.set(&["--auto-update"]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let started = loop {
        match update("allows") {
            Ok(node) => break node,
            Err(e) if Instant::now() < deadline => {
                assert!(e.to_string().contains("does not allow"), "{e}");
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => panic!("{e}\nServer log:\n{}", server.logs()),
        }
    };
    assert_eq!(started["hostname"], "allows");
    assert_eq!(started["client_updating"], true);
    // The client ran its own update command, as `tailscale update` does.
    wait_until(
        "the client runs its update",
        Duration::from_secs(30),
        &server,
        || allows.container().logs().contains("tailscale update --yes"),
    );
    assert!(asked(&allows) && !asked(&plain));
    assert_eq!(listed(&server, "allows").unwrap()["client_updating"], true);
    assert_eq!(listed(&server, "plain").unwrap()["client_updating"], false);
    // The table a person reads says the same, each under its heading.
    let table = server.admin_text(&["nodes", "list"]).unwrap();
    let mut lines = table.lines();
    let header = lines.next().unwrap();
    let column = header.find("CLIENT").expect("a CLIENT column");
    assert!(header.ends_with("TAGS"), "{table}");
    let version = started["client_version"].as_str().unwrap();
    for line in lines {
        let (updating, plain) = (format!("{version} (updating)"), line.contains(" plain "));
        assert_eq!(line[column..].starts_with(&updating), !plain, "{table}");
        assert!(line[column..].starts_with(version), "{table}");
    }

    // A device that is not connected cannot be asked.
    allows.down().unwrap();
    wait_until(
        "the node is offline",
        Duration::from_secs(30),
        &server,
        || listed(&server, "allows").unwrap()["online"] == false,
    );
    let refused = update("allows").unwrap_err().to_string();
    assert!(refused.contains("is not connected"), "{refused}");
}

/// Serve `body` as JSON to every request on a port of this machine, for
/// as long as the test runs, and return the URL.
fn serve_json(body: &'static str) -> (String, Arc<AtomicUsize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://{}/stable/?mode=json",
        listener.local_addr().unwrap()
    );
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // The request fits one read: it has no body.
            let _ = stream.read(&mut [0; 4096]);
            let sent = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            if sent.and_then(|()| stream.flush()).is_ok() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    (url, served)
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_client_older_than_the_newest_listed_is_shown_as_out_of_date() {
    require_docker!();
    let net = Network::create().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    // A server that reads `list` as the list of newest clients, with one
    // client joined to it, and how the server lists that client. Each
    // server has a relay of its own and is gone when the call returns.
    let listed_under = |looks: bool, list: &'static str, out_of_date: bool| {
        let relay = EmbeddedRelay::new().unwrap();
        let (url, served) = serve_json(list);
        let config = format!(
            "{}\n[auto_update]\ncheck_client_versions = {looks}\n\
             client_versions_url = {url:?}\n",
            relay.rustscale_config(),
        );
        let server = RustscaleProcess::start(bin, &config).unwrap();
        // A server that looks has the list before any client joins, so
        // what it says of the client below is said knowing the list.
        if looks {
            wait_until(
                "the list is asked for",
                Duration::from_secs(30),
                &server,
                || served.load(Ordering::SeqCst) >= 1,
            );
        }
        server.create_user("alice").unwrap();
        let key = server.create_auth_key("alice", &[]).unwrap();
        let node = TailscaleNode::start(&net, "device").unwrap();
        join(&server, &node, &key);
        if out_of_date {
            wait_until("the list is read", Duration::from_secs(30), &server, || {
                listed(&server, "device").unwrap()["update_available"] == true
            });
        }
        let table = server.admin_text(&["nodes", "list"]).unwrap();
        let node = listed(&server, "device").unwrap();
        assert!(
            !server
                .logs()
                .contains("reading the newest Tailscale clients failed"),
            "{}",
            server.logs()
        );
        // A server told not to look never asks, however long it runs.
        assert_eq!(served.load(Ordering::SeqCst) >= 1, looks);
        (node, table)
    };

    // A list that names a newer client for Linux than any there is: the
    // client in the container, whatever its version, is behind it.
    let all_newer = r#"{"TarballsVersion": "999.0.0", "MSIsVersion": "999.0.0"}"#;
    let (node, table) = listed_under(true, all_newer, true);
    let version = node["client_version"].as_str().unwrap();
    assert!(
        table.contains(&format!("{version} (update available)")),
        "{table}"
    );

    // A list whose newest Linux client is older than the one running,
    // and one that names a newer client for Windows only: nothing to
    // update.
    for list in [
        r#"{"TarballsVersion": "1.0.0"}"#,
        r#"{"MSIsVersion": "999.0.0"}"#,
    ] {
        let (node, table) = listed_under(true, list, false);
        assert_eq!(node["update_available"], false, "{list}");
        assert!(node["client_version"].is_string());
        assert!(!table.contains("update available"), "{table}");
    }

    // Told not to look, the server knows of no newer client.
    let (node, _) = listed_under(false, all_newer, false);
    assert_eq!(node["update_available"], false);
}

/// A policy's `derpMap` decides the relays clients use. It takes the
/// configured region out and announces the same relay as a region of
/// its own: clients make that their relay and reach each other through
/// it, and follow when the policy changes the region.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_use_the_relays_the_policy_sets() {
    require_docker!();
    let (net, relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    // The server's relay, announced by the policy under another region.
    let url = server.login_server();
    let (host, port) = url
        .trim_start_matches("http://")
        .split_once(':')
        .expect("a host and a port");
    let policy = |code: &str| {
        format!(
            r#"{{
                "derpMap": {{"Regions": {{
                    "{configured}": null,
                    "900": {{
                        "RegionID": 900, "RegionCode": "{code}", "RegionName": "Set in the policy",
                        "Nodes": [{{"Name": "900a", "RegionID": 900, "HostName": "{host}",
                                   "DERPPort": {port}, "STUNPort": {stun}}}],
                    }},
                }}}},
            }}"#,
            configured = EmbeddedRelay::REGION_ID,
            stun = relay.stun_port(),
        )
    };
    server.set_policy(&policy("policy")).unwrap();

    // Clients do not finish `tailscale up` without a relay, and the
    // configured one is not announced: the policy's is the one they use.
    let a = TailscaleNode::start_relay_only(&net, "node-a").unwrap();
    let b = TailscaleNode::start_relay_only(&net, "node-b").unwrap();
    join(&server, &a, &key);
    join(&server, &b, &key);
    a.wait_for_peers(1, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let home_relay = |node: &TailscaleNode| node.status().unwrap()["Self"]["Relay"].clone();
    let both_on = |code: &str| {
        wait_until(
            &format!("both clients make {code:?} their relay"),
            Duration::from_secs(100),
            &server,
            || home_relay(&a) == code && home_relay(&b) == code,
        );
    };
    both_on("policy");

    let b_ip = b.ipv4().unwrap();
    let ping = [
        "tailscale",
        "ping",
        "--until-direct=false",
        "-c",
        "5",
        &b_ip,
    ];
    let pings_via = |code: &str| {
        // The first relayed ping can time out while the path warms up.
        a.container().exec(&ping).unwrap();
        let pings = a.container().exec_ok(&ping).unwrap_or_else(|e| {
            panic!(
                "{e}\nServer log:\n{}\nClient log:\n{}",
                server.logs(),
                a.container().logs()
            )
        });
        let via = format!("via DERP({code})");
        assert_eq!(
            pings.lines().filter(|line| line.contains(&via)).count(),
            5,
            "{pings}"
        );
    };
    pings_via("policy");

    // The policy changes its region: connected clients learn it without
    // reconnecting.
    server.set_policy(&policy("changed")).unwrap();
    both_on("changed");
    pings_via("changed");

    // A section Tailscale would refuse is refused in its words and
    // changes nothing.
    let err = server
        .set_policy(r#"{"derpMap": {"OmitDefaultRegions": true}}"#)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("OmitDefaultRegions specified but no custom DERP regions specified"),
        "{err}"
    );
    assert_eq!(
        server.policy().unwrap().as_deref(),
        Some(policy("changed").as_str())
    );
    assert_eq!(home_relay(&a), "changed");
}

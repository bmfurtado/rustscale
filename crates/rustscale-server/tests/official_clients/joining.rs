//! Joining a tailnet, and being refused.

use super::*;

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn two_nodes_register_with_preauth_key_and_ping() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    server.join(&a, &key);
    server.join(&b, &key);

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
    let relay = start_relay!(&net).unwrap();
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
    server.join(&a, &key);
    server.join(&b, &key);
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
fn clients_register_and_ping_through_a_reverse_proxy_that_serves_https() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    // Where Docker gives containers their addresses, the proxy among them.
    let config = format!(
        "trusted_proxies = [\"10.0.0.0/8\", \"172.16.0.0/12\", \"192.168.0.0/16\"]\n{}",
        relay.rustscale_config()
    );
    let server = RustscaleProcess::start_behind_https(bin, &config).unwrap();
    assert!(server.login_server().starts_with("https://"));
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    // A client that does not know the certificate authority refuses
    // to talk to the server, so the ones below do check the certificate.
    let stranger = TailscaleNode::start(&net, "stranger").unwrap();
    let up = stranger
        .up(&server.login_server(), &key, Duration::from_secs(20))
        .unwrap();
    assert!(!up.success, "{}", up.output);
    assert!(server.nodes().unwrap().is_empty());

    let ca = server.ca_file().unwrap();
    let a = TailscaleNode::start_trusting(&net, "node-a", ca).unwrap();
    let b = TailscaleNode::start_trusting(&net, "node-b", ca).unwrap();
    server.join(&a, &key);
    server.join(&b, &key);
    a.wait_for_peers(1, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let out = a
        .ping(&b.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert!(out.contains("pong"), "{out}");
    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 2, "{nodes:?}");
    assert!(nodes.iter().all(|n| n["online"] == true), "{nodes:?}");
    let logs = server.logs();
    assert!(!logs.contains("not in trusted_proxies"), "{logs}");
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

    server.join(&a, &single_use);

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
    let login_server = server.join_by_address(&peer, &key);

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
    server.wait_until("the container is back", Duration::from_secs(60), || {
        // While the client starts there is nothing to ask yet.
        container
            .status()
            .is_ok_and(|status| status["BackendState"] == "Running")
    });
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
    let login_server = server.join_by_address(&node, &key);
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
    server.wait_until("the login applies the key's tags", wait, || {
        listed(&server, "node-a").unwrap()["tags"] == serde_json::json!(["tag:web"])
    });
    assert_eq!(listed(&server, "node-a").unwrap()["id"], joined["id"]);
    assert_eq!(server.nodes().unwrap().len(), 1);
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
    server.join(&a, &to_expire);
    server.join(&b, &to_delete);

    let keys = server.admin(&["preauthkeys", "list"]).unwrap();
    let id_of = |key: &str| {
        let listed = keys.as_array().unwrap().iter();
        let prefix = key.trim_start_matches("rskey-auth-").split('-').next();
        let found = listed.clone().find(|k| k["prefix"].as_str() == prefix);
        found.unwrap()["id"].as_str().unwrap().to_owned()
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
fn a_new_device_waits_until_an_administrator_approves_it() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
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
    server.join(&member, &approving);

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
    server.join(&late, &plain);
    late.wait_for_peers(2, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{}", logs(e.to_string())));
    let out = late
        .ping(&member_ip)
        .unwrap_or_else(|e| panic!("{}", logs(e.to_string())));
    assert!(out.contains("pong"), "{out}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn without_a_provider_an_administrator_approves_the_login() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    server.create_user("alice").unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let url = a
        .start_login(&server.login_server(), Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));

    // The page tells the user what the administrator has to run.
    let browser = Browser::new(&["host.docker.internal"]).unwrap();
    let page = browser.get(&url).unwrap();
    assert_eq!(page.status, 200, "{}", page.body);
    let key = url.rsplit('/').next().unwrap();
    assert!(
        page.body.contains(&format!(
            "rustscale nodes register --user USERNAME --key {key}"
        )),
        "{}",
        page.body
    );
    assert!(page.body.contains("node-a"), "{}", page.body);
    assert_eq!(a.backend_state().unwrap(), "NeedsLogin");

    assert!(server.register_node("nobody", &url).is_err());
    let node = server.register_node("alice", &url).unwrap();
    assert_eq!(node["hostname"], "node-a");
    a.wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert_eq!(a.account().unwrap().0, "alice@local");
    assert_eq!(a.ipv4().unwrap(), "100.64.0.1");
    // The key worked once.
    assert!(server.register_node("alice", &url).is_err());
}

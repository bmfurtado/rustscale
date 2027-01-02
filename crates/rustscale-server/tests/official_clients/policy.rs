//! What the policy file allows and hands out.

use super::*;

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
    server.join(&laptop, &alice);
    server.join(&phone, &bob);
    server.join(&web, &tagged);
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
    server.join(&laptop, &alice);
    server.join(&phone, &bob);
    server.join(&web, &tagged);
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
fn a_deny_all_default_isolates_nodes_until_a_policy_is_set() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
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
    server.join(&a, &key);
    server.join(&b, &key);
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
    server.join(&laptop, &alice);
    server.join(&web, &tagged);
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
    server.eventually(Duration::from_secs(30), || {
        (has(&web, "drive:share") && has(&laptop, "drive:access"))
            .then_some(())
            .ok_or_else(|| {
                format!(
                    "attributes did not arrive: {:#}",
                    web.status().unwrap()["Self"]
                )
            })
    });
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
fn a_policy_gives_access_by_dns_zone() {
    require_docker!();
    let (net, _relay, server) = setup();
    for zone in ["lisbon", "porto"] {
        server.admin(&["zones", "create", zone]).unwrap();
    }
    let join = |user: &str, name: &str, zone: &str| {
        server.create_user(user).unwrap();
        let key = server.create_auth_key(user, &["--zone", zone]).unwrap();
        let node = TailscaleNode::start(&net, name).unwrap();
        server.join(&node, &key);
        node
    };
    let desk = join("alice", "desk", "lisbon");
    let nas = join("bob", "nas", "lisbon");
    let laptop = join("carol", "laptop", "porto");
    nas.serve_greeting(8080, "lisbon").unwrap();
    let address = nas.ipv4().unwrap();
    let wait = Duration::from_secs(30);

    let policy = |zone: &str| {
        format!(
            r#"{{"acls": [{{"action": "accept", "src": ["zone:{zone}"], "dst": ["zone:lisbon:8080"]}}]}}"#
        )
    };
    let refused = server.set_policy(&policy("faro")).unwrap_err().to_string();
    assert!(refused.contains("zone not found"), "{refused}");
    server.set_policy(&policy("lisbon")).unwrap();
    desk.wait_for_peer_names(&["nas"], wait).unwrap();
    laptop.wait_for_peer_names(&[], wait).unwrap();
    let reach = |from: &TailscaleNode| from.read_greeting(&address, 8080, Duration::from_secs(10));
    assert_eq!(reach(&desk).unwrap(), "lisbon");
    assert!(reach(&laptop).is_err());

    // Access goes with the zone: who moves in has it, who moves out not.
    let place = |name: &str, zone: &str| {
        let nodes = server.nodes().unwrap();
        let node = nodes.iter().find(|node| node["hostname"] == name).unwrap();
        let id = node["id"].to_string();
        server
            .admin(&["nodes", "set-zone", "--identifier", &id, zone])
            .unwrap();
    };
    place("laptop", "lisbon");
    place("desk", "porto");
    desk.wait_for_peer_names(&[], wait).unwrap();
    server.eventually(wait, || match reach(&laptop) {
        Ok(greeting) if greeting == "lisbon" => Ok(()),
        other => Err(format!("{other:?}")),
    });
    assert!(reach(&desk).is_err());

    // One rule for all zones: each reaches its own devices alone.
    server
        .set_policy(
            r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["autogroup:self-zone:8080"]}]}"#,
        )
        .unwrap();
    laptop.wait_for_peer_names(&["nas"], wait).unwrap();
    desk.wait_for_peer_names(&[], wait).unwrap();
    place("nas", "porto");
    desk.wait_for_peer_names(&["nas"], wait).unwrap();
    laptop.wait_for_peer_names(&[], wait).unwrap();
    server.eventually(wait, || match reach(&desk) {
        Ok(greeting) if greeting == "lisbon" => Ok(()),
        other => Err(format!("{other:?}")),
    });
    assert!(reach(&laptop).is_err());
    server.set_policy(&policy("lisbon")).unwrap();

    // The zone cannot be taken from under the policy.
    place("laptop", "porto");
    let refused = server.admin(&["zones", "delete", "lisbon"]).unwrap_err();
    assert!(refused.to_string().contains("policy"), "{refused}");
}

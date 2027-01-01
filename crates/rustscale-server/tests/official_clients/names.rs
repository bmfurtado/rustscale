//! MagicDNS, nameservers and extra records.

use super::*;

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_node_renamed_by_an_administrator_is_found_under_that_name() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    server.join(&laptop, &key);
    server.join(&web, &key);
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
        server.eventually(wait, || done().then_some(()).ok_or(what.to_owned()));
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
fn clients_resolve_each_other_by_magic_dns_name() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    // Two of the three devices call themselves `web`.
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    let twin = TailscaleNode::start(&net, "web").unwrap();
    server.join(&laptop, &key);
    server.join(&web, &key);
    server.join(&twin, &key);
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
    server.eventually(wait, || {
        (laptop.resolve("build-box.rustscale.internal").unwrap() == [web_ip.as_str()])
            .then_some(())
            .ok_or("laptop never learned the new name".to_owned())
    });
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
    server.join(&a, &key);
    server.join(&b, &key);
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
        server.join(node, &key);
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
    server.join(&laptop, &key);
    server.join(&web, &key);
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
    server.join(&impostor, &key);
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
    server.join(&laptop, &key);
    assert_eq!(
        laptop.resolve("grafana.rustscale.internal").unwrap(),
        ["100.64.0.9"]
    );

    // The file changes while the server runs and the client is
    // connected: the client answers with the new address.
    write("100.64.0.10");
    server.eventually(Duration::from_secs(30), || {
        (laptop.resolve("grafana.rustscale.internal").unwrap() == ["100.64.0.10"])
            .then_some(())
            .ok_or("laptop never learned the new record".to_owned())
    });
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
    server.join(&our_node, &key);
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
        server.join(&our_node, &key);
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
    server.join(&our_node, &key);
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
        server.eventually(Duration::from_secs(30), || {
            let dns = our_node.dns_status().unwrap();
            (nextdns(&dns) == sent)
                .then_some(())
                .ok_or_else(|| format!("with {attributes} the client holds {dns:#}"))
        });
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_find_each_other_by_the_dns_zones_they_are_in() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    for zone in ["lisbon", "porto"] {
        server.admin(&["zones", "create", zone]).unwrap();
    }
    // Two devices call themselves `nas`, one at each site. The desk in
    // Porto uses its client as people do, for the whole device.
    let join = |node: TailscaleNode, zone: Option<&str>| {
        server.join(&node, &key);
        let nodes = server.nodes().unwrap();
        let last = nodes.iter().filter_map(|n| n["id"].as_u64()).max().unwrap();
        if let Some(zone) = zone {
            let id = last.to_string();
            server
                .admin(&["nodes", "set-zone", "--identifier", &id, zone])
                .unwrap();
        }
        (node, last.to_string())
    };
    let (laptop, _) = join(TailscaleNode::start(&net, "laptop").unwrap(), None);
    let (lisbon, lisbon_id) = join(TailscaleNode::start(&net, "nas").unwrap(), Some("lisbon"));
    // This one is placed by the key it joins with.
    let placing = server
        .create_auth_key("alice", &["--zone", "porto"])
        .unwrap();
    let porto = TailscaleNode::start(&net, "nas").unwrap();
    server.join(&porto, &placing);
    let desk = TailscaleNode::start_for_whole_device(&net, "desk").unwrap();
    let (desk, _) = join(desk, Some("porto"));
    let wait = Duration::from_secs(30);
    for node in [&laptop, &lisbon, &porto, &desk] {
        node.wait_for_peers(3, wait).unwrap();
    }
    let until = |what: &str, done: &dyn Fn() -> bool| {
        server.eventually(wait, || done().then_some(()).ok_or(what.to_owned()));
    };
    until("the desk does not learn its zone", &|| {
        desk.status().unwrap()["Self"]["DNSName"] == "desk.porto.rustscale.internal."
    });

    // Every client resolves every full name, in whatever zone it is, and
    // knows which names nobody has.
    let ip = |node: &TailscaleNode| node.ipv4().unwrap();
    for node in [&laptop, &lisbon, &desk] {
        for (name, address) in [
            ("laptop", ip(&laptop)),
            ("nas.lisbon", ip(&lisbon)),
            ("nas.porto", ip(&porto)),
            ("desk.porto", ip(&desk)),
        ] {
            let full = format!("{name}.rustscale.internal");
            server.eventually(wait, || match node.resolve(&full) {
                Ok(found) if found == [address.clone()] => Ok(()),
                other => Err(format!(
                    "{} finds {other:?} for {full}, not {address}; its DNS settings: {:#}",
                    node.hostname(),
                    node.dns_status().unwrap_or_default()
                )),
            });
        }
        for name in ["nas", "nobody", "nobody.lisbon", "nobody.porto"] {
            let full = format!("{name}.rustscale.internal");
            assert_eq!(node.resolve(&full).unwrap(), [] as [&str; 0], "{full}");
        }
    }

    // A program on the desk finds its own zone's `nas` by the bare name,
    // and so the devices in no zone. Another zone's it names in full:
    // whether `nas.lisbon` is tried under the search domains differs
    // between operating systems, and the one here does not.
    let program = |name: &str| desk.resolve_as_program(name).unwrap();
    assert_eq!(program("nas"), Some(ip(&porto)));
    let other_zone = "nas.lisbon.rustscale.internal";
    assert_eq!(program(other_zone), Some(ip(&lisbon)));
    assert_eq!(program("laptop"), Some(ip(&laptop)));
    lisbon.serve_greeting(8080, "lisbon").unwrap();
    porto.serve_greeting(8080, "porto").unwrap();
    let greeting = |name: &str| desk.read_greeting(name, 8080, wait).unwrap();
    assert_eq!(greeting("nas.porto.rustscale.internal"), "porto");
    assert_eq!(greeting("nas.lisbon.rustscale.internal"), "lisbon");

    // Moved, a device is found in its new zone and no longer in the old.
    let moved = server
        .admin(&["nodes", "set-zone", "--identifier", &lisbon_id, "porto"])
        .unwrap();
    assert_eq!(
        (&moved["name"], &moved["zone"]),
        (&"nas-1".into(), &"porto".into())
    );
    until("the moved device is not found", &|| {
        program("nas-1") == Some(ip(&lisbon))
    });
    assert_eq!(program(other_zone), None);
    server
        .admin(&["nodes", "set-zone", "--identifier", &lisbon_id, "--none"])
        .unwrap();
    until("the device is not found outside zones", &|| {
        desk.resolve("nas.rustscale.internal")
            .is_ok_and(|found| found == [ip(&lisbon)])
    });
    // Its own zone comes first.
    assert_eq!(program("nas"), Some(ip(&porto)));
}

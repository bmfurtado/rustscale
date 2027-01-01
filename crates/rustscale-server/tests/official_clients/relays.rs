//! DERP relays and peer relays.

use super::*;
#[cfg(feature = "derp-url")]
use rustscale_harness::DerpRelay;
#[cfg(feature = "derp-server")]
use rustscale_harness::EmbeddedRelay;

/// A network, and a rustscale server that relays for its nodes itself.
#[cfg(feature = "derp-server")]
fn setup_with_embedded_relay() -> (Network, EmbeddedRelay, RustscaleProcess) {
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    (net, relay, server)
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
    server.join(&a, &key);
    server.join(&b, &key);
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
    server.eventually(Duration::from_secs(100), || {
        (home_relay(&a) == "renamed" && home_relay(&b) == "renamed")
            .then_some(())
            .ok_or_else(|| {
                format!(
                    "clients kept the old relay list: {} and {}",
                    home_relay(&a),
                    home_relay(&b)
                )
            })
    });
    let out = b.ping(&a.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");
}

/// What two clients that may only talk through a relay report.
#[cfg(feature = "derp-server")]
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
#[cfg(feature = "derp-server")]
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
#[cfg(feature = "derp-server")]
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
    server.join(&a, &key);
    server.join(&b, &key);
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
#[cfg(feature = "derp-server")]
#[ignore = "needs docker; run in the integration CI job"]
fn nodes_reach_each_other_through_the_embedded_relay_as_under_headscale() {
    require_docker!();
    let (net, relay, server) = setup_with_embedded_relay();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let ours = relayed(
        &net,
        EmbeddedRelay::REGION_ID,
        EmbeddedRelay::REGION_CODE,
        &|node| server.join(node, &key),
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
    // Before the relay, so that it is removed after it.
    let right = Network::create().unwrap();
    let (left, relay, server) = setup();
    relay.join_network(&right).unwrap();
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

/// A policy's `derpMap` decides the relays clients use. It takes the
/// configured region out and announces the same relay as a region of
/// its own: clients make that their relay and reach each other through
/// it, and follow when the policy changes the region.
#[test]
#[cfg(feature = "derp-server")]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_use_the_relays_the_policy_sets() {
    require_docker!();
    let (net, relay, server) = setup_with_embedded_relay();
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
    server.join(&a, &key);
    server.join(&b, &key);
    a.wait_for_peers(1, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let home_relay = |node: &TailscaleNode| node.status().unwrap()["Self"]["Relay"].clone();
    let both_on = |code: &str| {
        server.wait_until(
            &format!("both clients make {code:?} their relay"),
            Duration::from_secs(100),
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

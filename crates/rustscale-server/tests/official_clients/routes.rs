//! Subnet routers and exit nodes.

use super::*;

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
    server.join(&router, &key);
    server.join(&client, &key);
    client.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let router_id = node_id(&server, "router");
    let greeting = || client.read_greeting(&host_ip, host.port(), Duration::from_secs(5));
    let wait = Duration::from_secs(30);

    // Advertised and accepted, but not approved: nothing is routed, and
    // the client does not see an exit node.
    let advertise = format!("--advertise-routes={subnet}");
    router.set(&[&advertise, "--advertise-exit-node"]).unwrap();
    client.set(&["--accept-routes"]).unwrap();
    server.eventually(wait, || {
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
    server.eventually(wait, || greeting().map(drop).map_err(|e| e.to_string()));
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
    server.eventually(wait, || match greeting() {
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
    server.eventually(wait, || {
        let peer = client.known_peer("router").unwrap();
        (peer["ExitNodeOption"] == true)
            .then_some(())
            .ok_or(format!("not offered as an exit node: {peer:#}"))
    });
    assert!(greeting().is_err());
    // It is also the one the client suggests when asked to choose.
    server.eventually(wait, || {
        let suggested = client.suggested_exit_node().map_err(|e| e.to_string())?;
        suggested
            .starts_with("router.")
            .then_some(())
            .ok_or(format!("suggested {suggested}"))
    });
    let exit_node = format!("--exit-node={}", router.ipv4().unwrap());
    client.set(&[&exit_node]).unwrap();
    server.eventually(wait, || greeting().map(drop).map_err(|e| e.to_string()));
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
        server.join(router, &key);
        router.set(&[&advertise]).unwrap();
    }
    server.join(&client, &key);
    client.set(&["--accept-routes"]).unwrap();
    client.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    let wait = Duration::from_secs(30);
    server.eventually(wait, || {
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
    server.eventually(wait, || greeting().map(drop).map_err(|e| e.to_string()));
    assert!(serving("router-1") && !serving("router-2"));

    // It goes away: the other takes the subnet over and traffic flows on.
    let [first, _second] = routers;
    drop(first);
    server.eventually(Duration::from_secs(60), || {
        serving("router-2")
            .then_some(())
            .ok_or("router-2 has not taken over".to_owned())
    });
    server.eventually(wait, || greeting().map(drop).map_err(|e| e.to_string()));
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
    let relay = start_relay!(&net).unwrap();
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
        server.join(router, &key);
        router.set(&[&advertise]).unwrap();
    }
    server.join(&client, &key);
    client.set(&["--accept-routes"]).unwrap();
    client.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    let wait = Duration::from_secs(30);
    server.eventually(wait, || {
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
    server.eventually(wait, || greeting().map(drop).map_err(|e| e.to_string()));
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
    server.eventually(wait, || {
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
    server.eventually(wait, || greeting().map(drop).map_err(|e| e.to_string()));

    // It thaws and answers again: it stands by, and the subnet stays
    // with the router that took it over.
    first.container().unpause().unwrap();
    server.eventually(wait, || {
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
        server.join(node, &key);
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
        server.eventually(Duration::from_secs(30), || {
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
    server.join(&router, &tagged);
    server.join(&impostor, &plain);
    server.join(&client, &plain);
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
    server.eventually(wait, || {
        let advertised = routes("impostor", "advertised_routes");
        (advertised.as_array().unwrap().len() == 3)
            .then_some(())
            .ok_or(format!("the impostor has not advertised: {advertised}"))
    });

    // The router's subnet is approved by the policy and carries traffic;
    // the untagged node's same offer is not, nor is either exit node.
    server.eventually(wait, || greeting().map(drop).map_err(|e| e.to_string()));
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
    server.eventually(wait, || {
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
    server.join(&router, &tagged);
    server.join(&alice, &alices);
    server.join(&bob, &bobs);
    for client in [&alice, &bob] {
        client.set(&["--accept-routes"]).unwrap();
    }
    router
        .set(&[&format!("--advertise-routes={subnet},10.99.0.0/16")])
        .unwrap();
    let wait = Duration::from_secs(30);

    // Alice is told of the LAN alone, and reaches a host on it.
    server.eventually(wait, || {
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
    server.join(&first, &first_key);
    server.join(&alice, &alices);
    server.join(&bob, &bobs);
    for client in [&alice, &bob] {
        client.set(&["--accept-routes"]).unwrap();
    }
    let advertise = format!("--advertise-routes={subnet}");
    first.set(&[&advertise]).unwrap();
    let wait = Duration::from_secs(30);

    // While only the first router is there, Bob uses it and Alice has
    // no way to the LAN: the first router is not even her peer.
    server.eventually(wait, || {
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
    server.join(&second, &second_key);
    second.set(&[&advertise]).unwrap();
    server.eventually(wait, || {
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

/// Have `client` use `router` as its exit node, which also takes it to
/// the addresses of `net`.
fn use_as_exit_node(
    server: &RustscaleProcess,
    net: &Network,
    router: &TailscaleNode,
    client: &TailscaleNode,
) {
    // An exit node forwards nothing to private addresses by itself, which
    // the nameservers have: their subnet needs a route of its own.
    let subnet = net.subnet().unwrap();
    let advertise = format!("--advertise-routes={subnet}");
    router.set(&[&advertise, "--advertise-exit-node"]).unwrap();
    client.set(&["--accept-routes"]).unwrap();
    server.eventually(Duration::from_secs(30), || {
        let nodes = server.nodes().unwrap();
        let routes = nodes[0]["advertised_routes"].as_array().unwrap().len();
        (routes == 3)
            .then_some(())
            .ok_or(format!("not advertised yet: {nodes:?}"))
    });
    server
        .approve_routes(node_id(server, "router"), &["0.0.0.0/0", &subnet])
        .unwrap();
    server.eventually(Duration::from_secs(30), || {
        let peer = client.known_peer("router").unwrap();
        (peer["ExitNodeOption"] == true)
            .then_some(())
            .ok_or(format!("not an exit node yet: {peer:#}"))
    });
    let exit_node = format!("--exit-node={}", router.ipv4().unwrap());
    client.set(&[&exit_node]).unwrap();
    server.eventually(Duration::from_secs(30), || {
        let peer = client.known_peer("router").unwrap();
        (peer["ExitNode"] == true)
            .then_some(())
            .ok_or(format!("not used yet: {peer:#}"))
    });
}

/// A device that uses an exit node leaves its lookups to it, except the
/// ones a nameserver marked for use with an exit node is there for.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_marked_nameserver_is_asked_from_behind_an_exit_node() {
    require_docker!();
    // Older clients do not know the mark.
    if !tailscale_is_at_least(88) {
        eprintln!("skipped: this client is older than v1.88");
        return;
    }
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
    let marked = Nameserver::start(&net, &[("db.corp.test", "10.1.1.1")]).unwrap();
    let plain = Nameserver::start(&net, &[("db.lab.test", "10.2.2.2")]).unwrap();
    let config = format!(
        "[dns]\nbase_domain = \"ts.test\"\n[dns.nameservers.split]\n\
         \"corp.test\" = [{{ address = \"{}\", use_with_exit_node = true }}]\n\
         \"lab.test\" = [\"{}\"]\n{}",
        marked.ip(),
        plain.ip(),
        relay.rustscale_config()
    );
    let server =
        RustscaleProcess::start(Path::new(env!("CARGO_BIN_EXE_rustscale")), &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let router = TailscaleNode::start(&net, "router").unwrap();
    let client = TailscaleNode::start(&net, "client").unwrap();
    server.join(&router, &key);
    server.join(&client, &key);
    // Without an exit node both are asked.
    let resolves = |name: &str, address: &str| {
        server.eventually(Duration::from_secs(30), || match client.resolve(name) {
            Ok(found) if found == [address] => Ok(()),
            other => Err(format!("{name}: {other:?}")),
        });
    };
    resolves("db.corp.test", "10.1.1.1");
    resolves("db.lab.test", "10.2.2.2");

    use_as_exit_node(&server, &net, &router, &client);

    // The exit node is asked for the unmarked domain now, and does not
    // know it.
    let unresolved = || match client.resolve("db.lab.test") {
        Ok(found) if !found.is_empty() => Err(format!("still resolved: {found:?}")),
        _ => Ok(()),
    };
    server.eventually(Duration::from_secs(30), unresolved);
    resolves("db.corp.test", "10.1.1.1");
    unresolved().unwrap();
}

/// A nameserver for every name is asked from behind an exit node where it
/// is marked. It has to replace the device's own: clients do not look at
/// the mark of one that only stands in for them, which the clients here
/// cannot show, since they have a nameserver and never ask such a one.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_marked_global_nameserver_is_asked_from_behind_an_exit_node() {
    require_docker!();
    // Older clients do not know the mark.
    if !tailscale_is_at_least(88) {
        eprintln!("skipped: this client is older than v1.88");
        return;
    }
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
    let global = Nameserver::start(&net, &[("db.corp.test", "10.1.1.1")]).unwrap();
    // Asked for one domain, and not marked.
    let lab = Nameserver::start(&net, &[("db.lab.test", "10.1.1.2")]).unwrap();
    let config = format!(
        "[dns]\nbase_domain = \"ts.test\"\noverride_local_dns = true\n\
         [dns.nameservers]\n\
         global = [{{ address = \"{}\", use_with_exit_node = true }}]\n\
         split = {{ \"lab.test\" = [\"{}\"] }}\n{}",
        global.ip(),
        lab.ip(),
        relay.rustscale_config()
    );
    let server =
        RustscaleProcess::start(Path::new(env!("CARGO_BIN_EXE_rustscale")), &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let router = TailscaleNode::start(&net, "router").unwrap();
    let client = TailscaleNode::start(&net, "client").unwrap();
    server.join(&router, &key);
    server.join(&client, &key);
    // The exit node looks names up as its own machine does.
    router.set(&["--accept-dns=false"]).unwrap();
    let found = |name: &str| client.resolve(name).unwrap_or_default();
    server.wait_until("both are asked", Duration::from_secs(30), || {
        found("db.corp.test") == ["10.1.1.1"] && found("db.lab.test") == ["10.1.1.2"]
    });
    use_as_exit_node(&server, &net, &router, &client);

    server.wait_until(
        "the unmarked one is not asked any more",
        Duration::from_secs(30),
        || found("db.lab.test").is_empty(),
    );
    server.wait_until("the marked one is", Duration::from_secs(30), || {
        found("db.corp.test") == ["10.1.1.1"]
    });
    assert!(found("db.lab.test").is_empty());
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
    server.join(&router, &key);
    server.join(&client, &key);
    router.set(&["--advertise-exit-node"]).unwrap();
    server.eventually(Duration::from_secs(30), || {
        let nodes = server.nodes().unwrap();
        let routes = nodes[0]["advertised_routes"].as_array().unwrap().len();
        (routes == 2)
            .then_some(())
            .ok_or(format!("not advertised yet: {nodes:?}"))
    });
    server
        .approve_routes(node_id(&server, "router"), &["0.0.0.0/0"])
        .unwrap();
    server.eventually(Duration::from_secs(30), || {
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

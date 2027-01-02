//! Subnet routes in a map.

use super::*;

/// Tell the server, in a map request of its own, which routes `node`
/// offers.
async fn advertise(client: &mut NoiseClient, node: u8, routes: &[&str]) {
    let res = client
        .post(
            "/machine/map",
            json!({
                "NodeKey": node_key(node),
                "OmitPeers": true,
                "Endpoints": [format!("192.0.2.{node}:41641")],
                "Hostinfo": {"Hostname": format!("node-{node}"), "RoutableIPs": routes},
            }),
        )
        .await;
    assert_eq!(res.status(), 200);
}

#[tokio::test]
async fn approved_routes_are_sent_as_allowed_ips_and_primary_routes() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let tailnet = &server.state.tailnet;

    let mut router = server.connect(1).await;
    router.register(1, "node-1", Some(&key)).await;
    let mut router_stream = router.map_stream(1, "").await;
    let mut client = server.connect(2).await;
    client.register(2, "node-2", Some(&key)).await;
    let mut client_stream = client.map_stream(2, "").await;

    // Advertising alone changes what peers see of the Hostinfo, not
    // where they send traffic.
    advertise(&mut router, 1, &["10.1.0.0/16", "0.0.0.0/0", "::/0"]).await;
    let seen = client_stream
        .until("the advertisement", |m| {
            m["Peers"][0]["Hostinfo"]["RoutableIPs"].is_array()
        })
        .await;
    let addresses = json!(["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]);
    assert_eq!(seen["Peers"][0]["AllowedIPs"], addresses);
    assert!(seen["Peers"][0].get("PrimaryRoutes").is_none());

    // The subnet is approved: the peer and the router itself are told.
    let subnet = ["10.1.0.0/16".parse().unwrap()];
    tailnet
        .set_approved_routes(Actor::Admin, NodeId(1), &subnet)
        .await
        .unwrap();
    let with_subnet = json!(["100.64.0.1/32", "fd7a:115c:a1e0::1/128", "10.1.0.0/16"]);
    let seen = client_stream
        .until("the subnet route", |m| {
            m["Peers"][0]["PrimaryRoutes"] == json!(["10.1.0.0/16"])
        })
        .await;
    assert_eq!(seen["Peers"][0]["AllowedIPs"], with_subnet);
    let with_subnet_seen_caps = seen["Peers"][0]["CapMap"].clone();
    let own = router_stream
        .until("its own subnet route", |m| {
            m["Node"]["PrimaryRoutes"] == json!(["10.1.0.0/16"])
        })
        .await;
    assert_eq!(own["Node"]["AllowedIPs"], with_subnet);
    // Its addresses stay its own two.
    assert_eq!(own["Node"]["Addresses"], addresses);

    // Approved as an exit node too: the exit routes are allowed, and are
    // never primary routes.
    let all = ["10.1.0.0/16".parse().unwrap(), "0.0.0.0/0".parse().unwrap()];
    tailnet
        .set_approved_routes(Actor::Admin, NodeId(1), &all)
        .await
        .unwrap();
    let seen = client_stream
        .until("the exit routes", |m| {
            m["Peers"][0]["AllowedIPs"]
                .as_array()
                .is_some_and(|ips| ips.len() == 5)
        })
        .await;
    assert_eq!(
        seen["Peers"][0]["AllowedIPs"],
        json!([
            "100.64.0.1/32",
            "fd7a:115c:a1e0::1/128",
            "0.0.0.0/0",
            "10.1.0.0/16",
            "::/0"
        ])
    );
    assert_eq!(seen["Peers"][0]["PrimaryRoutes"], json!(["10.1.0.0/16"]));
    // An exit node the client is offered is one it may suggest. Nothing
    // marked the router while it was a subnet router only, and the
    // router is not marked to itself.
    assert_eq!(seen["Peers"][0]["CapMap"], json!({"suggest-exit-node": []}));
    assert_eq!(with_subnet_seen_caps, Value::Null);
    let own = router_stream
        .until("its own exit routes", |m| {
            m["Node"]["AllowedIPs"]
                .as_array()
                .is_some_and(|ips| ips.len() == 5)
        })
        .await;
    assert!(own["Node"]["CapMap"].get("suggest-exit-node").is_none());

    // The router disconnects: nobody serves the subnet, but the exit
    // node is still offered.
    drop(router_stream);
    drop(router);
    let seen = client_stream
        .until("the router offline", |m| m["Peers"][0]["Online"] == false)
        .await;
    assert_eq!(
        seen["Peers"][0]["AllowedIPs"],
        json!([
            "100.64.0.1/32",
            "fd7a:115c:a1e0::1/128",
            "0.0.0.0/0",
            "::/0"
        ])
    );
    assert!(seen["Peers"][0].get("PrimaryRoutes").is_none());
}

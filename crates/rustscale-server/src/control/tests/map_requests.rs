//! What a device says of itself in a map request.

use super::*;

/// Clients report changes in requests that overlap with the one that
/// opens their map stream, which may be older and handled later.
#[tokio::test]
async fn opening_a_map_stream_replaces_nothing_the_device_reported() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let store = &server.state.tailnet.plugins().store;
    let stored = async || store.get_node(NodeId(1)).await.unwrap().unwrap();
    let request = |stream: bool, disco: u8, endpoints: Value, version: u32, hostname: &str| {
        json!({
            "Version": version, "NodeKey": node_key(1), "Stream": stream, "OmitPeers": !stream,
            "DiscoKey": format!("discokey:{}", format!("{disco:02x}").repeat(32)),
            "Endpoints": endpoints,
            "Hostinfo": {"Hostname": hostname, "RoutableIPs": [format!("10.{disco}.0.0/16")]},
        })
    };

    // Nothing was reported yet but at registration, so the stream's
    // request fills in the rest.
    let old = request(true, 1, json!(["192.0.2.1:1"]), 130, "old");
    let first = a.post("/machine/map", old.clone()).await;
    assert_eq!(first.status(), 200);
    let node = stored().await;
    assert_eq!(node.endpoints, ["192.0.2.1:1".parse().unwrap()]);
    assert!(node.disco_key.is_some());
    assert_eq!(node.cap_version, Some(130));
    assert_eq!(node.hostname, "node-a");

    // An update, and then a stream request written before it.
    for endpoints in [json!(["192.0.2.2:2"]), json!([])] {
        let new = request(false, 2, endpoints.clone(), 131, "new");
        assert_eq!(a.post("/machine/map", new).await.status(), 200);
        let updated = stored().await;
        assert_eq!(json!(updated.endpoints), endpoints);
        assert_eq!(
            (updated.hostname.as_str(), updated.cap_version),
            ("new", Some(131))
        );
        let late = a.post("/machine/map", old.clone()).await;
        assert_eq!(late.status(), 200);
        assert_eq!(stored().await, updated);
    }
}

/// One `Hostinfo` that clients cannot read costs everyone who is sent it
/// the whole map, so none gets in.
#[tokio::test]
async fn a_malformed_hostinfo_is_refused_and_never_sent_to_peers() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut b = server.connect(2).await;

    let malformed = json!({"Hostname": "node-b", "OS": 5});
    let refusal = async |res: hyper::Response<Incoming>| {
        assert_eq!(res.status(), 400);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, "malformed request: Hostinfo.OS is not a string");
    };
    let register = json!({
        "NodeKey": node_key(2), "Auth": {"AuthKey": key}, "Hostinfo": malformed,
    });
    refusal(b.post("/machine/register", register).await).await;
    let store = &server.state.tailnet.plugins().store;
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);

    // A device that is registered already is held to the same.
    b.register(2, "node-b", Some(&key)).await;
    let registered = store.get_node(NodeId(2)).await.unwrap().unwrap();
    for stream in [false, true] {
        let map = json!({
            "NodeKey": node_key(2), "OmitPeers": true, "Stream": stream, "Hostinfo": malformed,
        });
        refusal(b.post("/machine/map", map).await).await;
    }
    let after = store.get_node(NodeId(2)).await.unwrap().unwrap();
    assert_eq!(after, registered);

    // One stored before there was a check is left out, and the peer is
    // otherwise shown as it is.
    let mut stored = after;
    stored.hostinfo = Some(malformed);
    store.update_node(stored).await.unwrap();
    store.bump_generation().await.unwrap();
    let map = a.map_stream(1, "").await.raw().await.unwrap();
    assert_eq!(map["Peers"][0]["Name"], "node-b.rustscale.internal.");
    assert_eq!(map["Peers"][0].get("Hostinfo"), None, "{map}");

    // Until the device reports again, with what a newer client may add.
    let map = json!({
        "NodeKey": node_key(2), "OmitPeers": true,
        "Hostinfo": {"Hostname": "node-b", "OS": "linux", "Orbit": [1]},
    });
    assert_eq!(b.post("/machine/map", map).await.status(), 200);
    let map = a.map_stream(1, "").await.raw().await.unwrap();
    assert_eq!(
        map["Peers"][0]["Hostinfo"],
        json!({"Hostname": "node-b", "OS": "linux", "Orbit": [1]})
    );
}

#[tokio::test]
async fn map_requests_are_bound_to_the_sessions_machine() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;

    // Another machine that knows a's node key (node keys are public to
    // peers) must not be able to read a's map or change its endpoints.
    let mut mallory = server.connect(9).await;
    let res = mallory
        .post(
            "/machine/map",
            json!({"NodeKey": node_key(1), "OmitPeers": true, "Endpoints": ["203.0.113.1:1"]}),
        )
        .await;
    assert_eq!(res.status(), 404);
    let res = mallory
        .post("/machine/map", json!({"NodeKey": node_key(1)}))
        .await;
    assert_eq!(res.status(), 404);
    let node = server
        .state
        .tailnet
        .plugins()
        .store
        .get_node(NodeId(1))
        .await
        .unwrap()
        .unwrap();
    assert!(node.endpoints.is_empty());

    // Streaming for a node this machine does not own only yields an
    // expired self node, never the real map.
    let mut stream = mallory.map_stream(1, "").await;
    let msg = stream.raw().await.unwrap();
    assert_eq!(msg["Node"]["Expired"], true);
    assert!(
        msg.get("Peers").is_none() && msg["Node"].get("Addresses").is_none_or(|a| a == &json!([]))
    );
    assert!(stream.next().await.is_none());
}

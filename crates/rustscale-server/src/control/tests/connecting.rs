//! Opening a session, and what a session refuses.

use super::*;

#[tokio::test]
async fn key_endpoint_returns_the_noise_public_key() {
    let server = server().await;
    let req = hyper::Request::get("/key?v=130")
        .header("host", "x")
        .body(Full::default())
        .unwrap();
    let res = server.http1(req).await;
    assert_eq!(res.status(), 200);
    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let public: String = server
        .state
        .control_key
        .public()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(body["publicKey"], format!("mkey:{public}"));
    assert_eq!(body["legacyPublicKey"], format!("mkey:{}", "0".repeat(64)));
}

#[tokio::test]
async fn upgrade_is_refused_without_a_valid_handshake() {
    let server = server().await;
    let upgrade = |handshake: Option<String>| {
        let mut req = hyper::Request::post("/ts2021")
            .header("host", "x")
            .header("upgrade", UPGRADE_PROTOCOL)
            .header("connection", "upgrade");
        if let Some(h) = handshake {
            req = req.header(HANDSHAKE_HEADER, h);
        }
        req.body(Full::default()).unwrap()
    };
    assert_eq!(server.http1(upgrade(None)).await.status(), 400);
    assert_eq!(
        server
            .http1(upgrade(Some("not base64!".into())))
            .await
            .status(),
        400
    );

    // A well-formed initiation made for a different server key.
    let other = ControlKey::generate().unwrap();
    let (init, _) =
        rustscale_noise::client_initiate(&StaticSecret::from([1; 32]), &other.public(), 130);
    assert_eq!(
        server
            .http1(upgrade(Some(base64_encode(&init))))
            .await
            .status(),
        400
    );

    let plain = hyper::Request::post("/ts2021")
        .header("host", "x")
        .body(Full::default())
        .unwrap();
    assert_eq!(server.http1(plain).await.status(), 400);
}

#[tokio::test]
async fn clients_older_than_the_oldest_supported_change_nothing() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    // What 1.86.0 speaks, and what every 1.84 release does.
    let mut supported = server.connect_as(1, 122).await;
    let mut old = server.connect_as(1, 116).await;

    // Told why, in the words the client shows its user.
    let res = old.register(1, "a", Some(&key)).await;
    let error = res["Error"].as_str().unwrap();
    assert!(error.contains("needs Tailscale 1.86 or newer"), "{res}");
    assert_eq!(res["MachineAuthorized"], false);
    // The single-use key is still there for a supported client.
    let res = supported.register(1, "a", Some(&key)).await;
    assert_eq!(res["MachineAuthorized"], true, "{res}");

    // The same machine on an older client gets no map either, and
    // cannot log the device out.
    let res = old
        .post(
            "/machine/map",
            json!({"Version": 130, "NodeKey": node_key(1), "Stream": true}),
        )
        .await;
    assert_eq!(res.status(), 400);
    let text = res.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&text).contains("needs Tailscale 1.86 or newer"));
    old.post(
        "/machine/register",
        json!({"Version": 130, "NodeKey": node_key(1), "Expiry": "1970-01-01T00:02:03Z"}),
    )
    .await;
    let nodes = server.state.tailnet.plugins().store.list_nodes();
    let nodes = nodes.await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert!(!rustscale_core::key_expired(&nodes[0], SystemTime::now()));
}

#[tokio::test]
async fn oversized_requests_are_refused() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;

    let huge = json!({
        "NodeKey": node_key(1),
        "OmitPeers": true,
        "Hostinfo": {"Hostname": "x".repeat(crate::control::MAX_REQUEST_BYTES)},
    });
    let res = a.post("/machine/map", huge).await;
    assert_eq!(res.status(), 413);
    let node = server
        .state
        .tailnet
        .plugins()
        .store
        .get_node(NodeId(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(node.hostinfo.unwrap()["Hostname"], "node-a");
}

#[tokio::test]
async fn a_client_that_answers_nothing_goes_offline_and_is_disconnected() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut nodes = Vec::new();
    let mut clients = Vec::new();
    let mut streams = Vec::new();
    let frozen = Arc::new(AtomicBool::new(false));
    for (n, freezes) in [(1, Arc::clone(&frozen)), (2, Arc::default())] {
        let mut client = server.connect_freezable(n, 130, freezes).await;
        client.register(n, &format!("node-{n}"), Some(&key)).await;
        let mut stream = client.map_stream(n, "").await;
        nodes.push(stream.next().await.unwrap()["Node"]["ID"].as_u64().unwrap());
        clients.push(client);
        streams.push(stream);
    }
    // A session with no request on it.
    let idle = server.connect_freezable(3, 130, Arc::clone(&frozen)).await;
    let online = |n: usize| server.state.tailnet.is_online(NodeId(nodes[n]));
    assert!(online(0) && online(1));

    frozen.store(true, Ordering::Relaxed);
    // The clock is the test's from here, so the wait takes no time.
    pause_clock();
    let deadline =
        tokio::time::Instant::now() + crate::control::PING_INTERVAL + crate::control::PING_TIMEOUT;
    while online(0) {
        let late = deadline + Duration::from_secs(5);
        assert!(tokio::time::Instant::now() < late, "still online");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // One that answers stays, however long nothing else is said.
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert!(online(1));
    tokio::time::resume();

    // Both frozen clients find their connection closed when they wake.
    frozen.store(false, Ordering::Relaxed);
    for mut client in [clients.remove(0), idle] {
        let req = hyper::Request::get("http://localhost/machine/none")
            .body(Full::default())
            .unwrap();
        // Writing wakes the connection, which then reads again.
        let answer = client.sender.send_request(req);
        let answer = tokio::time::timeout(Duration::from_secs(5), answer).await;
        assert!(matches!(answer, Ok(Err(_))), "{answer:?}");
    }
}

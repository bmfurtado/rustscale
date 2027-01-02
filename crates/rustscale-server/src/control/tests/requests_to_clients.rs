//! Pings, and requests a client answers.

use super::*;

#[tokio::test]
async fn a_ping_goes_out_at_once_in_a_response_of_its_own() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let tailnet = &server.state.tailnet;

    let head = rustscale_core::Ping {
        url: "https://localhost/machine/ping-response?id=1".to_owned(),
        url_is_noise: true,
        types: String::new(),
        payload: Vec::new(),
        log: false,
    };
    // Without a stream there is nobody to send it to, and it is not kept.
    assert!(!tailnet.send_ping(NodeId(1), head.clone()));

    let mut stream_a = a.map_stream(1, "zstd").await;
    let mut stream_b = b.map_stream(2, "").await;
    stream_a.until("peer b", |m| m["Peers"][0]["ID"] == 2).await;
    stream_b.until("peer a", |m| m["Peers"][0]["ID"] == 1).await;

    // Nothing in the tailnet changes, and the ping still goes out.
    assert!(tailnet.send_ping(NodeId(1), head));
    let sent = raw_until(&mut stream_a, "ping", |m| m.get("PingRequest").is_some()).await;
    let response = sent.last().unwrap();
    assert_eq!(fields(response), ["PingRequest"]);
    assert_eq!(
        response["PingRequest"],
        json!({"URL": "https://localhost/machine/ping-response?id=1", "URLIsNoise": true}),
    );

    // A request for the client to run comes as Go writes bytes.
    let c2n = rustscale_core::Ping {
        url: "https://localhost/machine/c2n-response?id=2".to_owned(),
        url_is_noise: false,
        types: "c2n".to_owned(),
        payload: b"POST /update HTTP/1.1\r\n\r\n".to_vec(),
        log: true,
    };
    assert!(tailnet.send_ping(NodeId(2), c2n));
    let sent = raw_until(&mut stream_b, "ping", |m| m.get("PingRequest").is_some()).await;
    assert_eq!(
        sent.last().unwrap()["PingRequest"],
        json!({
            "URL": "https://localhost/machine/c2n-response?id=2",
            "Log": true,
            "Types": "c2n",
            "Payload": "UE9TVCAvdXBkYXRlIEhUVFAvMS4xDQoNCg==",
        }),
    );

    // Only the node asked was sent it: the next thing its neighbour is
    // sent is a change to the tailnet.
    drop(stream_b);
    let next = raw_until(&mut stream_a, "b offline", |m| {
        m["PeersChangedPatch"][0]["Online"] == false
    })
    .await;
    assert!(next.iter().all(|m| m.get("PingRequest").is_none()));
}

impl NoiseClient {
    /// `POST path` with `body` as it is; the status.
    async fn post_bytes(&mut self, path: &str, body: Vec<u8>) -> u16 {
        let req = hyper::Request::post(format!("http://localhost{path}"))
            .body(Full::from(body))
            .unwrap();
        self.sender
            .send_request(req)
            .await
            .unwrap()
            .status()
            .as_u16()
    }
}

#[tokio::test]
async fn a_client_answers_a_request_to_update_on_its_own_noise_session() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    // The device says that its control server may update it.
    let res = a
        .post(
            "/machine/map",
            json!({
                "Version": 130,
                "NodeKey": node_key(1),
                "OmitPeers": true,
                "Hostinfo": {
                    "Hostname": "node-a",
                    "IPNVersion": "1.90.1-t1",
                    "AllowsUpdate": true,
                },
            }),
        )
        .await;
    assert_eq!(res.status(), 200);
    let mut stream_a = a.map_stream(1, "zstd").await;
    let mut stream_b = b.map_stream(2, "zstd").await;
    stream_a.until("peer b", |m| m["Peers"][0]["ID"] == 2).await;
    stream_b.until("peer a", |m| m["Peers"][0]["ID"] == 1).await;

    let tailnet = server.state.tailnet.clone();
    let asking = tokio::spawn(async move {
        tailnet
            .update_client(Actor::Admin, NodeId(1))
            .await
            .unwrap()
    });
    let sent = raw_until(&mut stream_a, "the request", |m| {
        m.get("PingRequest").is_some()
    })
    .await;
    let request = &sent.last().unwrap()["PingRequest"];
    assert_eq!(request["Types"], "c2n");
    assert_eq!(request["URLIsNoise"], true);
    assert_eq!(
        request["Payload"],
        base64_encode(b"POST /update HTTP/1.1\r\nHost: control\r\nContent-Length: 0\r\n\r\n")
    );
    // Where to answer: this server as a client names it, `https` for
    // `http`, so the answer comes on the session the client has.
    let url = request["URL"].as_str().unwrap();
    let path = url.strip_prefix("https://localhost").unwrap();
    assert!(path.starts_with("/machine/c2n-response?id="), "{path}");

    let started = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"Started\":true}\n".to_vec();
    // Another device of the same tailnet that learnt the URL cannot
    // answer for the one asked, nor can anyone without the id.
    assert_eq!(b.post_bytes(path, started.clone()).await, 404);
    assert_eq!(
        a.post_bytes("/machine/c2n-response", started.clone()).await,
        404
    );
    assert_eq!(
        a.post_bytes("/machine/c2n-response?id=00", started.clone())
            .await,
        404
    );
    // An answer longer than any the server asks for is refused unread.
    let too_long = vec![b'x'; rustscale_core::MAX_C2N_ANSWER_BYTES + 1];
    assert_eq!(a.post_bytes(path, too_long).await, 413);
    assert!(!asking.is_finished());

    assert_eq!(a.post_bytes(path, started.clone()).await, 204);
    assert_eq!(
        asking.await.unwrap(),
        Some(rustscale_core::ClientUpdate::Started)
    );
    // Once.
    assert_eq!(a.post_bytes(path, started).await, 404);

    // Outside a Noise session there is no such endpoint.
    let outside = hyper::Request::post(path)
        .header("host", "localhost")
        .body(Full::default())
        .unwrap();
    assert_eq!(server.http1(outside).await.status(), 404);
}

//! What the server counts of all this.

use super::*;

#[tokio::test]
async fn metrics_count_registrations_map_responses_and_connected_nodes() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    let mut b = server.connect(2).await;
    let scrape = || crate::metrics::scrape(&server.state);
    let sample = |scrape: &str, series: &str| crate::metrics::sample(scrape, series);

    let before = scrape().await;
    assert_eq!(sample(&before, "rustscale_nodes_connected"), Some(0.0));
    assert!(
        !before.contains("rustscale_registrations_total{"),
        "{before}"
    );

    // One of each: sent to log in, refused, admitted, refused again (the
    // key was single-use).
    a.register(1, "a", None).await;
    let res = a.register(1, "a", Some("rskey-auth-0000-0000")).await;
    assert!(!res["Error"].as_str().unwrap().is_empty(), "{res}");
    let res = a.register(1, "a", Some(&key)).await;
    assert_eq!(res["MachineAuthorized"], true, "{res}");
    let res = b.register(2, "b", Some(&key)).await;
    assert!(!res["Error"].as_str().unwrap().is_empty(), "{res}");

    let registered = scrape().await;
    let registrations = |outcome: &str| {
        sample(
            &registered,
            &format!("rustscale_registrations_total{{outcome=\"{outcome}\"}}"),
        )
    };
    assert_eq!(registrations("login_required"), Some(1.0), "{registered}");
    assert_eq!(registrations("denied"), Some(2.0), "{registered}");
    assert_eq!(registrations("authorized"), Some(1.0), "{registered}");
    assert_eq!(registrations("error"), None);
    // Registering opens no map stream.
    assert_eq!(sample(&registered, "rustscale_nodes_connected"), Some(0.0));
    assert!(
        !registered.contains("rustscale_map_responses_sent_total{"),
        "{registered}"
    );
    // Neither keys nor names of anything a client sent are in the output.
    assert!(!registered.contains("rskey"), "{registered}");
    assert!(!registered.contains(&key), "{registered}");

    // A map stream makes the node connected, and its first response is a
    // full map. A second stream of the same node is not a second node.
    let mut stream = a.map_stream(1, "").await;
    stream.next().await.unwrap();
    let mut second = a.map_stream(1, "zstd").await;
    second.next().await.unwrap();
    let streaming = scrape().await;
    assert_eq!(sample(&streaming, "rustscale_nodes_connected"), Some(1.0));
    let full = "rustscale_map_responses_sent_total{kind=\"full\"}";
    assert!(sample(&streaming, full) >= Some(2.0), "{streaming}");

    // Requests inside the Noise session are counted by route like those
    // outside it: the two upgrades, four registrations, two map requests.
    let requests = |labels: &str| {
        sample(
            &streaming,
            &format!("rustscale_http_requests_total{{{labels}}}"),
        )
    };
    assert_eq!(
        requests(r#"method="POST",path="/ts2021",code="101""#),
        Some(2.0),
        "{streaming}"
    );
    assert_eq!(
        requests(r#"method="POST",path="/machine/register",code="200""#),
        Some(4.0)
    );
    assert_eq!(
        requests(r#"method="POST",path="/machine/map",code="200""#),
        Some(2.0)
    );

    // A node the server no longer knows is told so, and with its streams
    // gone it is no longer connected.
    assert!(
        server
            .state
            .tailnet
            .delete_node(Actor::Admin, NodeId(1))
            .await
            .unwrap()
    );
    stream
        .until("expired self", |m| m["Node"]["Expired"] == true)
        .await;
    second
        .until("expired self", |m| m["Node"]["Expired"] == true)
        .await;
    drop((stream, second));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let after = scrape().await;
        if sample(&after, "rustscale_nodes_connected") == Some(0.0) {
            let gone = "rustscale_map_responses_sent_total{kind=\"node_gone\"}";
            assert_eq!(sample(&after, gone), Some(2.0), "{after}");
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{after}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn metrics_count_logouts_failed_registrations_and_keep_alives() {
    let server = server_with("operation_timeout = \"1s\"").await;
    let key = server.auth_key("alice", Default::default()).await;
    let scrape = || crate::metrics::scrape(&server.state);
    let count = |scrape: &str, series: &str| crate::metrics::sample(scrape, series);
    let mut a = server.connect(1).await;
    a.register(1, "a", Some(&key)).await;

    // An idle stream is kept open with keep-alives, counted apart from
    // the full map that opened it. The clock is the test's from here, so
    // the wait for one takes no time.
    let mut stream = a.map_stream(1, "").await;
    stream.next().await.unwrap();
    pause_clock();
    for _ in 0..2 {
        loop {
            let frame = stream.body.frame().await.unwrap().unwrap();
            let Ok(data) = frame.into_data() else {
                continue;
            };
            // A keep-alive is small enough to arrive whole.
            let message = data.get(4..).map(serde_json::from_slice::<Value>);
            if matches!(message, Some(Ok(m)) if m["KeepAlive"] == true) {
                break;
            }
        }
    }
    tokio::time::resume();
    let idle = scrape().await;
    let kept = "rustscale_map_responses_sent_total{kind=\"keepalive\"}";
    assert!(count(&idle, kept) >= Some(2.0), "{idle}");
    drop(stream);

    // What clients send to log out: a time long past.
    let res = a
        .post(
            "/machine/register",
            json!({"NodeKey": node_key(1), "Expiry": "1970-01-01T00:02:03Z"}),
        )
        .await;
    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["NodeKeyExpired"], true, "{body}");

    // A registration the server fails to handle: something else holds
    // the store for longer than an operation may take.
    let held = server.state.tailnet.plugins().store.begin().await.unwrap();
    let mut b = server.connect(2).await;
    let res = b.register(2, "b", None).await;
    assert_eq!(res["Error"], "internal error", "{res}");
    drop(held);

    let after = scrape().await;
    let registrations = |outcome: &str| {
        count(
            &after,
            &format!("rustscale_registrations_total{{outcome=\"{outcome}\"}}"),
        )
    };
    assert_eq!(registrations("authorized"), Some(1.0), "{after}");
    assert_eq!(registrations("logged_out"), Some(1.0), "{after}");
    assert_eq!(registrations("error"), Some(1.0), "{after}");
}

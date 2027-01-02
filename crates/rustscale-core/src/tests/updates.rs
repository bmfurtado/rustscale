//! Asking clients to update themselves.

use super::*;

/// A tailnet reached at `http://control:8080`, with two nodes of one
/// user. The first reports a client version and whether its control
/// server may update it; the second reports neither.
async fn tailnet_to_update(allows_update: bool) -> (Tailnet, Node, Node) {
    let (setup, user) = Setup::with_alice().await;
    let net = setup
        .key("good", Grant::user(user))
        .config(CoreConfig {
            server_url: "http://control:8080".to_owned(),
            ..CoreConfig::default()
        })
        .build();
    let mut asked = input(1, 1, Some("good"));
    asked.hostinfo = Some(serde_json::json!({
        "IPNVersion": "1.90.1-t1",
        "AllowsUpdate": allows_update,
    }));
    let asked = authorized(net.register(asked).await.unwrap());
    let other = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    (net, asked, other)
}

/// The id a client answers `ping` under, after checking that the ping
/// is a request to update, written as a client reads one.
fn update_request_id(ping: &Ping) -> String {
    assert_eq!(ping.types, "c2n");
    assert!(ping.url_is_noise);
    assert_eq!(
        ping.payload,
        b"POST /update HTTP/1.1\r\nHost: control\r\nContent-Length: 0\r\n\r\n"
    );
    let id = ping
        .url
        .strip_prefix("https://control:8080/machine/c2n-response?id=");
    id.unwrap_or_else(|| panic!("unexpected answer URL {}", ping.url))
        .to_owned()
}

/// The response a client writes for a request to update.
fn update_response(json: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{json}\n"
    )
    .into_bytes()
}

#[tokio::test]
async fn a_client_that_starts_updating_is_updating_until_its_version_changes() {
    let (net, node, _) = tailnet_to_update(true).await;
    let mut stream = net.connect(node.id);
    assert!(!net.client_updating(&node));

    let asking = tokio::spawn({
        let net = net.clone();
        async move { net.update_client(Actor::Admin, node.id).await.unwrap() }
    });
    let id = update_request_id(&stream.next_ping().await);
    assert_eq!(id.len(), 32, "the id is 16 random bytes");
    let started = update_response(r#"{"Enabled":true,"Supported":true,"Started":true}"#);
    assert!(
        net.answer_c2n(&node.machine_key, &id, started.clone())
            .await
            .unwrap()
    );
    assert_eq!(asking.await.unwrap(), Some(ClientUpdate::Started));
    // An answer is taken once.
    assert!(
        !net.answer_c2n(&node.machine_key, &id, started)
            .await
            .unwrap()
    );

    assert!(net.client_updating(&node));
    // The updated client reports its new version when it is back.
    let hostinfo = serde_json::json!({"IPNVersion": "1.92.0-t2", "AllowsUpdate": true});
    net.update_endpoints(node.id, None, Vec::new(), Some(hostinfo), 0)
        .await
        .unwrap();
    let updated = net
        .plugins()
        .store
        .get_node(node.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client_version(&updated), Some("1.92.0-t2"));
    assert!(!net.client_updating(&updated));
}

#[tokio::test(start_paused = true)]
async fn an_update_that_never_shows_stops_counting_as_under_way() {
    let (net, node, _) = tailnet_to_update(true).await;
    let mut stream = net.connect(node.id);
    let asking = tokio::spawn({
        let net = net.clone();
        async move { net.update_client(Actor::Admin, node.id).await.unwrap() }
    });
    let id = update_request_id(&stream.next_ping().await);
    let started = update_response(r#"{"Started":true}"#);
    assert!(
        net.answer_c2n(&node.machine_key, &id, started)
            .await
            .unwrap()
    );
    assert_eq!(asking.await.unwrap(), Some(ClientUpdate::Started));

    tokio::time::advance(CLIENT_UPDATE_WINDOW - Duration::from_secs(1)).await;
    assert!(net.client_updating(&node));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!net.client_updating(&node));
}

#[tokio::test(start_paused = true)]
async fn only_a_connected_device_that_allows_updates_is_asked() {
    let (net, node, other) = tailnet_to_update(false).await;
    assert_eq!(
        net.update_client(Actor::Admin, NodeId(99)).await.unwrap(),
        None
    );

    // Not connected: nothing could carry the request.
    assert_eq!(
        net.update_client(Actor::Admin, node.id).await.unwrap(),
        Some(ClientUpdate::NotConnected)
    );
    // Connected, but the device does not allow it, or does not say.
    let mut stream = net.connect(node.id);
    let mut other_stream = net.connect(other.id);
    for id in [node.id, other.id] {
        assert_eq!(
            net.update_client(Actor::Admin, id).await.unwrap(),
            Some(ClientUpdate::NotAllowed)
        );
    }
    for stream in [&mut stream, &mut other_stream] {
        let asked = tokio::time::timeout(Duration::from_secs(60), stream.next_ping());
        assert!(
            asked.await.is_err(),
            "a device that does not allow it was asked"
        );
    }
    assert!(!net.client_updating(&node));
}

#[tokio::test(start_paused = true)]
async fn a_refusal_a_bad_answer_and_silence_are_told_apart() {
    let (net, node, _) = tailnet_to_update(true).await;
    let mut stream = net.connect(node.id);
    let mut ask = async |answer: Option<Vec<u8>>| {
        let asking = tokio::spawn({
            let net = net.clone();
            async move { net.update_client(Actor::Admin, node.id).await.unwrap() }
        });
        let id = update_request_id(&stream.next_ping().await);
        if let Some(answer) = answer {
            assert!(
                net.answer_c2n(&node.machine_key, &id, answer)
                    .await
                    .unwrap()
            );
        }
        let outcome = asking.await.unwrap().unwrap();
        // Whatever the outcome, nothing waits under the id afterwards.
        let late = update_response(r#"{"Started":true}"#);
        assert!(!net.answer_c2n(&node.machine_key, &id, late).await.unwrap());
        outcome
    };

    // The client's own reason is passed on, made safe to print.
    let refused = update_response(r#"{"Enabled":true,"Err":"not\u001b[2K supported"}"#);
    assert_eq!(
        ask(Some(refused)).await,
        ClientUpdate::Refused("not\u{fffd}[2K supported".to_owned())
    );
    // A client that says neither that it started nor why not.
    assert_eq!(
        ask(Some(update_response("{}"))).await,
        ClientUpdate::Refused(String::new())
    );
    for bad in [
        &b"HTTP/1.1 400 Bad Request\r\nContent-Length: 4\r\n\r\nnope"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nnot json",
        b"not an HTTP response",
    ] {
        assert_eq!(ask(Some(bad.to_vec())).await, ClientUpdate::BadAnswer);
    }
    // No answer: the wait ends by itself.
    let before = tokio::time::Instant::now();
    assert_eq!(ask(None).await, ClientUpdate::NoAnswer);
    assert_eq!(before.elapsed(), Duration::from_secs(10));
    assert!(!net.client_updating(&node));
}

#[tokio::test]
async fn an_answer_counts_only_from_the_machine_that_was_asked() {
    let (net, node, other) = tailnet_to_update(true).await;
    let mut stream = net.connect(node.id);
    let _other_stream = net.connect(other.id);
    let asking = tokio::spawn({
        let net = net.clone();
        async move { net.update_client(Actor::Admin, node.id).await.unwrap() }
    });
    let id = update_request_id(&stream.next_ping().await);

    // Another node of the tailnet, a machine the server has never seen
    // and a wrong id: none of them answers for the node asked.
    let started = update_response(r#"{"Started":true}"#);
    let stranger = MachineKey::from_bytes([9; 32]);
    for (machine, id) in [
        (&other.machine_key, id.as_str()),
        (&stranger, id.as_str()),
        (&node.machine_key, "0123456789abcdef0123456789abcdef"),
        (&node.machine_key, ""),
    ] {
        assert!(!net.answer_c2n(machine, id, started.clone()).await.unwrap());
    }
    assert!(!asking.is_finished());
    assert!(!net.client_updating(&node));

    // The node's own answer still arrives after those.
    let refused = update_response(r#"{"Err":"busy"}"#);
    assert!(
        net.answer_c2n(&node.machine_key, &id, refused)
            .await
            .unwrap()
    );
    assert_eq!(
        asking.await.unwrap(),
        Some(ClientUpdate::Refused("busy".to_owned()))
    );
}

#[tokio::test]
async fn a_node_is_asked_once_however_many_ask_at_the_same_time() {
    let (net, node, _) = tailnet_to_update(true).await;
    let mut stream = net.connect(node.id);
    let asking: Vec<_> = (0..5)
        .map(|_| {
            let net = net.clone();
            tokio::spawn(async move { net.update_client(Actor::Admin, node.id).await.unwrap() })
        })
        .collect();
    let id = update_request_id(&stream.next_ping().await);
    // Every caller is waiting before the one answer comes.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = update_response(r#"{"Started":true}"#);
    assert!(
        net.answer_c2n(&node.machine_key, &id, started)
            .await
            .unwrap()
    );
    for asking in asking {
        assert_eq!(asking.await.unwrap(), Some(ClientUpdate::Started));
    }
    let more = tokio::time::timeout(Duration::from_millis(100), stream.next_ping());
    assert!(more.await.is_err(), "the node was asked more than once");

    // A caller that gives up does not end the request for the others.
    let gives_up = tokio::spawn({
        let net = net.clone();
        async move { net.update_client(Actor::Admin, node.id).await.unwrap() }
    });
    let id = update_request_id(&stream.next_ping().await);
    gives_up.abort();
    let stays = tokio::spawn({
        let net = net.clone();
        async move { net.update_client(Actor::Admin, node.id).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let refused = update_response(r#"{"Err":"later"}"#);
    assert!(
        net.answer_c2n(&node.machine_key, &id, refused)
            .await
            .unwrap()
    );
    assert_eq!(
        stays.await.unwrap(),
        Some(ClientUpdate::Refused("later".to_owned()))
    );
}

#[tokio::test]
async fn a_newer_client_is_known_only_for_devices_the_list_covers() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let register = async |n: u8, hostinfo: serde_json::Value| {
        let mut input = input(n, n, Some("good"));
        input.hostinfo = Some(hostinfo);
        authorized(net.register(input).await.unwrap())
    };
    let json = |os: &str, version: &str| serde_json::json!({"OS": os, "IPNVersion": version});
    let old_linux = register(1, json("linux", "1.90.4-t1a2b3c")).await;
    let current_linux = register(2, json("linux", "1.92.3-t1a2b3c")).await;
    let ahead_linux = register(3, json("linux", "1.93.12-pre")).await;
    let windows = register(4, json("windows", "1.92.1")).await;
    let mac = register(5, json("macOS", "1.92.1")).await;
    let phone = register(6, json("iOS", "1.2.3")).await;
    let synology = register(
        7,
        serde_json::json!({"OS": "linux", "Distro": "synology", "IPNVersion": "1.80.0"}),
    )
    .await;
    let silent = register(8, serde_json::json!({"OS": "linux"})).await;
    let forged = register(9, json("linux", "1.0\u{1b}[2K")).await;
    let all = [
        &old_linux,
        &current_linux,
        &ahead_linux,
        &windows,
        &mac,
        &phone,
        &synology,
        &silent,
        &forged,
    ];

    // Until the tailnet is told which clients are newest, none is known
    // to be out of date.
    assert!(all.iter().all(|node| !net.update_available(node)));

    net.set_newest_clients(NewestClients {
        tarballs: "1.92.3".to_owned(),
        msis: "1.92.2".to_owned(),
        mac_zips: "1.92.1".to_owned(),
        ..NewestClients::default()
    });
    let out_of_date: Vec<_> = all
        .iter()
        .filter(|node| net.update_available(node))
        .collect();
    // Linux behind the tarball, Windows behind its installer. Not: a
    // client at or ahead of the newest, a phone, a kind of device the
    // list names no client for, a device that reports no version or
    // something that is not one.
    assert_eq!(
        out_of_date.iter().map(|node| node.id).collect::<Vec<_>>(),
        [old_linux.id, windows.id]
    );

    // A later list replaces the earlier one.
    net.set_newest_clients(NewestClients {
        spks: "1.92.0".to_owned(),
        ..NewestClients::default()
    });
    assert!(net.update_available(&synology));
    assert!(!net.update_available(&old_linux));
}

/// Each kind of package has a newest version of its own.
#[tokio::test]
async fn a_node_is_compared_with_the_client_for_its_kind_of_device() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let newest = NewestClients {
        tarballs: "1.1".into(),
        msis: "1.2".into(),
        mac_zips: "1.3".into(),
        spks: "1.4".into(),
        gafs: "1.5".into(),
    };
    for (os, distro, version) in [
        ("linux", "debian", Some(1)),
        ("linux", "synology", Some(4)),
        ("linux", "gokrazy", Some(5)),
        ("windows", "", Some(2)),
        ("macOS", "", Some(3)),
        ("iOS", "", None),
    ] {
        let mut newer = Vec::new();
        for running in 0..6 {
            let hostinfo = serde_json::json!({
                "OS": os, "Distro": distro, "IPNVersion": format!("1.{running}"),
            });
            let mut node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
            node.hostinfo = Some(hostinfo);
            if newest.newer_than(&node) {
                newer.push(running);
            }
        }
        let older: Vec<i32> = (0..version.unwrap_or(0)).collect();
        assert_eq!(newer, older, "{os} {distro}");
    }
}

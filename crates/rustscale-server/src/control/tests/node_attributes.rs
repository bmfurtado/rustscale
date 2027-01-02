//! The attributes and capabilities a node is told it has.

use super::*;

#[tokio::test]
async fn every_map_tells_clients_to_upload_no_logs_unless_configured() {
    for (config, debug) in [
        ("", json!({"DisableLogTail": true})),
        (
            "[logtail]\nenabled = false",
            json!({"DisableLogTail": true}),
        ),
        ("[logtail]\nenabled = true", Value::Null),
    ] {
        let server = server_with(config).await;
        let opts = rustscale_auth_preauth::KeyOptions {
            reusable: true,
            ..Default::default()
        };
        let key = server.auth_key("alice", opts).await;
        let mut a = server.connect(1).await;
        a.register(1, "laptop", Some(&key)).await;
        let mut stream = a.map_stream(1, "").await;
        assert_eq!(stream.next().await.unwrap()["Debug"], debug, "{config}");
        // A later map repeats it: the client may have restarted since.
        let mut b = server.connect(2).await;
        b.register(2, "desktop", Some(&key)).await;
        let _b_stream = b.map_stream(2, "").await;
        let update = stream.until("peer", |m| m["Peers"][0].is_object()).await;
        assert_eq!(update["Debug"], debug, "{config}");
    }
}

#[tokio::test]
async fn a_node_is_given_the_file_sharing_capability_unless_taildrop_is_off() {
    let file_sharing = "https://tailscale.com/cap/file-sharing";
    // Next to what every node may do: run its SSH server.
    let ssh = "https://tailscale.com/cap/ssh";
    let auto_update = "default-auto-update";
    for (config, caps) in [
        (
            "",
            json!({auto_update: [false], file_sharing: [], ssh: [], "ssh-env-vars": []}),
        ),
        (
            "[taildrop]\nenabled = false",
            json!({auto_update: [false], ssh: [], "ssh-env-vars": []}),
        ),
        // What clients do about updating themselves, where their user
        // has not chosen, is the administrator's to set.
        (
            "[auto_update]\nenabled = true",
            json!({auto_update: [true], file_sharing: [], ssh: [], "ssh-env-vars": []}),
        ),
    ] {
        let server = server_with(config).await;
        let opts = rustscale_auth_preauth::KeyOptions {
            reusable: true,
            ..Default::default()
        };
        let key = server.auth_key("alice", opts).await;
        let mut a = server.connect(1).await;
        a.register(1, "laptop", Some(&key)).await;
        let mut b = server.connect(2).await;
        b.register(2, "desktop", Some(&key)).await;
        let map = a
            .map_stream(1, "")
            .await
            .until("peer", |m| m["Peers"][0].is_object())
            .await;
        assert_eq!(map["Node"]["CapMap"], caps, "{config}");
        // A capability is told to the node that has it, not to its peers.
        assert_eq!(map["Peers"][0]["CapMap"], Value::Null);
    }
}

#[tokio::test]
async fn a_tagged_node_is_shown_under_the_tagged_devices_account_and_sends_no_files() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut b = server.connect(2).await;
    let registered = b.register(2, "web", Some(&web_key)).await;
    // Not the user whose key registered it.
    let tagged_devices = 2_147_455_555u64;
    assert_eq!(registered["User"]["ID"], tagged_devices);
    assert_eq!(registered["Login"]["LoginName"], "tagged-devices");

    let on_web = b.map_stream(2, "").await.next().await.unwrap();
    assert_eq!(on_web["Node"]["User"], tagged_devices);
    assert_eq!(
        on_web["Node"]["CapMap"],
        json!({
            "default-auto-update": [false],
            "https://tailscale.com/cap/ssh": [],
            "ssh-env-vars": [],
        })
    );
    let on_laptop = a
        .map_stream(1, "")
        .await
        .until("peer", |m| m["Peers"][0].is_object())
        .await;
    assert_eq!(on_laptop["Peers"][0]["User"], tagged_devices);
    assert_ne!(on_laptop["Node"]["User"], tagged_devices);
    let logins: Vec<_> = on_laptop["UserProfiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["ID"].as_u64().unwrap(), p["LoginName"].as_str().unwrap()))
        .collect();
    assert_eq!(
        logins,
        [
            (on_laptop["Node"]["User"].as_u64().unwrap(), "alice@local"),
            (tagged_devices, "tagged-devices")
        ]
    );
}

#[tokio::test]
async fn the_policys_node_attributes_reach_the_nodes_they_target() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    let mut b = server.connect(2).await;
    b.register(2, "web", Some(&web_key)).await;
    let mut stream_b = b.map_stream(2, "").await;

    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
        "randomizeClientPort": true,
        "nodeAttrs": [
            {"target": ["tag:web"], "attr": ["drive:share", "disable-ipv4"]},
            {"target": ["alice@"], "attr": ["drive:access"]},
        ],
    }"#;
    server
        .state
        .tailnet
        .set_policy(Actor::Admin, policy)
        .await
        .unwrap();

    let file_sharing = "https://tailscale.com/cap/file-sharing";
    let ssh = "https://tailscale.com/cap/ssh";
    let on_web = stream_b
        .until("its attributes", |m| {
            m["Node"]["CapMap"]["drive:share"].is_array()
        })
        .await;
    assert_eq!(
        on_web["Node"]["CapMap"],
        json!({
            "default-auto-update": [false],
            "disable-ipv4": [],
            "drive:share": [],
            "randomize-client-port": [],
            ssh: [],
            "ssh-env-vars": [],
        })
    );
    // Without IPv4, the node is its IPv6 address alone.
    assert_eq!(
        on_web["Node"]["Addresses"],
        json!(["fd7a:115c:a1e0::2/128"])
    );

    let on_laptop = stream_a
        .until("its attributes", |m| {
            m["Node"]["CapMap"]["drive:access"].is_array()
        })
        .await;
    assert_eq!(
        on_laptop["Node"]["CapMap"],
        json!({
            "default-auto-update": [false],
            "drive:access": [],
            file_sharing: [],
            "randomize-client-port": [],
            ssh: [],
            "ssh-env-vars": [],
        })
    );
    assert_eq!(
        on_laptop["Node"]["Addresses"],
        json!(["100.64.0.1/32", "fd7a:115c:a1e0::1/128"])
    );
    // Peers are told the same about the web server's addresses, and
    // nothing about its attributes.
    let web = &on_laptop["Peers"][0];
    assert_eq!(web["Addresses"], json!(["fd7a:115c:a1e0::2/128"]));
    assert_eq!(web["AllowedIPs"], json!(["fd7a:115c:a1e0::2/128"]));
    assert_eq!(web["CapMap"], Value::Null);
    // The web server keeps the address it is not told of, and an
    // administrator's listing can say so.
    let without_ipv4 = server.state.tailnet.nodes_without_ipv4().await.unwrap();
    assert_eq!(without_ipv4, [NodeId(2)].into());

    // Attributes go when the policy that gave them does.
    server
        .state
        .tailnet
        .set_policy(
            Actor::Admin,
            r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#,
        )
        .await
        .unwrap();
    let on_web = stream_b
        .until("its IPv4 address back", |m| {
            m["Node"]["Addresses"]
                .as_array()
                .is_some_and(|a| a.len() == 2)
        })
        .await;
    // What is left is what the server gives every node.
    assert_eq!(
        on_web["Node"]["CapMap"],
        json!({"default-auto-update": [false], ssh: [], "ssh-env-vars": []})
    );
}

//! Policies as clients are sent them.

use super::*;

#[tokio::test]
async fn a_policy_that_fails_its_own_tests_is_refused_and_changes_nothing() {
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
    b.register(2, "web", Some(&web_key)).await;

    let policy = |tests: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": ["alice@"]}},
                "acls": [{{"action": "accept", "src": ["alice@"], "dst": ["tag:web:443"]}}],
                "tests": {tests},
            }}"#
        )
    };
    let tailnet = &server.state.tailnet;
    let holds = policy(r#"[{"src": "alice@", "accept": ["tag:web:443"], "deny": ["tag:web:22"]}]"#);
    tailnet.set_policy(Actor::Admin, &holds).await.unwrap();

    // The tests are decided against the devices registered above.
    let fails = policy(r#"[{"src": "alice@", "accept": ["tag:web:22"]}]"#);
    for refused in [
        tailnet.check_policy(&fails).await.unwrap_err(),
        tailnet.set_policy(Actor::Admin, &fails).await.unwrap_err(),
    ] {
        assert_eq!(
            refused.to_string(),
            "invalid input: test(s) failed\nalice@: address \"tag:web:22\" (protocol \"tcp\"): want: Accept, \
             got: Drop"
        );
    }
    assert_eq!(tailnet.policy().await.unwrap(), Some(holds));
}

#[tokio::test]
async fn a_policy_that_fails_its_ssh_tests_is_refused_and_changes_nothing() {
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
    b.register(2, "web", Some(&web_key)).await;

    let policy = |tests: &str, ssh_tests: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": ["alice@"]}},
                "acls": [{{"action": "accept", "src": ["alice@"], "dst": ["tag:web:22"]}}],
                "ssh": [{{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                          "users": ["autogroup:nonroot"]}}],
                "tests": {tests},
                "sshTests": {ssh_tests},
            }}"#
        )
    };
    let tailnet = &server.state.tailnet;
    let holds = policy(
        "[]",
        r#"[{"src": "alice@", "dst": ["tag:web"], "accept": ["deploy"], "deny": ["root"]}]"#,
    );
    tailnet.set_policy(Actor::Admin, &holds).await.unwrap();

    // Decided against the devices registered above; what `tests` finds
    // comes first.
    let fails = policy(
        r#"[{"src": "alice@", "accept": ["tag:web:443"]}]"#,
        r#"[{"src": "alice@", "dst": ["tag:web"], "accept": ["root", "deploy"]}]"#,
    );
    for refused in [
        tailnet.check_policy(&fails).await.unwrap_err(),
        tailnet.set_policy(Actor::Admin, &fails).await.unwrap_err(),
    ] {
        assert_eq!(
            refused.to_string(),
            "invalid input: test(s) failed\n\
             alice@: address \"tag:web:443\" (protocol \"tcp\"): want: Accept, got: Drop\n\
             alice@: src \"alice@\", dst \"tag:web\", ssh user \"root\": want: \"accept\" \
             got: \"deny\""
        );
    }
    assert_eq!(tailnet.policy().await.unwrap(), Some(holds));
}

#[tokio::test]
async fn a_policy_change_reaches_open_map_streams() {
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
    stream_a
        .until("the web server as a peer", |m| {
            m["Peers"][0]["Key"] == node_key(2)
        })
        .await;

    // Alice's own devices may reach the web server on 443, and nothing
    // else is allowed.
    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web:443"]}],
    }"#;
    server
        .state
        .tailnet
        .set_policy(Actor::Admin, policy)
        .await
        .unwrap();

    // The destination is told whom to accept, on which port.
    let on_web = stream_b
        .until("the filter for port 443", |m| {
            m["PacketFilter"][0]["DstPorts"][0]["Ports"]["First"] == 443
        })
        .await;
    assert_eq!(
        on_web["PacketFilter"],
        json!([{
            "SrcIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"],
            "DstPorts": [
                {"IP": "100.64.0.2", "Ports": {"First": 443, "Last": 443}},
                {"IP": "fd7a:115c:a1e0::2", "Ports": {"First": 443, "Last": 443}},
            ],
        }])
    );
    assert_eq!(on_web["Peers"][0]["Key"], node_key(1));
    // The source accepts nothing itself but still sees where it may go.
    let on_laptop = stream_a
        .until("an empty filter", |m| m["PacketFilter"] == json!([]))
        .await;
    assert_eq!(on_laptop["Peers"][0]["Key"], node_key(2));

    // With the rule gone the two no longer see each other.
    server
        .state
        .tailnet
        .set_policy(Actor::Admin, r#"{"acls": []}"#)
        .await
        .unwrap();
    for (stream, peer) in [(&mut stream_a, 2), (&mut stream_b, 1)] {
        let update = stream
            .until("the peer removed", |m| m["PeersRemoved"] == json!([peer]))
            .await;
        assert_eq!(update["PacketFilter"], json!([]));
    }
}

#[test]
fn a_rule_granting_capabilities_is_written_as_tailscale_writes_it() {
    let rule = rustscale_types::FilterRule {
        src_ips: vec!["100.64.0.1".into()],
        dst_ports: Vec::new(),
        ip_proto: Vec::new(),
        cap_grant: vec![rustscale_types::CapGrant {
            dsts: vec!["100.64.0.2/32".into()],
            cap_map: rustscale_types::CapMap::from([
                (
                    "example.com/cap/notes".to_owned(),
                    Some(vec![serde_json::json!({"role": "reader"})]),
                ),
                ("tailscale.com/cap/relay-target".to_owned(), None),
            ]),
        }],
    };
    // No DstPorts or IPProto, and a capability without values is null.
    assert_eq!(
        serde_json::to_value(crate::control::filter_rule(&rule)).unwrap(),
        serde_json::json!({
            "SrcIPs": ["100.64.0.1"],
            "CapGrant": [{
                "Dsts": ["100.64.0.2/32"],
                "CapMap": {
                    "example.com/cap/notes": [{"role": "reader"}],
                    "tailscale.com/cap/relay-target": null,
                },
            }],
        })
    );

    // A rule about traffic keeps its shape.
    let rule = rustscale_types::FilterRule::allow_all();
    assert_eq!(
        serde_json::to_value(crate::control::filter_rule(&rule)).unwrap(),
        serde_json::json!({
            "SrcIPs": ["*"],
            "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}],
        })
    );
}

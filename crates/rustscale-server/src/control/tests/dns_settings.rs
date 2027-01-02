//! The DNS settings in a map.

use super::*;

#[tokio::test]
async fn without_magic_dns_clients_are_sent_empty_dns_settings() {
    let server = server_with("[dns]\nmagic_dns = false\nbase_domain = \"ts.example.com\"").await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let first = a.map_stream(1, "").await.next().await.unwrap();
    // Present but empty: it clears settings an earlier map may have set.
    assert_eq!(first["DNSConfig"], json!({}));
    // Nodes keep their names; clients just do not resolve them.
    assert_eq!(first["Node"]["Name"], "laptop.ts.example.com.");
}

#[tokio::test]
async fn clients_are_sent_nameservers_split_dns_search_domains_and_extra_records() {
    let dns = r#"
        [dns]
        base_domain = "ts.example.com"
        search_domains = ["corp.example.com"]
        extra_records = [
            { name = "grafana.ts.example.com", type = "A", value = "100.64.0.9" },
            { name = "grafana.ts.example.com", value = "fd7a:115c:a1e0::9" },
        ]
        [dns.nameservers]
        global = ["9.9.9.9", "https://dns.example.net/dns-query"]
        [dns.nameservers.split]
        "corp.example.com" = ["10.0.0.53", "fd00::53"]
    "#;
    let server = server_with(dns).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut first = a.map_stream(1, "").await.next().await.unwrap();
    // Apart from the reverse zones of the nodes' addresses, which the
    // client answers itself.
    let routes = first["DNSConfig"]["Routes"].as_object_mut().unwrap();
    let before = routes.len();
    routes.retain(|zone, resolvers| !(zone.ends_with(".arpa") && resolvers == &json!([])));
    assert_eq!(before - routes.len(), 65);
    assert_eq!(
        first["DNSConfig"],
        json!({
            "Proxied": true,
            "ExitNodeFilteredSet": [".ts.example.com"],
            "Domains": ["ts.example.com", "corp.example.com"],
            "Resolvers": [{"Addr": "9.9.9.9"}, {"Addr": "https://dns.example.net/dns-query"}],
            "Routes": {"corp.example.com": [{"Addr": "10.0.0.53"}, {"Addr": "fd00::53"}]},
            "ExtraRecords": [
                {"Name": "grafana.ts.example.com", "Type": "A", "Value": "100.64.0.9"},
                {"Name": "grafana.ts.example.com", "Type": "AAAA", "Value": "fd7a:115c:a1e0::9"},
            ],
        })
    );
}

#[tokio::test]
async fn clients_follow_an_extra_records_file_as_it_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("records.json");
    let record = |addr: &str| json!([{"name": "grafana.example.com", "type": "A", "value": addr}]);
    std::fs::write(&path, record("100.64.0.9").to_string()).unwrap();
    let server = server_with(&format!("[dns]\nextra_records_path = {path:?}")).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream = a.map_stream(1, "").await;
    let sent = |addr: &str| json!([{"Name": "grafana.example.com", "Type": "A", "Value": addr}]);
    let first = stream.next().await.unwrap();
    assert_eq!(first["DNSConfig"]["ExtraRecords"], sent("100.64.0.9"));

    // The file is rewritten: the open stream gets the new record.
    std::fs::write(&path, record("100.64.0.10").to_string()).unwrap();
    stream
        .until("the changed record", |m| {
            m["DNSConfig"]["ExtraRecords"] == sent("100.64.0.10")
        })
        .await;

    // A file that cannot be used, or is gone, takes no record away.
    let records = || server.state.tailnet.extra_records();
    let kept = records();
    for unusable in [Some("[{\"name\": \"grafana.exam"), Some(""), None] {
        match unusable {
            Some(text) => std::fs::write(&path, text).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
        tokio::time::sleep(crate::EXTRA_RECORDS_INTERVAL * 6).await;
        assert_eq!(records(), kept, "{unusable:?}");
    }

    // Once it can be read again its records are used, an empty list too.
    std::fs::write(&path, "[]").unwrap();
    stream
        .until("no records", |m| {
            m["DNSConfig"].get("ExtraRecords").is_none()
        })
        .await;
}

#[tokio::test]
async fn an_open_stream_is_sent_dns_settings_as_they_change() {
    let server = server_with("[dns]\nsearch_domains = [\"corp.example.com\"]").await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream = a.map_stream(1, "").await;
    let first = stream.next().await.unwrap();
    assert!(first["DNSConfig"].get("Resolvers").is_none());
    let tailnet = &server.state.tailnet;
    let choose = async |choices: rustscale_core::DnsChoices| {
        tailnet.change_dns(Actor::Admin, |_| choices).await.unwrap();
    };
    choose(rustscale_core::DnsChoices {
        nameservers: Some(vec!["9.9.9.9".to_owned().into()]),
        ..Default::default()
    })
    .await;
    stream
        .until("the nameserver", |m| {
            m["DNSConfig"]["Resolvers"] == json!([{"Addr": "9.9.9.9"}])
                && m["DNSConfig"]["Domains"] == json!(["rustscale.internal", "corp.example.com"])
        })
        .await;
    // Everything gone is sent too, and clears what the client had.
    choose(rustscale_core::DnsChoices {
        nameservers: Some(vec![]),
        magic_dns: Some(false),
        ..Default::default()
    })
    .await;
    stream
        .until("only what the file says", |m| {
            m["DNSConfig"] == json!({"Domains": ["corp.example.com"]})
        })
        .await;
}

#[tokio::test]
async fn an_extra_records_file_that_cannot_be_used_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("records.json");
    let start = || async {
        let config = Config::from_toml(&format!(
            "server_url = \"http://localhost\"\n[dns]\nextra_records_path = {path:?}\n\
             [derp]\nurls = []\n[store]\nbackend = \"memory\""
        ))
        .unwrap();
        build_tailnet(&config).await.map(drop)
    };
    let err = start().await.unwrap_err();
    assert!(
        format!("{err:#}").contains("reading dns.extra_records_path"),
        "{err:#}"
    );
    std::fs::write(
        &path,
        r#"[{"name": "a.example.com", "type": "TXT", "value": "100.64.0.9"}]"#,
    )
    .unwrap();
    let err = start().await.unwrap_err();
    assert!(
        format!("{err:#}").contains("only answer A and AAAA"),
        "{err:#}"
    );
    std::fs::write(&path, "[]").unwrap();
    start().await.unwrap();
}

#[tokio::test]
async fn nameservers_that_do_not_override_are_sent_as_fallbacks() {
    let dns = "[dns]\nmagic_dns = false\noverride_local_dns = false\n\
               [dns.nameservers]\nglobal = [\"9.9.9.9\"]";
    let server = server_with(dns).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let first = a.map_stream(1, "").await.next().await.unwrap();
    assert_eq!(
        first["DNSConfig"],
        json!({"FallbackResolvers": [{"Addr": "9.9.9.9"}]})
    );
}

#[tokio::test]
async fn nextdns_is_told_the_device_and_asked_the_profile_the_policy_names() {
    let dns = "[dns]\nmagic_dns = false\n\
               [dns.nameservers]\nglobal = [\"9.9.9.9\", \"https://dns.nextdns.io/abc123\"]\n\
               [dns.nameservers.split]\n\"corp.example.com\" = [\"https://dns.nextdns.io/abc123\"]";
    let server = server_with(dns).await;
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
    a.register(1, "Ana's laptop", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    let mut b = server.connect(2).await;
    b.register(2, "web", Some(&web_key)).await;
    let mut stream_b = b.map_stream(2, "").await;

    // With no policy, each device is named to NextDNS, and only to it,
    // by the name it has in the tailnet.
    let resolvers = |m: &Value| m["DNSConfig"]["Resolvers"].clone();
    let laptop = "device_id=1&device_ip=100.64.0.1&device_model=linux&device_name=ana-s-laptop";
    let first = stream_a.next().await.unwrap();
    assert_eq!(
        first["DNSConfig"],
        json!({
            "Resolvers": [
                {"Addr": "9.9.9.9"},
                {"Addr": format!("https://dns.nextdns.io/abc123?{laptop}")},
            ],
            "Routes": {"corp.example.com": [
                {"Addr": format!("https://dns.nextdns.io/abc123?{laptop}")},
            ]},
        })
    );
    let first = stream_b.next().await.unwrap();
    assert_eq!(
        resolvers(&first)[1]["Addr"],
        "https://dns.nextdns.io/abc123?device_id=2&device_ip=100.64.0.2&device_model=linux\
         &device_name=web"
    );

    // The policy gives the web server a profile of its own and keeps the
    // laptop's details from NextDNS. Open streams are told.
    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
        "nodeAttrs": [
            {"target": ["tag:web"], "attr": ["nextdns:def456"]},
            {"target": ["alice@"], "attr": ["nextdns:no-device-info"]},
        ],
    }"#;
    server
        .state
        .tailnet
        .set_policy(Actor::Admin, policy)
        .await
        .unwrap();
    let on_web = stream_b
        .until("its profile", |m| {
            m["Node"]["CapMap"]["nextdns:def456"].is_array()
        })
        .await;
    let web = "https://dns.nextdns.io/def456?device_id=2&device_ip=100.64.0.2&device_model=linux\
               &device_name=web";
    assert_eq!(
        on_web["DNSConfig"],
        json!({
            "Resolvers": [{"Addr": "9.9.9.9"}, {"Addr": web}],
            "Routes": {"corp.example.com": [{"Addr": web}]},
        })
    );
    let on_laptop = stream_a
        .until("the attribute", |m| {
            m["Node"]["CapMap"]["nextdns:no-device-info"].is_array()
        })
        .await;
    assert_eq!(
        on_laptop["DNSConfig"],
        json!({
            "Resolvers": [{"Addr": "9.9.9.9"}, {"Addr": "https://dns.nextdns.io/abc123"}],
            "Routes": {"corp.example.com": [{"Addr": "https://dns.nextdns.io/abc123"}]},
        })
    );
}

//! The DNS records nodes get certificates with.

use super::*;

/// A DNS zone kept in memory, for a server whose nodes get certificates.
#[derive(Debug, Default)]
struct TestZone {
    records: std::sync::Mutex<Vec<rustscale_plugin_api::TxtRecord>>,
    failing: std::sync::atomic::AtomicBool,
}

#[rustscale_plugin_api::async_trait]
impl rustscale_plugin_api::DnsProvider for TestZone {
    fn name(&self) -> &'static str {
        "test-zone"
    }

    async fn add_txt(
        &self,
        _: &rustscale_plugin_api::Ctx,
        record: &rustscale_plugin_api::TxtRecord,
    ) -> rustscale_plugin_api::PluginResult<()> {
        if self.failing.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(rustscale_plugin_api::PluginError::Invalid(
                "ns1.internal.example refused key tsig-7".into(),
            ));
        }
        self.records.lock().unwrap().push(record.clone());
        Ok(())
    }

    async fn remove_txt(
        &self,
        _: &rustscale_plugin_api::Ctx,
        record: &rustscale_plugin_api::TxtRecord,
    ) -> rustscale_plugin_api::PluginResult<()> {
        self.records.lock().unwrap().retain(|held| held != record);
        Ok(())
    }
}

/// A public DNS in which no node's name is in use.
#[derive(Debug)]
struct EmptyPublicDns;

#[rustscale_plugin_api::async_trait]
impl rustscale_plugin_api::DnsPropagation for EmptyPublicDns {
    async fn wait_for_txt(
        &self,
        _: &rustscale_plugin_api::Ctx,
        _: &str,
        _: &str,
    ) -> rustscale_plugin_api::PluginResult<()> {
        Ok(())
    }

    async fn records_at(
        &self,
        _: &rustscale_plugin_api::Ctx,
        _: &str,
    ) -> rustscale_plugin_api::PluginResult<Vec<rustscale_plugin_api::PublicRecord>> {
        Ok(Vec::new())
    }
}

/// A server that publishes certificate challenges into a [`TestZone`],
/// for nodes named under `ts.example.com`.
async fn server_with_certificates() -> (Server, Arc<TestZone>) {
    let zone = Arc::new(TestZone::default());
    let store = Arc::new(rustscale_store_memory::MemoryStore::new());
    let mut plugins = rustscale_core::Plugins::with_store(store);
    plugins
        .auth
        .push(Arc::new(rustscale_auth_preauth::PreAuthKeys::new()));
    plugins.dns = Some(zone.clone());
    plugins.dns_propagation = Some(Arc::new(EmptyPublicDns));
    let config = rustscale_core::CoreConfig {
        base_domain: "ts.example.com".into(),
        certificates: Some(rustscale_core::CertificateSettings {
            zone: "example.com".into(),
            propagation_timeout: Duration::ZERO,
        }),
        ..Default::default()
    };
    let state = AppState::new(
        rustscale_core::Tailnet::with_config(plugins, config),
        Arc::new(ControlKey::generate().unwrap()),
        "http://localhost",
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (Server { addr, state }, zone)
}

/// A value shaped like an ACME challenge, told apart by its letter.
fn challenge_value(letter: char) -> String {
    std::iter::repeat_n(letter, 43).collect()
}

impl NoiseClient {
    /// `POST /machine/set-dns` as node `node`: the status and the body.
    async fn set_dns(&mut self, node: u8, name: &str, kind: &str, value: &str) -> (u16, String) {
        let body = json!({
            "Version": 130,
            "NodeKey": node_key(node),
            "Name": name,
            "Type": kind,
            "Value": value,
        });
        let res = self.post("/machine/set-dns", body).await;
        let status = res.status().as_u16();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }
}

#[tokio::test]
async fn a_node_is_told_its_certificate_name_and_has_its_challenge_published() {
    let (server, zone) = server_with_certificates().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;

    let map = laptop.map_stream(1, "").await.next().await.unwrap();
    assert_eq!(
        map["DNSConfig"]["CertDomains"],
        json!(["laptop.ts.example.com"])
    );
    assert_eq!(map["Node"]["CapMap"]["https"], json!([]));

    let name = "_acme-challenge.laptop.ts.example.com";
    let (status, body) = laptop.set_dns(1, name, "TXT", &challenge_value('a')).await;
    // The client decodes the answer: an empty body would fail it.
    assert_eq!((status, body.as_str()), (200, "{}"));
    let records = zone.records.lock().unwrap().clone();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].zone, "example.com");
    assert_eq!(records[0].name, name);
    assert_eq!(records[0].value, challenge_value('a'));
}

#[tokio::test]
async fn a_node_is_refused_any_record_but_its_own_challenge() {
    let (server, zone) = server_with_certificates().await;
    let key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                reusable: true,
                ..Default::default()
            },
        )
        .await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    let mut phone = server.connect(2).await;
    phone.register(2, "phone", Some(&key)).await;

    let own = "_acme-challenge.laptop.ts.example.com";
    let value = challenge_value('a');
    // Another node's challenge, the node's own address record, any
    // record of the administrator's zone.
    for name in [
        "_acme-challenge.phone.ts.example.com",
        "laptop.ts.example.com",
        "_acme-challenge.LAPTOP.ts.example.com",
        "_acme-challenge.ts.example.com",
        "www.example.com",
        "example.com",
    ] {
        let (status, body) = laptop.set_dns(1, name, "TXT", &value).await;
        assert_eq!(status, 403, "{name}: {body}");
    }
    for kind in ["A", "CNAME", "MX", ""] {
        let (status, body) = laptop.set_dns(1, own, kind, &value).await;
        assert_eq!(status, 400, "{kind}: {body}");
    }
    for bad in [
        "",
        "v=spf1 -all",
        "short",
        "has space and \"quotes\" 0123456789012345678901",
    ] {
        let (status, body) = laptop.set_dns(1, own, "TXT", bad).await;
        assert_eq!(status, 400, "{bad}: {body}");
    }
    // The laptop's node key from the phone's machine, and a node key
    // nobody has: the machine is the one the Noise session proved.
    let (status, _) = phone.set_dns(1, own, "TXT", &value).await;
    assert_eq!(status, 404);
    let (status, _) = laptop.set_dns(9, own, "TXT", &value).await;
    assert_eq!(status, 404);
    let res = laptop.post("/machine/set-dns", json!({"NodeKey": 7})).await;
    assert_eq!(res.status(), 400);
    assert!(zone.records.lock().unwrap().is_empty());

    // A node whose key expired is refused its own.
    let node = server
        .state
        .tailnet
        .plugins()
        .store
        .list_nodes()
        .await
        .unwrap();
    let laptop_id = node.iter().find(|n| n.given_name == "laptop").unwrap().id;
    let past = SystemTime::now() - Duration::from_secs(60);
    server
        .state
        .tailnet
        .set_node_expiry(Actor::Admin, laptop_id, Some(past))
        .await
        .unwrap();
    let (status, body) = laptop.set_dns(1, own, "TXT", &value).await;
    assert_eq!(status, 403, "{body}");
    assert!(zone.records.lock().unwrap().is_empty());

    // A fifth value at once is one too many.
    let own = "_acme-challenge.phone.ts.example.com";
    for letter in ['a', 'b', 'c', 'd'] {
        let mut phone = phone.another();
        let value = challenge_value(letter);
        // Not waited for: a second value at a name is held back.
        tokio::spawn(async move { phone.set_dns(2, own, "TXT", &value).await });
    }
    phone.taken().await;
    let (status, body) = phone.set_dns(2, own, "TXT", &challenge_value('e')).await;
    assert_eq!(status, 429, "{body}");
    assert_eq!(zone.records.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn what_the_dns_provider_says_is_not_passed_on_to_the_node() {
    let (server, zone) = server_with_certificates().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    zone.failing
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let name = "_acme-challenge.laptop.ts.example.com";
    let (status, body) = laptop.set_dns(1, name, "TXT", &challenge_value('a')).await;
    assert_eq!(status, 502);
    assert!(
        !body.contains("internal.example") && !body.contains("tsig"),
        "{body}"
    );
}

#[tokio::test]
async fn without_certificates_a_node_is_told_of_none_and_refused_a_record() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    let map = laptop.map_stream(1, "").await.next().await.unwrap();
    assert_eq!(map["DNSConfig"].get("CertDomains"), None);
    assert_eq!(map["Node"]["CapMap"].get("https"), None);
    let name = "_acme-challenge.laptop.rustscale.internal";
    let (status, _) = laptop.set_dns(1, name, "TXT", &challenge_value('a')).await;
    assert_eq!(status, 501);
}

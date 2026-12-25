use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustscale_plugin_api::{Grant, StaticDerpSource, async_trait};
use rustscale_store_memory::MemoryStore;
use rustscale_types::{DerpRegion, MachineKey, NodeKey, UserId};

use super::*;

/// Authorizes requests carrying a specific key for a user.
#[derive(Debug)]
struct KeyAuth {
    key: &'static str,
    grant: Grant,
}

#[async_trait]
impl AuthProvider for KeyAuth {
    fn name(&self) -> &'static str {
        "test-key"
    }

    async fn authenticate(&self, r: &RegistrationRequest) -> PluginResult<AuthDecision> {
        Ok(match r.auth_key.as_deref() {
            Some(k) if k == self.key => AuthDecision::Authorized(self.grant.clone()),
            _ => AuthDecision::NotHandled,
        })
    }
}

#[derive(Debug)]
struct Interactive;

#[async_trait]
impl AuthProvider for Interactive {
    fn name(&self) -> &'static str {
        "test-interactive"
    }

    async fn authenticate(&self, _: &RegistrationRequest) -> PluginResult<AuthDecision> {
        Ok(AuthDecision::Interactive {
            url: "https://login.example/abc".into(),
        })
    }
}

fn request(auth_key: Option<&str>) -> RegistrationRequest {
    RegistrationRequest {
        machine_key: MachineKey::from_bytes([1; 32]),
        node_key: NodeKey::from_bytes([2; 32]),
        hostname: "laptop".into(),
        auth_key: auth_key.map(str::to_owned),
    }
}

fn input(machine: u8, node: u8, auth_key: Option<&str>) -> RegisterInput {
    RegisterInput {
        machine_key: MachineKey::from_bytes([machine; 32]),
        node_key: NodeKey::from_bytes([node; 32]),
        old_node_key: None,
        hostname: format!("Host {machine}!"),
        hostinfo: None,
        auth_key: auth_key.map(str::to_owned),
        expiry: None,
    }
}

async fn tailnet_with_user(grant: impl FnOnce(UserId) -> Grant) -> (Tailnet, UserId) {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: grant(user),
    })];
    (Tailnet::new(plugins), user)
}

fn authorized(outcome: RegisterOutcome) -> Node {
    match outcome {
        RegisterOutcome::Authorized { node, .. } => *node,
        other => panic!("expected authorization, got {other:?}"),
    }
}

#[tokio::test]
async fn auth_chain_uses_first_provider_that_handles_request() {
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.auth = vec![
        Arc::new(KeyAuth {
            key: "k1",
            grant: Grant::user(UserId(7)),
        }),
        Arc::new(Interactive),
    ];
    let net = Tailnet::new(plugins);
    assert_eq!(
        net.authenticate(&request(Some("k1"))).await.unwrap(),
        AuthDecision::Authorized(Grant::user(UserId(7)))
    );
    assert!(matches!(
        net.authenticate(&request(Some("wrong"))).await.unwrap(),
        AuthDecision::Interactive { .. }
    ));
}

#[tokio::test]
async fn auth_chain_denies_when_nothing_handles_request() {
    let net = Tailnet::new(Plugins::with_store(Arc::new(MemoryStore::new())));
    assert!(matches!(
        net.authenticate(&request(Some("k1"))).await.unwrap(),
        AuthDecision::Denied { .. }
    ));
}

#[tokio::test]
async fn registration_allocates_addresses_and_sanitizes_hostname() {
    let (net, user) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert_eq!(a.user, user);
    assert_eq!(a.hostname, "host-1");
    assert_eq!(a.given_name, "host-1");
    assert_eq!(a.ipv4, Some("100.64.0.1".parse().unwrap()));
    assert_eq!(b.ipv4, Some("100.64.0.2".parse().unwrap()));
    assert_eq!(b.ipv6, Some("fd7a:115c:a1e0::2".parse().unwrap()));
}

#[tokio::test]
async fn bad_credentials_are_denied_and_create_nothing() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let outcome = net.register(input(1, 1, Some("bad"))).await.unwrap();
    assert!(matches!(outcome, RegisterOutcome::Denied { .. }));
    assert!(net.plugins().store.list_nodes().await.unwrap().is_empty());
}

#[tokio::test]
async fn known_machine_reattaches_without_credentials_but_others_cannot() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    // Same machine, same node key, no auth key: re-attach.
    let again = authorized(net.register(input(1, 1, None)).await.unwrap());
    assert_eq!(again.id, first.id);

    // Key rotation: new node key, old one presented.
    let mut rotate = input(1, 9, None);
    rotate.old_node_key = Some(NodeKey::from_bytes([1; 32]));
    let rotated = authorized(net.register(rotate).await.unwrap());
    assert_eq!(
        (rotated.id, rotated.node_key),
        (first.id, NodeKey::from_bytes([9; 32]))
    );

    // A different machine claiming that node key gets nothing.
    let outcome = net.register(input(2, 9, None)).await.unwrap();
    assert!(matches!(outcome, RegisterOutcome::Denied { .. }));
}

#[tokio::test]
async fn reauth_with_new_key_keeps_addresses() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let second = authorized(net.register(input(1, 5, Some("good"))).await.unwrap());
    assert_eq!((second.id, second.ipv4), (first.id, first.ipv4));
}

#[tokio::test]
async fn logout_removes_only_the_callers_own_node() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let past = Some(SystemTime::now() - Duration::from_secs(1));

    let mut impostor = input(2, 1, None);
    impostor.expiry = past;
    assert_eq!(
        net.register(impostor).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    assert_eq!(net.plugins().store.list_nodes().await.unwrap().len(), 1);

    let mut logout = input(1, 1, None);
    logout.expiry = past;
    assert_eq!(
        net.register(logout).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    assert!(net.plugins().store.list_nodes().await.unwrap().is_empty());
}

#[tokio::test]
async fn sessions_are_bound_to_the_machine_key() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let own = net
        .node_for_session(&node.machine_key, &node.node_key)
        .await
        .unwrap();
    assert_eq!(own.map(|n| n.id), Some(node.id));
    let other = net
        .node_for_session(&MachineKey::from_bytes([2; 32]), &node.node_key)
        .await
        .unwrap();
    assert!(other.is_none());
}

#[tokio::test]
async fn netmap_lists_peers_with_online_state_and_allows_all_without_policy() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    let map = net.netmap(a.id).await.unwrap().unwrap();
    assert_eq!(map.peers.len(), 1);
    assert_eq!((map.peers[0].0.id, map.peers[0].1), (b.id, false));
    assert_eq!(map.filter, [rustscale_types::FilterRule::allow_all()]);

    let conn = net.connect(b.id);
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers[0].1);
    drop(conn);
    assert!(!net.is_online(b.id));
}

/// A registration from `machine` whose device calls itself `hostname`.
fn named(machine: u8, hostname: &str) -> RegisterInput {
    RegisterInput {
        hostname: hostname.into(),
        ..input(machine, machine, Some("good"))
    }
}

#[tokio::test]
async fn nodes_sharing_a_hostname_get_distinct_names() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let register = async |machine: u8, hostname: &str| {
        authorized(net.register(named(machine, hostname)).await.unwrap())
    };
    let first = register(1, "laptop").await;
    let second = register(2, "Laptop").await;
    let third = register(3, "laptop").await;
    let names = [&first, &second, &third].map(|n| n.given_name.as_str());
    assert_eq!(names, ["laptop", "laptop-1", "laptop-2"]);
    assert!(
        [&first, &second, &third]
            .iter()
            .all(|n| n.hostname == "laptop")
    );

    // A device really called `laptop-2` cannot take the third node's name.
    assert_eq!(register(4, "laptop-2").await.given_name, "laptop-2-1");

    // Logging in again does not move a node to another name, even though
    // `laptop` is taken by someone else.
    assert_eq!(register(2, "laptop").await.given_name, "laptop-1");

    // A deleted node's name goes to the next node that asks for it.
    assert!(net.delete_node(second.id).await.unwrap());
    assert_eq!(register(5, "laptop").await.given_name, "laptop-1");
    assert!(net.delete_node(first.id).await.unwrap());
    assert_eq!(register(6, "laptop").await.given_name, "laptop");

    // Logging in under another hostname renames the node.
    assert_eq!(register(3, "desktop").await.given_name, "desktop");
    assert_eq!(register(7, "laptop").await.given_name, "laptop-2");
}

#[tokio::test]
async fn a_node_is_renamed_when_its_device_is() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(named(1, "laptop")).await.unwrap());
    let b = authorized(net.register(named(2, "phone")).await.unwrap());
    let mut rx = net.subscribe();
    rx.mark_unchanged();
    let report = async |node: NodeId, hostname: &str| {
        let hostinfo = serde_json::json!({"Hostname": hostname, "OS": "linux"});
        net.update_endpoints(node, None, Vec::new(), Some(hostinfo))
            .await
            .unwrap();
        net.plugins().store.get_node(node).await.unwrap().unwrap()
    };

    // The hostname from registration, however it is spelled, renames nothing.
    assert_eq!(report(a.id, "laptop").await.given_name, "laptop");
    assert_eq!(report(a.id, "LAPTOP").await.given_name, "laptop");
    rx.mark_unchanged();

    // A new hostname renames the node, and peers are told.
    let renamed = report(a.id, "Work Laptop").await;
    assert_eq!(
        (renamed.hostname.as_str(), renamed.given_name.as_str()),
        ("work-laptop", "work-laptop")
    );
    assert!(rx.has_changed().unwrap());
    let map = net.netmap(b.id).await.unwrap().unwrap();
    assert_eq!(map.fqdn(&map.peers[0].0), "work-laptop.rustscale.internal");

    // Renaming onto a name in use gets a suffix instead of the name.
    assert_eq!(report(a.id, "phone").await.given_name, "phone-1");
    assert_eq!(report(b.id, "phone").await.given_name, "phone");
    // A report without a usable hostname keeps the name.
    assert_eq!(report(a.id, "").await.given_name, "phone-1");
    net.update_endpoints(
        a.id,
        None,
        Vec::new(),
        Some(serde_json::json!({"OS": "linux"})),
    )
    .await
    .unwrap();
    let kept = net.plugins().store.get_node(a.id).await.unwrap().unwrap();
    assert_eq!(kept.given_name, "phone-1");
}

/// Clients send map requests that overlap. One that says nothing about
/// the hostname must not write back the name the node had when it started.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_map_requests_do_not_undo_a_rename() {
    // A store that really suspends between reading and writing a node.
    let store = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    })];
    let net = Tailnet::new(plugins);
    let node = authorized(net.register(named(1, "web-0")).await.unwrap());

    for round in 1..=200u16 {
        let hostname = format!("web-{round}");
        let rename = {
            let (net, hostinfo) = (net.clone(), serde_json::json!({"Hostname": hostname}));
            tokio::spawn(async move {
                net.update_endpoints(node.id, None, Vec::new(), Some(hostinfo))
                    .await
            })
        };
        let endpoints = {
            let net = net.clone();
            let endpoint = std::net::SocketAddr::from(([192, 0, 2, 1], round));
            tokio::spawn(async move {
                net.update_endpoints(node.id, None, vec![endpoint], None)
                    .await
            })
        };
        rename.await.unwrap().unwrap();
        endpoints.await.unwrap().unwrap();
        let stored = net
            .plugins()
            .store
            .get_node(node.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.given_name, hostname, "round {round}");
    }
}

#[tokio::test]
async fn netmap_carries_dns_settings_only_with_magic_dns() {
    let config = |magic_dns| CoreConfig {
        base_domain: "ts.example.com".into(),
        magic_dns,
        ..CoreConfig::default()
    };
    for magic_dns in [true, false] {
        let store = Arc::new(MemoryStore::new());
        let user = store.create_user("alice").await.unwrap().id;
        let mut plugins = Plugins::with_store(store);
        plugins.auth = vec![Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        })];
        let net = Tailnet::with_config(plugins, config(magic_dns));
        let node = authorized(net.register(named(1, "laptop")).await.unwrap());
        let map = net.netmap(node.id).await.unwrap().unwrap();
        // The name is the same either way; only whether clients resolve it differs.
        assert_eq!(map.fqdn(&map.node), "laptop.ts.example.com");
        let search: &[&str] = if magic_dns { &["ts.example.com"] } else { &[] };
        assert_eq!(map.dns.magic_dns, magic_dns);
        assert_eq!(map.dns.search_domains, search);
    }
}

#[tokio::test]
async fn changes_wake_subscribers() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let mut rx = net.subscribe();
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert!(rx.has_changed().unwrap());
    rx.mark_unchanged();

    net.update_endpoints(
        node.id,
        None,
        vec!["192.0.2.1:41641".parse().unwrap()],
        None,
    )
    .await
    .unwrap();
    assert!(rx.has_changed().unwrap());
    rx.mark_unchanged();

    // Reporting the same endpoints again is not a change.
    net.update_endpoints(
        node.id,
        None,
        vec!["192.0.2.1:41641".parse().unwrap()],
        None,
    )
    .await
    .unwrap();
    assert!(!rx.has_changed().unwrap());
}

#[tokio::test]
async fn ephemeral_nodes_are_removed_when_their_stream_ends() {
    let (net, _) = tailnet_with_user(|u| Grant {
        user: u,
        tags: BTreeSet::new(),
        ephemeral: true,
    })
    .await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let mut rx = net.subscribe();
    drop(net.connect(node.id));
    // Removal happens on a spawned task; wait for its notification.
    for _ in 0..10 {
        if net
            .plugins()
            .store
            .get_node(node.id)
            .await
            .unwrap()
            .is_none()
        {
            return;
        }
        let _ = tokio::time::timeout(Duration::from_millis(100), rx.changed()).await;
    }
    panic!("ephemeral node was not removed");
}

#[tokio::test]
async fn derp_sources_are_merged_in_order() {
    let region = |id, code: &str| DerpRegion {
        id,
        code: code.into(),
        name: code.into(),
        avoid: false,
        no_measure_no_home: false,
        nodes: vec![],
    };
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.derp = vec![
        Arc::new(StaticDerpSource(DerpMap {
            regions: vec![region(1, "upstream")],
        })),
        Arc::new(StaticDerpSource(DerpMap {
            regions: vec![region(1, "override")],
        })),
    ];
    let map = Tailnet::new(plugins).derp_map().await.unwrap();
    assert_eq!(map.regions.len(), 1);
    assert_eq!(map.regions[0].code, "override");
}

/// A policy engine with a two-word language: `open` lets everyone see
/// everyone, `closed` isolates every node and knows no tags, anything
/// else is refused.
#[derive(Debug, Default)]
struct WordPolicy {
    closed: Mutex<bool>,
}

impl PolicyEngine for WordPolicy {
    fn name(&self) -> &'static str {
        "test-word"
    }

    fn check(&self, text: &str) -> PluginResult<()> {
        match text {
            "open" | "closed" => Ok(()),
            other => Err(PluginError::Invalid(format!("unknown word {other:?}"))),
        }
    }

    fn set_policy(&self, text: Option<&str>) -> PluginResult<()> {
        if let Some(text) = text {
            self.check(text)?;
        }
        *self.closed.lock().unwrap() = text == Some("closed");
        Ok(())
    }

    fn check_tags(&self, tags: &BTreeSet<String>) -> PluginResult<()> {
        match tags.first() {
            Some(tag) if *self.closed.lock().unwrap() => {
                Err(PluginError::Invalid(format!("{tag} is not defined")))
            }
            _ => Ok(()),
        }
    }

    fn filter_for(
        &self,
        _: rustscale_plugin_api::TailnetView<'_>,
        _: NodeId,
    ) -> PluginResult<Vec<rustscale_types::FilterRule>> {
        Ok(Vec::new())
    }

    fn visible_peers(
        &self,
        view: rustscale_plugin_api::TailnetView<'_>,
        node: NodeId,
    ) -> PluginResult<Vec<NodeId>> {
        if *self.closed.lock().unwrap() {
            return Ok(Vec::new());
        }
        Ok(view
            .nodes
            .iter()
            .map(|n| n.id)
            .filter(|id| *id != node)
            .collect())
    }
}

async fn tailnet_with_policy_engine(store: Arc<MemoryStore>) -> Tailnet {
    let user = store.create_user("alice").await.unwrap();
    let mut plugins = Plugins::with_store(store);
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user.id),
    }));
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    Tailnet::new(plugins)
}

#[tokio::test]
async fn setting_a_policy_stores_it_applies_it_and_wakes_streams() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert_eq!(net.policy().await.unwrap(), None);
    assert_eq!(net.netmap(a.id).await.unwrap().unwrap().peers.len(), 1);

    let mut changes = net.subscribe();
    changes.borrow_and_update();
    net.set_policy("closed").await.unwrap();
    assert!(changes.has_changed().unwrap());
    assert_eq!(net.policy().await.unwrap().as_deref(), Some("closed"));
    assert_eq!(store.policy().await.unwrap().as_deref(), Some("closed"));
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers.is_empty());
}

#[tokio::test]
async fn a_refused_policy_changes_nothing() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    net.set_policy("closed").await.unwrap();

    let mut changes = net.subscribe();
    changes.borrow_and_update();
    assert!(net.check_policy("open").is_ok());
    assert!(net.check_policy("ajar").is_err());
    let err = net.set_policy("ajar").await.unwrap_err();
    assert!(
        matches!(&err, CoreError::Plugin(PluginError::Invalid(m)) if m.contains("ajar")),
        "{err}"
    );
    assert!(!changes.has_changed().unwrap());
    assert_eq!(store.policy().await.unwrap().as_deref(), Some("closed"));
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers.is_empty());
}

#[tokio::test]
async fn the_stored_policy_is_enforced_after_a_restart() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    net.set_policy("closed").await.unwrap();

    // A new process: same store, fresh engine.
    let mut plugins = Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>);
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    let restarted = Tailnet::new(plugins);
    restarted.load_policy().await.unwrap();
    assert!(
        restarted
            .netmap(a.id)
            .await
            .unwrap()
            .unwrap()
            .peers
            .is_empty()
    );
}

#[tokio::test]
async fn startup_fails_on_a_stored_policy_that_cannot_be_enforced() {
    let store = Arc::new(MemoryStore::new());
    store.set_policy(Some("ajar")).await.unwrap();

    // The engine no longer accepts what is stored.
    let mut plugins = Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>);
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    assert!(Tailnet::new(plugins).load_policy().await.is_err());

    // There is no engine at all.
    let without_engine = Tailnet::new(Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>));
    assert!(without_engine.load_policy().await.is_err());
    assert!(without_engine.set_policy("open").await.is_err());
    assert!(without_engine.check_policy("open").is_err());

    // Nothing stored and no engine is the plain allow-all server.
    let empty = Tailnet::new(Plugins::with_store(Arc::new(MemoryStore::new())));
    empty.load_policy().await.unwrap();
}

#[tokio::test]
async fn registration_is_denied_when_the_policy_refuses_the_credentials_tags() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap();
    let mut plugins = Plugins::with_store(store.clone());
    plugins.auth.push(Arc::new(KeyAuth {
        key: "tagged",
        grant: Grant {
            tags: BTreeSet::from(["tag:ci".to_owned()]),
            ..Grant::user(user.id)
        },
    }));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "plain",
        grant: Grant::user(user.id),
    }));
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    let net = Tailnet::new(plugins);

    // Accepted while the policy knows the tag.
    let node = authorized(net.register(input(1, 1, Some("tagged"))).await.unwrap());
    assert!(node.tags.contains("tag:ci"));

    // The policy changes after the credential was issued: the same
    // credential no longer registers a node, and nothing is stored.
    net.set_policy("closed").await.unwrap();
    assert_eq!(
        net.register(input(2, 2, Some("tagged"))).await.unwrap(),
        RegisterOutcome::Denied {
            reason: "tag:ci is not defined".into()
        }
    );
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);

    // Credentials without tags are unaffected.
    authorized(net.register(input(3, 3, Some("plain"))).await.unwrap());

    // Without a policy engine nothing restricts tags.
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.store.create_user("alice").await.unwrap();
    plugins.auth.push(Arc::new(KeyAuth {
        key: "tagged",
        grant: Grant {
            tags: BTreeSet::from(["tag:ci".to_owned()]),
            ..Grant::user(UserId(1))
        },
    }));
    authorized(
        Tailnet::new(plugins)
            .register(input(1, 1, Some("tagged")))
            .await
            .unwrap(),
    );
}

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustscale_plugin_api::{Grant, StaticDerpSource, async_trait};
use rustscale_policy::{AclEngine, DefaultPolicy, Wildcard};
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
    assert_eq!(map.filter.len(), 1);
    assert_eq!(map.filter[0].sources.len(), 2);

    let conn = net.connect(b.id);
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers[0].1);
    drop(conn);
    assert!(!net.is_online(b.id));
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
        tags_set_by_admin: false,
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

const TAGGED_POLICY: &str = r#"{
    "tagOwners": {"tag:ci": ["alice@"], "tag:infra": ["autogroup:admin"]},
    "acls": [{"action": "accept", "src": ["tag:ci"], "dst": ["tag:ci:22"]}],
}"#;

/// A tailnet with the ACL engine, user alice, and a credential "good"
/// that registers alice's nodes with `tags`.
async fn tailnet_with_policy_engine(
    default: DefaultPolicy,
    tags: &[&str],
    tags_set_by_admin: bool,
) -> (Tailnet, Arc<MemoryStore>) {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store.clone());
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant {
            user,
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            tags_set_by_admin,
            ephemeral: false,
        },
    })];
    plugins.policy = Some(Arc::new(AclEngine::new(default, Wildcard::default())));
    (Tailnet::new(plugins), store)
}

#[tokio::test]
async fn setting_a_policy_stores_it_changes_netmaps_and_wakes_streams() {
    let (net, store) = tailnet_with_policy_engine(DefaultPolicy::AllowAll, &[], false).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert_eq!(net.netmap(a.id).await.unwrap().unwrap().peers.len(), 1);

    let mut rx = net.subscribe();
    rx.borrow_and_update();
    net.set_policy(Some(r#"{"acls": []}"#)).await.unwrap();
    assert!(rx.has_changed().unwrap());
    assert_eq!(
        store.policy().await.unwrap().as_deref(),
        Some(r#"{"acls": []}"#)
    );
    assert_eq!(
        net.policy().await.unwrap().as_deref(),
        Some(r#"{"acls": []}"#)
    );
    let map = net.netmap(a.id).await.unwrap().unwrap();
    assert!(map.peers.is_empty() && map.filter.is_empty(), "{map:?}");

    // Removing the policy goes back to the default.
    net.set_policy(None).await.unwrap();
    assert_eq!(store.policy().await.unwrap(), None);
    let map = net.netmap(a.id).await.unwrap().unwrap();
    assert_eq!(map.peers[0].0.id, b.id);
    assert_eq!(map.filter.len(), 1);
}

#[tokio::test]
async fn deny_all_default_applies_only_while_no_policy_is_set() {
    let (net, _) = tailnet_with_policy_engine(DefaultPolicy::DenyAll, &[], false).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let map = net.netmap(a.id).await.unwrap().unwrap();
    assert!(map.peers.is_empty() && map.filter.is_empty(), "{map:?}");

    net.set_policy(Some(
        r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#,
    ))
    .await
    .unwrap();
    let map = net.netmap(a.id).await.unwrap().unwrap();
    assert_eq!((map.peers.len(), map.filter.len()), (1, 1));
}

#[tokio::test]
async fn an_invalid_policy_is_refused_and_the_current_one_stays() {
    let (net, store) = tailnet_with_policy_engine(DefaultPolicy::AllowAll, &[], false).await;
    net.set_policy(Some(r#"{"acls": []}"#)).await.unwrap();
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    let mut rx = net.subscribe();
    rx.borrow_and_update();
    for bad in [
        "{ not json",
        r#"{"acls": [{"action": "deny", "src": ["*"], "dst": ["*:*"]}]}"#,
        // A section this engine cannot enforce yet.
        r#"{"acls": [], "ssh": []}"#,
    ] {
        let err = net.set_policy(Some(bad)).await.unwrap_err();
        assert!(
            matches!(err, CoreError::Plugin(PluginError::Invalid(_))),
            "{bad}: {err:?}"
        );
        assert!(net.check_policy(bad).is_err());
    }
    assert!(!rx.has_changed().unwrap());
    assert_eq!(
        store.policy().await.unwrap().as_deref(),
        Some(r#"{"acls": []}"#)
    );
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers.is_empty());
}

#[tokio::test]
async fn startup_loads_the_stored_policy_and_fails_on_one_it_cannot_load() {
    let (net, store) = tailnet_with_policy_engine(DefaultPolicy::AllowAll, &[], false).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    // Nothing stored: the default stays.
    net.load_policy().await.unwrap();
    assert_eq!(net.netmap(a.id).await.unwrap().unwrap().peers.len(), 1);

    store.set_policy(Some(r#"{"acls": []}"#)).await.unwrap();
    net.load_policy().await.unwrap();
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers.is_empty());

    // The default must not stand in for a stored policy that is broken.
    store.set_policy(Some(r#"{"acls": ["#)).await.unwrap();
    assert!(matches!(
        net.load_policy().await,
        Err(CoreError::Plugin(PluginError::Invalid(_)))
    ));
}

#[tokio::test]
async fn a_stored_policy_without_a_policy_engine_fails_startup() {
    let store = Arc::new(MemoryStore::new());
    let net = Tailnet::new(Plugins::with_store(store.clone()));
    net.load_policy().await.unwrap();
    store.set_policy(Some("{}")).await.unwrap();
    assert!(net.load_policy().await.is_err());
    assert!(net.set_policy(Some("{}")).await.is_err());
}

#[tokio::test]
async fn registration_with_tags_needs_the_policy_to_name_the_user_as_owner() {
    // alice owns tag:ci, so her own credential may carry it.
    let (net, _) = tailnet_with_policy_engine(DefaultPolicy::AllowAll, &["tag:ci"], false).await;
    // Without a policy nothing says who owns a tag.
    authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    net.set_policy(Some(TAGGED_POLICY)).await.unwrap();
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    // tag:infra belongs to admins: alice cannot take it herself...
    let (net, _) =
        tailnet_with_policy_engine(DefaultPolicy::AllowAll, &["tag:infra"], false).await;
    net.set_policy(Some(TAGGED_POLICY)).await.unwrap();
    let outcome = net.register(input(1, 1, Some("good"))).await.unwrap();
    assert_eq!(
        outcome,
        RegisterOutcome::Denied {
            reason: "alice is not an owner of tag:infra in the policy's tagOwners".into()
        }
    );
    assert!(net.plugins().store.list_nodes().await.unwrap().is_empty());

    // ...but a credential an admin tagged may.
    let (net, _) = tailnet_with_policy_engine(DefaultPolicy::AllowAll, &["tag:infra"], true).await;
    net.set_policy(Some(TAGGED_POLICY)).await.unwrap();
    authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    // A tag the policy does not define is refused even from an admin.
    let (net, _) = tailnet_with_policy_engine(DefaultPolicy::AllowAll, &["tag:ghost"], true).await;
    net.set_policy(Some(TAGGED_POLICY)).await.unwrap();
    let outcome = net.register(input(1, 1, Some("good"))).await.unwrap();
    assert_eq!(
        outcome,
        RegisterOutcome::Denied {
            reason: "tag:ghost is not defined in the policy's tagOwners".into()
        }
    );
}

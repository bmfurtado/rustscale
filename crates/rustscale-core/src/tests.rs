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

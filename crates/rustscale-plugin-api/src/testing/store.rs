//! What every [`Store`] must do. Each function takes a fresh, empty store
//! and panics on the first deviation.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustscale_types::{DiscoKey, MachineKey, NodeId, NodeKey, UserId};

use crate::{NewAuthKey, NewNode, PluginError, Store};

/// A node for `user` whose keys are all `byte`.
pub fn new_node(user: UserId, byte: u8) -> NewNode {
    NewNode {
        user,
        hostname: format!("host{byte}"),
        given_name: format!("host{byte}"),
        machine_key: MachineKey::from_bytes([byte; 32]),
        node_key: NodeKey::from_bytes([byte; 32]),
        disco_key: None,
        ipv4: None,
        ipv6: None,
        tags: BTreeSet::new(),
        endpoints: vec![],
        hostinfo: None,
        ephemeral: false,
        created_at: SystemTime::UNIX_EPOCH,
        key_expiry: None,
    }
}

/// A single-use, non-expiring key for `user`.
pub fn new_key(user: UserId, prefix: &str) -> NewAuthKey {
    NewAuthKey {
        prefix: prefix.into(),
        secret_hash: [0; 32],
        user,
        reusable: false,
        ephemeral: false,
        tags: BTreeSet::new(),
        created_at: SystemTime::UNIX_EPOCH,
        expires_at: None,
    }
}

pub async fn users_get_sequential_ids_and_unique_names(store: &dyn Store) {
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();
    assert_eq!((alice.id, bob.id), (UserId(1), UserId(2)));
    assert!(matches!(
        store.create_user("alice").await,
        Err(PluginError::Conflict(_))
    ));
    assert_eq!(store.user_by_name("bob").await.unwrap(), Some(bob.clone()));
    assert_eq!(store.user_by_name("Bob").await.unwrap(), None);
    assert_eq!(store.get_user(alice.id).await.unwrap(), Some(alice.clone()));
    assert_eq!(store.get_user(UserId(99)).await.unwrap(), None);
    assert_eq!(store.list_users().await.unwrap(), vec![alice, bob]);
}

pub async fn node_lifecycle(store: &dyn Store) {
    let alice = store.create_user("alice").await.unwrap();
    let mut node = store.create_node(new_node(alice.id, 1)).await.unwrap();
    assert_eq!(node.id, NodeId(1));

    let by_machine = store
        .node_by_machine_key(&MachineKey::from_bytes([1; 32]))
        .await
        .unwrap();
    assert_eq!(by_machine.as_ref(), Some(&node));
    let by_node_key = store
        .node_by_node_key(&NodeKey::from_bytes([1; 32]))
        .await
        .unwrap();
    assert_eq!(by_node_key.as_ref(), Some(&node));
    let unknown = NodeKey::from_bytes([9; 32]);
    assert_eq!(store.node_by_node_key(&unknown).await.unwrap(), None);

    node.hostname = "renamed".into();
    node.given_name = "renamed-2".into();
    node.node_key = NodeKey::from_bytes([7; 32]);
    store.update_node(node.clone()).await.unwrap();
    assert_eq!(store.get_node(node.id).await.unwrap(), Some(node.clone()));
    // Lookups follow the rotated key.
    let old = NodeKey::from_bytes([1; 32]);
    assert_eq!(store.node_by_node_key(&old).await.unwrap(), None);
    assert_eq!(
        store.node_by_node_key(&node.node_key).await.unwrap(),
        Some(node.clone())
    );

    assert!(store.delete_node(node.id).await.unwrap());
    assert!(!store.delete_node(node.id).await.unwrap());
    assert!(store.list_nodes().await.unwrap().is_empty());
    assert!(matches!(
        store.update_node(node).await,
        Err(PluginError::NotFound(_))
    ));
}

/// Every field of a node survives being stored, including the awkward
/// ones: sub-second times, IPv6 endpoints, nested JSON and non-ASCII text.
pub async fn node_fields_round_trip(store: &dyn Store) {
    let alice = store.create_user("alice").await.unwrap();
    let created_at = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 123_456_789);
    let full = NewNode {
        user: alice.id,
        hostname: "laptop".into(),
        given_name: "laptop-1".into(),
        machine_key: MachineKey::from_bytes([1; 32]),
        node_key: NodeKey::from_bytes([2; 32]),
        disco_key: Some(DiscoKey::from_bytes([3; 32])),
        ipv4: Some("100.64.0.1".parse().unwrap()),
        ipv6: Some("fd7a:115c:a1e0::1".parse().unwrap()),
        tags: ["tag:b".to_owned(), "tag:a".to_owned()].into(),
        endpoints: vec![
            "192.0.2.1:41641".parse().unwrap(),
            "[2001:db8::1]:41641".parse().unwrap(),
        ],
        hostinfo: Some(serde_json::json!({
            "Hostname": "laptop ünïcödé 'quoted'",
            "NetInfo": {"PreferredDERP": 7, "DERPLatency": {"7-v4": 0.25}},
            "Services": [],
        })),
        ephemeral: true,
        created_at,
        key_expiry: Some(created_at + Duration::from_secs(86_400)),
    };
    let node = store.create_node(full.clone()).await.unwrap();
    assert_eq!(node.disco_key, full.disco_key);
    assert_eq!(node.tags, full.tags);
    assert_eq!(node.endpoints, full.endpoints);
    assert_eq!(node.hostinfo, full.hostinfo);
    assert_eq!(node.created_at, created_at);
    assert_eq!(node.key_expiry, full.key_expiry);
    assert!(node.ephemeral);
    assert_eq!(store.get_node(node.id).await.unwrap(), Some(node.clone()));
    assert_eq!(store.list_nodes().await.unwrap(), vec![node.clone()]);

    // Clearing optional fields is stored too.
    let mut cleared = node;
    cleared.disco_key = None;
    cleared.ipv6 = None;
    cleared.tags.clear();
    cleared.endpoints.clear();
    cleared.hostinfo = None;
    cleared.ephemeral = false;
    cleared.key_expiry = None;
    store.update_node(cleared.clone()).await.unwrap();
    assert_eq!(store.get_node(cleared.id).await.unwrap(), Some(cleared));
}

pub async fn node_creation_validates_user_and_machine_key(store: &dyn Store) {
    assert!(matches!(
        store.create_node(new_node(UserId(42), 1)).await,
        Err(PluginError::NotFound(_))
    ));
    let alice = store.create_user("alice").await.unwrap();
    store.create_node(new_node(alice.id, 1)).await.unwrap();
    assert!(matches!(
        store.create_node(new_node(alice.id, 1)).await,
        Err(PluginError::Conflict(_))
    ));
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);
}

/// A given name is a node's DNS name, so no two nodes may hold one at the
/// same time, however they came by it.
pub async fn given_names_are_unique(store: &dyn Store) {
    let alice = store.create_user("alice").await.unwrap();
    let mut first = store.create_node(new_node(alice.id, 1)).await.unwrap();
    let mut second = store.create_node(new_node(alice.id, 2)).await.unwrap();

    // A new node cannot take a name in use, even with the same hostname
    // spelled out: hostnames may repeat, given names may not.
    let mut clash = new_node(alice.id, 3);
    clash.given_name = first.given_name.clone();
    assert!(matches!(
        store.create_node(clash.clone()).await,
        Err(PluginError::Conflict(_))
    ));
    clash.hostname = first.hostname.clone();
    clash.given_name = "host1-1".into();
    let third = store.create_node(clash).await.unwrap();
    assert_eq!(third.hostname, first.hostname);

    // Nor can an existing node be renamed onto another.
    second.given_name = first.given_name.clone();
    assert!(matches!(
        store.update_node(second.clone()).await,
        Err(PluginError::Conflict(_))
    ));
    let stored = store.get_node(second.id).await.unwrap().unwrap();
    assert_eq!(
        stored.given_name, "host2",
        "a refused update changes nothing"
    );

    // Keeping its own name is not a clash, and a deleted node's name is free.
    first.endpoints = vec!["192.0.2.1:1".parse().unwrap()];
    store.update_node(first.clone()).await.unwrap();
    assert!(store.delete_node(first.id).await.unwrap());
    store.update_node(second.clone()).await.unwrap();
    assert_eq!(store.get_node(second.id).await.unwrap(), Some(second));
}

/// Ids identify a node in logs, policy and clients' peer lists, so the id
/// of a deleted node must never come back as a different node.
pub async fn node_ids_are_never_reused(store: &dyn Store) {
    let alice = store.create_user("alice").await.unwrap();
    let first = store.create_node(new_node(alice.id, 1)).await.unwrap();
    let second = store.create_node(new_node(alice.id, 2)).await.unwrap();
    assert!(store.delete_node(second.id).await.unwrap());
    let third = store.create_node(new_node(alice.id, 3)).await.unwrap();
    assert!(third.id > second.id && second.id > first.id);
    let ids: Vec<_> = store
        .list_nodes()
        .await
        .unwrap()
        .iter()
        .map(|n| n.id)
        .collect();
    assert_eq!(
        ids,
        vec![first.id, third.id],
        "nodes are listed in id order"
    );
}

pub async fn auth_key_lifecycle(store: &dyn Store) {
    assert!(matches!(
        store.create_auth_key(new_key(UserId(42), "abc")).await,
        Err(PluginError::NotFound(_))
    ));
    let alice = store.create_user("alice").await.unwrap();
    let expires_at = SystemTime::UNIX_EPOCH + Duration::new(1_900_000_000, 5);
    let full = NewAuthKey {
        secret_hash: std::array::from_fn(|i| i as u8),
        reusable: true,
        ephemeral: true,
        tags: ["tag:ci".to_owned()].into(),
        expires_at: Some(expires_at),
        ..new_key(alice.id, "abc")
    };
    let key = store.create_auth_key(full.clone()).await.unwrap();
    assert_eq!(key.secret_hash, full.secret_hash);
    assert_eq!(key.tags, full.tags);
    assert_eq!(key.expires_at, Some(expires_at));
    assert!(key.reusable && key.ephemeral && !key.used);
    assert!(matches!(
        store.create_auth_key(new_key(alice.id, "abc")).await,
        Err(PluginError::Conflict(_))
    ));
    let plain = store
        .create_auth_key(new_key(alice.id, "def"))
        .await
        .unwrap();

    assert_eq!(
        store.auth_key_by_prefix("abc").await.unwrap(),
        Some(key.clone())
    );
    assert_eq!(store.auth_key_by_prefix("ab").await.unwrap(), None);
    assert_eq!(store.list_auth_keys().await.unwrap(), vec![key, plain]);
}

pub async fn auth_key_can_be_marked_used_only_once(store: &dyn Store) {
    let alice = store.create_user("alice").await.unwrap();
    let key = store
        .create_auth_key(new_key(alice.id, "abc"))
        .await
        .unwrap();
    assert!(store.mark_auth_key_used(key.id).await.unwrap());
    assert!(!store.mark_auth_key_used(key.id).await.unwrap());
    assert!(store.auth_key_by_prefix("abc").await.unwrap().unwrap().used);
    assert!(matches!(
        store
            .mark_auth_key_used(rustscale_types::AuthKeyId(99))
            .await,
        Err(PluginError::NotFound(_))
    ));
}

/// Many registrations racing for one single-use key: exactly one wins.
/// Run this on a multi-threaded runtime.
pub async fn concurrent_use_of_a_key_has_one_winner(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let key = store
        .create_auth_key(new_key(alice.id, "abc"))
        .await
        .unwrap();
    let attempts: Vec<_> = (0..32)
        .map(|_| {
            let store = Arc::clone(&store);
            tokio::spawn(async move { store.mark_auth_key_used(key.id).await.unwrap() })
        })
        .collect();
    let mut winners = 0;
    for attempt in attempts {
        winners += usize::from(attempt.await.unwrap());
    }
    assert_eq!(winners, 1);
}

pub async fn policy_text_is_kept_verbatim(store: &dyn Store) {
    assert_eq!(store.policy().await.unwrap(), None);

    let first = "{\n  // who may reach what\n  \"acls\": [],\n}\n";
    store.set_policy(Some(first)).await.unwrap();
    assert_eq!(store.policy().await.unwrap().as_deref(), Some(first));

    // Setting again replaces; non-ASCII and empty text are kept as given.
    let second = "{ /* caf\u{e9} \u{2615} */ }";
    store.set_policy(Some(second)).await.unwrap();
    assert_eq!(store.policy().await.unwrap().as_deref(), Some(second));
    store.set_policy(Some("")).await.unwrap();
    assert_eq!(store.policy().await.unwrap().as_deref(), Some(""));

    store.set_policy(None).await.unwrap();
    assert_eq!(store.policy().await.unwrap(), None);
    // Clearing twice is not an error.
    store.set_policy(None).await.unwrap();
    assert_eq!(store.policy().await.unwrap(), None);
}

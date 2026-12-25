//! What every [`Store`] must do. Each function takes a fresh, empty store
//! and panics on the first deviation.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustscale_types::{
    DiscoKey, MachineKey, NodeId, NodeKey, ProviderIdentity, User, UserId, UserProfile,
};

use crate::{NewAuthKey, NewNode, PluginError, Store};

/// A node for `user` whose keys are all `byte`.
pub fn new_node(user: UserId, byte: u8) -> NewNode {
    NewNode {
        user,
        hostname: format!("host{byte}"),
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

/// Subject `sub` at the test provider.
pub fn identity(sub: &str) -> ProviderIdentity {
    ProviderIdentity::new("https://idp.example", sub)
}

/// A provider profile for subject `sub` with login name `name`.
pub fn profile(sub: &str, name: &str) -> UserProfile {
    UserProfile {
        identity: identity(sub),
        name: name.into(),
        display_name: Some(format!("{name} (display)")),
        email: Some(format!("{name}@example.com")),
        profile_pic_url: Some(format!("https://idp.example/pic/{sub}")),
    }
}

pub async fn provider_users_are_matched_only_by_issuer_and_subject(store: &dyn Store) {
    let local = store.create_user("alice").await.unwrap();
    assert_eq!(local, User::local(UserId(1), "alice"));

    // Same name and email as the local user: still a separate user.
    let first = store
        .upsert_provider_user(profile("sub-1", "alice"))
        .await
        .unwrap();
    assert_ne!(first.id, local.id);
    assert_eq!(first.provider, Some(identity("sub-1")));
    assert_eq!(first.email.as_deref(), Some("alice@example.com"));
    assert_eq!(store.get_user(local.id).await.unwrap(), Some(local.clone()));

    // A second identity may share the name too.
    let second = store
        .upsert_provider_user(profile("sub-2", "alice"))
        .await
        .unwrap();
    assert_ne!(second.id, first.id);

    let by = |identity: ProviderIdentity| async move {
        store.user_by_provider_identity(&identity).await.unwrap()
    };
    assert_eq!(by(identity("sub-1")).await, Some(first.clone()));
    assert_eq!(by(identity("sub-9")).await, None);
    // The same subject at another provider is someone else.
    let elsewhere = ProviderIdentity::new("https://other.example", "sub-1");
    assert_eq!(by(elsewhere.clone()).await, None);
    let mut other = profile("sub-1", "alice");
    other.identity = elsewhere.clone();
    let other = store.upsert_provider_user(other).await.unwrap();
    assert!(![local.id, first.id, second.id].contains(&other.id));
    assert_eq!(by(elsewhere).await, Some(other));

    // Issuer and subject are compared as a pair, not as joined text:
    // these two would read the same with a slash between them.
    let mut left = profile("x", "left");
    left.identity = ProviderIdentity::new("https://idp.example/a", "b/c");
    let mut right = profile("x", "right");
    right.identity = ProviderIdentity::new("https://idp.example/a/b", "c");
    let left = store.upsert_provider_user(left).await.unwrap();
    let right = store.upsert_provider_user(right).await.unwrap();
    assert_ne!(left.id, right.id);
    assert_eq!(by(left.provider.clone().unwrap()).await, Some(left));
    assert_eq!(by(right.provider.clone().unwrap()).await, Some(right));

    // By name, the local user wins over provider users.
    assert_eq!(store.user_by_name("alice").await.unwrap(), Some(local));
    assert_eq!(store.list_users().await.unwrap().len(), 6);
}

pub async fn provider_user_profile_is_refreshed_on_login(store: &dyn Store) {
    let first = store
        .upsert_provider_user(profile("sub-1", "alice"))
        .await
        .unwrap();
    let changed = UserProfile {
        identity: first.provider.clone().unwrap(),
        name: "alice.smith".into(),
        display_name: None,
        email: None,
        profile_pic_url: None,
    };
    let again = store.upsert_provider_user(changed).await.unwrap();
    assert_eq!(again.id, first.id);
    assert_eq!(again.name, "alice.smith");
    // What the provider no longer reports is cleared, not kept.
    assert_eq!(
        (again.display_name.clone(), again.email.clone()),
        (None, None)
    );
    assert_eq!(again.profile_pic_url, None);
    assert_eq!(store.get_user(first.id).await.unwrap(), Some(again.clone()));
    assert_eq!(store.list_users().await.unwrap(), vec![again]);
}

pub async fn names_shared_by_provider_users_are_ambiguous(store: &dyn Store) {
    let only = store
        .upsert_provider_user(profile("sub-1", "bob"))
        .await
        .unwrap();
    assert_eq!(store.user_by_name("bob").await.unwrap(), Some(only));
    store
        .upsert_provider_user(profile("sub-2", "bob"))
        .await
        .unwrap();
    assert!(matches!(
        store.user_by_name("bob").await,
        Err(PluginError::Conflict(_))
    ));
    // A local user can still be created with that name, and then wins.
    let local = store.create_user("bob").await.unwrap();
    assert_eq!(store.user_by_name("bob").await.unwrap(), Some(local));
}

pub async fn concurrent_first_logins_share_one_user(store: Arc<dyn Store>) {
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .upsert_provider_user(profile("sub-1", "alice"))
                .await
                .unwrap()
                .id
        }));
    }
    let mut ids = BTreeSet::new();
    for task in tasks {
        ids.insert(task.await.unwrap());
    }
    assert_eq!(ids.len(), 1);
    assert_eq!(store.list_users().await.unwrap().len(), 1);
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

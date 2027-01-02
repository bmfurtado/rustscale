//! What every [`Store`] must do. Each function takes a fresh, empty store
//! and panics on the first deviation.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustscale_types::{
    Actor, ApiToken, AuthKey, AuthKeyId, DiscoKey, DnsChoices, MachineKey, Node, NodeId, NodeKey,
    OAuthClientId, PersonalToken, ProviderIdentity, Resolver, ResolverAddr, Role, TailnetSettings,
    User, UserId, UserProfile,
};

use crate::{
    LocalProfile, NewAuthKey, NewNode, NewOAuthClient, NewWebSession, PluginError, SshCheckProof,
    Store, WebSessionId,
};

/// Holds a [`Store`] to everything in this module: one test per case, each
/// on a store of its own. The argument makes an empty store, as an
/// `Arc<dyn Store>` or something that becomes one, and may await:
///
/// ```ignore
/// rustscale_plugin_api::store_tests!(Arc::new(MyStore::in_memory().await));
/// ```
#[macro_export]
macro_rules! store_tests {
    ($($store:tt)+) => {
        $crate::plugin_tests! {
            store: $crate::Store = $($store)+;
            users_get_sequential_ids_and_unique_names,
            local_users_are_given_a_profile,
            users_are_renamed_and_deleted,
            provider_users_are_matched_only_by_issuer_and_subject,
            provider_user_profile_is_refreshed_on_login,
            roles_are_set_by_hand_and_survive_logins,
            auth_keys_record_who_created_them,
            provider_users_may_share_a_name,
            concurrent_first_logins_share_one_user,
            node_lifecycle,
            node_fields_round_trip,
            node_creation_validates_user_and_name,
            a_node_is_only_given_to_a_user_who_exists,
            tagged_nodes_and_keys_need_no_user,
            oauth_clients_take_their_tokens_and_keys_with_them,
            a_machine_can_hold_several_nodes,
            addresses_are_unique,
            given_names_are_unique,
            node_ids_are_never_reused,
            nodes_and_users_are_marked_seen,
            auth_key_lifecycle,
            auth_keys_are_expired_and_deleted,
            auth_keys_are_revoked_once,
            auth_keys_dead_for_long_are_cleared,
            personal_tokens_are_found_by_prefix_and_go_with_their_user,
            web_sessions_are_found_by_token_and_go_with_their_user,
            ssh_check_proofs_are_kept_per_pair_and_go_with_their_nodes,
            audit_records_are_kept_in_order_and_outlive_who_they_name,
            auth_key_can_be_marked_used_only_once,
            concurrent_use_of_a_key_has_one_winner,
            policy_text_is_kept_verbatim,
            transaction_commits_everything_together,
            reads_do_not_wait_for_a_transaction,
            dropped_transaction_changes_nothing,
            failed_call_leaves_the_transaction_usable,
            concurrent_transactions_run_one_at_a_time,
            abandoned_calls_leave_no_trace,
            policy_version_counts_every_change,
            tailnet_settings_are_kept,
            generation_only_goes_up,
            versions_follow_their_transaction,
        }
    };
}

/// What a read on the store answers while a transaction is open. A store
/// whose reads wait for the transaction fails here and does not hang.
async fn beside<T>(read: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("a read on the store waited for the open transaction")
}

/// A node for `user` whose keys are all `byte`.
pub fn new_node(user: UserId, byte: u8) -> NewNode {
    NewNode {
        user: Some(user),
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
        approved_routes: Vec::new(),
        approved: true,
        zone: None,
    }
}

/// A single-use, non-expiring key for `user`.
pub fn new_key(user: UserId, prefix: &str) -> NewAuthKey {
    NewAuthKey {
        prefix: prefix.into(),
        secret_hash: [0; 32],
        user: Some(user),
        created_by: Actor::Admin,
        reusable: false,
        ephemeral: false,
        tags: BTreeSet::new(),
        created_at: SystemTime::UNIX_EPOCH,
        expires_at: None,
        preapproved: false,
        description: String::new(),
        zone: None,
    }
}

pub async fn users_get_sequential_ids_and_unique_names(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();
    assert_eq!((alice.id, bob.id), (UserId(1), UserId(2)));
    let age = alice.created_at.unwrap().elapsed().unwrap();
    assert!(age < Duration::from_secs(60), "{age:?}");
    assert!(alice.created_at <= bob.created_at);
    assert!(matches!(
        store.create_user("alice").await,
        Err(PluginError::Conflict(_))
    ));
    assert_eq!(store.get_user(alice.id).await.unwrap(), Some(alice.clone()));
    assert_eq!(store.get_user(UserId(99)).await.unwrap(), None);
    // Names that differ only in case are different names.
    let upper = store.create_user("Bob").await.unwrap();
    assert_eq!(store.list_users().await.unwrap(), vec![alice, bob, upper]);
}

pub async fn local_users_are_given_a_profile(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();
    let carol = store
        .upsert_provider_user(profile("sub-1", "carol"))
        .await
        .unwrap();
    let full = LocalProfile {
        display_name: Some("Alice Example".into()),
        email: Some("alice@example.com".into()),
        profile_pic_url: Some("https://example.com/alice.png".into()),
    };
    let described = store
        .set_user_profile(alice.id, full.clone())
        .await
        .unwrap();
    assert_eq!(
        described,
        User {
            display_name: full.display_name.clone(),
            email: full.email.clone(),
            profile_pic_url: full.profile_pic_url.clone(),
            ..alice.clone()
        }
    );
    assert_eq!(store.get_user(alice.id).await.unwrap(), Some(described));
    // The whole profile is replaced: what is left out is gone.
    let partial = LocalProfile {
        email: Some("a@example.com".into()),
        ..LocalProfile::default()
    };
    let replaced = store.set_user_profile(alice.id, partial).await.unwrap();
    assert_eq!(
        replaced,
        User {
            email: Some("a@example.com".into()),
            ..alice.clone()
        }
    );
    let partial = LocalProfile {
        display_name: Some("Al".into()),
        ..LocalProfile::default()
    };
    let replaced = store.set_user_profile(alice.id, partial).await.unwrap();
    assert_eq!(
        replaced,
        User {
            display_name: Some("Al".into()),
            ..alice.clone()
        }
    );
    // Two local users may be described alike, address included.
    store.set_user_profile(bob.id, full.clone()).await.unwrap();
    store
        .set_user_profile(alice.id, full.clone())
        .await
        .unwrap();

    assert!(matches!(
        store.set_user_profile(carol.id, full.clone()).await,
        Err(PluginError::Invalid(_))
    ));
    assert_eq!(store.get_user(carol.id).await.unwrap(), Some(carol));
    assert!(matches!(
        store.set_user_profile(UserId(99), full).await,
        Err(PluginError::NotFound(_))
    ));
}

pub async fn users_are_renamed_and_deleted(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();
    let carol = store
        .upsert_provider_user(profile("sub-1", "carol"))
        .await
        .unwrap();

    let renamed = store.rename_user(alice.id, "alicia").await.unwrap();
    assert_eq!(
        renamed,
        User {
            name: "alicia".into(),
            ..alice.clone()
        }
    );
    assert_eq!(
        store.get_user(alice.id).await.unwrap(),
        Some(renamed.clone())
    );
    // The old name is free again.
    let next = store.create_user("alice").await.unwrap();
    assert!(store.delete_user(next.id).await.unwrap());
    // To its own name, to a provider user's name: fine. To another local
    // user's: not.
    assert_eq!(
        store.rename_user(alice.id, "alicia").await.unwrap(),
        renamed
    );
    let shared = store.rename_user(alice.id, "carol").await.unwrap();
    assert_eq!(shared.name, "carol");
    assert!(matches!(
        store.rename_user(alice.id, "bob").await,
        Err(PluginError::Conflict(_))
    ));
    assert!(matches!(
        store.rename_user(carol.id, "caroline").await,
        Err(PluginError::Invalid(_))
    ));
    assert!(matches!(
        store.rename_user(UserId(99), "nobody").await,
        Err(PluginError::NotFound(_))
    ));
    assert_eq!(store.get_user(carol.id).await.unwrap(), Some(carol.clone()));
    assert_eq!(store.get_user(bob.id).await.unwrap(), Some(bob.clone()));

    // A user with a node or a key is not deleted, and loses nothing.
    let node = store.create_node(new_node(bob.id, 1)).await.unwrap();
    assert!(matches!(
        store.delete_user(bob.id).await,
        Err(PluginError::Conflict(_))
    ));
    assert!(store.delete_node(node.id).await.unwrap());
    let key = store.create_auth_key(new_key(bob.id, "abc")).await.unwrap();
    assert!(matches!(
        store.delete_user(bob.id).await,
        Err(PluginError::Conflict(_))
    ));
    assert_eq!(store.get_user(bob.id).await.unwrap(), Some(bob.clone()));
    assert_eq!(store.list_auth_keys().await.unwrap(), vec![key.clone()]);
    assert!(store.delete_auth_key(key.id).await.unwrap());
    // Nor is the creator of a key that is for someone else.
    let made = NewAuthKey {
        created_by: Actor::User(bob.id),
        ..new_key(alice.id, "made")
    };
    let made = store.create_auth_key(made).await.unwrap();
    assert!(matches!(
        store.delete_user(bob.id).await,
        Err(PluginError::Conflict(_))
    ));
    assert!(store.delete_auth_key(made.id).await.unwrap());

    assert!(store.delete_user(bob.id).await.unwrap());
    assert!(!store.delete_user(bob.id).await.unwrap());
    assert!(!store.delete_user(UserId(99)).await.unwrap());
    assert_eq!(store.get_user(bob.id).await.unwrap(), None);
    assert!(store.delete_user(carol.id).await.unwrap());
    assert_eq!(
        store
            .user_by_provider_identity(&identity("sub-1"))
            .await
            .unwrap(),
        None
    );
    assert_eq!(store.list_users().await.unwrap(), vec![shared]);
    // The name is free again, the id is not.
    let again = store.create_user("bob").await.unwrap();
    assert!(again.id > carol.id);
    let expected = User {
        created_at: again.created_at,
        ..User::local(again.id, "bob")
    };
    assert_eq!(again, expected);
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

pub async fn provider_users_are_matched_only_by_issuer_and_subject(store: Arc<dyn Store>) {
    let local = store.create_user("alice").await.unwrap();
    let expected = User {
        created_at: local.created_at,
        ..User::local(UserId(1), "alice")
    };
    assert_eq!(local, expected);

    // Same name and email as the local user: still a separate user.
    let first = store
        .upsert_provider_user(profile("sub-1", "alice"))
        .await
        .unwrap();
    assert_ne!(first.id, local.id);
    // The first login is when they were created, a later one is not.
    assert!(first.created_at >= local.created_at);
    let later = store.upsert_provider_user(profile("sub-1", "alice"));
    assert_eq!(later.await.unwrap(), first);
    assert_eq!(first.provider, identity("sub-1"));
    assert_eq!(first.email.as_deref(), Some("alice@example.com"));
    assert_eq!(store.get_user(local.id).await.unwrap(), Some(local.clone()));

    // A second identity may share the name too.
    let second = store
        .upsert_provider_user(profile("sub-2", "alice"))
        .await
        .unwrap();
    assert_ne!(second.id, first.id);

    let store = &store;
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
    assert_eq!(by(left.provider.clone()).await, Some(left));
    assert_eq!(by(right.provider.clone()).await, Some(right));

    // A local user is found by identity as well, and is not one anybody
    // can log in as, whatever their number.
    assert_eq!(
        by(ProviderIdentity::local(local.id)).await,
        Some(local.clone())
    );
    for id in [local.id, UserId(99)] {
        let mut posing = profile("x", "posing");
        posing.identity = ProviderIdentity::local(id);
        assert!(matches!(
            store.upsert_provider_user(posing).await,
            Err(PluginError::Invalid(_))
        ));
    }

    // The local user is as it was.
    assert_eq!(store.get_user(local.id).await.unwrap(), Some(local));
    assert_eq!(store.list_users().await.unwrap().len(), 6);
}

pub async fn provider_user_profile_is_refreshed_on_login(store: Arc<dyn Store>) {
    let first = store
        .upsert_provider_user(profile("sub-1", "alice"))
        .await
        .unwrap();
    let changed = UserProfile {
        identity: first.provider.clone(),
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

pub async fn roles_are_set_by_hand_and_survive_logins(store: Arc<dyn Store>) {
    let local = store.create_user("alice").await.unwrap();
    let provider = store
        .upsert_provider_user(profile("sub-1", "bob"))
        .await
        .unwrap();
    assert_eq!((local.role, provider.role), (Role::Member, Role::Member));

    for role in Role::ALL {
        store.set_user_role(local.id, role).await.unwrap();
        assert_eq!(store.get_user(local.id).await.unwrap().unwrap().role, role);
    }
    store
        .set_user_role(provider.id, Role::NetworkAdmin)
        .await
        .unwrap();
    // Logging in again refreshes the profile and leaves the role.
    let again = store
        .upsert_provider_user(profile("sub-1", "robert"))
        .await
        .unwrap();
    assert_eq!((again.id, again.role), (provider.id, Role::NetworkAdmin));
    assert_eq!(again.name, "robert");
    let roles: Vec<Role> = store
        .list_users()
        .await
        .unwrap()
        .iter()
        .map(|user| user.role)
        .collect();
    assert_eq!(roles, [Role::Member, Role::NetworkAdmin]);
    let by_identity = store
        .user_by_provider_identity(&identity("sub-1"))
        .await
        .unwrap();
    assert_eq!(by_identity.unwrap().role, Role::NetworkAdmin);

    assert!(matches!(
        store.set_user_role(UserId(42), Role::Admin).await,
        Err(PluginError::NotFound(_))
    ));
}

pub async fn auth_keys_record_who_created_them(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();
    let by_admin = store
        .create_auth_key(new_key(alice.id, "aaa"))
        .await
        .unwrap();
    assert_eq!(by_admin.created_by, Actor::Admin);
    assert!(!by_admin.preapproved);
    // Made by one user for another: the two are kept apart.
    let by_bob = store
        .create_auth_key(NewAuthKey {
            created_by: Actor::User(bob.id),
            ..new_key(alice.id, "bbb")
        })
        .await
        .unwrap();
    assert_eq!(
        (by_bob.user, by_bob.created_by),
        (Some(alice.id), Actor::User(bob.id))
    );
    assert_eq!(
        store.auth_key_by_prefix("bbb").await.unwrap(),
        Some(by_bob.clone())
    );
    assert_eq!(
        store.list_auth_keys().await.unwrap(),
        vec![by_admin, by_bob]
    );
    // A creator has to exist.
    assert!(matches!(
        store
            .create_auth_key(NewAuthKey {
                created_by: Actor::User(UserId(42)),
                ..new_key(alice.id, "ccc")
            })
            .await,
        Err(PluginError::NotFound(_))
    ));
    assert_eq!(store.auth_key_by_prefix("ccc").await.unwrap(), None);
    // A key that approves the devices joining with it says so when read back.
    let approving = store
        .create_auth_key(NewAuthKey {
            preapproved: true,
            ..new_key(alice.id, "ddd")
        })
        .await
        .unwrap();
    assert!(approving.preapproved);
    assert_eq!(
        store.auth_key_by_prefix("ddd").await.unwrap(),
        Some(approving)
    );
}

/// Only local users have names of their own: any number of provider users
/// may share one, with each other and with a local user.
pub async fn provider_users_may_share_a_name(store: Arc<dyn Store>) {
    let mut users = Vec::new();
    for sub in ["sub-1", "sub-2"] {
        users.push(
            store
                .upsert_provider_user(profile(sub, "bob"))
                .await
                .unwrap(),
        );
    }
    users.push(store.create_user("bob").await.unwrap());
    assert_eq!(store.list_users().await.unwrap(), users);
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

pub async fn node_lifecycle(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let mut node = store.create_node(new_node(alice.id, 1)).await.unwrap();
    assert_eq!(node.id, NodeId(1));

    let by_machine = store
        .nodes_by_machine_key(&MachineKey::from_bytes([1; 32]))
        .await
        .unwrap();
    assert_eq!(by_machine, vec![node.clone()]);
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
pub async fn node_fields_round_trip(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let created_at = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 123_456_789);
    let full = NewNode {
        user: Some(alice.id),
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
        approved_routes: vec![
            "0.0.0.0/0".parse().unwrap(),
            "10.1.0.0/16".parse().unwrap(),
            "::/0".parse().unwrap(),
            "fd00:1::/64".parse().unwrap(),
        ],
        approved: false,
        zone: Some("lisbon".into()),
    };
    let node = store.create_node(full.clone()).await.unwrap();
    assert_eq!(node.zone, full.zone);
    assert!(!node.approved);
    assert_eq!(node.approved_routes, full.approved_routes);
    assert_eq!(node.disco_key, full.disco_key);
    assert_eq!(node.tags, full.tags);
    assert_eq!(node.endpoints, full.endpoints);
    assert_eq!(node.hostinfo, full.hostinfo);
    assert_eq!(node.created_at, created_at);
    assert_eq!(node.key_expiry, full.key_expiry);
    assert_eq!(node.paused_key_expiry, None);
    assert!(node.ephemeral);
    assert!(!node.name_chosen);
    assert!(!node.tags_given);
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
    cleared.approved_routes.clear();
    store.update_node(cleared.clone()).await.unwrap();
    assert_eq!(
        store.get_node(cleared.id).await.unwrap(),
        Some(cleared.clone())
    );

    let mut approved = cleared;
    approved.approved_routes = vec!["192.168.7.0/24".parse().unwrap()];
    store.update_node(approved.clone()).await.unwrap();
    assert_eq!(
        store.get_node(approved.id).await.unwrap(),
        Some(approved.clone())
    );

    // The version of the node's client is kept once it is known.
    assert_eq!(approved.cap_version, None);
    approved.cap_version = Some(130);
    store.update_node(approved.clone()).await.unwrap();
    assert_eq!(
        store.get_node(approved.id).await.unwrap(),
        Some(approved.clone())
    );

    // That an administrator chose the name, or gave the tags, is
    // stored and taken back, each on its own.
    let mut named = approved;
    for (chosen, given) in [(true, false), (false, true), (false, false)] {
        named.name_chosen = chosen;
        named.tags_given = given;
        store.update_node(named.clone()).await.unwrap();
        assert_eq!(store.get_node(named.id).await.unwrap(), Some(named.clone()));
        assert_eq!(store.list_nodes().await.unwrap(), vec![named.clone()]);
    }

    // So is when a key was to expire whose expiry is switched off.
    for paused in [Some(created_at + Duration::from_secs(3600)), None] {
        named.paused_key_expiry = paused;
        store.update_node(named.clone()).await.unwrap();
        assert_eq!(store.get_node(named.id).await.unwrap(), Some(named.clone()));
    }

    // So is a device being approved, and that being taken back.
    for approved in [true, false] {
        named.approved = approved;
        store.update_node(named.clone()).await.unwrap();
        assert_eq!(store.get_node(named.id).await.unwrap(), Some(named.clone()));
        assert_eq!(
            store
                .nodes_by_machine_key(&named.machine_key)
                .await
                .unwrap(),
            vec![named.clone()]
        );
    }
}

pub async fn nodes_and_users_are_marked_seen(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();
    let first = store.create_node(new_node(alice.id, 1)).await.unwrap();
    let second = store.create_node(new_node(alice.id, 2)).await.unwrap();
    assert_eq!((alice.last_seen, first.last_seen), (None, None));
    let seen = async || {
        let nodes = store.list_nodes().await.unwrap();
        let users = store.list_users().await.unwrap();
        (
            nodes.iter().map(|n| n.last_seen).collect::<Vec<_>>(),
            users.iter().map(|u| u.last_seen).collect::<Vec<_>>(),
        )
    };

    // Only those named are marked, and who does not exist is no error.
    let at = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 123_456_789);
    let nodes = [first.id, NodeId(99)];
    let users = [UserId(99), alice.id];
    store.mark_seen(&nodes, &users, at).await.unwrap();
    assert_eq!(seen().await, (vec![Some(at), None], vec![Some(at), None]));
    store.mark_seen(&[], &[], at).await.unwrap();

    // An earlier time changes nothing, a later one does.
    let (early, late) = (at - Duration::from_nanos(1), at + Duration::from_nanos(1));
    let nodes = [first.id, second.id];
    let users = [alice.id, bob.id];
    store.mark_seen(&nodes, &users, early).await.unwrap();
    let both = vec![Some(at), Some(early)];
    assert_eq!(seen().await, (both.clone(), both));
    store.mark_seen(&nodes, &users, late).await.unwrap();
    assert_eq!(seen().await, (vec![Some(late); 2], vec![Some(late); 2]));

    // The time is part of the node, and of the user: what else is
    // changed on them leaves it.
    let mut renamed = store.get_node(first.id).await.unwrap().unwrap();
    assert_eq!(renamed.last_seen, Some(late));
    renamed.given_name = "renamed".into();
    store.update_node(renamed.clone()).await.unwrap();
    assert_eq!(store.get_node(first.id).await.unwrap(), Some(renamed));
    let bob = store.rename_user(bob.id, "robert").await.unwrap();
    assert_eq!(bob.last_seen, Some(late));
    let profile = |name: &str| UserProfile {
        identity: ProviderIdentity::new("https://idp.example", "s"),
        name: name.into(),
        display_name: None,
        email: None,
        profile_pic_url: None,
    };
    let carol = store.upsert_provider_user(profile("carol")).await.unwrap();
    store.mark_seen(&[], &[carol.id], late).await.unwrap();
    let again = store.upsert_provider_user(profile("caroline")).await;
    assert_eq!(again.unwrap().last_seen, Some(late));

    // Undone with its transaction.
    let tx = store.begin().await.unwrap();
    let later = late + Duration::from_secs(1);
    tx.mark_seen(&[first.id], &[alice.id], later).await.unwrap();
    drop(tx);
    assert_eq!(seen().await.0, [Some(late); 2]);
}

pub async fn node_creation_validates_user_and_name(store: Arc<dyn Store>) {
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

/// A node cannot be given to a user who does not exist, for example one
/// deleted while a login of theirs was under way. The failure is the one
/// creating such a node has, and the node stays as it was.
pub async fn a_node_is_only_given_to_a_user_who_exists(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();
    let mut node = store.create_node(new_node(alice.id, 1)).await.unwrap();
    assert!(store.delete_user(bob.id).await.unwrap());
    let given = Node {
        user: Some(bob.id),
        ..node.clone()
    };
    assert!(matches!(
        store.update_node(given.clone()).await,
        Err(PluginError::NotFound(_))
    ));
    // Tags do not make up for it.
    let tagged = Node {
        tags: ["tag:ci".to_owned()].into(),
        ..given
    };
    assert!(matches!(
        store.update_node(tagged).await,
        Err(PluginError::NotFound(_))
    ));
    assert_eq!(store.get_node(node.id).await.unwrap(), Some(node.clone()));

    let carol = store.create_user("carol").await.unwrap();
    node.user = Some(carol.id);
    store.update_node(node.clone()).await.unwrap();
    assert_eq!(store.get_node(node.id).await.unwrap(), Some(node));
}

/// A tagged node and a key that gives tags may belong to no user. One
/// with neither a user nor tags is refused, also when a stored node is
/// changed into one.
pub async fn tagged_nodes_and_keys_need_no_user(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let tags: BTreeSet<String> = ["tag:ci".to_owned()].into();

    let tagged = NewNode {
        user: None,
        tags: tags.clone(),
        ..new_node(alice.id, 1)
    };
    let node = store.create_node(tagged).await.unwrap();
    assert_eq!((node.user, &node.tags), (None, &tags));
    assert_eq!(store.get_node(node.id).await.unwrap(), Some(node.clone()));
    assert_eq!(store.list_nodes().await.unwrap(), vec![node.clone()]);
    let nobodys = NewNode {
        user: None,
        ..new_node(alice.id, 2)
    };
    assert!(matches!(
        store.create_node(nobodys).await,
        Err(PluginError::Invalid(_))
    ));
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);

    // A user's node can become nobody's once it is tagged, and a
    // tagged node can be given to a user, but it cannot lose both.
    let own = store.create_node(new_node(alice.id, 3)).await.unwrap();
    let mut changed = own.clone();
    changed.user = None;
    assert!(matches!(
        store.update_node(changed.clone()).await,
        Err(PluginError::Invalid(_))
    ));
    assert_eq!(store.get_node(own.id).await.unwrap(), Some(own.clone()));
    changed.tags = tags.clone();
    store.update_node(changed.clone()).await.unwrap();
    assert_eq!(store.get_node(own.id).await.unwrap(), Some(changed));
    let mut given = node.clone();
    given.user = Some(alice.id);
    store.update_node(given.clone()).await.unwrap();
    assert_eq!(store.get_node(node.id).await.unwrap(), Some(given));

    let key = store
        .create_auth_key(NewAuthKey {
            user: None,
            tags: tags.clone(),
            ..new_key(alice.id, "aaa")
        })
        .await
        .unwrap();
    assert_eq!((key.user, &key.tags), (None, &tags));
    assert_eq!(
        store.auth_key_by_prefix("aaa").await.unwrap(),
        Some(key.clone())
    );
    assert_eq!(store.list_auth_keys().await.unwrap(), vec![key]);
    assert!(matches!(
        store
            .create_auth_key(NewAuthKey {
                user: None,
                ..new_key(alice.id, "bbb")
            })
            .await,
        Err(PluginError::Invalid(_))
    ));
    assert_eq!(store.auth_key_by_prefix("bbb").await.unwrap(), None);
}

/// An OAuth client that holds `tags`, with the scope `auth_keys`.
pub fn new_client(client_id: &str, tags: &[&str]) -> NewOAuthClient {
    NewOAuthClient {
        client_id: client_id.into(),
        secret_hash: [7; 32],
        scopes: ["auth_keys".to_owned()].into(),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        description: "ci".into(),
        created_at: SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 9),
    }
}

/// OAuth clients are kept whole, found by either id, and take what they
/// issued with them when they go: their access tokens and the pre-auth
/// keys they created, and nothing else.
pub async fn oauth_clients_take_their_tokens_and_keys_with_them(store: Arc<dyn Store>) {
    let ci = store
        .create_oauth_client(new_client("aaa", &["tag:ci", "tag:b"]))
        .await
        .unwrap();
    let other = store
        .create_oauth_client(new_client("bbb", &[]))
        .await
        .unwrap();
    assert_eq!((ci.id, other.id), (OAuthClientId(1), OAuthClientId(2)));
    let made = new_client("aaa", &["tag:ci", "tag:b"]);
    assert_eq!(
        (&ci.client_id, ci.secret_hash, &ci.scopes, &ci.tags),
        (&made.client_id, made.secret_hash, &made.scopes, &made.tags)
    );
    assert_eq!(
        (&ci.description, ci.created_at),
        (&made.description, made.created_at)
    );
    assert!(matches!(
        store.create_oauth_client(new_client("aaa", &[])).await,
        Err(PluginError::Conflict(_))
    ));
    assert_eq!(
        store.get_oauth_client(ci.id).await.unwrap(),
        Some(ci.clone())
    );
    assert_eq!(
        store.get_oauth_client(OAuthClientId(9)).await.unwrap(),
        None
    );
    assert_eq!(
        store.oauth_client_by_client_id("bbb").await.unwrap(),
        Some(other.clone())
    );
    assert_eq!(store.oauth_client_by_client_id("ccc").await.unwrap(), None);
    assert_eq!(
        store.list_oauth_clients().await.unwrap(),
        vec![ci.clone(), other.clone()]
    );

    // Tokens: kept whole, found by prefix, and gone once expired.
    let at = |secs| SystemTime::UNIX_EPOCH + Duration::new(secs, 3);
    let token = |prefix: &str, client, expires| ApiToken {
        prefix: prefix.into(),
        secret_hash: [9; 32],
        client,
        scopes: ["auth_keys".to_owned()].into(),
        tags: ["tag:ci".to_owned()].into(),
        created_at: at(100),
        expires_at: at(expires),
    };
    let first = token("t1", ci.id, 200);
    store.create_api_token(first.clone()).await.unwrap();
    store
        .create_api_token(token("t2", ci.id, 300))
        .await
        .unwrap();
    store
        .create_api_token(token("t3", other.id, 300))
        .await
        .unwrap();
    assert!(matches!(
        store.create_api_token(token("t1", other.id, 300)).await,
        Err(PluginError::Conflict(_))
    ));
    assert!(matches!(
        store
            .create_api_token(token("t4", OAuthClientId(9), 300))
            .await,
        Err(PluginError::NotFound(_))
    ));
    assert_eq!(store.api_token_by_prefix("t1").await.unwrap(), Some(first));
    assert_eq!(store.api_token_by_prefix("t4").await.unwrap(), None);
    assert_eq!(
        store.delete_api_tokens_expired_by(at(199)).await.unwrap(),
        0
    );
    assert_eq!(
        store.delete_api_tokens_expired_by(at(200)).await.unwrap(),
        1
    );
    assert_eq!(store.api_token_by_prefix("t1").await.unwrap(), None);
    assert!(store.api_token_by_prefix("t2").await.unwrap().is_some());

    // Keys: a client creates them for no user, and has to exist.
    let alice = store.create_user("alice").await.unwrap();
    let tagged = |prefix: &str, created_by| NewAuthKey {
        user: None,
        created_by,
        tags: ["tag:ci".to_owned()].into(),
        description: "runner".into(),
        ..new_key(alice.id, prefix)
    };
    let by_ci = store
        .create_auth_key(tagged("k1", Actor::OAuthClient(ci.id)))
        .await
        .unwrap();
    assert_eq!(
        (by_ci.created_by, by_ci.description.as_str()),
        (Actor::OAuthClient(ci.id), "runner")
    );
    assert_eq!(
        store.auth_key_by_prefix("k1").await.unwrap(),
        Some(by_ci.clone())
    );
    let by_other = store
        .create_auth_key(tagged("k2", Actor::OAuthClient(other.id)))
        .await
        .unwrap();
    let by_admin = store
        .create_auth_key(tagged("k3", Actor::Admin))
        .await
        .unwrap();
    assert!(matches!(
        store
            .create_auth_key(tagged("k4", Actor::OAuthClient(OAuthClientId(9))))
            .await,
        Err(PluginError::NotFound(_))
    ));

    // A client goes with its tokens and keys; the rest stays.
    assert!(store.delete_oauth_client(ci.id).await.unwrap());
    assert!(!store.delete_oauth_client(ci.id).await.unwrap());
    assert_eq!(store.get_oauth_client(ci.id).await.unwrap(), None);
    assert_eq!(store.list_oauth_clients().await.unwrap(), vec![other]);
    assert_eq!(store.api_token_by_prefix("t2").await.unwrap(), None);
    assert!(store.api_token_by_prefix("t3").await.unwrap().is_some());
    assert_eq!(
        store.list_auth_keys().await.unwrap(),
        vec![by_other, by_admin]
    );
    // Ids are not handed out again.
    let next = store
        .create_oauth_client(new_client("ddd", &[]))
        .await
        .unwrap();
    assert_eq!(next.id, OAuthClientId(3));
}

/// A machine holds a node for each user who logged in on it: its key is
/// shared by them, and looking it up gives all of them, oldest first.
pub async fn a_machine_can_hold_several_nodes(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();
    let machine = MachineKey::from_bytes([1; 32]);
    let on_machine = |user: UserId, byte: u8| NewNode {
        machine_key: machine,
        ..new_node(user, byte)
    };
    let first = store.create_node(on_machine(alice.id, 1)).await.unwrap();
    let second = store.create_node(on_machine(bob.id, 2)).await.unwrap();
    let elsewhere = store.create_node(new_node(alice.id, 3)).await.unwrap();
    assert_eq!(
        store.nodes_by_machine_key(&machine).await.unwrap(),
        vec![first.clone(), second.clone()]
    );
    assert_eq!(
        store
            .nodes_by_machine_key(&elsewhere.machine_key)
            .await
            .unwrap(),
        vec![elsewhere]
    );
    let unknown = MachineKey::from_bytes([9; 32]);
    assert!(
        store
            .nodes_by_machine_key(&unknown)
            .await
            .unwrap()
            .is_empty()
    );

    // Each is found by its own node key, and removing one leaves the other.
    let by_key = store.node_by_node_key(&second.node_key).await.unwrap();
    assert_eq!(by_key, Some(second.clone()));
    assert!(store.delete_node(first.id).await.unwrap());
    assert_eq!(
        store.nodes_by_machine_key(&machine).await.unwrap(),
        vec![second]
    );
}

/// An address reaches one node, so no two nodes may hold one at the same
/// time. Nodes without addresses do not clash with each other.
pub async fn addresses_are_unique(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let v4 = |n: u8| Some(std::net::Ipv4Addr::new(100, 64, 0, n));
    let v6 = |n: u16| {
        Some(std::net::Ipv6Addr::new(
            0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, n,
        ))
    };
    let mut new = new_node(alice.id, 1);
    (new.ipv4, new.ipv6) = (v4(1), v6(1));
    let first = store.create_node(new).await.unwrap();

    // Either address alone is a clash.
    for (ipv4, ipv6) in [(v4(1), v6(2)), (v4(2), v6(1)), (v4(1), None), (None, v6(1))] {
        let mut clash = new_node(alice.id, 2);
        (clash.ipv4, clash.ipv6) = (ipv4, ipv6);
        assert!(
            matches!(
                store.create_node(clash).await,
                Err(PluginError::Conflict(_))
            ),
            "{ipv4:?} {ipv6:?}"
        );
    }
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);

    let mut new = new_node(alice.id, 2);
    (new.ipv4, new.ipv6) = (v4(2), v6(2));
    let mut second = store.create_node(new).await.unwrap();
    store.create_node(new_node(alice.id, 3)).await.unwrap();
    store.create_node(new_node(alice.id, 4)).await.unwrap();

    // Nor can an existing node move onto another's address.
    second.ipv4 = first.ipv4;
    assert!(matches!(
        store.update_node(second.clone()).await,
        Err(PluginError::Conflict(_))
    ));
    let stored = store.get_node(second.id).await.unwrap().unwrap();
    assert_eq!(stored.ipv4, v4(2), "a refused update changes nothing");

    // Keeping its own addresses is not a clash, and a deleted node's are
    // free.
    second.ipv4 = v4(2);
    second.endpoints = vec!["192.0.2.1:1".parse().unwrap()];
    store.update_node(second.clone()).await.unwrap();
    store.delete_node(first.id).await.unwrap();
    second.ipv4 = v4(1);
    store.update_node(second).await.unwrap();
}

/// A given name is a node's DNS name, so no two nodes may hold one at the
/// same time, however they came by it.
pub async fn given_names_are_unique(store: Arc<dyn Store>) {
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

    // A name is unique within its zone: another zone may have it too.
    second.zone = Some("lisbon".into());
    store.update_node(second.clone()).await.unwrap();
    assert_eq!(
        store.get_node(second.id).await.unwrap().as_ref(),
        Some(&second)
    );
    let mut moved = third.clone();
    moved.given_name = second.given_name.clone();
    moved.zone = Some("lisbon".into());
    assert!(matches!(
        store.update_node(moved.clone()).await,
        Err(PluginError::Conflict(_))
    ));
    moved.zone = Some("porto".into());
    store.update_node(moved).await.unwrap();
    // A new node is held to the same.
    let in_zone = |machine, zone: &str| NewNode {
        given_name: second.given_name.clone(),
        zone: Some(zone.into()),
        ..new_node(alice.id, machine)
    };
    assert!(matches!(
        store.create_node(in_zone(8, "porto")).await,
        Err(PluginError::Conflict(_))
    ));
    store.create_node(in_zone(9, "faro")).await.unwrap();

    // Keeping its own name is not a clash, and a deleted node's name is free.
    first.endpoints = vec!["192.0.2.1:1".parse().unwrap()];
    store.update_node(first.clone()).await.unwrap();
    assert!(store.delete_node(first.id).await.unwrap());
    store.update_node(second.clone()).await.unwrap();
    assert_eq!(store.get_node(second.id).await.unwrap(), Some(second));
}

/// Ids identify a node in logs, policy and clients' peer lists, so the id
/// of a deleted node must never come back as a different node.
pub async fn node_ids_are_never_reused(store: Arc<dyn Store>) {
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

pub async fn auth_key_lifecycle(store: Arc<dyn Store>) {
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
        zone: Some("lisbon".into()),
        ..new_key(alice.id, "abc")
    };
    let key = store.create_auth_key(full.clone()).await.unwrap();
    assert_eq!(key.secret_hash, full.secret_hash);
    assert_eq!(key.zone, full.zone);
    assert_eq!(key.tags, full.tags);
    assert_eq!(key.expires_at, Some(expires_at));
    assert!(key.reusable && key.ephemeral && key.used_at.is_none());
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
    assert_eq!(
        store.get_auth_key(plain.id).await.unwrap(),
        Some(plain.clone())
    );
    assert_eq!(store.get_auth_key(AuthKeyId(99)).await.unwrap(), None);
    assert_eq!(store.list_auth_keys().await.unwrap(), vec![key, plain]);
}

pub async fn auth_keys_are_expired_and_deleted(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let kept = store
        .create_auth_key(new_key(alice.id, "abc"))
        .await
        .unwrap();
    let key = store
        .create_auth_key(new_key(alice.id, "def"))
        .await
        .unwrap();
    let node = store.create_node(new_node(alice.id, 1)).await.unwrap();

    // A key that never expired gets an expiry; one that had one, another.
    let at = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 7);
    assert!(store.set_auth_key_expiry(key.id, at).await.unwrap());
    let expired = store.auth_key_by_prefix("def").await.unwrap().unwrap();
    assert_eq!(
        expired,
        AuthKey {
            expires_at: Some(at),
            ..key.clone()
        }
    );
    let earlier = at - Duration::from_secs(60);
    assert!(store.set_auth_key_expiry(key.id, earlier).await.unwrap());
    let expired = store.auth_key_by_prefix("def").await.unwrap().unwrap();
    assert_eq!(expired.expires_at, Some(earlier));
    assert!(!store.set_auth_key_expiry(AuthKeyId(99), at).await.unwrap());

    assert!(store.delete_auth_key(key.id).await.unwrap());
    assert!(!store.delete_auth_key(key.id).await.unwrap());
    assert_eq!(store.auth_key_by_prefix("def").await.unwrap(), None);
    assert!(!store.set_auth_key_expiry(key.id, at).await.unwrap());
    // Only that key went: the other, the user and the node are as before.
    assert_eq!(store.list_auth_keys().await.unwrap(), vec![kept]);
    assert_eq!(store.list_nodes().await.unwrap(), vec![node]);
    // Its id is not handed out again.
    let next = store
        .create_auth_key(new_key(alice.id, "ghi"))
        .await
        .unwrap();
    assert!(next.id > key.id);
}

pub async fn auth_keys_are_revoked_once(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let new = |prefix| store.create_auth_key(new_key(alice.id, prefix));
    let kept = new("abc").await.unwrap();
    let key = new("def").await.unwrap();
    let at = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 7);
    let later = at + Duration::from_secs(1);
    assert!(store.revoke_auth_key(key.id, at).await.unwrap());
    // Again is no failure, and the time stays.
    assert!(store.revoke_auth_key(key.id, later).await.unwrap());
    assert!(!store.revoke_auth_key(AuthKeyId(99), at).await.unwrap());
    let revoked = AuthKey {
        revoked_at: Some(at),
        ..key
    };
    assert_eq!(store.list_auth_keys().await.unwrap(), vec![kept, revoked]);
}

pub async fn auth_keys_dead_for_long_are_cleared(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let node = store.create_node(new_node(alice.id, 1)).await.unwrap();
    let at = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 7);
    let after = at + Duration::from_nanos(1);
    let add = async |prefix: &str, reusable, expires_at, used_at| {
        let key = NewAuthKey {
            reusable,
            expires_at,
            ..new_key(alice.id, prefix)
        };
        let id = store.create_auth_key(key).await.unwrap().id;
        if let Some(used_at) = used_at {
            assert!(store.mark_auth_key_used(id, used_at).await.unwrap());
        }
    };
    add("expired", true, Some(at), None).await;
    add("spent", false, None, Some(at)).await;
    add("spent, expires later", false, Some(after), Some(at)).await;
    add("expired, spent later", false, Some(at), Some(after)).await;
    add("unused", false, None, None).await;
    add("expires later", false, Some(after), None).await;
    add("spent later", false, None, Some(after)).await;
    // A key for many devices is not spent by one of them.
    add("reusable", true, None, Some(at)).await;
    for (prefix, revoked_at) in [("revoked", at), ("revoked later", after)] {
        add(prefix, true, None, None).await;
        let key = store.auth_key_by_prefix(prefix).await.unwrap().unwrap();
        assert!(store.revoke_auth_key(key.id, revoked_at).await.unwrap());
    }

    assert_eq!(store.delete_auth_keys_dead_by(at).await.unwrap(), 5);
    assert_eq!(store.delete_auth_keys_dead_by(at).await.unwrap(), 0);
    let left = store.list_auth_keys().await.unwrap();
    let left: Vec<_> = left.iter().map(|key| key.prefix.as_str()).collect();
    assert_eq!(
        left,
        [
            "unused",
            "expires later",
            "spent later",
            "reusable",
            "revoked later"
        ]
    );
    assert_eq!(store.list_nodes().await.unwrap(), vec![node]);
}

pub async fn personal_tokens_are_found_by_prefix_and_go_with_their_user(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();
    let at = |secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    let token = |prefix: &str, user, created| PersonalToken {
        prefix: prefix.into(),
        secret_hash: [7; 32],
        user,
        description: format!("for {prefix}"),
        created_at: at(created),
        expires_at: at(created + 100),
    };
    assert_eq!(store.list_personal_tokens().await.unwrap(), []);
    let (late, early, bobs) = (
        token("a", alice.id, 200),
        token("b", alice.id, 100),
        token("c", bob.id, 300),
    );
    for token in [&late, &early, &bobs] {
        store.create_personal_token(token.clone()).await.unwrap();
    }
    assert!(matches!(
        store.create_personal_token(token("a", bob.id, 1)).await,
        Err(PluginError::Conflict(_))
    ));
    assert!(matches!(
        store.create_personal_token(token("d", UserId(99), 1)).await,
        Err(PluginError::NotFound(_))
    ));
    let list = async || store.list_personal_tokens().await.unwrap();
    assert_eq!(list().await, [early.clone(), late.clone(), bobs.clone()]);
    let found = async |prefix: &str| store.personal_token_by_prefix(prefix).await.unwrap();
    assert_eq!(found("a").await, Some(late.clone()));
    assert_eq!(found("d").await, None);
    // They are no access tokens of OAuth clients, nor cleared like them.
    assert_eq!(store.api_token_by_prefix("a").await.unwrap(), None);
    store.delete_api_tokens_expired_by(at(9999)).await.unwrap();
    assert_eq!(list().await.len(), 3);

    // Those that expired by a time are cleared, and no others.
    let expire = async |secs| {
        let deleted = store.delete_personal_tokens_expired_by(at(secs)).await;
        deleted.unwrap()
    };
    assert_eq!(expire(199).await, 0);
    assert_eq!(expire(200).await, 1);
    assert_eq!(list().await, [late.clone(), bobs.clone()]);
    store.create_personal_token(early).await.unwrap();

    assert!(store.delete_personal_token("b").await.unwrap());
    assert!(!store.delete_personal_token("b").await.unwrap());
    assert_eq!(list().await, [late, bobs.clone()]);
    assert!(store.delete_user(alice.id).await.unwrap());
    assert_eq!(list().await, std::slice::from_ref(&bobs));

    // They stay whatever role the user is given.
    for role in Role::ALL {
        store.set_user_role(bob.id, role).await.unwrap();
        assert_eq!(list().await, std::slice::from_ref(&bobs), "{role}");
    }
}

pub async fn web_sessions_are_found_by_token_and_go_with_their_user(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();
    let at = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 7);
    let day = Duration::from_secs(86_400);
    let new = |user, token: u8, expires_at| NewWebSession {
        user,
        token_hash: [token; 32],
        created_at: at,
        expires_at,
    };
    assert_eq!(store.list_web_sessions().await.unwrap(), []);
    assert_eq!(
        store.web_session_by_token_hash(&[1; 32]).await.unwrap(),
        None
    );

    let first = store
        .create_web_session(new(alice.id, 1, at + day))
        .await
        .unwrap();
    assert_eq!(first.user, alice.id);
    assert_eq!(first.token_hash, [1; 32]);
    assert_eq!(first.created_at, at);
    assert_eq!(first.expires_at, at + day);
    assert_eq!(first.last_seen, at);
    let second = store
        .create_web_session(new(alice.id, 2, at + 2 * day))
        .await
        .unwrap();
    let bobs = store
        .create_web_session(new(bob.id, 3, at + 3 * day))
        .await
        .unwrap();
    assert!(first.id < second.id && second.id < bobs.id);
    assert_eq!(
        store.web_session_by_token_hash(&[2; 32]).await.unwrap(),
        Some(second.clone())
    );
    assert_eq!(
        store.web_session_by_token_hash(&[9; 32]).await.unwrap(),
        None
    );
    assert_eq!(
        store.list_web_sessions().await.unwrap(),
        [first.clone(), second.clone(), bobs.clone()]
    );

    // A token opens one session, and a session is somebody's.
    let taken = store.create_web_session(new(bob.id, 1, at + day)).await;
    assert!(matches!(taken, Err(PluginError::Conflict(_))), "{taken:?}");
    let nobody = store
        .create_web_session(new(UserId(999), 4, at + day))
        .await;
    assert!(
        matches!(nobody, Err(PluginError::NotFound(_))),
        "{nobody:?}"
    );

    // Use is noted on the session it names.
    let later = at + Duration::new(90, 3);
    assert!(store.touch_web_session(second.id, later).await.unwrap());
    assert!(
        !store
            .touch_web_session(WebSessionId(999), later)
            .await
            .unwrap()
    );
    let touched = store.web_session_by_token_hash(&[2; 32]).await.unwrap();
    assert_eq!(touched.unwrap().last_seen, later);
    let untouched = store.web_session_by_token_hash(&[1; 32]).await.unwrap();
    assert_eq!(untouched.unwrap().last_seen, at);

    // Sessions go when they expire: at that moment, not after it.
    let gone = store.delete_web_sessions_expiring_by(at + day).await;
    assert_eq!(gone.unwrap(), 1);
    assert_eq!(
        store.web_session_by_token_hash(&[1; 32]).await.unwrap(),
        None
    );
    let gone = store.delete_web_sessions_expiring_by(at + day).await;
    assert_eq!(gone.unwrap(), 0);

    // One is deleted by id, once, and its id is not given out again.
    assert!(store.delete_web_session(bobs.id).await.unwrap());
    assert!(!store.delete_web_session(bobs.id).await.unwrap());
    let again = store
        .create_web_session(new(bob.id, 5, at + day))
        .await
        .unwrap();
    assert!(again.id > bobs.id);

    // A role that opens the console leaves sessions be. One that does
    // not ends its user's with the change, and nobody else's.
    let ids = async || -> Vec<WebSessionId> {
        let sessions = store.list_web_sessions().await.unwrap();
        sessions.into_iter().map(|session| session.id).collect()
    };
    for role in [Role::Admin, Role::Auditor] {
        store.set_user_role(bob.id, role).await.unwrap();
        assert_eq!(ids().await, [second.id, again.id], "{role:?}");
    }
    store.set_user_role(bob.id, Role::Member).await.unwrap();
    assert_eq!(ids().await, [second.id]);
    let again = store
        .create_web_session(new(bob.id, 6, at + day))
        .await
        .unwrap();

    // A user's sessions go with the user, and nobody else's do.
    assert!(store.delete_user(alice.id).await.unwrap());
    let left = store.list_web_sessions().await.unwrap();
    assert_eq!(left, [again]);
}

pub async fn ssh_check_proofs_are_kept_per_pair_and_go_with_their_nodes(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let laptop = store.create_node(new_node(alice.id, 1)).await.unwrap();
    let web = store.create_node(new_node(alice.id, 2)).await.unwrap();
    let db = store.create_node(new_node(alice.id, 3)).await.unwrap();
    let at = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 7);
    let proof = |source: NodeId, destination: NodeId, at: SystemTime| SshCheckProof {
        source,
        destination,
        user: alice.id,
        node_key: NodeKey::from_bytes([9; 32]),
        key_expiry: Some(at + Duration::from_secs(86_400)),
        at,
        period: Duration::new(3600, 5),
        for_every_device: Some(at - Duration::from_secs(5)),
    };
    assert_eq!(store.ssh_check_proofs(laptop.id).await.unwrap(), []);

    // Everything about a proof comes back as it went in, and proofs are
    // listed for the node they were given from.
    let to_web = proof(laptop.id, web.id, at);
    let to_db = SshCheckProof {
        key_expiry: None,
        period: Duration::ZERO,
        for_every_device: None,
        ..proof(laptop.id, db.id, at + Duration::from_secs(60))
    };
    let back = proof(web.id, laptop.id, at);
    for proof in [&to_db, &to_web, &back] {
        store.put_ssh_check_proof(proof.clone()).await.unwrap();
    }
    assert_eq!(
        store.ssh_check_proofs(laptop.id).await.unwrap(),
        [to_web.clone(), to_db.clone()]
    );
    assert_eq!(store.ssh_check_proofs(web.id).await.unwrap(), [back]);
    assert_eq!(store.ssh_check_proofs(db.id).await.unwrap(), []);

    // A newer proof for the same pair takes the place of the older.
    let newer = SshCheckProof {
        node_key: NodeKey::from_bytes([8; 32]),
        ..proof(laptop.id, web.id, at + Duration::from_secs(120))
    };
    store.put_ssh_check_proof(newer.clone()).await.unwrap();
    assert_eq!(
        store.ssh_check_proofs(laptop.id).await.unwrap(),
        [newer.clone(), to_db.clone()]
    );

    // A proof needs both of its nodes.
    for (source, destination) in [(laptop.id, NodeId(99)), (NodeId(99), web.id)] {
        let err = store
            .put_ssh_check_proof(proof(source, destination, at))
            .await
            .unwrap_err();
        assert!(matches!(err, PluginError::NotFound(_)), "{err}");
    }

    // Old proofs are cleared out by age: the one given at the cut-off
    // stays.
    let cut_off = at + Duration::from_secs(60);
    assert_eq!(
        store.delete_ssh_check_proofs_before(cut_off).await.unwrap(),
        1
    );
    assert_eq!(store.ssh_check_proofs(web.id).await.unwrap(), []);
    assert_eq!(
        store.ssh_check_proofs(laptop.id).await.unwrap(),
        [newer.clone(), to_db]
    );
    assert_eq!(
        store.delete_ssh_check_proofs_before(cut_off).await.unwrap(),
        0
    );

    // A proof goes with either of its nodes.
    store
        .put_ssh_check_proof(proof(web.id, laptop.id, cut_off))
        .await
        .unwrap();
    assert!(store.delete_node(db.id).await.unwrap());
    assert_eq!(store.ssh_check_proofs(laptop.id).await.unwrap(), [newer]);
    assert!(store.delete_node(laptop.id).await.unwrap());
    assert_eq!(store.ssh_check_proofs(laptop.id).await.unwrap(), []);
    assert_eq!(store.ssh_check_proofs(web.id).await.unwrap(), []);
    assert_eq!(store.list_nodes().await.unwrap(), vec![web]);
}

pub async fn auth_key_can_be_marked_used_only_once(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let key = store
        .create_auth_key(new_key(alice.id, "abc"))
        .await
        .unwrap();
    let at = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 7);
    let later = at + Duration::from_secs(1);
    assert!(store.mark_auth_key_used(key.id, at).await.unwrap());
    assert!(!store.mark_auth_key_used(key.id, later).await.unwrap());
    // The time is when it was spent, not when someone tried again.
    let spent = store.get_auth_key(key.id).await.unwrap().unwrap();
    assert_eq!(spent.used_at, Some(at));
    assert!(matches!(
        store
            .mark_auth_key_used(AuthKeyId(99), SystemTime::now())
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
            tokio::spawn(async move {
                store
                    .mark_auth_key_used(key.id, SystemTime::now())
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut winners = 0;
    for attempt in attempts {
        winners += usize::from(attempt.await.unwrap());
    }
    assert_eq!(winners, 1);
}

pub async fn policy_text_is_kept_verbatim(store: Arc<dyn Store>) {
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

/// A transaction's changes show inside it at once and outside it only
/// after commit, all together.
pub async fn transaction_commits_everything_together(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let key = store
        .create_auth_key(new_key(alice.id, "k1"))
        .await
        .unwrap();

    let tx = store.begin().await.unwrap();
    // Every kind of write works inside a transaction.
    let bob = tx.create_user("bob").await.unwrap();
    let node = tx.create_node(new_node(bob.id, 1)).await.unwrap();
    let mut renamed = node.clone();
    renamed.hostname = "renamed".into();
    tx.update_node(renamed.clone()).await.unwrap();
    let spare = tx.create_node(new_node(bob.id, 2)).await.unwrap();
    assert!(tx.delete_node(spare.id).await.unwrap());
    let bobs_key = tx.create_auth_key(new_key(bob.id, "k2")).await.unwrap();
    assert!(
        tx.mark_auth_key_used(key.id, SystemTime::now())
            .await
            .unwrap()
    );
    tx.set_policy(Some("{}")).await.unwrap();
    tx.upsert_provider_user(profile("sub-carol", "carol"))
        .await
        .unwrap();
    let carol = tx
        .upsert_provider_user(UserProfile {
            display_name: Some("Carol".into()),
            ..profile("sub-carol", "carol")
        })
        .await
        .unwrap();
    assert_eq!(carol.display_name.as_deref(), Some("Carol"));

    // The transaction reads its own writes.
    assert_eq!(
        tx.list_users().await.unwrap(),
        vec![alice.clone(), bob.clone(), carol.clone()]
    );
    assert_eq!(
        tx.user_by_provider_identity(&identity("sub-carol"))
            .await
            .unwrap(),
        Some(carol.clone())
    );
    assert_eq!(tx.list_nodes().await.unwrap(), vec![renamed.clone()]);
    assert!(
        tx.auth_key_by_prefix("k1")
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_some()
    );
    assert_eq!(tx.policy().await.unwrap().as_deref(), Some("{}"));

    // Someone reading the store meanwhile sees none of it.
    assert_eq!(
        beside(store.list_users()).await.unwrap(),
        vec![alice.clone()],
        "uncommitted changes leaked"
    );

    tx.commit().await.unwrap();

    assert_eq!(
        store
            .user_by_provider_identity(&identity("sub-carol"))
            .await
            .unwrap(),
        Some(carol.clone())
    );
    assert_eq!(store.list_users().await.unwrap(), vec![alice, bob, carol]);
    assert_eq!(store.list_nodes().await.unwrap(), vec![renamed]);
    assert!(
        store
            .auth_key_by_prefix("k1")
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_some()
    );
    assert_eq!(
        store.auth_key_by_prefix("k2").await.unwrap(),
        Some(bobs_key)
    );
    assert_eq!(store.policy().await.unwrap().as_deref(), Some("{}"));
}

/// While a transaction is open, a read on the store is answered at once
/// from what was committed before, and a write on the store waits for the
/// transaction to end and is then kept.
pub async fn reads_do_not_wait_for_a_transaction(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let node = store.create_node(new_node(alice.id, 1)).await.unwrap();
    let key = store
        .create_auth_key(new_key(alice.id, "k1"))
        .await
        .unwrap();
    store.set_policy(Some("before")).await.unwrap();
    let generation = store.bump_generation().await.unwrap();

    let tx = store.begin().await.unwrap();
    let bob = tx.create_user("bob").await.unwrap();
    let mut renamed = node.clone();
    renamed.hostname = "renamed".into();
    tx.update_node(renamed.clone()).await.unwrap();
    assert!(
        tx.mark_auth_key_used(key.id, SystemTime::now())
            .await
            .unwrap()
    );
    tx.set_policy(Some("after")).await.unwrap();
    tx.bump_generation().await.unwrap();

    // The transaction is held open the whole time: a read that waited
    // for it would never return.
    assert_eq!(
        beside(store.list_users()).await.unwrap(),
        vec![alice.clone()]
    );
    assert_eq!(beside(store.get_user(bob.id)).await.unwrap(), None);
    assert_eq!(
        beside(store.list_nodes()).await.unwrap(),
        vec![node.clone()]
    );
    assert_eq!(
        beside(store.get_node(node.id)).await.unwrap(),
        Some(node.clone())
    );
    assert_eq!(
        beside(store.node_by_node_key(&node.node_key))
            .await
            .unwrap(),
        Some(node.clone())
    );
    assert_eq!(
        beside(store.auth_key_by_prefix("k1")).await.unwrap(),
        Some(key.clone())
    );
    assert_eq!(
        beside(store.policy()).await.unwrap().as_deref(),
        Some("before")
    );
    assert_eq!(beside(store.policy_version()).await.unwrap(), 1);
    assert_eq!(beside(store.generation()).await.unwrap(), generation);
    assert_eq!(
        beside(store.tailnet_settings()).await.unwrap(),
        TailnetSettings::default()
    );

    // A write is not answered from the side: it takes its turn.
    let writer = {
        let store = Arc::clone(&store);
        tokio::spawn(async move { store.create_user("carol").await.unwrap() })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!writer.is_finished(), "a write ran beside the transaction");
    assert_eq!(store.list_users().await.unwrap(), vec![alice.clone()]);

    tx.commit().await.unwrap();
    let carol = writer.await.unwrap();

    // What the transaction wrote is read as soon as it is committed, and
    // the write that waited was not lost to it.
    assert_eq!(store.list_users().await.unwrap(), vec![alice, bob, carol]);
    assert_eq!(store.list_nodes().await.unwrap(), vec![renamed]);
    assert_eq!(store.policy().await.unwrap().as_deref(), Some("after"));
    assert_eq!(store.generation().await.unwrap(), generation + 1);
    assert!(
        store
            .auth_key_by_prefix("k1")
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_some()
    );
}

/// A transaction that is dropped without commit leaves no trace, and the
/// store works normally afterwards.
pub async fn dropped_transaction_changes_nothing(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let key = store
        .create_auth_key(new_key(alice.id, "k1"))
        .await
        .unwrap();
    let node = store.create_node(new_node(alice.id, 1)).await.unwrap();
    store.set_policy(Some("before")).await.unwrap();

    let tx = store.begin().await.unwrap();
    tx.create_user("bob").await.unwrap();
    tx.create_node(new_node(alice.id, 2)).await.unwrap();
    assert!(tx.delete_node(node.id).await.unwrap());
    // A single-use key spent by an operation that is then abandoned...
    assert!(
        tx.mark_auth_key_used(key.id, SystemTime::now())
            .await
            .unwrap()
    );
    tx.set_policy(None).await.unwrap();
    drop(tx);

    assert_eq!(store.list_users().await.unwrap(), vec![alice.clone()]);
    assert_eq!(store.list_nodes().await.unwrap(), vec![node]);
    assert_eq!(store.policy().await.unwrap().as_deref(), Some("before"));
    // ...is still there to be spent.
    assert!(
        store
            .auth_key_by_prefix("k1")
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
    assert!(
        store
            .mark_auth_key_used(key.id, SystemTime::now())
            .await
            .unwrap()
    );

    // The next transaction starts from the committed state.
    let tx = store.begin().await.unwrap();
    assert_eq!(tx.list_users().await.unwrap(), vec![alice.clone()]);
    let carol = tx.create_user("carol").await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(store.list_users().await.unwrap(), vec![alice, carol]);
}

/// A call that fails inside a transaction does not spoil it: what came
/// before and after still commits.
pub async fn failed_call_leaves_the_transaction_usable(store: Arc<dyn Store>) {
    let tx = store.begin().await.unwrap();
    let alice = tx.create_user("alice").await.unwrap();
    assert!(matches!(
        tx.create_user("alice").await,
        Err(PluginError::Conflict(_))
    ));
    tx.create_node(new_node(alice.id, 1)).await.unwrap();
    assert!(matches!(
        tx.create_node(new_node(alice.id, 1)).await,
        Err(PluginError::Conflict(_))
    ));
    assert!(matches!(
        tx.create_node(new_node(UserId(99), 3)).await,
        Err(PluginError::NotFound(_))
    ));
    let bob = tx.create_user("bob").await.unwrap();
    tx.commit().await.unwrap();

    assert_eq!(store.list_users().await.unwrap(), vec![alice, bob]);
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);
}

/// Two transactions that each read a single-use key and spend it cannot
/// both succeed, and neither sees the other half done.
pub async fn concurrent_transactions_run_one_at_a_time(store: Arc<dyn Store>) {
    let alice = store.create_user("alice").await.unwrap();
    let key = store
        .create_auth_key(new_key(alice.id, "k1"))
        .await
        .unwrap();

    let attempts = (0..8u8).map(|n| {
        let store = Arc::clone(&store);
        tokio::spawn(async move {
            let tx = store.begin().await.unwrap();
            // Read, pause, then write: a second transaction running in
            // between would also read "unused".
            let unused = tx
                .auth_key_by_prefix("k1")
                .await
                .unwrap()
                .unwrap()
                .used_at
                .is_none();
            tokio::time::sleep(Duration::from_millis(5)).await;
            if !unused {
                return false;
            }
            assert!(
                tx.mark_auth_key_used(key.id, SystemTime::now())
                    .await
                    .unwrap()
            );
            tx.create_node(new_node(alice.id, n + 1)).await.unwrap();
            tx.commit().await.unwrap();
            true
        })
    });
    let mut winners = 0;
    for attempt in attempts.collect::<Vec<_>>() {
        if attempt.await.unwrap() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);
}

/// Start `call`, then abandon it, as a request handler does when its
/// client goes away.
fn abandon<T>(call: impl Future<Output = T>) {
    let mut call = std::pin::pin!(call);
    let _ = call
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
}

/// A call given up on partway does not leave a transaction open behind
/// it, and does not take effect after its transaction was undone.
pub async fn abandoned_calls_leave_no_trace(store: Arc<dyn Store>) {
    for round in 0..50 {
        // A begin nobody waited for.
        abandon(store.begin());
        let name = format!("kept-{round}");
        let tx = store.begin().await.unwrap();
        tx.create_user(&name).await.unwrap();
        tx.commit().await.unwrap();

        // A write nobody waited for, in a transaction that is dropped.
        let tx = store.begin().await.unwrap();
        abandon(tx.create_user(&format!("ghost-{round}")));
        drop(tx);

        // A commit nobody waited for either happened or did not.
        let tx = store.begin().await.unwrap();
        tx.create_user(&format!("maybe-{round}")).await.unwrap();
        abandon(tx.commit());
    }
    let mut names: Vec<_> = store
        .list_users()
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.name)
        .filter(|name| !name.starts_with("maybe-"))
        .collect();
    names.sort();
    let mut kept: Vec<_> = (0..50).map(|round| format!("kept-{round}")).collect();
    kept.sort();
    assert_eq!(names, kept);
}

/// The policy version starts at 0 and goes up by one each time the
/// policy is set, removals and repeats included.
pub async fn policy_version_counts_every_change(store: Arc<dyn Store>) {
    assert_eq!(store.policy_version().await.unwrap(), 0);
    store.set_policy(Some("{}")).await.unwrap();
    assert_eq!(store.policy_version().await.unwrap(), 1);
    store.set_policy(Some("{}")).await.unwrap();
    assert_eq!(store.policy_version().await.unwrap(), 2);
    store.set_policy(None).await.unwrap();
    assert_eq!(store.policy_version().await.unwrap(), 3);
    // Removing the policy does not start the count again.
    store.set_policy(Some("{}")).await.unwrap();
    assert_eq!(store.policy_version().await.unwrap(), 4);
    // Nothing else moves it.
    store.create_user("alice").await.unwrap();
    store.bump_generation().await.unwrap();
    assert_eq!(store.policy_version().await.unwrap(), 4);
}

/// The tailnet has the default settings until some are set, the last
/// ones set are the ones read, and a transaction that is dropped sets
/// none.
pub async fn tailnet_settings_are_kept(store: Arc<dyn Store>) {
    assert_eq!(
        store.tailnet_settings().await.unwrap(),
        TailnetSettings::default()
    );
    let waiting = TailnetSettings {
        device_approval: true,
        // Chosen to be off or empty is not the same as not chosen.
        dns: DnsChoices {
            magic_dns: Some(false),
            nameservers: Some(vec![
                ResolverAddr::Ip("2620:fe::fe".parse().unwrap()).into(),
                Resolver {
                    addr: ResolverAddr::Https("https://dns.example.net/dns-query".into()),
                    use_with_exit_node: true,
                },
            ]),
            override_local_dns: None,
            split: Some(
                [(
                    "corp.example.com".to_owned(),
                    vec![ResolverAddr::Ip("10.0.0.53".parse().unwrap()).into()],
                )]
                .into(),
            ),
            search_domains: Some(Vec::new()),
        },
        zones: ["lisbon".to_owned(), "porto".to_owned()].into(),
    };
    store.set_tailnet_settings(&waiting).await.unwrap();
    assert_eq!(store.tailnet_settings().await.unwrap(), waiting);
    store.set_tailnet_settings(&waiting).await.unwrap();
    assert_eq!(store.tailnet_settings().await.unwrap(), waiting);

    let tx = store.begin().await.unwrap();
    tx.set_tailnet_settings(&TailnetSettings::default())
        .await
        .unwrap();
    assert_eq!(
        tx.tailnet_settings().await.unwrap(),
        TailnetSettings::default()
    );
    drop(tx);
    assert_eq!(store.tailnet_settings().await.unwrap(), waiting);

    let tx = store.begin().await.unwrap();
    tx.set_tailnet_settings(&TailnetSettings::default())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        store.tailnet_settings().await.unwrap(),
        TailnetSettings::default()
    );
    // Nothing else moves with them.
    assert_eq!(store.generation().await.unwrap(), 0);
    assert_eq!(store.policy_version().await.unwrap(), 0);
}

/// The generation starts at 0 and moves only when asked to.
pub async fn generation_only_goes_up(store: Arc<dyn Store>) {
    assert_eq!(store.generation().await.unwrap(), 0);
    assert_eq!(store.bump_generation().await.unwrap(), 1);
    assert_eq!(store.bump_generation().await.unwrap(), 2);
    assert_eq!(store.generation().await.unwrap(), 2);
    let alice = store.create_user("alice").await.unwrap();
    store.create_node(new_node(alice.id, 1)).await.unwrap();
    store.set_policy(Some("{}")).await.unwrap();
    assert_eq!(store.generation().await.unwrap(), 2);
}

/// Both counters move with the transaction that moved them: seen inside
/// it at once, outside only after commit, and never if it is dropped.
pub async fn versions_follow_their_transaction(store: Arc<dyn Store>) {
    store.set_policy(Some("first")).await.unwrap();
    store.bump_generation().await.unwrap();

    let tx = store.begin().await.unwrap();
    tx.set_policy(Some("dropped")).await.unwrap();
    assert_eq!(tx.bump_generation().await.unwrap(), 2);
    assert_eq!(tx.policy_version().await.unwrap(), 2);
    assert_eq!(tx.generation().await.unwrap(), 2);
    drop(tx);
    assert_eq!(store.policy_version().await.unwrap(), 1);
    assert_eq!(store.generation().await.unwrap(), 1);

    let tx = store.begin().await.unwrap();
    tx.set_policy(Some("kept")).await.unwrap();
    assert_eq!(tx.bump_generation().await.unwrap(), 2);
    tx.commit().await.unwrap();
    assert_eq!(store.policy_version().await.unwrap(), 2);
    assert_eq!(store.generation().await.unwrap(), 2);
    assert_eq!(store.policy().await.unwrap().as_deref(), Some("kept"));
}

/// The audit log keeps what it is given, numbered as it comes, and
/// gives it back by time. A record stays when its actor is deleted, and
/// goes only with its age. Written in a transaction, it is there once
/// that is committed and not if it is dropped.
pub async fn audit_records_are_kept_in_order_and_outlive_who_they_name(store: Arc<dyn Store>) {
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let alice = store.create_user("alice").await.unwrap();
    let record = |seconds: u64, actor: Actor, action: &str| crate::NewAuditRecord {
        at: at + Duration::from_secs(seconds),
        actor,
        actor_name: match actor {
            Actor::User(_) => "alice".to_owned(),
            _ => String::new(),
        },
        action: action.to_owned(),
        target: "node:7".to_owned(),
        details: [("name".to_owned(), "box \"quoted\"".to_owned())].into(),
    };
    let everything = async || {
        let far = at + Duration::from_secs(1000);
        store.audit_records(SystemTime::UNIX_EPOCH, far).await
    };
    assert_eq!(everything().await.unwrap(), []);

    // Out of order in time: they are read by time, and numbered as
    // they came.
    let second = record(60, Actor::User(alice.id), "node.rename");
    let second = store.add_audit_record(second.clone()).await.unwrap();
    let first = store
        .add_audit_record(record(0, Actor::Admin, "node.delete"))
        .await
        .unwrap();
    let client = Actor::OAuthClient(OAuthClientId(9));
    let third = store
        .add_audit_record(record(120, client, "policy.set"))
        .await
        .unwrap();
    assert!(second.id < first.id && first.id < third.id);
    assert_eq!(
        (
            second.actor,
            second.actor_name.as_str(),
            second.action.as_str()
        ),
        (Actor::User(alice.id), "alice", "node.rename")
    );
    assert_eq!(second.details["name"], "box \"quoted\"");
    assert_eq!(
        everything().await.unwrap(),
        [first.clone(), second.clone(), third.clone()]
    );

    // Both ends of the time asked for are part of it.
    let from = at + Duration::from_secs(60);
    let to = at + Duration::from_secs(120);
    assert_eq!(
        store.audit_records(from, to).await.unwrap(),
        [second.clone(), third.clone()]
    );
    let between = store.audit_records(from + Duration::from_secs(1), to - Duration::from_secs(1));
    assert_eq!(between.await.unwrap(), []);

    // The record of what someone did stays when they are gone. The
    // client it names never was.
    assert!(store.delete_user(alice.id).await.unwrap());
    assert_eq!(everything().await.unwrap().len(), 3);

    // In a transaction: there once committed, not when dropped.
    let tx = store.begin().await.unwrap();
    let dropped = record(200, Actor::Admin, "user.delete");
    tx.add_audit_record(dropped).await.unwrap();
    drop(tx);
    assert_eq!(everything().await.unwrap().len(), 3);
    let tx = store.begin().await.unwrap();
    let fourth = record(200, Actor::Admin, "user.delete");
    let fourth = tx.add_audit_record(fourth).await.unwrap();
    assert_eq!(
        tx.audit_records(to, to + Duration::from_secs(100))
            .await
            .unwrap()
            .len(),
        2
    );
    tx.commit().await.unwrap();
    assert_eq!(everything().await.unwrap().len(), 4);
    assert!(fourth.id > third.id);

    // Old records are cleared out by age: the one made at the cut-off
    // stays.
    assert_eq!(store.delete_audit_records_before(from).await.unwrap(), 1);
    assert_eq!(everything().await.unwrap(), [second, third, fourth]);
    assert_eq!(store.delete_audit_records_before(from).await.unwrap(), 0);
}

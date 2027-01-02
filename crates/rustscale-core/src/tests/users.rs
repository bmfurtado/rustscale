//! Users and their roles.

use super::*;

#[tokio::test]
async fn a_user_created_through_the_core_is_seen_at_once() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let before = net.snapshot().await.unwrap();
    let bob = net
        .create_user(Actor::Admin, "bob", LocalProfile::default())
        .await
        .unwrap();
    let after = net.snapshot().await.unwrap();
    assert!(after.generation > before.generation);
    assert!(after.users.contains(&bob));
    // A name that is taken changes nothing.
    assert!(matches!(
        net.create_user(Actor::Admin, "bob", LocalProfile::default())
            .await,
        Err(CoreError::Plugin(PluginError::Conflict(_)))
    ));
    assert!(Arc::ptr_eq(&after, &net.snapshot().await.unwrap()));
}

#[tokio::test]
async fn renaming_a_user_renames_them_to_their_peers() {
    for store in both_stores() {
        let alice = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(alice))
            .build();
        let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        let known_as = async || {
            let map = net.netmap(node.id).await.unwrap().unwrap();
            (
                map.user.unwrap().name.clone(),
                map.login_names[&alice].clone(),
            )
        };
        assert_eq!(known_as().await, ("alice".into(), "alice@local".into()));
        let mut woken = net.subscribe();
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();

        let renamed = net
            .rename_user(Actor::Admin, alice, "alicia")
            .await
            .unwrap();
        assert_eq!(renamed.name, "alicia");
        assert!(store.generation().await.unwrap() > before);
        assert!(woken.has_changed().unwrap());
        assert_eq!(known_as().await, ("alicia".into(), "alicia@local".into()));

        // Refusals change nothing and wake nobody.
        net.create_user(Actor::Admin, "bob", LocalProfile::default())
            .await
            .unwrap();
        // Written where the core sees it, as a login would.
        let carol = (net.plugins().store)
            .upsert_provider_user(UserProfile {
                identity: ProviderIdentity::new("https://idp.example", "sub-1"),
                name: "carol".into(),
                display_name: None,
                email: None,
                profile_pic_url: None,
            })
            .await
            .unwrap();
        let before = store.generation().await.unwrap();
        woken.mark_unchanged();
        assert!(matches!(
            net.rename_user(Actor::Admin, alice, "bob").await,
            Err(CoreError::Plugin(PluginError::Conflict(_)))
        ));
        assert!(matches!(
            net.rename_user(Actor::Admin, carol.id, "caroline").await,
            Err(CoreError::Plugin(PluginError::Invalid(_)))
        ));
        assert!(matches!(
            net.rename_user(Actor::Admin, UserId(99), "nobody").await,
            Err(CoreError::Plugin(PluginError::NotFound(_)))
        ));
        assert_eq!(store.generation().await.unwrap(), before);
        assert!(!woken.has_changed().unwrap());
        assert_eq!(known_as().await.0, "alicia");

        // A user from before names were limited is called what a user
        // "dave" would be known by: that name waits until they give it up.
        let old = store.create_user("dave@local").await.unwrap();
        for refused in [
            net.create_user(Actor::Admin, "dave", LocalProfile::default())
                .await,
            net.rename_user(Actor::Admin, alice, "dave").await,
        ] {
            assert!(matches!(
                refused,
                Err(CoreError::Plugin(PluginError::Conflict(_)))
            ));
        }
        // They may take it themselves.
        let renamed = net.rename_user(Actor::Admin, old.id, "dave").await.unwrap();
        assert_eq!(renamed.name, "dave");
    }
}

#[tokio::test]
async fn a_user_is_deleted_with_their_devices_and_keys_but_not_tagged_nodes() {
    for store in both_stores() {
        let alice = store.create_user("alice").await.unwrap().id;
        let bob = store.create_user("bob").await.unwrap().id;
        let key = |user, prefix: &str| rustscale_plugin_api::NewAuthKey {
            prefix: prefix.into(),
            secret_hash: [0; 32],
            user: Some(user),
            created_by: Actor::Admin,
            reusable: true,
            ephemeral: false,
            tags: BTreeSet::new(),
            created_at: SystemTime::UNIX_EPOCH,
            expires_at: None,
            preapproved: false,
            description: String::new(),
            zone: None,
        };
        store.create_auth_key(key(alice, "a1")).await.unwrap();
        store.create_auth_key(key(alice, "a2")).await.unwrap();
        let bobs = store.create_auth_key(key(bob, "b1")).await.unwrap();
        // A key alice made for bob's nodes: it carries her right to its
        // tags, so it goes when she does.
        let by_alice = rustscale_plugin_api::NewAuthKey {
            created_by: Actor::User(alice),
            ..key(bob, "b2")
        };
        store.create_auth_key(by_alice).await.unwrap();
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(alice))
            .key(
                "tagged",
                Grant {
                    tags: ["tag:server".to_owned()].into(),
                    tags_by: Actor::Admin,
                    ..Grant::user(alice)
                },
            )
            .build();
        let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        let tagged = authorized(net.register(input(2, 2, Some("tagged"))).await.unwrap());
        assert_eq!(tagged.user, Some(alice));
        let mut woken = net.subscribe();
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();

        assert!(net.delete_user(Actor::Admin, alice).await.unwrap());
        assert!(store.get_user(alice).await.unwrap().is_none());
        // Their keys went with them, the one they made for bob
        // included; nobody else's did.
        assert_eq!(store.list_auth_keys().await.unwrap(), vec![bobs]);
        assert!(store.generation().await.unwrap() > before);
        assert!(woken.has_changed().unwrap());
        assert!(
            !net.snapshot()
                .await
                .unwrap()
                .users
                .iter()
                .any(|u| u.id == alice)
        );
        // So did their device. The tagged node stays as it was, but for
        // its user.
        assert!(store.get_node(node.id).await.unwrap().is_none());
        assert!(net.netmap(node.id).await.unwrap().is_none());
        let kept = store.get_node(tagged.id).await.unwrap().unwrap();
        assert_eq!(
            kept,
            rustscale_types::Node {
                user: None,
                ..tagged
            }
        );
        assert!(net.netmap(kept.id).await.unwrap().is_some());

        // Deleting a user who is gone changes nothing.
        let before = store.generation().await.unwrap();
        assert!(!net.delete_user(Actor::Admin, alice).await.unwrap());
        assert_eq!(store.generation().await.unwrap(), before);
    }
}

/// Someone who may remove users may remove themselves, but never the
/// last Owner: nobody would be left to make another.
#[tokio::test]
async fn the_last_owner_does_not_remove_themselves() {
    let store = Arc::new(MemoryStore::new());
    let net = Setup::on(store.clone()).build();
    let user = async |name, role| {
        let user = net.create_user(Actor::Admin, name, LocalProfile::default());
        let id = user.await.unwrap().id;
        net.set_user_role(Actor::Admin, id, role).await.unwrap();
        id
    };
    let olga = user("olga", Role::Owner).await;
    let adam = user("adam", Role::Admin).await;
    let mia = user("mia", Role::Member).await;
    let himself = async |id| net.delete_user(Actor::User(id), id).await;

    let refused = himself(olga).await;
    assert!(matches!(refused, Err(CoreError::LastOwner)));
    assert!(store.get_user(olga).await.unwrap().is_some());
    // Whoever may not remove users may not remove themselves either.
    assert!(matches!(himself(mia).await, Err(CoreError::NotAllowed)));
    // An administrator leaves, and so does an Owner who is not the last.
    assert!(himself(adam).await.unwrap());
    let otto = user("otto", Role::Owner).await;
    assert!(himself(olga).await.unwrap());
    assert!(matches!(himself(otto).await, Err(CoreError::LastOwner)));
    // The administrator at the socket removes anyone.
    assert!(net.delete_user(Actor::Admin, otto).await.unwrap());
}

/// A role decides who is in the policy's role autogroups, so changing
/// one is a change every node has to hear about.
#[tokio::test]
async fn changing_a_role_moves_the_generation_and_wakes_map_streams() {
    let store = Arc::new(MemoryStore::new());
    let net = Setup::on(store.clone()).build();
    let alice = net
        .create_user(Actor::Admin, "alice", LocalProfile::default())
        .await
        .unwrap();
    assert_eq!(alice.role, Role::Member);
    let before = store.generation().await.unwrap();
    let mut rx = net.subscribe();

    net.set_user_role(Actor::Admin, alice.id, Role::Admin)
        .await
        .unwrap();
    assert_eq!(
        store.get_user(alice.id).await.unwrap().unwrap().role,
        Role::Admin
    );
    assert!(store.generation().await.unwrap() > before);
    assert!(rx.has_changed().unwrap());
    rx.borrow_and_update();

    // A user who does not exist changes nothing and wakes nobody.
    let before = store.generation().await.unwrap();
    assert!(
        net.set_user_role(Actor::Admin, UserId(42), Role::Admin)
            .await
            .is_err()
    );
    assert_eq!(store.generation().await.unwrap(), before);
    assert!(!rx.has_changed().unwrap());
}

#[tokio::test]
async fn only_an_owner_changes_who_is_one_and_nobody_changes_themselves() {
    let store = Arc::new(MemoryStore::new());
    let net = Setup::on(store.clone()).build();
    let user = async |name, role| {
        let user = net
            .create_user(Actor::Admin, name, LocalProfile::default())
            .await;
        let id = user.unwrap().id;
        net.set_user_role(Actor::Admin, id, role).await.unwrap();
        id
    };
    let olga = user("olga", Role::Owner).await;
    let adam = user("adam", Role::Admin).await;
    let bob = user("bob", Role::Member).await;
    let set = async |by, user, role| net.set_user_role(by, user, role).await;

    let client = rustscale_plugin_api::NewOAuthClient {
        client_id: "client".into(),
        secret_hash: [3; 32],
        scopes: ["users".to_owned()].into(),
        tags: BTreeSet::new(),
        description: String::new(),
        created_at: SystemTime::now(),
    };
    let client = store.create_oauth_client(client).await.unwrap();
    let client = Actor::OAuthClient(client.id);
    for by in [Actor::User(adam), client] {
        set(by, bob, Role::Auditor).await.unwrap();
        for (user, role) in [(bob, Role::Owner), (olga, Role::Member)] {
            let refused = set(by, user, role).await;
            assert!(matches!(refused, Err(CoreError::NotAnOwner)), "{by:?}");
        }
    }
    for own in [olga, adam] {
        let refused = set(Actor::User(own), own, Role::Member).await;
        assert!(matches!(refused, Err(CoreError::OwnRole)));
    }
    let missing = set(Actor::User(adam), UserId(99), Role::Admin).await;
    assert!(matches!(
        missing,
        Err(CoreError::Plugin(PluginError::NotFound(_)))
    ));

    // It is who is an Owner now that counts, not who was when the
    // request came in.
    set(Actor::User(olga), adam, Role::Owner).await.unwrap();
    set(Actor::User(adam), olga, Role::Admin).await.unwrap();
    let refused = set(Actor::User(olga), adam, Role::Member).await;
    assert!(matches!(refused, Err(CoreError::NotAnOwner)));
    let adam = store.get_user(adam).await.unwrap().unwrap();
    assert_eq!(adam.role, Role::Owner);
}

/// Where the identity provider decides roles, each login sets the role
/// in the transaction that admits the node; where it does not, a login
/// leaves the role an administrator set.
#[tokio::test]
async fn a_login_sets_the_role_the_provider_gives_and_otherwise_keeps_it() {
    for store in both_stores() {
        let net = Setup::on(Arc::clone(&store)).build();
        let role = async || store.list_users().await.unwrap()[0].role;
        let log_in = async |node_key: u8, role: Option<Role>| {
            let id = pending(net.register(input(1, node_key, None)).await.unwrap());
            let identity = Identity {
                role,
                ..identity("sub-1", "alice")
            };
            let (_, user) = net
                .complete_registration(&id, Approval::Login(identity))
                .await
                .unwrap();
            user
        };

        // A first login without a word on the role: a member.
        assert_eq!(log_in(1, None).await.role, Role::Member);
        // The provider's word is stored, and the answer to the client
        // already carries it.
        assert_eq!(log_in(2, Some(Role::Admin)).await.role, Role::Admin);
        assert_eq!(role().await, Role::Admin);
        // No word: what is stored stays, as it does for a role set by hand.
        assert_eq!(log_in(3, None).await.role, Role::Admin);
        let user = store.list_users().await.unwrap()[0].id;
        net.set_user_role(Actor::Admin, user, Role::Auditor)
            .await
            .unwrap();
        assert_eq!(log_in(4, None).await.role, Role::Auditor);
        // The provider's word replaces a role set by hand, and takes a
        // role away by saying member.
        assert_eq!(log_in(5, Some(Role::Member)).await.role, Role::Member);
        assert_eq!(role().await, Role::Member);
        assert_eq!(store.list_users().await.unwrap().len(), 1);
    }
}

/// Managing users does not reach an Owner: one is renamed and removed
/// only by an Owner or the administrator, as their role is changed.
#[tokio::test]
async fn only_an_owner_renames_or_removes_an_owner() {
    let store = Arc::new(MemoryStore::new());
    let net = Setup::on(store.clone()).build();
    let user = async |name, role| {
        let user = net
            .create_user(Actor::Admin, name, LocalProfile::default())
            .await;
        let id = user.unwrap().id;
        net.set_user_role(Actor::Admin, id, role).await.unwrap();
        id
    };
    let olga = user("olga", Role::Owner).await;
    let otto = user("otto", Role::Owner).await;
    let bob = user("bob", Role::Member).await;
    let managers = [
        user("adam", Role::Admin).await,
        user("ida", Role::ItAdmin).await,
    ];

    for by in managers.map(Actor::User) {
        let renamed = net.rename_user(by, olga, "olivia").await;
        assert!(matches!(renamed, Err(CoreError::NotAnOwner)), "{by:?}");
        let removed = net.delete_user(by, olga).await;
        assert!(matches!(removed, Err(CoreError::NotAnOwner)), "{by:?}");
    }
    let stored = store.get_user(olga).await.unwrap().unwrap();
    assert_eq!((stored.name.as_str(), stored.role), ("olga", Role::Owner));

    // Anyone else is theirs to manage, and an Owner is another Owner's.
    let by = Actor::User(managers[1]);
    assert_eq!(net.rename_user(by, bob, "rob").await.unwrap().name, "rob");
    assert!(net.delete_user(by, bob).await.unwrap());
    let by = Actor::User(otto);
    let renamed = net.rename_user(by, olga, "olivia").await.unwrap();
    assert_eq!(renamed.name, "olivia");
    assert!(net.delete_user(by, olga).await.unwrap());
    assert!(net.delete_user(Actor::Admin, otto).await.unwrap());
}

//! Registering devices: credentials, returning machines and shared ones.

use super::*;

#[derive(Debug)]
struct Interactive;

#[async_trait]
impl AuthProvider for Interactive {
    fn name(&self) -> &'static str {
        "test-interactive"
    }

    async fn authenticate(
        &self,
        _: &StateCtx<'_>,
        _: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        Ok(AuthDecision::Interactive {
            url: "https://login.example/abc".into(),
        })
    }
}

#[tokio::test]
async fn auth_chain_uses_first_provider_that_handles_request() {
    let net = Setup::new()
        .key("k1", Grant::user(UserId(7)))
        .auth(Arc::new(Interactive))
        .build();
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
    let net = Setup::new().build();
    assert!(matches!(
        net.authenticate(&request(Some("k1"))).await.unwrap(),
        AuthDecision::Denied { .. }
    ));
}

/// A credential that gives tags and names no user: its node belongs to
/// its tags alone, and to nobody who logs in on the machine.
#[tokio::test]
async fn a_tagged_node_needs_no_user() {
    let store = Arc::new(MemoryStore::new());
    let alice = store.create_user("alice").await.unwrap().id;
    let tags: BTreeSet<String> = ["tag:server".to_owned()].into();
    let nobodys = |tags: &BTreeSet<String>| Grant {
        user: None,
        tags: tags.clone(),
        tags_by: Actor::Admin,
        ephemeral: false,
        approves_device: false,
        zone: None,
    };
    let net = Setup::on(store)
        .key("tagged", nobodys(&tags))
        .key("plain", Grant::user(alice))
        .key("neither", nobodys(&BTreeSet::new()))
        // A policy under which anyone may give `tag:server`, so that what
        // is refused below is refused for whose the node is.
        .policy(Arc::new(WordPolicy::default()))
        .build();
    net.set_policy(Actor::Admin, "open").await.unwrap();
    let stored = async || net.plugins().store.list_nodes().await.unwrap();

    let outcome = net.register(input(1, 1, Some("tagged"))).await.unwrap();
    let RegisterOutcome::Authorized { node, user } = outcome else {
        panic!("expected authorization, got {outcome:?}");
    };
    assert_eq!(user, None);
    assert_eq!(
        (node.user, &node.tags, node.key_expiry),
        (None, &tags, None)
    );
    assert_eq!(stored().await, vec![(*node).clone()]);

    // It is told its map, and its peers are told about it, with only
    // the users there are.
    let peer = authorized(net.register(input(2, 2, Some("plain"))).await.unwrap());
    let own = net.netmap(node.id).await.unwrap().unwrap();
    assert_eq!(own.user, None);
    let ids = |map: &NetMap| -> Vec<UserId> { map.users.iter().map(|u| u.id).collect() };
    assert_eq!(ids(&own), [alice]);
    assert_eq!(own.peers.len(), 1);
    let theirs = net.netmap(peer.id).await.unwrap().unwrap();
    assert_eq!(ids(&theirs), [alice]);
    assert_eq!(theirs.peers[0].0.id, node.id);

    // The credential renews its node. A user's key on the same machine
    // does not take it over: nobody put it there for them to take back.
    let again = authorized(net.register(input(1, 3, Some("tagged"))).await.unwrap());
    assert_eq!((again.id, again.user), (node.id, None));
    let hers = authorized(net.register(input(1, 4, Some("plain"))).await.unwrap());
    assert_ne!(hers.id, node.id);
    assert_eq!((hers.user, hers.tags.is_empty()), (Some(alice), true));
    assert_eq!(stored().await.len(), 3);

    // Nor does a login on that machine. Asking for tags would need the
    // machine's tagged node, which is not hers: she is refused. Without
    // tags her login renews her own node. The tagged node stays as it
    // is, with no user, through both.
    let untouched = net.plugins().store.get_node(node.id).await.unwrap();
    let id = pending(
        net.register(asking_for(&["tag:server"], 1, 6, None))
            .await
            .unwrap(),
    );
    let refused = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, CoreError::MachineTaggedByAnother),
        "{refused:?}"
    );
    let id = pending(net.register(input(1, 7, None)).await.unwrap());
    let (renewed, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!((renewed.id, renewed.user), (hers.id, Some(alice)));
    assert!(renewed.tags.is_empty());
    assert_eq!(
        net.plugins().store.get_node(node.id).await.unwrap(),
        untouched
    );
    assert_eq!(untouched.unwrap().user, None);
    assert_eq!(stored().await.len(), 3);

    // A person with no node on such a machine gets one of their own,
    // not the tagged one.
    let bob = net.plugins().store.create_user("bob").await.unwrap().id;
    let tagged_only = authorized(net.register(input(4, 8, Some("tagged"))).await.unwrap());
    let id = pending(net.register(input(4, 9, None)).await.unwrap());
    let (his, _) = net
        .complete_registration(&id, Approval::Admin(bob))
        .await
        .unwrap();
    assert_ne!(his.id, tagged_only.id);
    assert_eq!((his.user, his.tags.is_empty()), (Some(bob), true));
    let id = pending(
        net.register(asking_for(&["tag:server"], 4, 10, None))
            .await
            .unwrap(),
    );
    let refused = net
        .complete_registration(&id, Approval::Admin(bob))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, CoreError::MachineTaggedByAnother),
        "{refused:?}"
    );
    let kept = net.plugins().store.get_node(tagged_only.id).await.unwrap();
    assert_eq!(kept.unwrap().user, None);
    net.delete_node(Actor::Admin, his.id).await.unwrap();
    net.delete_node(Actor::Admin, tagged_only.id).await.unwrap();
    assert!(net.delete_user(Actor::Admin, bob).await.unwrap());

    // Neither a user nor tags: nobody would own the node.
    let refused = net.register(input(3, 5, Some("neither"))).await;
    assert!(
        matches!(refused, Err(CoreError::Plugin(PluginError::Invalid(_)))),
        "{refused:?}"
    );
    assert_eq!(stored().await.len(), 3);

    // A node that belongs to nobody keeps no user from being removed.
    net.delete_node(Actor::Admin, peer.id).await.unwrap();
    net.delete_node(Actor::Admin, hers.id).await.unwrap();
    assert!(net.delete_user(Actor::Admin, alice).await.unwrap());
    assert_eq!(stored().await.len(), 1);
}

#[tokio::test]
async fn registration_allocates_addresses_and_sanitizes_hostname() {
    let (net, user) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert_eq!(a.user, Some(user));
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

    // A different machine claiming that node key gets nothing, with or
    // without a credential: not even a login, and the node is untouched.
    for key in [None, Some("good")] {
        let outcome = net.register(input(2, 1, key)).await.unwrap();
        assert!(matches!(outcome, RegisterOutcome::Denied { .. }), "{key:?}");
    }
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![again]);
}

/// A device that sends an auth key at every start comes back as it was
/// under the node key it has, whatever that auth key is worth by now.
#[tokio::test]
async fn a_known_machine_comes_back_whatever_auth_key_it_sends() {
    for store in both_stores() {
        let net = tailnet_with_single_use_key(store, None).await;
        let store = &net.plugins().store;
        net.set_policy(Actor::Admin, "open").await.unwrap();
        let alice = store.list_users().await.unwrap()[0].id;
        let id = pending(net.register(input(1, 1, None)).await.unwrap());
        let (node, _) = net
            .complete_registration(&id, Approval::Admin(alice))
            .await
            .unwrap();
        // What an administrator set stays.
        let expiry = SystemTime::now() + Duration::from_secs(3600);
        net.set_node_expiry(Actor::Admin, node.id, Some(expiry))
            .await
            .unwrap();
        let node = store.get_node(node.id).await.unwrap().unwrap();

        // A key that is still good, for other tags, is neither applied
        // nor used up, and an unknown one is no reason to refuse.
        for key in ["k", "unknown"] {
            let again = authorized(net.register(input(1, 1, Some(key))).await.unwrap());
            assert_eq!(again, node, "{key}");
        }
        assert!(!key_is_used(&net).await);

        // `--force-reauth` comes with a new node key, and applies it.
        let again = authorized(net.register(input(1, 2, Some("k"))).await.unwrap());
        assert_eq!(again.id, node.id);
        assert_eq!(again.tags, BTreeSet::from(["tag:ci".to_owned()]));
        assert!(key_is_used(&net).await);

        // Spent, it still lets nobody down who is known by a node key.
        let back = authorized(net.register(input(1, 2, Some("k"))).await.unwrap());
        assert_eq!(back, again);

        // Another machine, a new node key, and the device itself once
        // its node key expired need an auth key that is accepted.
        let spent = RegisterOutcome::Denied {
            reason: "already used".into(),
        };
        for (machine, node_key) in [(2, 3), (1, 3)] {
            let outcome = net.register(input(machine, node_key, Some("k"))).await;
            assert_eq!(outcome.unwrap(), spent, "{machine} {node_key}");
        }
        let outcome = net.register(input(2, 2, Some("k"))).await.unwrap();
        assert!(matches!(outcome, RegisterOutcome::Denied { .. }));
        let now = SystemTime::now();
        net.set_node_expiry(Actor::Admin, node.id, Some(now))
            .await
            .unwrap();
        let outcome = net.register(input(1, 2, Some("k"))).await.unwrap();
        assert_eq!(outcome, spent);
        assert_eq!(store.list_nodes().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_new_node_key_takes_a_new_login_even_on_a_known_machine() {
    let (net, alice) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    // `tailscale up --force-reauth`: a new node key and no credential.
    // The node is not handed over to the new key; the user logs in.
    let id = pending(net.register(input(1, 9, None)).await.unwrap());
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![first.clone()]);

    // The login gives the same node the new key.
    let (node, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!((node.id, node.ipv4), (first.id, first.ipv4));
    assert_eq!(node.node_key, NodeKey::from_bytes([9; 32]));
    assert_eq!(net.plugins().store.list_nodes().await.unwrap().len(), 1);

    // A machine that comes back under the key it has, instead of logging
    // in, goes on as it was.
    pending(net.register(input(1, 4, None)).await.unwrap());
    let again = authorized(net.register(input(1, 9, None)).await.unwrap());
    assert_eq!((again.id, again.node_key), (node.id, node.node_key));
}

#[tokio::test]
async fn a_login_url_stops_working_once_the_machine_joined_another_way() {
    let (net, alice) = tailnet_with_user(|user| Grant {
        tags: ["tag:server".to_owned()].into(),
        ..Grant::user(user)
    })
    .await;
    // The machine asks for a login, then joins with a key instead.
    let stale = pending(net.register(input(1, 1, None)).await.unwrap());
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert!(net.pending_registration(&stale).is_none());

    // Whoever kept the URL can no longer take the node over.
    for approval in [
        Approval::Login(identity("sub-1", "mallory")),
        Approval::Admin(alice),
    ] {
        let refused = net.complete_registration(&stale, approval).await;
        assert!(matches!(refused, Err(CoreError::NoSuchRegistration)));
    }
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![node.clone()]);
    assert_eq!(
        (node.user, node.tags.iter().next().map(String::as_str)),
        (Some(alice), Some("tag:server"))
    );

    // The same after the machine came back with the key it has: a
    // different key makes it ask for a login, the old one re-attaches.
    let stale = pending(net.register(input(1, 5, None)).await.unwrap());
    authorized(net.register(input(1, 1, None)).await.unwrap());
    let refused = net
        .complete_registration(&stale, Approval::Admin(alice))
        .await;
    assert!(matches!(refused, Err(CoreError::NoSuchRegistration)));
    assert_eq!(net.plugins().store.list_nodes().await.unwrap(), vec![node]);
}

#[tokio::test]
async fn a_waiting_registration_cannot_switch_to_another_machines_node_key() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let victim = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    // Machine 2 asks with a key of its own, then follows up with the
    // victim's while someone logs in for it.
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(2, 1, &id)).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let result = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await;
    assert!(matches!(result, Err(CoreError::NodeKeyInUse)));
    assert!(matches!(
        waiter.await.unwrap(),
        RegisterOutcome::Denied { .. }
    ));
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![victim]);
}

#[tokio::test]
async fn reauth_with_new_key_keeps_addresses() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let second = authorized(net.register(input(1, 5, Some("good"))).await.unwrap());
    assert_eq!((second.id, second.ipv4), (first.id, first.ipv4));
}

#[tokio::test]
async fn another_user_on_the_same_machine_gets_a_node_of_their_own() {
    let net = Setup::new().build();
    let alices = log_in(&net, 1, 1, "alice").await;

    // Bob logs in on the machine: a new node, under his name, with its
    // own addresses and name. Alice's is as it was.
    let bobs = log_in(&net, 1, 2, "bob").await;
    assert_ne!(bobs.id, alices.id);
    assert_ne!(bobs.user, alices.user);
    assert_ne!((bobs.ipv4, bobs.ipv6), (alices.ipv4, alices.ipv6));
    assert_eq!(
        (&*alices.given_name, &*bobs.given_name),
        ("host-1", "host-1-1")
    );
    let stored = async || net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(stored().await, vec![alices.clone(), bobs.clone()]);

    // Switching back needs no login: each node answers to its own key.
    let back = authorized(net.register(input(1, 1, None)).await.unwrap());
    assert_eq!(back.id, alices.id);
    let back = authorized(net.register(input(1, 2, None)).await.unwrap());
    assert_eq!(back.id, bobs.id);

    // Each logging in again renews their own node.
    let again = log_in(&net, 1, 3, "alice").await;
    assert_eq!((again.id, again.ipv4), (alices.id, alices.ipv4));
    let again = log_in(&net, 1, 4, "bob").await;
    assert_eq!((again.id, again.ipv4), (bobs.id, bobs.ipv4));
    assert_eq!(stored().await.len(), 2);

    // Logging out ends one login, not the other.
    let logout = RegisterInput {
        expiry: Some(SystemTime::UNIX_EPOCH),
        ..input(1, 4, None)
    };
    net.register(logout).await.unwrap();
    let now = SystemTime::now();
    let expired: Vec<bool> = stored()
        .await
        .iter()
        .map(|node| key_expired(node, now))
        .collect();
    assert_eq!(expired, [false, true]);
}

#[tokio::test]
async fn a_node_key_cannot_be_claimed_for_another_node_of_the_machine() {
    let net = Setup::new().build();
    let alices = log_in(&net, 1, 1, "alice").await;

    // Bob logs in on the machine under the key of Alice's node: he gets
    // neither her node nor one of his own.
    let id = pending(net.register(input(1, 5, None)).await.unwrap());
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 1, &id)).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let result = net
        .complete_registration(&id, Approval::Login(identity("bob", "bob")))
        .await;
    assert!(matches!(result, Err(CoreError::NodeKeyInUse)), "{result:?}");
    waiter.abort();
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![alices]);
}

#[tokio::test]
async fn a_tagged_key_takes_over_the_machines_node_unless_it_cannot_tell_which() {
    let store = Arc::new(MemoryStore::new());
    let ops = store.create_user("ops").await.unwrap().id;
    let dev = store.create_user("dev").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    let tagged_by = |key, user| {
        Arc::new(KeyAuth {
            key,
            grant: Grant {
                tags: ["tag:server".to_owned()].into(),
                ..Grant::user(user)
            },
        })
    };
    plugins.auth = vec![
        tagged_by("tagged", ops),
        tagged_by("tagged-by-dev", dev),
        Arc::new(KeyAuth {
            key: "plain",
            grant: Grant::user(ops),
        }),
    ];
    let net = Tailnet::new(plugins);
    let stored = async || net.plugins().store.list_nodes().await.unwrap();

    // One user's node becomes the tagged node, keeping its addresses
    // and losing its expiry.
    let alices = log_in(&net, 1, 1, "alice").await;
    let tagged = authorized(net.register(input(1, 2, Some("tagged"))).await.unwrap());
    assert_eq!((tagged.id, tagged.ipv4), (alices.id, alices.ipv4));
    assert_eq!((tagged.user, tagged.key_expiry), (Some(ops), None));
    assert!(!tagged.tags.is_empty());

    // Someone logging in beside it gets a node of their own, and the
    // tagged key goes on renewing the tagged one.
    let bobs = log_in(&net, 1, 3, "bob").await;
    assert_ne!(bobs.id, tagged.id);
    let again = authorized(net.register(input(1, 4, Some("tagged"))).await.unwrap());
    assert_eq!(again.id, tagged.id);
    assert_eq!(stored().await.len(), 2);

    // Whoever tagged it can take it back as their own.
    let plain = authorized(net.register(input(1, 5, Some("plain"))).await.unwrap());
    assert_eq!((plain.id, plain.user), (tagged.id, Some(ops)));
    assert!(plain.tags.is_empty() && plain.key_expiry.is_some());

    // Now the machine has nodes of two users and none that is tagged:
    // the tagged key of someone with no node there cannot know which to
    // take over.
    let before = stored().await;
    let outcome = net
        .register(input(1, 6, Some("tagged-by-dev")))
        .await
        .unwrap();
    assert!(refusal(outcome).contains("nodes of several users"));
    assert_eq!(stored().await, before);

    // The key of a user who has one takes that one.
    let again = authorized(net.register(input(1, 7, Some("tagged"))).await.unwrap());
    assert_eq!((again.id, again.user), (plain.id, Some(ops)));
    assert!(!again.tags.is_empty());
    assert_eq!(stored().await.len(), 2);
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

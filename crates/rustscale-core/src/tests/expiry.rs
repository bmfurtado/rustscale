//! Logging out, and keys that expire.

use super::*;

#[tokio::test]
async fn logout_expires_the_callers_own_node_and_keeps_it() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let peer = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let logout = |machine, node| RegisterInput {
        expiry: Some(SystemTime::now() - Duration::from_secs(1)),
        ..input(machine, node, None)
    };
    let stored = async || net.plugins().store.list_nodes().await.unwrap();

    // Another machine naming the node's key changes nothing.
    assert_eq!(
        net.register(logout(3, 1)).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    assert_eq!(stored().await, vec![peer.clone(), node.clone()]);

    // The machine's own logout keeps the node, with its key expired as
    // of now, and cuts it off from its peers.
    let before = SystemTime::now();
    assert_eq!(
        net.register(logout(1, 1)).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    let logged_out = net
        .plugins()
        .store
        .get_node(node.id)
        .await
        .unwrap()
        .unwrap();
    let expiry = logged_out.key_expiry.unwrap();
    assert!(
        expiry >= before && expiry <= SystemTime::now(),
        "{expiry:?}"
    );
    assert_eq!(
        Node {
            key_expiry: node.key_expiry,
            ..logged_out
        },
        node
    );
    assert_eq!(expired_peers_of(&net, peer.id).await, vec![node.id]);

    // The key it had no longer re-attaches, and logging out again does
    // not move the expiry.
    assert!(matches!(
        net.register(input(1, 1, None)).await.unwrap(),
        RegisterOutcome::Pending { .. }
    ));
    net.register(logout(1, 1)).await.unwrap();
    let again = net
        .plugins()
        .store
        .get_node(node.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.key_expiry, Some(expiry));

    // Logging in again gives the machine its node back, addresses and all.
    let back = authorized(net.register(input(1, 7, Some("good"))).await.unwrap());
    assert_eq!(
        (back.id, back.ipv4, back.ipv6, &back.given_name),
        (node.id, node.ipv4, node.ipv6, &node.given_name)
    );
    assert!(back.key_expiry > Some(SystemTime::now()));
    assert_eq!(net.netmap(peer.id).await.unwrap().unwrap().peers.len(), 1);
}

#[tokio::test]
async fn logout_removes_an_ephemeral_node_and_leaves_a_tagged_one_alone() {
    let logout = RegisterInput {
        expiry: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(123)),
        ..input(1, 1, None)
    };

    let (net, _) = tailnet_with_user(|user| Grant {
        ephemeral: true,
        ..Grant::user(user)
    })
    .await;
    authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!(
        net.register(logout.clone()).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    assert!(net.plugins().store.list_nodes().await.unwrap().is_empty());

    // A tagged node belongs to its tags and has no login to end.
    let (net, _) = tailnet_with_user(|user| Grant {
        tags: ["tag:server".to_owned()].into(),
        ..Grant::user(user)
    })
    .await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!(
        net.register(logout).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    assert_eq!(net.plugins().store.list_nodes().await.unwrap(), vec![node]);
}

#[tokio::test]
async fn an_administrator_can_expire_a_node_and_restore_it() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let peer = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let node = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let expired_peers = async || expired_peers_of(&net, peer.id).await;
    assert!(expired_peers().await.is_empty());
    let mut woken = net.subscribe();
    woken.mark_unchanged();

    // Expired now: cut off, and made to log in again.
    let now = SystemTime::now();
    let expired = net
        .set_node_expiry(Actor::Admin, node.id, Some(now))
        .await
        .unwrap();
    assert_eq!(expired.unwrap().key_expiry, Some(now));
    assert!(woken.has_changed().unwrap());
    assert_eq!(expired_peers().await, vec![node.id]);
    assert!(matches!(
        net.register(input(2, 2, None)).await.unwrap(),
        RegisterOutcome::Pending { .. }
    ));

    // A later time, or none at all, brings it back as it was.
    let later = now + Duration::from_secs(3600);
    for expiry in [Some(later), None] {
        let set = net
            .set_node_expiry(Actor::Admin, node.id, expiry)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(set.key_expiry, expiry);
        assert!(expired_peers().await.is_empty());
        let back = authorized(net.register(input(2, 2, None)).await.unwrap());
        assert_eq!((back.id, back.key_expiry), (node.id, expiry));
    }

    let missing = net
        .set_node_expiry(Actor::Admin, NodeId(99), None)
        .await
        .unwrap();
    assert_eq!(missing, None);
}

/// Switching a key's expiry off keeps the time it had, and switching it
/// on gives that time back, passed or not. A login or an expiry set by
/// hand starts over.
#[tokio::test]
async fn a_key_whose_expiry_is_switched_on_again_expires_when_it_was_to() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let first = node.key_expiry.unwrap();
    let off = async || {
        net.set_node_expiry(Actor::Admin, node.id, None)
            .await
            .unwrap()
            .unwrap()
    };
    let on = async || {
        net.resume_node_expiry(Actor::Admin, node.id)
            .await
            .unwrap()
            .unwrap()
    };

    // Switched on when it already is: nothing changes, nobody is woken.
    let mut woken = net.subscribe();
    woken.mark_unchanged();
    assert_eq!(on().await.key_expiry, Some(first));
    assert!(!woken.has_changed().unwrap());
    // Switched off twice, it still has the time from before.
    for _ in 0..2 {
        let node = off().await;
        assert_eq!(
            (node.key_expiry, node.paused_key_expiry),
            (None, Some(first))
        );
    }
    woken.mark_unchanged();
    let node_on = on().await;
    assert_eq!(
        (node_on.key_expiry, node_on.paused_key_expiry),
        (Some(first), None)
    );
    assert!(woken.has_changed().unwrap());

    // A time that passes meanwhile has passed.
    let past = SystemTime::now() - Duration::from_secs(60);
    net.set_node_expiry(Actor::Admin, node.id, Some(past))
        .await
        .unwrap();
    off().await;
    authorized(net.register(input(1, 1, None)).await.unwrap());
    assert_eq!(on().await.key_expiry, Some(past));
    assert!(matches!(
        net.register(input(1, 1, None)).await.unwrap(),
        RegisterOutcome::Pending { .. }
    ));

    // A new login while it is off, or logging out, forgets the old time.
    off().await;
    let again = authorized(net.register(input(1, 2, Some("good"))).await.unwrap());
    assert!(again.key_expiry.unwrap() > SystemTime::now());
    assert_eq!(again.paused_key_expiry, None);
    off().await;
    let logout = RegisterInput {
        expiry: Some(SystemTime::UNIX_EPOCH),
        ..input(1, 2, None)
    };
    net.register(logout).await.unwrap();
    let out = net
        .plugins()
        .store
        .get_node(node.id)
        .await
        .unwrap()
        .unwrap();
    assert!(out.key_expiry.unwrap() <= SystemTime::now());
    assert_eq!(out.paused_key_expiry, None);

    assert_eq!(
        net.resume_node_expiry(Actor::Admin, NodeId(99))
            .await
            .unwrap(),
        None
    );
}

/// A key that never was to expire is given the configured lifetime, and
/// without one it cannot be made to.
#[tokio::test]
async fn a_key_that_never_expired_is_given_the_configured_lifetime() {
    for lifetime in [Some(Duration::from_secs(3600)), None] {
        let (setup, user) = Setup::with_alice().await;
        let net = setup
            .key(
                "good",
                Grant {
                    tags: ["tag:server".to_owned()].into(),
                    ..Grant::user(user)
                },
            )
            .config(CoreConfig {
                node_expiry: lifetime,
                ..CoreConfig::default()
            })
            .build();
        let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        assert_eq!((node.key_expiry, node.paused_key_expiry), (None, None));
        let before = SystemTime::now();
        let resumed = net.resume_node_expiry(Actor::Admin, node.id).await;
        match lifetime {
            Some(lifetime) => {
                let expiry = resumed.unwrap().unwrap().key_expiry.unwrap();
                assert!(expiry >= before + lifetime);
                assert!(expiry <= SystemTime::now() + lifetime);
            }
            None => assert!(
                matches!(&resumed, Err(CoreError::Plugin(PluginError::Invalid(_)))),
                "{resumed:?}"
            ),
        }
    }
}

#[tokio::test]
async fn nodes_of_users_expire_and_tagged_nodes_do_not() {
    let default = CoreConfig::DEFAULT_NODE_EXPIRY;
    let expires_by_default = |node: &Node, before: SystemTime| {
        let expiry = node.key_expiry.unwrap();
        assert!(expiry >= before + default && expiry <= SystemTime::now() + default);
    };

    // However the node joined: with a pre-auth key,
    let (net, alice) = tailnet_with_user(Grant::user).await;
    let before = SystemTime::now();
    let by_key = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    expires_by_default(&by_key, before);

    // through a login,
    let before = SystemTime::now();
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (by_login, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    expires_by_default(&by_login, before);

    // or by an administrator's approval.
    let before = SystemTime::now();
    let id = pending(net.register(input(4, 4, None)).await.unwrap());
    let (by_admin, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    expires_by_default(&by_admin, before);

    // The provider can set the expiry itself.
    let at = SystemTime::now() + Duration::from_secs(600);
    let id = pending(net.register(input(3, 3, None)).await.unwrap());
    let mut short = identity("sub-2", "carol");
    short.key_expiry = Some(at);
    let (node, _) = net
        .complete_registration(&id, Approval::Login(short))
        .await
        .unwrap();
    assert_eq!(node.key_expiry, Some(at));

    // Joining again starts the lifetime anew.
    let before = SystemTime::now();
    let again = authorized(net.register(input(1, 6, Some("good"))).await.unwrap());
    assert_eq!(again.id, by_key.id);
    expires_by_default(&again, before);
    assert!(again.key_expiry > by_key.key_expiry);

    // A tagged node belongs to no person who could log in again: its
    // key does not expire, even on a machine whose node had an expiry.
    let (net, _) = tailnet_with_user(|user| Grant {
        tags: ["tag:server".to_owned()].into(),
        ..Grant::user(user)
    })
    .await;
    let tagged = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!(tagged.key_expiry, None);
    let mut expired = tagged.clone();
    expired.key_expiry = Some(SystemTime::now() - Duration::from_secs(1));
    net.plugins().store.update_node(expired).await.unwrap();
    let back = authorized(net.register(input(1, 2, Some("good"))).await.unwrap());
    assert_eq!((back.id, back.key_expiry), (tagged.id, None));

    // With expiry disabled, nothing expires.
    let (setup, user) = Setup::with_alice().await;
    let net = setup
        .key("good", Grant::user(user))
        .config(CoreConfig {
            node_expiry: None,
            ..CoreConfig::default()
        })
        .build();
    let by_key = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!(by_key.key_expiry, None);
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(node.key_expiry, None);
}

#[tokio::test]
async fn an_expired_node_must_log_in_again_and_is_cut_off_meanwhile() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let peer = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (mut node, user) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(net.netmap(peer.id).await.unwrap().unwrap().peers.len(), 1);

    // Written behind the core's back, so the generation is moved by
    // hand: netmaps are built from what the store held at a generation.
    node.key_expiry = Some(SystemTime::now() - Duration::from_secs(1));
    net.plugins().store.update_node(node.clone()).await.unwrap();
    net.plugins().store.bump_generation().await.unwrap();

    // It is told about nobody. Its peer still sees it, as expired and
    // offline even while its client is connected.
    let _connected = net.connect(node.id);
    assert_eq!(expired_peers_of(&net, peer.id).await, vec![node.id]);
    let own = net.netmap(node.id).await.unwrap().unwrap();
    assert!(own.peers.is_empty());
    assert_eq!(own.node.key_expiry, node.key_expiry);

    // Presenting the old key, or a new one, no longer re-attaches.
    assert!(matches!(
        net.register(input(2, 2, None)).await.unwrap(),
        RegisterOutcome::Pending { .. }
    ));
    let id = pending(net.register(input(2, 8, None)).await.unwrap());

    // Logging in again keeps the node and its addresses and renews the key.
    let (renewed, same) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!((renewed.id, renewed.ipv4), (node.id, node.ipv4));
    assert_eq!(same.id, user.id);
    assert_eq!(renewed.node_key, NodeKey::from_bytes([8; 32]));
    assert!(renewed.key_expiry.unwrap() > SystemTime::now());
    assert_eq!(net.netmap(peer.id).await.unwrap().unwrap().peers.len(), 1);
}

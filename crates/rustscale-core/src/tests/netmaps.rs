//! What a network map holds, and when a new one is due.

use super::*;

#[tokio::test]
async fn netmap_lists_peers_with_online_state_and_allows_all_without_policy() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    let map = net.netmap(a.id).await.unwrap().unwrap();
    assert_eq!(map.peers.len(), 1);
    assert_eq!((map.peers[0].0.id, map.peers[0].1.online), (b.id, false));
    assert_eq!(map.filter, [rustscale_types::FilterRule::allow_all()]);
    // Reaching a node is not being let in over SSH: that takes a rule.
    assert!(map.ssh.is_empty());

    let conn = net.connect(b.id);
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers[0].1.online);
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
        0,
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
        0,
    )
    .await
    .unwrap();
    assert!(!rx.has_changed().unwrap());
}

/// Netmaps of one generation are built from one reading of the store,
/// and a new one is read once the generation has moved.
#[tokio::test]
async fn netmaps_of_a_generation_share_one_snapshot() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(user))
            .build();
        let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

        let first = net.snapshot().await.unwrap();
        assert_eq!(first.generation, store.generation().await.unwrap());
        assert_eq!(first.nodes, vec![a.clone()]);
        net.netmap(a.id).await.unwrap().unwrap();
        // Coming online wakes streams but changes nothing stored.
        let online = net.connect(a.id);
        net.netmap(a.id).await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&first, &net.snapshot().await.unwrap()));

        // A write that leaves the generation alone is not looked for.
        store.create_user("bob").await.unwrap();
        assert!(Arc::ptr_eq(&first, &net.snapshot().await.unwrap()));

        let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
        let second = net.snapshot().await.unwrap();
        assert_eq!(second.generation, store.generation().await.unwrap());
        assert_eq!(second.nodes.len(), 2);
        assert_eq!(second.users.len(), 2);
        assert!(Arc::ptr_eq(&second, &net.snapshot().await.unwrap()));
        // The earlier one is unchanged for whoever still holds it.
        assert_eq!(first.nodes.len(), 1);
        assert_eq!(
            net.netmap(b.id).await.unwrap().unwrap().peers,
            vec![(Arc::new(a), crate::Presence::ONLINE)]
        );
        drop(online);
    }
}

/// A snapshot is of one moment: read while nodes register, it never
/// holds the nodes of one generation under the number of another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_is_of_one_generation() {
    let store = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
    let user = store.create_user("alice").await.unwrap().id;
    let net = Setup::on(store.clone())
        .key("good", Grant::user(user))
        .build();
    let base = store.generation().await.unwrap();

    let registering = {
        let net = net.clone();
        tokio::spawn(async move {
            for machine in 1..=60u8 {
                authorized(net.register(named(machine, "web")).await.unwrap());
            }
        })
    };
    // Each registration adds one node and moves the generation by one.
    let mut seen = BTreeSet::new();
    while !registering.is_finished() {
        let snapshot = net.snapshot().await.unwrap();
        assert_eq!(
            snapshot.nodes.len() as u64,
            snapshot.generation - base,
            "generation {}",
            snapshot.generation
        );
        seen.insert(snapshot.generation);
    }
    registering.await.unwrap();
    assert_eq!(net.snapshot().await.unwrap().nodes.len(), 60);
    assert!(
        seen.len() > 1,
        "the snapshots were read while nodes registered"
    );
}

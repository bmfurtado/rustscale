//! The addresses nodes are given.

use super::*;

/// Registrations arriving together each get their own addresses and
/// name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registrations_at_once_get_distinct_addresses() {
    let store = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
    let user = store.create_user("alice").await.unwrap().id;
    let net = Setup::on(store).key("good", Grant::user(user)).build();

    let registering: Vec<_> = (1..=40u8)
        .map(|machine| {
            let net = net.clone();
            tokio::spawn(async move { net.register(named(machine, "web")).await })
        })
        .collect();
    let mut nodes = Vec::new();
    for registration in registering {
        nodes.push(authorized(registration.await.unwrap().unwrap()));
    }
    let distinct = |values: Vec<String>| values.into_iter().collect::<BTreeSet<_>>().len();
    assert_eq!(
        distinct(nodes.iter().map(|n| format!("{:?}", n.ipv4)).collect()),
        40
    );
    assert_eq!(
        distinct(nodes.iter().map(|n| format!("{:?}", n.ipv6)).collect()),
        40
    );
    assert_eq!(
        distinct(nodes.iter().map(|n| n.given_name.clone()).collect()),
        40
    );
}

#[tokio::test]
async fn nodes_missing_an_address_are_given_the_next_free_one() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(user))
            .build();
        let a = authorized(net.register(named(1, "a")).await.unwrap());
        let b = authorized(net.register(named(2, "b")).await.unwrap());
        let c = authorized(net.register(named(3, "c")).await.unwrap());
        assert_eq!(c.ipv4, Some("100.64.0.3".parse().unwrap()));

        // Nothing is missing: nothing happens.
        let before = store.generation().await.unwrap();
        assert!(
            net.backfill_addresses(Actor::Admin)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.generation().await.unwrap(), before);

        // As a database from elsewhere might be: a has no IPv6 address,
        // b has neither.
        store
            .update_node(Node {
                ipv6: None,
                ..a.clone()
            })
            .await
            .unwrap();
        store
            .update_node(Node {
                ipv4: None,
                ipv6: None,
                ..b.clone()
            })
            .await
            .unwrap();
        store.bump_generation().await.unwrap();
        let mut woken = net.subscribe();
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();

        let changes = net.backfill_addresses(Actor::Admin).await.unwrap();
        assert_eq!(
            changes,
            [
                "assigned IPv6 fd7a:115c:a1e0::1 to node 1 (a)",
                "assigned IPv4 100.64.0.2 to node 2 (b)",
                "assigned IPv6 fd7a:115c:a1e0::2 to node 2 (b)",
            ]
        );
        assert!(store.generation().await.unwrap() > before);
        assert!(woken.has_changed().unwrap());
        // Every node is as it was registered: only what was missing was
        // filled in, and no two nodes share an address.
        assert_eq!(
            store.list_nodes().await.unwrap(),
            vec![a.clone(), b.clone(), c]
        );
        // Peers are told the addresses.
        let map = net.netmap(a.id).await.unwrap().unwrap();
        let peer = &map.peers.iter().find(|(n, _)| n.id == b.id).unwrap().0;
        assert_eq!((peer.ipv4, peer.ipv6), (b.ipv4, b.ipv6));
        assert!(
            net.backfill_addresses(Actor::Admin)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn new_and_missing_addresses_are_picked_at_random_when_configured() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store.clone());
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    })];
    let config = CoreConfig {
        ip_allocation: IpAllocation::Random,
        ..CoreConfig::default()
    };
    let (v4, v6) = (config.ipv4_prefix, config.ipv6_prefix);
    let net = Tailnet::with_config(plugins, config);
    let a = authorized(net.register(named(1, "a")).await.unwrap());
    let b = authorized(net.register(named(2, "b")).await.unwrap());
    // The lowest address of an 80-bit range is not what a pick gives.
    let first: std::net::Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
    for node in [&a, &b] {
        assert!(v4.contains(&node.ipv4.unwrap()) && v6.contains(&node.ipv6.unwrap()));
        assert_ne!(node.ipv6, Some(first));
    }
    assert_ne!(a.ipv6, b.ipv6);

    // An address that is filled in later is picked the same way.
    store
        .update_node(Node {
            ipv6: None,
            ..a.clone()
        })
        .await
        .unwrap();
    store.bump_generation().await.unwrap();
    assert_eq!(net.backfill_addresses(Actor::Admin).await.unwrap().len(), 1);
    let filled = store.get_node(a.id).await.unwrap().unwrap().ipv6.unwrap();
    assert!(v6.contains(&filled));
    assert!(filled != first && Some(filled) != b.ipv6);
}

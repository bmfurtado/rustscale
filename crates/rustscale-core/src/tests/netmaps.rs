//! What a network map holds, and when a new one is due.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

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
        let watched = &net.plugins().store;
        watched.create_user("bob").await.unwrap();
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
    let store = Arc::new(rustscale_store_sqlite::SqliteStore::temporary().unwrap());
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

/// A store in which a user is added, and the generation moved, each
/// time it is asked for `during`, before it answers, as long as `moves`
/// is left. What a transaction is asked moves nothing.
#[derive(Debug)]
struct Overtaken {
    inner: Arc<dyn Store>,
    during: &'static str,
    moves: AtomicUsize,
    begun: AtomicUsize,
}

macro_rules! overtaken {
    ($( $name:ident ( $( $arg:ident : $ty:ty ),* ) -> $ret:ty; )*) => {
        #[async_trait]
        impl StoreOps for Overtaken {
            fn name(&self) -> &'static str {
                self.inner.name()
            }

            $(
                async fn $name(&self, $( $arg: $ty ),*) -> PluginResult<$ret> {
                    if stringify!($name) == self.during {
                        let left = self.moves.load(Ordering::SeqCst);
                        if left > 0 {
                            self.moves.store(left - 1, Ordering::SeqCst);
                            self.inner.create_user(&format!("user{left}")).await?;
                            self.inner.bump_generation().await?;
                        }
                    }
                    self.inner.$name($( $arg ),*).await
                }
            )*
        }
    };
}

rustscale_plugin_api::store_ops!(overtaken);

#[async_trait]
impl Store for Overtaken {
    async fn begin(&self) -> PluginResult<Box<dyn Transaction>> {
        self.begun.fetch_add(1, Ordering::SeqCst);
        self.inner.begin().await
    }
}

/// A change made between reading the nodes and reading the users has
/// the tailnet read again: the snapshot holds what its generation held,
/// not the nodes of one generation with the users of the next.
#[tokio::test]
async fn a_tailnet_that_changed_while_it_was_read_is_read_again() {
    for inner in both_stores() {
        let store = Arc::new(Overtaken {
            inner,
            during: "list_users",
            moves: AtomicUsize::new(0),
            begun: AtomicUsize::new(0),
        });
        let net = Setup::on(store.clone()).build();
        let base = store.generation().await.unwrap();
        let lists = || async { store.inner.list_users().await.unwrap().len() };
        assert_eq!(lists().await, 0);
        // The first two reads are overtaken, the third is not.
        store.moves.store(2, Ordering::SeqCst);

        let snapshot = net.snapshot().await.unwrap();
        assert_eq!(store.moves.load(Ordering::SeqCst), 0);
        assert_eq!(store.begun.load(Ordering::SeqCst), 0);
        assert_eq!(snapshot.generation, base + 2);
        assert_eq!(snapshot.login_names.len(), 2);
        // It is the one kept for this generation.
        assert!(Arc::ptr_eq(&snapshot, &net.snapshot().await.unwrap()));
        assert_eq!(lists().await, 2);
    }
}

/// A tailnet that changes each time it has been read is read in a
/// transaction in the end, which holds it still: the snapshot is of the
/// generation it says, and the store is free again afterwards.
#[tokio::test]
async fn a_tailnet_that_keeps_changing_is_read_in_a_transaction() {
    use crate::snapshot::UNHELD_READS;

    // The generation is asked once before the first read and once after
    // each: one change fewer than that and the last read stands. A
    // change more is left undone, because the transaction is asked for
    // the generation and not the store, which would wait for it.
    for (moves, transactions, left) in [
        (UNHELD_READS, 0, 0),
        (UNHELD_READS + 1, 1, 0),
        (UNHELD_READS + 2, 1, 1),
    ] {
        for inner in both_stores() {
            let store = Arc::new(Overtaken {
                inner,
                during: "generation",
                moves: AtomicUsize::new(0),
                begun: AtomicUsize::new(0),
            });
            let net = Setup::on(store.clone()).build();
            let base = store.generation().await.unwrap();
            let begun = store.begun.load(Ordering::SeqCst);
            store.moves.store(moves, Ordering::SeqCst);

            let snapshot = tokio::time::timeout(Duration::from_secs(5), net.snapshot())
                .await
                .expect("the store is asked nothing while the transaction is open")
                .unwrap();
            assert_eq!(store.moves.swap(0, Ordering::SeqCst), left);
            let moves = moves - left;
            assert_eq!(
                store.begun.load(Ordering::SeqCst) - begun,
                transactions,
                "{moves} changes"
            );
            // Each change added one user and moved the generation by one.
            assert_eq!(snapshot.generation, base + moves as u64);
            assert_eq!(snapshot.login_names.len(), moves);
            assert_eq!(store.generation().await.unwrap(), snapshot.generation);

            // The transaction was let go of: a write does not wait.
            tokio::time::timeout(Duration::from_secs(5), store.create_user("later"))
                .await
                .expect("the store is free")
                .unwrap();
        }
    }
}

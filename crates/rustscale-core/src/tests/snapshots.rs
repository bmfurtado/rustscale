//! How the tailnet's snapshot follows the store: from the rows a change
//! wrote where the core saw the change, and read again where it did not.
//!
//! Every snapshot made from changes is also compared with the store as
//! it is made (`Tailnet::check_against_the_store`), here and in every
//! other test of the workspace.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use rustscale_plugin_api::{PluginResult, Transaction};

use super::*;

/// How often every node and user was read for a snapshot.
fn read_in_full(net: &Tailnet) -> u64 {
    net.inner.snapshots_read.load(Ordering::Relaxed)
}

async fn node_in(net: &Tailnet, id: NodeId) -> Node {
    let snapshot = net.snapshot().await.unwrap();
    let mut all = snapshot.nodes.iter().chain(&snapshot.waiting);
    all.find(|node| node.id == id).unwrap().clone()
}

#[tokio::test]
async fn a_change_is_taken_in_without_reading_the_tailnet_again() {
    for store in both_stores() {
        let alice = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(alice))
            .build();
        let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
        let first = net.snapshot().await.unwrap();
        assert_eq!(first.nodes, [a.clone(), b.clone()]);
        assert_eq!(read_in_full(&net), 1);

        // A node reports where it can be reached.
        let endpoint: SocketAddr = "192.0.2.1:41641".parse().unwrap();
        net.update_endpoints(a.id, None, vec![endpoint], None, 0)
            .await
            .unwrap();
        assert_eq!(node_in(&net, a.id).await.endpoints, [endpoint]);
        assert_eq!(node_in(&net, b.id).await, b);

        // A node is renamed, one joins, and one is removed.
        net.rename_node(Actor::Admin, b.id, Some("box"))
            .await
            .unwrap();
        assert_eq!(node_in(&net, b.id).await.given_name, "box");
        let c = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
        let ids = |nodes: &[Node]| nodes.iter().map(|node| node.id).collect::<Vec<_>>();
        assert_eq!(
            ids(&net.snapshot().await.unwrap().nodes),
            [a.id, b.id, c.id]
        );
        assert!(net.delete_node(Actor::Admin, b.id).await.unwrap());
        assert_eq!(ids(&net.snapshot().await.unwrap().nodes), [a.id, c.id]);

        // Users come, are renamed and go.
        let bob = net
            .create_user(Actor::Admin, "bob", LocalProfile::default())
            .await
            .unwrap();
        let snapshot = net.snapshot().await.unwrap();
        assert_eq!(snapshot.users.len(), 2);
        assert_eq!(snapshot.login_names[&bob.id], "bob@local");
        net.rename_user(Actor::Admin, bob.id, "robert")
            .await
            .unwrap();
        let snapshot = net.snapshot().await.unwrap();
        assert_eq!(snapshot.login_names[&bob.id], "robert@local");
        assert!(net.delete_user(Actor::Admin, bob.id).await.unwrap());
        let snapshot = net.snapshot().await.unwrap();
        assert_eq!(snapshot.users.len(), 1);
        assert!(!snapshot.login_names.contains_key(&bob.id));

        // The settings change.
        assert!(net.create_zone(Actor::Admin, "lab").await.unwrap());
        assert!(net.snapshot().await.unwrap().zones.contains("lab"));

        // None of it had the tailnet read again, each change moved the
        // generation, and whoever held the first snapshot still has it.
        assert_eq!(read_in_full(&net), 1);
        assert_eq!(
            net.snapshot().await.unwrap().generation,
            store.generation().await.unwrap()
        );
        assert_eq!(first.nodes, [a, b]);
    }
}

/// A device that is approved is one of the tailnet's nodes from then on,
/// and one whose approval is withdrawn waits again.
#[tokio::test]
async fn a_node_moves_between_the_tailnet_and_those_that_wait() {
    let (setup, alice) = Setup::with_alice().await;
    let net = setup.key("good", Grant::user(alice)).build();
    net.set_device_approval(Actor::Admin, true).await.unwrap();
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let snapshot = net.snapshot().await.unwrap();
    assert!(snapshot.nodes.is_empty());
    assert_eq!(snapshot.waiting.len(), 1);

    net.set_node_approval(Actor::Admin, a.id, true)
        .await
        .unwrap();
    let snapshot = net.snapshot().await.unwrap();
    assert_eq!(snapshot.nodes.len(), 1);
    assert!(snapshot.waiting.is_empty());

    net.set_node_approval(Actor::Admin, a.id, false)
        .await
        .unwrap();
    let snapshot = net.snapshot().await.unwrap();
    assert!(snapshot.nodes.is_empty());
    assert_eq!(snapshot.waiting.len(), 1);
    assert_eq!(read_in_full(&net), 1);
}

/// Something that writes to the store behind the core's back and moves
/// the generation is not missed: the tailnet is read again.
#[tokio::test]
async fn a_change_the_core_did_not_see_has_the_tailnet_read_again() {
    for store in both_stores() {
        let alice = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(alice))
            .build();
        let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
        net.snapshot().await.unwrap();
        assert_eq!(read_in_full(&net), 1);

        // On the store the core was given, not the one it watches.
        let mut moved = a.clone();
        moved.hostname = "elsewhere".into();
        let tx = store.begin().await.unwrap();
        tx.update_node(moved.clone()).await.unwrap();
        tx.bump_generation().await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(node_in(&net, a.id).await, moved);
        assert_eq!(read_in_full(&net), 2);

        // The same with a change the core sees before anyone asks for a
        // snapshot: the steps do not start where the last one stands.
        store.bump_generation().await.unwrap();
        net.rename_node(Actor::Admin, b.id, Some("box"))
            .await
            .unwrap();
        assert_eq!(node_in(&net, b.id).await.given_name, "box");
        assert_eq!(read_in_full(&net), 3);

        // From there on changes are followed again.
        net.rename_node(Actor::Admin, b.id, Some("crate"))
            .await
            .unwrap();
        assert_eq!(node_in(&net, b.id).await.given_name, "crate");
        assert_eq!(read_in_full(&net), 3);
    }
}

/// A change to more rows than are worth reading one by one has the
/// tailnet read once instead.
#[tokio::test]
async fn a_change_to_many_rows_has_the_tailnet_read_again() {
    let (setup, alice) = Setup::with_alice().await;
    let net = setup.key("good", Grant::user(alice)).build();
    let watched = &net.plugins().store;
    let mut nodes = Vec::new();
    for n in 1..=(crate::watch::MAX_ROWS as u8 + 1) {
        let node = rustscale_plugin_api::testing::store::new_node(alice, n);
        nodes.push(watched.create_node(node).await.unwrap());
    }
    watched.bump_generation().await.unwrap();
    assert_eq!(net.snapshot().await.unwrap().nodes, nodes);
    assert_eq!(read_in_full(&net), 1);

    let tx = watched.begin().await.unwrap();
    for node in &mut nodes {
        node.hostname = "renamed".into();
        tx.update_node(node.clone()).await.unwrap();
    }
    tx.bump_generation().await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(net.snapshot().await.unwrap().nodes, nodes);
    assert_eq!(read_in_full(&net), 2);

    // One row fewer is followed.
    let tx = watched.begin().await.unwrap();
    for node in &mut nodes[1..] {
        node.hostname = "again".into();
        tx.update_node(node.clone()).await.unwrap();
    }
    tx.bump_generation().await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(net.snapshot().await.unwrap().nodes, nodes);
    assert_eq!(read_in_full(&net), 2);
}

/// Several changes between two snapshots are taken in together, in the
/// order they were made, and a transaction that was dropped left none.
#[tokio::test]
async fn changes_nobody_asked_about_in_between_are_taken_in_order() {
    let (setup, alice) = Setup::with_alice().await;
    let net = setup.key("good", Grant::user(alice)).build();
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    net.snapshot().await.unwrap();

    net.rename_node(Actor::Admin, a.id, Some("one"))
        .await
        .unwrap();
    let dropped = net.plugins().store.begin().await.unwrap();
    let mut undone = a.clone();
    undone.given_name = "never".into();
    dropped.update_node(undone).await.unwrap();
    dropped.bump_generation().await.unwrap();
    drop(dropped);
    net.rename_node(Actor::Admin, a.id, Some("two"))
        .await
        .unwrap();
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert!(net.delete_node(Actor::Admin, b.id).await.unwrap());
    net.rename_node(Actor::Admin, a.id, Some("three"))
        .await
        .unwrap();

    let snapshot = net.snapshot().await.unwrap();
    assert_eq!(snapshot.nodes.len(), 1);
    assert_eq!(snapshot.nodes[0].given_name, "three");
    assert_eq!(read_in_full(&net), 1);
}

/// A node that did not change is told to its peers as the very node it
/// was told as before, and one that changed as it is now.
#[tokio::test]
async fn nodes_that_did_not_change_are_told_as_before() {
    let (setup, alice) = Setup::with_alice().await;
    let net = setup.key("good", Grant::user(alice)).build();
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let told = async || {
        let snapshot = net.snapshot().await.unwrap();
        net.policy_for(&net.ctx(), &snapshot).await.unwrap().told
    };
    let before = told().await;
    assert_eq!((before[0].id, before[1].id), (a.id, b.id));

    let endpoint: SocketAddr = "192.0.2.1:41641".parse().unwrap();
    net.update_endpoints(b.id, None, vec![endpoint], None, 0)
        .await
        .unwrap();
    // A snapshot the policy engine was never asked about passes on what
    // the one before it knew.
    net.snapshot().await.unwrap();
    net.rename_node(Actor::Admin, b.id, Some("box"))
        .await
        .unwrap();
    let after = told().await;
    assert!(Arc::ptr_eq(&before[0], &after[0]));
    assert!(!Arc::ptr_eq(&before[1], &after[1]));
    assert_eq!(after[1].endpoints, [endpoint]);
    assert_eq!(after[1].given_name, "box");

    // A node that went and one that came.
    assert!(net.delete_node(Actor::Admin, a.id).await.unwrap());
    let c = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
    let last = told().await;
    assert_eq!((last[0].id, last[1].id), (b.id, c.id));
    assert!(Arc::ptr_eq(&after[1], &last[0]));

    // Someone still builds a netmap from the last snapshot, so the next
    // is a copy of it. It knows what the nodes were told as all the same.
    let held = net.snapshot().await.unwrap();
    net.update_endpoints(c.id, None, vec![endpoint], None, 0)
        .await
        .unwrap();
    let copied = told().await;
    assert!(Arc::ptr_eq(&last[0], &copied[0]));
    assert!(!Arc::ptr_eq(&last[1], &copied[1]));
    assert!(held.nodes[1].endpoints.is_empty());
}

/// A store may list nodes and users in any order: a snapshot holds them
/// by their ids, which is how a changed one is put in its place.
#[tokio::test]
async fn a_snapshot_holds_its_rows_by_their_ids() {
    let (setup, alice) = Setup::with_alice().await;
    let net = setup.key("good", Grant::user(alice)).build();
    let store = &net.plugins().store;
    store.create_user("bob").await.unwrap();
    for machine in 1..=3 {
        authorized(
            net.register(input(machine, machine, Some("good")))
                .await
                .unwrap(),
        );
    }
    let read = net.snapshot().await.unwrap();

    let mut nodes = store.list_nodes().await.unwrap();
    let mut users = store.list_users().await.unwrap();
    nodes.reverse();
    users.reverse();
    let settings = store.tailnet_settings().await.unwrap();
    let backwards = net.snapshot_of(read.generation, nodes, users, &settings);
    assert_eq!(backwards.nodes, read.nodes);
    assert_eq!(backwards.users, read.users);
    assert!(read.nodes.is_sorted_by_key(|node| node.id));
    assert!(read.users.is_sorted_by_key(|user| user.id));
}

/// A store in which `through`, once it is set, renames the user `renames`
/// to "second" right after the users have been listed, once.
#[derive(Debug)]
struct WrittenMeanwhile {
    inner: Arc<dyn Store>,
    renames: UserId,
    through: std::sync::OnceLock<Arc<dyn Store>>,
    armed: std::sync::atomic::AtomicBool,
}

macro_rules! written_meanwhile {
    ($( $name:ident ( $( $arg:ident : $ty:ty ),* ) -> $ret:ty; )*) => {
        #[async_trait]
        impl StoreOps for WrittenMeanwhile {
            fn name(&self) -> &'static str {
                self.inner.name()
            }

            $(
                async fn $name(&self, $( $arg: $ty ),*) -> PluginResult<$ret> {
                    let returned = self.inner.$name($( $arg ),*).await;
                    if stringify!($name) == "list_users"
                        && self.armed.swap(false, Ordering::SeqCst)
                    {
                        let through = self.through.get().unwrap();
                        through.rename_user(self.renames, "second").await?;
                    }
                    returned
                }
            )*
        }
    };
}

rustscale_plugin_api::store_ops!(written_meanwhile);

#[async_trait]
impl Store for WrittenMeanwhile {
    async fn begin(&self) -> PluginResult<Box<dyn Transaction>> {
        self.inner.begin().await
    }
}

/// A user is written twice without the generation moving, the second
/// time just after a snapshot read the users. The snapshot holds the
/// first writing; the second is not taken for read with it, and shows
/// with the next change.
#[tokio::test]
async fn a_row_written_again_while_the_tailnet_is_read_shows_with_the_next_change() {
    for inner in both_stores() {
        let alice = inner.create_user("alice").await.unwrap().id;
        let store = Arc::new(WrittenMeanwhile {
            inner,
            renames: alice,
            through: std::sync::OnceLock::new(),
            armed: std::sync::atomic::AtomicBool::new(false),
        });
        let net = Setup::on(store.clone())
            .key("good", Grant::user(alice))
            .build();
        let watched = Arc::clone(&net.plugins().store);
        store.through.set(Arc::clone(&watched)).unwrap();
        let name = async || net.snapshot().await.unwrap().users[0].name.clone();

        watched.rename_user(alice, "first").await.unwrap();
        store.armed.store(true, Ordering::SeqCst);
        assert_eq!(name().await, "first");
        assert!(!store.armed.load(Ordering::SeqCst));
        assert_eq!(read_in_full(&net), 1);

        authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        assert_eq!(name().await, "second");
        assert_eq!(read_in_full(&net), 1);
    }
}

/// A store that counts the calls made in its transactions, by method.
#[derive(Debug)]
struct Counted<S> {
    inner: S,
    calls: Arc<Mutex<BTreeMap<&'static str, usize>>>,
}

macro_rules! counted_store {
    ($( $name:ident ( $( $arg:ident : $ty:ty ),* ) -> $ret:ty; )*) => {
        #[async_trait]
        impl StoreOps for Counted<Arc<dyn Store>> {
            fn name(&self) -> &'static str {
                self.inner.name()
            }

            $(
                async fn $name(&self, $( $arg: $ty ),*) -> PluginResult<$ret> {
                    self.inner.$name($( $arg ),*).await
                }
            )*
        }

        #[async_trait]
        impl StoreOps for Counted<Box<dyn Transaction>> {
            fn name(&self) -> &'static str {
                self.inner.name()
            }

            $(
                async fn $name(&self, $( $arg: $ty ),*) -> PluginResult<$ret> {
                    *self.calls.lock().unwrap().entry(stringify!($name)).or_default() += 1;
                    self.inner.$name($( $arg ),*).await
                }
            )*
        }
    };
}

rustscale_plugin_api::store_ops!(counted_store);

#[async_trait]
impl Store for Counted<Arc<dyn Store>> {
    async fn begin(&self) -> PluginResult<Box<dyn Transaction>> {
        Ok(Box::new(Counted {
            inner: self.inner.begin().await?,
            calls: Arc::clone(&self.calls),
        }))
    }
}

#[async_trait]
impl Transaction for Counted<Box<dyn Transaction>> {
    async fn commit(self: Box<Self>) -> PluginResult<()> {
        self.inner.commit().await
    }
}

/// When the policy changes, every node's routes are judged from one
/// reading of the tailnet, however many nodes gain routes by it, and
/// each is judged with what the ones before it gained.
#[tokio::test]
async fn a_policy_change_reads_the_tailnet_once_for_all_routers() {
    let calls = Arc::new(Mutex::new(BTreeMap::new()));
    let store: Arc<dyn Store> = Arc::new(Counted {
        inner: Arc::new(MemoryStore::new()) as Arc<dyn Store>,
        calls: Arc::clone(&calls),
    });
    let alice = store.create_user("alice").await.unwrap().id;
    let router = Grant {
        tags: ["tag:router".to_owned()].into(),
        ..Grant::user(alice)
    };
    let net = Setup::on(Arc::clone(&store))
        .key("router", router)
        .policy(Arc::new(Permissive(RouteApprover::default())))
        .build();
    let mut routers = Vec::new();
    for n in 1..=5 {
        let node = authorized(net.register(input(n, n, Some("router"))).await.unwrap());
        advertise(&net, node.id, &["0.0.0.0/0", "::/0"]).await;
        routers.push(node.id);
    }
    assert!(
        net.snapshot()
            .await
            .unwrap()
            .nodes
            .iter()
            .all(|node| node.approved_routes.is_empty())
    );

    calls.lock().unwrap().clear();
    net.set_policy(Actor::Admin, "exits").await.unwrap();
    let counted = calls.lock().unwrap().clone();
    assert_eq!(counted["update_node"], 5, "{counted:?}");
    assert_eq!(counted["list_nodes"], 1, "{counted:?}");
    assert_eq!(counted["list_users"], 1, "{counted:?}");
    let snapshot = net.snapshot().await.unwrap();
    for node in &snapshot.nodes {
        assert_eq!(node.approved_routes, nets(&["0.0.0.0/0", "::/0"]));
    }
}

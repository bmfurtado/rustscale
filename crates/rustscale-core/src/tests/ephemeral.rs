//! Removing ephemeral nodes that stay away.

use super::*;
use crate::ephemeral::may_be_ephemeral;

/// A tailnet whose key `good` admits ephemeral nodes.
async fn tailnet_of_ephemeral_nodes() -> Tailnet {
    let (net, _) = tailnet_with_user(|u| Grant {
        ephemeral: true,
        ..Grant::user(u)
    })
    .await;
    net
}

async fn is_stored(net: &Tailnet, node: &Node) -> bool {
    let store = &net.plugins().store;
    store.get_node(node.id).await.unwrap().is_some()
}

#[tokio::test(start_paused = true)]
async fn ephemeral_nodes_are_removed_after_the_inactivity_timeout() {
    let net = tailnet_of_ephemeral_nodes().await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let generation = net.plugins().store.generation().await.unwrap();

    // However long the node stays connected, it is kept.
    let stream = net.connect(node.id);
    tokio::time::sleep(INACTIVITY * 3).await;
    assert!(is_stored(&net, &node).await);

    drop(stream);
    tokio::time::sleep(INACTIVITY - Duration::from_secs(1)).await;
    assert!(is_stored(&net, &node).await);
    assert_eq!(net.plugins().store.generation().await.unwrap(), generation);

    // When the timeout ends the node goes, and map streams are woken to
    // tell its peers.
    let mut woken = net.subscribe();
    woken.mark_unchanged();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!is_stored(&net, &node).await);
    assert!(woken.has_changed().unwrap());
    assert!(net.plugins().store.generation().await.unwrap() > generation);
}

#[tokio::test(start_paused = true)]
async fn an_ephemeral_node_that_reconnects_in_time_is_kept() {
    let net = tailnet_of_ephemeral_nodes().await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    drop(net.connect(node.id));
    tokio::time::sleep(INACTIVITY / 2).await;
    let stream = net.connect(node.id);
    tokio::time::sleep(INACTIVITY * 2).await;
    let kept = net.plugins().store.get_node(node.id).await.unwrap();
    let kept = kept.unwrap();
    let last_seen = kept.last_seen;
    assert_eq!(
        kept,
        Node {
            last_seen,
            ..node.clone()
        }
    );

    // The next disconnection is given the whole timeout again; what was
    // left of the first one does not count.
    drop(stream);
    drop(net.connect(node.id));
    tokio::time::sleep(INACTIVITY - Duration::from_secs(1)).await;
    assert!(is_stored(&net, &node).await);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!is_stored(&net, &node).await);
}

/// A node with two map streams is inactive only once both have ended.
#[tokio::test(start_paused = true)]
async fn an_ephemeral_node_is_kept_while_any_of_its_streams_is_open() {
    let net = tailnet_of_ephemeral_nodes().await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    let first = net.connect(node.id);
    drop(net.connect(node.id));
    tokio::time::sleep(INACTIVITY * 2).await;
    assert!(is_stored(&net, &node).await);

    drop(first);
    tokio::time::sleep(INACTIVITY + Duration::from_secs(1)).await;
    assert!(!is_stored(&net, &node).await);
}

#[tokio::test(start_paused = true)]
async fn an_ephemeral_node_that_never_connects_is_removed_after_the_timeout() {
    let net = tailnet_of_ephemeral_nodes().await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    tokio::time::sleep(INACTIVITY - Duration::from_secs(1)).await;
    assert!(is_stored(&net, &node).await);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!is_stored(&net, &node).await);
}

#[tokio::test(start_paused = true)]
async fn the_inactivity_timeout_is_the_configured_one() {
    let (setup, user) = Setup::with_alice().await;
    let net = setup
        .key(
            "good",
            Grant {
                ephemeral: true,
                ..Grant::user(user)
            },
        )
        .config(CoreConfig {
            ephemeral_inactivity_timeout: Duration::from_secs(90),
            ..CoreConfig::default()
        })
        .build();
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    drop(net.connect(node.id));
    tokio::time::sleep(Duration::from_secs(89)).await;
    assert!(is_stored(&net, &node).await);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!is_stored(&net, &node).await);
}

/// However short the timeout, a node that has just registered, or was
/// stored when the server started, has time to open its map stream.
#[tokio::test(start_paused = true)]
async fn a_short_timeout_still_lets_an_ephemeral_node_connect_first() {
    const GRACE: Duration = CoreConfig::EPHEMERAL_FIRST_CONNECTION_GRACE;
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant {
            ephemeral: true,
            ..Grant::user(user)
        },
    })];
    let config = CoreConfig {
        ephemeral_inactivity_timeout: Duration::ZERO,
        ..CoreConfig::default()
    };
    let net = Tailnet::with_config(plugins.clone(), config.clone());
    let connects = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let never = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    tokio::time::sleep(GRACE - Duration::from_secs(1)).await;
    assert!(is_stored(&net, &never).await);
    let stream = net.connect(connects.id);
    tokio::time::sleep(GRACE).await;
    assert!(is_stored(&net, &connects).await);
    assert!(!is_stored(&net, &never).await);

    // The same after a restart, for a node that was connected.
    let restarted = Tailnet::with_config(plugins, config);
    restarted.remove_inactive_ephemeral_nodes().await.unwrap();
    tokio::time::sleep(GRACE - Duration::from_secs(1)).await;
    assert!(is_stored(&restarted, &connects).await);
    let again = restarted.connect(connects.id);
    tokio::time::sleep(GRACE).await;
    assert!(is_stored(&restarted, &connects).await);

    // Once its stream ends, the timeout is the configured one. The
    // server from before the restart has no part in it: there the node
    // still counts as connected.
    drop(again);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(!is_stored(&restarted, &connects).await);
    drop(stream);
}

#[tokio::test(start_paused = true)]
async fn nodes_that_are_not_ephemeral_are_kept_when_disconnected() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    drop(net.connect(node.id));
    tokio::time::sleep(INACTIVITY * 3).await;
    assert!(is_stored(&net, &node).await);
}

/// A disconnected node the store fails to read is not taken for one
/// that needs no timeout: it is handled like an ephemeral one, whose
/// wait the tests above check, and whether it is ephemeral is settled
/// when it is removed.
#[tokio::test]
async fn a_node_that_cannot_be_read_is_treated_as_possibly_ephemeral() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let lasting = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let ephemeral = Node {
        ephemeral: true,
        ..lasting.clone()
    };
    let failed = Err(PluginError::Backend {
        plugin: "test",
        source: "the disk is busy".into(),
    });

    assert!(may_be_ephemeral(NodeId(1), failed));
    assert!(may_be_ephemeral(NodeId(1), Ok(Some(ephemeral))));
    assert!(!may_be_ephemeral(NodeId(1), Ok(Some(lasting))));
    assert!(!may_be_ephemeral(NodeId(1), Ok(None)));
}

/// After a restart nothing says how long a stored ephemeral node has
/// been away, so each gets the whole timeout from the start of the
/// server, and goes if it has not come back by then.
#[tokio::test(start_paused = true)]
async fn ephemeral_nodes_left_from_before_a_restart_are_removed_unless_they_return() {
    {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let user = store.create_user("alice").await.unwrap().id;
        let grant = |ephemeral| Grant {
            ephemeral,
            ..Grant::user(user)
        };
        let auth = |key, ephemeral| -> Arc<dyn AuthProvider> {
            Arc::new(KeyAuth {
                key,
                grant: grant(ephemeral),
            })
        };
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        plugins.auth = vec![auth("ephemeral", true), auth("lasting", false)];
        let before = Tailnet::new(plugins.clone());
        let register = async |machine, key| {
            authorized(before.register(input(machine, machine, key)).await.unwrap())
        };
        let gone = register(1, Some("ephemeral")).await;
        let back = register(2, Some("ephemeral")).await;
        let lasting = register(3, Some("lasting")).await;
        // All three were connected when the server stopped; stopping it
        // ends its timers with it.
        let streams = [gone.id, back.id, lasting.id].map(|id| before.connect(id));

        let net = Tailnet::new(plugins);
        net.remove_inactive_ephemeral_nodes().await.unwrap();
        tokio::time::sleep(INACTIVITY / 2).await;
        let stream = net.connect(back.id);
        tokio::time::sleep(INACTIVITY).await;

        assert!(!is_stored(&net, &gone).await);
        assert!(is_stored(&net, &back).await);
        assert!(is_stored(&net, &lasting).await);
        drop((stream, streams));
    }
}

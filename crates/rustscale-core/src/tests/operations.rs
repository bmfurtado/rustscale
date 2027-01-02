//! Operations on the store: all or nothing, and not for ever.

use super::*;

/// A registration is one transaction: when the policy refuses the tags
/// after the provider has spent the key, the key is not used up.
#[tokio::test]
async fn a_refused_registration_does_not_use_up_its_credential() {
    for store in both_stores() {
        let net = tailnet_with_single_use_key(store, None).await;
        let store = &net.plugins().store;
        net.set_policy(Actor::Admin, "closed").await.unwrap();
        let generation = store.generation().await.unwrap();

        assert_eq!(
            net.register(input(1, 1, Some("k"))).await.unwrap(),
            RegisterOutcome::Denied {
                reason: "tag:ci is not defined".into()
            }
        );
        assert!(!key_is_used(&net).await);
        assert!(store.list_nodes().await.unwrap().is_empty());
        assert_eq!(store.generation().await.unwrap(), generation);

        // Once the policy accepts the tag the key works, once.
        net.set_policy(Actor::Admin, "open").await.unwrap();
        authorized(net.register(input(1, 1, Some("k"))).await.unwrap());
        assert!(key_is_used(&net).await);
        assert_eq!(
            net.register(input(2, 2, Some("k"))).await.unwrap(),
            RegisterOutcome::Denied {
                reason: "already used".into()
            }
        );
        assert_eq!(store.list_nodes().await.unwrap().len(), 1);
    }
}

/// The same when storing the node fails after the key was spent.
#[tokio::test]
async fn a_failed_registration_does_not_use_up_its_credential() {
    for store in both_stores() {
        // The credential grants a user that does not exist.
        let net = tailnet_with_single_use_key(store, Some(UserId(99))).await;
        let store = &net.plugins().store;
        let generation = store.generation().await.unwrap();

        net.register(input(1, 1, Some("k"))).await.unwrap_err();
        assert!(!key_is_used(&net).await);
        assert!(store.list_nodes().await.unwrap().is_empty());
        assert_eq!(store.generation().await.unwrap(), generation);
    }
}

/// Asking only whether a request would be authorized spends a key when
/// the answer is yes and changes nothing otherwise.
#[tokio::test]
async fn authenticating_alone_keeps_only_what_an_authorized_request_wrote() {
    let [store, _] = both_stores();
    let net = tailnet_with_single_use_key(store, None).await;
    assert!(matches!(
        net.authenticate(&request(Some("k"))).await.unwrap(),
        AuthDecision::Authorized(_)
    ));
    assert!(key_is_used(&net).await);
    assert!(matches!(
        net.authenticate(&request(Some("k"))).await.unwrap(),
        AuthDecision::Denied { .. }
    ));
}

/// Every committed change a client can see moves the generation the
/// store keeps; operations that change nothing leave it alone.
#[tokio::test]
async fn visible_changes_move_the_stored_generation() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(user))
            .policy(Arc::new(WordPolicy::default()))
            .build();
        let mut last = store.generation().await.unwrap();
        let mut moved = async |what: &str, expected: bool| {
            let now = store.generation().await.unwrap();
            assert_eq!(now > last, expected, "{what}: {last} then {now}");
            last = now;
        };

        let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        moved("a registration", true).await;
        let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
        moved("a second registration", true).await;
        net.register(input(3, 3, Some("bad"))).await.unwrap();
        moved("a denied registration", false).await;
        net.register(input(3, 3, None)).await.unwrap();
        moved("a registration left waiting for a login", false).await;
        net.register(input(1, 9, None)).await.unwrap();
        moved("a known machine sent to log in again", false).await;
        let later = SystemTime::now() + Duration::from_secs(3600);
        net.set_node_expiry(Actor::Admin, a.id, Some(later))
            .await
            .unwrap();
        moved("a new key expiry", true).await;
        net.set_node_expiry(Actor::Admin, NodeId(99), None)
            .await
            .unwrap();
        moved("a key expiry for a node that is not there", false).await;

        let endpoint = std::net::SocketAddr::from(([192, 0, 2, 1], 1));
        net.update_endpoints(a.id, None, vec![endpoint], None, 0)
            .await
            .unwrap();
        moved("new endpoints", true).await;
        net.update_endpoints(a.id, None, vec![endpoint], None, 0)
            .await
            .unwrap();
        moved("the same endpoints again", false).await;

        net.set_policy(Actor::Admin, "closed").await.unwrap();
        moved("a policy change", true).await;
        net.set_policy(Actor::Admin, "ajar").await.unwrap_err();
        moved("a refused policy", false).await;

        assert!(net.delete_node(Actor::Admin, a.id).await.unwrap());
        moved("a deleted node", true).await;
        assert!(!net.delete_node(Actor::Admin, a.id).await.unwrap());
        moved("deleting a node that is gone", false).await;
        let logout = RegisterInput {
            expiry: Some(SystemTime::UNIX_EPOCH),
            ..input(2, 2, None)
        };
        assert_eq!(
            net.register(logout.clone()).await.unwrap(),
            RegisterOutcome::LoggedOut
        );
        moved("a logout", true).await;
        net.register(logout).await.unwrap();
        moved("a logout of a node already logged out", false).await;
        let b = store.get_node(b.id).await.unwrap().unwrap();
        assert!(key_expired(&b, SystemTime::now()));
    }
}

/// Spends the single-use key `one` and then never answers.
#[derive(Debug)]
struct Stuck;

#[async_trait]
impl AuthProvider for Stuck {
    fn name(&self) -> &'static str {
        "test-stuck"
    }

    async fn authenticate(
        &self,
        ctx: &StateCtx<'_>,
        r: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        if r.auth_key.as_deref() != Some("stuck") {
            return Ok(AuthDecision::NotHandled);
        }
        let key = ctx.store().auth_key_by_prefix("one").await?.unwrap();
        assert!(
            ctx.store()
                .mark_auth_key_used(key.id, SystemTime::now())
                .await?
        );
        std::future::pending().await
    }
}

/// A tailnet whose key `stuck` never gets an answer and whose key
/// `good` registers a node, with operations abandoned after `timeout`.
async fn tailnet_with_a_stuck_provider(store: Arc<dyn Store>, timeout: Duration) -> Tailnet {
    let alice = store.create_user("alice").await.unwrap().id;
    store
        .create_auth_key(rustscale_plugin_api::NewAuthKey {
            prefix: "one".into(),
            secret_hash: [0; 32],
            user: Some(alice),
            created_by: Actor::Admin,
            reusable: false,
            ephemeral: false,
            tags: BTreeSet::new(),
            created_at: SystemTime::UNIX_EPOCH,
            expires_at: None,
            preapproved: false,
            description: String::new(),
            zone: None,
        })
        .await
        .unwrap();
    Setup::on(store)
        .auth(Arc::new(Stuck))
        .key("good", Grant::user(alice))
        .key(
            "ephemeral",
            Grant {
                ephemeral: true,
                ..Grant::user(alice)
            },
        )
        .config(CoreConfig {
            operation_timeout: timeout,
            ..CoreConfig::default()
        })
        .build()
}

/// An operation that does not get to its commit in time is abandoned
/// and undone, and the store is free for the next one.
#[tokio::test(start_paused = true)]
async fn a_stuck_operation_is_abandoned_and_undone() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let net = tailnet_with_a_stuck_provider(Arc::clone(&store), Duration::from_secs(10)).await;
    let generation = store.generation().await.unwrap();

    let started = tokio::time::Instant::now();
    let err = net.register(input(1, 1, Some("stuck"))).await.unwrap_err();
    assert!(matches!(err, CoreError::TimedOut), "{err}");
    let waited = started.elapsed();
    assert!(
        (Duration::from_secs(10)..Duration::from_secs(11)).contains(&waited),
        "{waited:?}"
    );

    // What it wrote is gone, and nothing waits for it any more.
    assert!(!key_is_used(&net).await);
    assert!(store.list_nodes().await.unwrap().is_empty());
    assert_eq!(store.generation().await.unwrap(), generation);
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
}

/// Operations queued behind a stuck one are held up for no longer than
/// the limit, each counted from its own start.
#[tokio::test(start_paused = true)]
async fn operations_behind_a_stuck_one_wait_no_longer_than_the_limit() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let net = tailnet_with_a_stuck_provider(Arc::clone(&store), Duration::from_secs(10)).await;
    let node = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    let stuck = tokio::spawn({
        let net = net.clone();
        async move { net.register(input(1, 1, Some("stuck"))).await }
    });
    // Seven seconds in, another node registers and one sends an update.
    tokio::time::sleep(Duration::from_secs(7)).await;
    let started = tokio::time::Instant::now();
    let endpoint = std::net::SocketAddr::from(([192, 0, 2, 1], 1));
    let (registered, updated) = tokio::join!(
        net.register(input(3, 3, Some("good"))),
        net.update_endpoints(node.id, None, vec![endpoint], None, 0),
    );
    // Both went through once the stuck one was given up, three seconds
    // later, well inside their own limit.
    assert!(matches!(stuck.await.unwrap(), Err(CoreError::TimedOut)));
    authorized(registered.unwrap());
    updated.unwrap();
    let waited = started.elapsed();
    assert!(
        (Duration::from_secs(3)..Duration::from_secs(4)).contains(&waited),
        "{waited:?}"
    );
    assert_eq!(store.list_nodes().await.unwrap().len(), 2);
    assert!(!key_is_used(&net).await);
}

/// The same on a store that really suspends, in real time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stuck_operation_frees_the_database() {
    let store: Arc<dyn Store> = Arc::new(rustscale_store_sqlite::SqliteStore::temporary().unwrap());
    let net = tailnet_with_a_stuck_provider(Arc::clone(&store), Duration::from_millis(300)).await;

    let err = net.register(input(1, 1, Some("stuck"))).await.unwrap_err();
    assert!(matches!(err, CoreError::TimedOut), "{err}");
    assert!(!key_is_used(&net).await);
    let node = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert_eq!(net.netmap(node.id).await.unwrap().unwrap().node, node);
}

/// An ephemeral node whose inactivity timeout ends while the store is
/// held for longer than the limit is still removed, once the store is
/// free.
#[tokio::test(start_paused = true)]
async fn an_ephemeral_node_is_removed_even_if_the_first_attempt_times_out() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let net = tailnet_with_a_stuck_provider(Arc::clone(&store), Duration::from_secs(10)).await;
    let node = authorized(net.register(input(2, 2, Some("ephemeral"))).await.unwrap());
    drop(net.connect(node.id));
    tokio::time::sleep(INACTIVITY - Duration::from_secs(1)).await;

    // Something holds the store for longer than two limits, and the
    // timeout ends meanwhile.
    let held = store.begin().await.unwrap();
    tokio::time::sleep(Duration::from_secs(26)).await;
    // Two attempts were abandoned meanwhile; the next one gets through.
    let mut changes = net.subscribe();
    changes.borrow_and_update();
    drop(held);
    tokio::time::timeout(Duration::from_secs(10), changes.changed())
        .await
        .expect("streams are woken once the node is removed")
        .unwrap();
    assert!(store.get_node(node.id).await.unwrap().is_none());
}

/// Building a netmap only reads, so it does not wait for an operation
/// that holds the store, however long that takes, and it shows nothing
/// of that operation until it is committed.
async fn a_netmap_is_built_beside_an_open_transaction(store: Arc<dyn Store>) {
    let net = tailnet_with_a_stuck_provider(Arc::clone(&store), Duration::from_secs(10)).await;
    let node = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert_eq!(net.netmap(node.id).await.unwrap().unwrap().node, node);

    // A peer joins, so the netmap above is out of date and the tailnet
    // has to be read again.
    let peer = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());

    // An operation that is halfway: it has changed the node and moved
    // the generation, and not committed.
    let held = store.begin().await.unwrap();
    let mut renamed = node.clone();
    renamed.given_name = "renamed".into();
    held.update_node(renamed.clone()).await.unwrap();
    held.bump_generation().await.unwrap();

    // Were the netmap to wait for the transaction, this would hang. It
    // is not the one built above: that one did not have the peer.
    let map = net.netmap(node.id).await.unwrap().unwrap();
    assert_eq!(map.node, node);
    assert_eq!(map.peers.len(), 1);
    assert_eq!(map.peers[0].0.id, peer.id);

    held.commit().await.unwrap();
    assert_eq!(net.netmap(node.id).await.unwrap().unwrap().node, renamed);
}

#[tokio::test]
async fn a_netmap_is_built_while_the_memory_store_is_busy() {
    a_netmap_is_built_beside_an_open_transaction(Arc::new(MemoryStore::new())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_netmap_is_built_while_the_database_is_busy() {
    let store = rustscale_store_sqlite::SqliteStore::temporary().unwrap();
    a_netmap_is_built_beside_an_open_transaction(Arc::new(store)).await;
}

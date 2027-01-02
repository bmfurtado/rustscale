//! Setting a policy, and what the core asks of a policy engine.

use super::*;

#[tokio::test]
async fn setting_a_policy_stores_it_applies_it_and_wakes_streams() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert_eq!(net.policy().await.unwrap(), None);
    assert_eq!(net.netmap(a.id).await.unwrap().unwrap().peers.len(), 1);

    let mut changes = net.subscribe();
    changes.borrow_and_update();
    net.set_policy(Actor::Admin, "closed").await.unwrap();
    assert!(changes.has_changed().unwrap());
    assert_eq!(net.policy().await.unwrap().as_deref(), Some("closed"));
    assert_eq!(store.policy().await.unwrap().as_deref(), Some("closed"));
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers.is_empty());
}

#[tokio::test]
async fn a_netmap_carries_the_ssh_rules_of_the_policy_in_force() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    let map = net.netmap(a.id).await.unwrap().unwrap();
    assert_eq!(map.ssh.len(), 1);
    assert_eq!(
        map.ssh[0].principals,
        [std::net::IpAddr::V4(b.ipv4.unwrap())]
    );

    // The rules follow the policy as it changes.
    net.set_policy(Actor::Admin, "closed").await.unwrap();
    assert!(net.netmap(a.id).await.unwrap().unwrap().ssh.is_empty());
    net.set_policy(Actor::Admin, "open").await.unwrap();
    assert_eq!(net.netmap(a.id).await.unwrap().unwrap().ssh.len(), 1);

    // A node whose key expired lets nobody in until it logs in again.
    let mut expired = a.clone();
    expired.key_expiry = Some(SystemTime::now() - Duration::from_secs(1));
    net.plugins().store.update_node(expired).await.unwrap();
    net.plugins().store.bump_generation().await.unwrap();
    assert!(net.netmap(a.id).await.unwrap().unwrap().ssh.is_empty());
    assert_eq!(net.netmap(b.id).await.unwrap().unwrap().ssh.len(), 1);
}

/// A check asks the person behind the connecting node to sign in. A
/// tagged node without a user has nobody behind it, so a check rule
/// that covers it neither lets it in nor opens a sign-in for anyone.
#[tokio::test]
async fn an_ssh_check_rule_never_lets_in_a_node_without_a_user() {
    let (setup, alice) = Setup::with_alice().await;
    let net = setup
        .key("good", Grant::user(alice))
        .key(
            "tagged",
            Grant {
                user: None,
                tags: ["tag:server".to_owned()].into(),
                tags_by: Actor::Admin,
                ephemeral: false,
                approves_device: false,
                zone: None,
            },
        )
        .policy(Arc::new(WordPolicy::default()))
        .build();
    net.set_policy(Actor::Admin, "checking").await.unwrap();
    let hers = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let nobodys = authorized(net.register(input(2, 2, Some("tagged"))).await.unwrap());
    let server = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
    assert_eq!((hers.user, nobodys.user), (Some(alice), None));

    // The rule covers both sources, as the server's device is told.
    let map = net.netmap(server.id).await.unwrap().unwrap();
    assert_eq!(map.ssh[0].action, rustscale_types::SshAction::Check);
    for source in [&hers, &nobodys] {
        let address = std::net::IpAddr::V4(source.ipv4.unwrap());
        assert!(map.ssh[0].principals.contains(&address));
    }

    let ask = async |source: &Node| {
        let connection = SshConnection {
            source: source.id,
            destination: server.id,
            ssh_user: "root".into(),
            local_user: "root".into(),
        };
        let answer = net.ssh_check(&server.machine_key, &connection, None);
        answer.await.unwrap().unwrap()
    };
    assert_eq!(
        ask(&nobodys).await,
        SshCheckAnswer::Refuse(SshCheckRefusal::NoRule)
    );
    assert_eq!(net.pending_ssh_checks().await.unwrap(), []);

    // The same rule holds her node's connection for her to sign in.
    let held = ask(&hers).await;
    assert!(matches!(held, SshCheckAnswer::SignIn(_)), "{held:?}");
    let waiting = net.pending_ssh_checks().await.unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].source.id, hers.id);
    // Still nothing for the node without a user, whoever is waiting.
    assert_eq!(
        ask(&nobodys).await,
        SshCheckAnswer::Refuse(SshCheckRefusal::NoRule)
    );
    assert_eq!(net.pending_ssh_checks().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_refused_policy_changes_nothing() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    net.set_policy(Actor::Admin, "closed").await.unwrap();

    let mut changes = net.subscribe();
    changes.borrow_and_update();
    assert!(net.check_policy("open").await.is_ok());
    assert!(net.check_policy("ajar").await.is_err());
    let err = net.set_policy(Actor::Admin, "ajar").await.unwrap_err();
    assert!(
        matches!(&err, CoreError::Plugin(PluginError::Invalid(m)) if m.contains("ajar")),
        "{err}"
    );
    assert!(!changes.has_changed().unwrap());
    assert_eq!(store.policy().await.unwrap().as_deref(), Some("closed"));
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers.is_empty());
}

#[tokio::test]
async fn the_stored_policy_is_enforced_after_a_restart() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    net.set_policy(Actor::Admin, "closed").await.unwrap();

    // A new process: same store, fresh engine.
    let restarted = Setup::on(store.clone())
        .policy(Arc::new(WordPolicy::default()))
        .build();
    restarted.load_policy().await.unwrap();
    assert!(
        restarted
            .netmap(a.id)
            .await
            .unwrap()
            .unwrap()
            .peers
            .is_empty()
    );
}

#[tokio::test]
async fn startup_fails_on_a_stored_policy_that_cannot_be_enforced() {
    let store = Arc::new(MemoryStore::new());
    store.set_policy(Some("ajar")).await.unwrap();

    // The engine no longer accepts what is stored.
    let mut plugins = Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>);
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    assert!(Tailnet::new(plugins).load_policy().await.is_err());

    // There is no engine at all.
    let without_engine = Setup::on(store.clone()).build();
    assert!(without_engine.load_policy().await.is_err());
    assert!(
        without_engine
            .set_policy(Actor::Admin, "open")
            .await
            .is_err()
    );
    assert!(without_engine.check_policy("open").await.is_err());

    // Nothing stored and no engine is the plain allow-all server.
    let empty = Setup::new().build();
    empty.load_policy().await.unwrap();
}

/// The store's policy is the one in force: an operation is judged by it
/// even if the engine was never handed it, as when the change that
/// stored it has not got that far yet.
#[tokio::test]
async fn an_operation_is_judged_by_the_stored_policy() {
    for store in both_stores() {
        let net = tailnet_with_single_use_key(Arc::clone(&store), None).await;
        net.load_policy().await.unwrap();
        store.set_policy(Some("closed")).await.unwrap();
        assert_eq!(
            net.register(input(1, 1, Some("k"))).await.unwrap(),
            RegisterOutcome::Denied {
                reason: "tag:ci is not defined".into()
            }
        );
        store.set_policy(Some("open")).await.unwrap();
        authorized(net.register(input(1, 1, Some("k"))).await.unwrap());
    }
}

/// A change that reaches the engine late does not put an older policy
/// back over a newer one.
#[tokio::test]
async fn the_engine_never_goes_back_to_an_older_policy() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    net.set_policy(Actor::Admin, "open").await.unwrap();
    net.set_policy(Actor::Admin, "closed").await.unwrap();
    let engine = net.policy_engine().unwrap();
    let tags = BTreeSet::from(["tag:ci".to_owned()]);
    assert!(net.check_tags(Actor::Admin, &tags).await.is_err());

    // The first change, arriving after the second.
    net.give_engine(&net.ctx(), engine, 1, Some("open"))
        .unwrap();
    assert!(net.check_tags(Actor::Admin, &tags).await.is_err());
    // A newer one is taken.
    net.give_engine(&net.ctx(), engine, 3, Some("open"))
        .unwrap();
    assert!(net.check_tags(Actor::Admin, &tags).await.is_ok());
}

/// Policy changes made at once leave the engine enforcing the one the
/// store kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_changes_at_once_leave_the_engine_and_the_store_agreeing() {
    let store = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
    store.create_user("alice").await.unwrap();
    let net = Setup::on(store.clone())
        .policy(Arc::new(WordPolicy::default()))
        .build();
    let tags = BTreeSet::from(["tag:ci".to_owned()]);

    for round in 0..50 {
        let changes: Vec<_> = ["open", "closed", "open", "closed"]
            .into_iter()
            .map(|word| {
                let net = net.clone();
                tokio::spawn(async move { net.set_policy(Actor::Admin, word).await })
            })
            .collect();
        for change in changes {
            change.await.unwrap().unwrap();
        }
        let stored = store.policy().await.unwrap();
        assert_eq!(
            net.check_tags(Actor::Admin, &tags).await.is_err(),
            stored.as_deref() == Some("closed"),
            "round {round}: the store holds {stored:?}"
        );
    }
}

/// The policy engine is asked once for all maps of a tailnet that stays
/// as it is, and again when the policy or the tailnet changes.
#[tokio::test]
async fn the_policy_engine_is_asked_once_for_the_maps_of_all_nodes() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap();
    let mut plugins = Plugins::with_store(store);
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user.id),
    }));
    let engine = Arc::new(WordPolicy::default());
    plugins.policy = Some(Arc::clone(&engine) as _);
    let net = Tailnet::new(plugins);
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let peers = async |of: &Node| net.netmap(of.id).await.unwrap().unwrap().peers.len();
    let asked = || std::mem::take(&mut *engine.asked.lock().unwrap());

    asked();
    for node in [&a, &b, &a] {
        assert_eq!(peers(node).await, 1);
    }
    net.derp_map().await.unwrap();
    net.nodes_without_ipv4().await.unwrap();
    // A node that comes online changes nothing a policy speaks of.
    let _online = net.connect(b.id);
    assert_eq!(peers(&a).await, 1);
    assert_eq!(asked(), 1);

    let c = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
    assert_eq!((peers(&a).await, peers(&c).await), (2, 2));
    assert_eq!(asked(), 1);

    net.set_policy(Actor::Admin, "closed").await.unwrap();
    asked();
    assert_eq!((peers(&a).await, peers(&c).await), (0, 0));
    assert!(asked() <= 1);

    // An engine given another policy for the same tailnet is asked again.
    let snapshot = net.snapshot().await.unwrap();
    let ctx = net.ctx();
    let answer = async || net.policy_for(&ctx, &snapshot).await.unwrap().policy;
    assert!(answer().await.visible_peers(a.id).is_empty());
    engine.set_policy(&ctx, Some("open")).unwrap();
    *net.engine_policy() = Some(99);
    assert_eq!(answer().await.visible_peers(a.id).len(), 2);
}

/// A policy engine that gives every node the same attributes, among them
/// capabilities only the server may give.
#[derive(Debug)]
struct Attributor;

/// The answer of an [`Attributor`].
#[derive(Debug)]
struct Attributed(BTreeSet<String>);

impl TailnetPolicy for Attributed {
    fn visible_peers(&self, _: NodeId) -> Vec<NodeId> {
        Vec::new()
    }
    fn filter_for(&self, _: NodeId) -> Vec<rustscale_types::FilterRule> {
        Vec::new()
    }
    fn attributes(&self, _: NodeId) -> Option<&BTreeSet<String>> {
        Some(&self.0)
    }
}

impl Differs for Attributor {
    fn evaluate(&self, _: TailnetView<'_>) -> Arc<dyn TailnetPolicy> {
        Arc::new(Attributed(
            [
                "drive:share",
                "https",
                "https://tailscale.com/cap/file-sharing",
                "https://tailscale.com/cap/is-admin",
            ]
            .map(str::to_owned)
            .into(),
        ))
    }
}

#[tokio::test]
async fn no_policy_engine_can_give_a_node_the_servers_own_capabilities() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::default());
    let user = store.create_user("alice").await.unwrap().id;
    let net = Setup::on(Arc::clone(&store))
        .key(
            "good",
            Grant {
                tags: ["tag:server".to_owned()].into(),
                ..Grant::user(user)
            },
        )
        .policy(Arc::new(Permissive(Attributor)))
        .build();
    let tagged = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    // The attribute arrives; file sharing, which the core keeps from a
    // tagged node, and the administrator capability do not. Nor does
    // `https` on a server where no node can get a certificate.
    let map = net.netmap(tagged.id).await.unwrap().unwrap();
    assert!(map.capabilities.contains_key("drive:share"));
    assert!(!map.capabilities.contains_key(crate::netmap::CAP_HTTPS));
    assert!(map.dns.cert_domains.is_empty());
    assert!(
        !map.capabilities
            .contains_key(crate::netmap::CAP_FILE_SHARING)
    );
    assert!(
        !map.capabilities
            .contains_key("https://tailscale.com/cap/is-admin")
    );
}

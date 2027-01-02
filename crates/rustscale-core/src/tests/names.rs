//! The names nodes have in the tailnet.

use super::*;

/// [`named`] for a machine that is already registered and logs in again,
/// which it does under a new node key.
fn named_again(machine: u8, hostname: &str) -> RegisterInput {
    RegisterInput {
        node_key: NodeKey::from_bytes([machine + 100; 32]),
        ..named(machine, hostname)
    }
}

#[tokio::test]
async fn nodes_sharing_a_hostname_get_distinct_names() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let register = async |machine: u8, hostname: &str| {
        authorized(net.register(named(machine, hostname)).await.unwrap())
    };
    let log_in_again = async |machine: u8, hostname: &str| {
        authorized(net.register(named_again(machine, hostname)).await.unwrap())
    };
    let first = register(1, "laptop").await;
    let second = register(2, "Laptop").await;
    let third = register(3, "laptop").await;
    let names = [&first, &second, &third].map(|n| n.given_name.as_str());
    assert_eq!(names, ["laptop", "laptop-1", "laptop-2"]);
    assert!(
        [&first, &second, &third]
            .iter()
            .all(|n| n.hostname == "laptop")
    );

    // A device really called `laptop-2` cannot take the third node's name.
    assert_eq!(register(4, "laptop-2").await.given_name, "laptop-2-1");

    // Logging in again does not move a node to another name, even though
    // `laptop` is taken by someone else.
    assert_eq!(log_in_again(2, "laptop").await.given_name, "laptop-1");

    // A deleted node's name goes to the next node that asks for it.
    assert!(net.delete_node(Actor::Admin, second.id).await.unwrap());
    assert_eq!(register(5, "laptop").await.given_name, "laptop-1");
    assert!(net.delete_node(Actor::Admin, first.id).await.unwrap());
    assert_eq!(register(6, "laptop").await.given_name, "laptop");

    // Logging in under another hostname renames the node.
    assert_eq!(log_in_again(3, "desktop").await.given_name, "desktop");
    assert_eq!(register(7, "laptop").await.given_name, "laptop-2");
}

#[tokio::test]
async fn a_node_is_renamed_when_its_device_is() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(named(1, "laptop")).await.unwrap());
    let b = authorized(net.register(named(2, "phone")).await.unwrap());
    let mut rx = net.subscribe();
    rx.mark_unchanged();
    let report = async |node: NodeId, hostname: &str| {
        let hostinfo = serde_json::json!({"Hostname": hostname, "OS": "linux"});
        net.update_endpoints(node, None, Vec::new(), Some(hostinfo), 0)
            .await
            .unwrap();
        net.plugins().store.get_node(node).await.unwrap().unwrap()
    };

    // The hostname from registration, however it is spelled, renames nothing.
    assert_eq!(report(a.id, "laptop").await.given_name, "laptop");
    assert_eq!(report(a.id, "LAPTOP").await.given_name, "laptop");
    rx.mark_unchanged();

    // A new hostname renames the node, and peers are told.
    let renamed = report(a.id, "Work Laptop").await;
    assert_eq!(
        (renamed.hostname.as_str(), renamed.given_name.as_str()),
        ("work-laptop", "work-laptop")
    );
    assert!(rx.has_changed().unwrap());
    let map = net.netmap(b.id).await.unwrap().unwrap();
    assert_eq!(map.fqdn(&map.peers[0].0), "work-laptop.rustscale.internal");

    // Renaming onto a name in use gets a suffix instead of the name.
    assert_eq!(report(a.id, "phone").await.given_name, "phone-1");
    assert_eq!(report(b.id, "phone").await.given_name, "phone");
    // A report without a usable hostname keeps the name.
    assert_eq!(report(a.id, "").await.given_name, "phone-1");
    net.update_endpoints(
        a.id,
        None,
        Vec::new(),
        Some(serde_json::json!({"OS": "linux"})),
        0,
    )
    .await
    .unwrap();
    let kept = net.plugins().store.get_node(a.id).await.unwrap().unwrap();
    assert_eq!(kept.given_name, "phone-1");
}

/// Clients send map requests that overlap. One that says nothing about
/// the hostname must not write back the name the node had when it started.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_map_requests_do_not_undo_a_rename() {
    // A store that really suspends between reading and writing a node.
    let store = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
    let user = store.create_user("alice").await.unwrap().id;
    let net = Setup::on(store).key("good", Grant::user(user)).build();
    let node = authorized(net.register(named(1, "web-0")).await.unwrap());

    for round in 1..=200u16 {
        let hostname = format!("web-{round}");
        let rename = {
            let (net, hostinfo) = (net.clone(), serde_json::json!({"Hostname": hostname}));
            tokio::spawn(async move {
                net.update_endpoints(node.id, None, Vec::new(), Some(hostinfo), 0)
                    .await
            })
        };
        let endpoints = {
            let net = net.clone();
            let endpoint = std::net::SocketAddr::from(([192, 0, 2, 1], round));
            tokio::spawn(async move {
                net.update_endpoints(node.id, None, vec![endpoint], None, 0)
                    .await
            })
        };
        rename.await.unwrap().unwrap();
        endpoints.await.unwrap().unwrap();
        let stored = net
            .plugins()
            .store
            .get_node(node.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.given_name, hostname, "round {round}");
    }
}

#[tokio::test]
async fn a_node_is_not_given_the_name_of_an_extra_record() {
    let (setup, user) = Setup::with_alice().await;
    let net = setup
        .key("good", Grant::user(user))
        .config(CoreConfig {
            base_domain: "ts.example.com".into(),
            extra_records: vec![crate::DnsRecord {
                name: "grafana.ts.example.com".into(),
                addr: "100.64.0.9".parse().unwrap(),
            }],
            ..CoreConfig::default()
        })
        .build();

    // A device that calls itself what the record is called gets the
    // next free name, as if a node had it, on joining and on renaming.
    let first = authorized(net.register(named(1, "Grafana")).await.unwrap());
    assert_eq!(first.given_name, "grafana-1");
    let second = authorized(net.register(named(2, "laptop")).await.unwrap());
    assert_eq!(second.given_name, "laptop");
    net.update_endpoints(
        second.id,
        None,
        vec![],
        Some(serde_json::json!({"Hostname": "grafana"})),
        0,
    )
    .await
    .unwrap();
    let map = net.netmap(second.id).await.unwrap().unwrap();
    assert_eq!(map.node.given_name, "grafana-2");
    // Registering again does not move a name it may keep.
    let again = authorized(net.register(named(1, "Grafana")).await.unwrap());
    assert_eq!(again.given_name, "grafana-1");

    // An administrator cannot give a node the record's name either.
    let refused = net
        .rename_node(Actor::Admin, first.id, Some("grafana"))
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, CoreError::Plugin(PluginError::Conflict(why)) if why.contains("DNS record")),
        "{refused}"
    );
    let kept = net.netmap(first.id).await.unwrap().unwrap();
    assert_eq!(kept.node.given_name, "grafana-1");
}

#[tokio::test]
async fn a_name_an_administrator_gives_a_node_is_kept() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(user))
            .build();
        let a = authorized(net.register(named(1, "laptop")).await.unwrap());
        let b = authorized(net.register(named(2, "phone")).await.unwrap());
        let mut woken = net.subscribe();
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();

        let renamed = net
            .rename_node(Actor::Admin, a.id, Some("db"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (renamed.given_name.as_str(), renamed.hostname.as_str()),
            ("db", "laptop")
        );
        assert_eq!(
            renamed,
            Node {
                given_name: "db".into(),
                name_chosen: true,
                ..a.clone()
            }
        );
        assert!(store.generation().await.unwrap() > before);
        assert!(woken.has_changed().unwrap());
        // Peers and the node itself are told the new name.
        let map = net.netmap(b.id).await.unwrap().unwrap();
        assert_eq!(map.fqdn(&map.peers[0].0), "db.rustscale.internal");
        let map = net.netmap(a.id).await.unwrap().unwrap();
        assert_eq!(map.fqdn(&map.node), "db.rustscale.internal");

        // Refusals, and a rename to the name it has, change nothing.
        let before = store.generation().await.unwrap();
        woken.mark_unchanged();
        assert!(matches!(
            net.rename_node(Actor::Admin, a.id, Some("phone")).await,
            Err(CoreError::Plugin(PluginError::Conflict(_)))
        ));
        for bad in ["", "Db", "my db", "db.example", "-db", &"d".repeat(64)] {
            assert!(
                matches!(
                    net.rename_node(Actor::Admin, a.id, Some(bad)).await,
                    Err(CoreError::Plugin(PluginError::Invalid(_)))
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            net.rename_node(Actor::Admin, NodeId(99), Some("ghost"))
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            net.rename_node(Actor::Admin, a.id, Some("db"))
                .await
                .unwrap(),
            Some(renamed)
        );
        assert_eq!(
            net.rename_node(Actor::Admin, b.id, None).await.unwrap(),
            Some(b.clone())
        );
        assert_eq!(store.generation().await.unwrap(), before);
        assert!(!woken.has_changed().unwrap());

        // The name stays when the device is renamed, and when it
        // logs in again; only the hostname follows the device.
        let hostinfo = serde_json::json!({"Hostname": "Work Laptop"});
        net.update_endpoints(a.id, None, Vec::new(), Some(hostinfo), 0)
            .await
            .unwrap();
        let reported = store.get_node(a.id).await.unwrap().unwrap();
        assert_eq!(
            (reported.given_name.as_str(), reported.hostname.as_str()),
            ("db", "work-laptop")
        );
        let again = authorized(net.register(named_again(1, "tablet")).await.unwrap());
        assert_eq!(
            (again.id, again.given_name.as_str(), again.hostname.as_str()),
            (a.id, "db", "tablet")
        );

        // The name the node gave up is free, the one it took is not.
        let c = authorized(net.register(named(3, "laptop")).await.unwrap());
        assert_eq!(c.given_name, "laptop");
        let d = authorized(net.register(named(4, "db")).await.unwrap());
        assert_eq!(d.given_name, "db-1");
        // That is not a name an administrator chose, so there is nothing
        // to hand back: it stays, also once `db` is free.
        // A chosen name that looks like one made from the hostname is
        // kept all the same.
        net.rename_node(Actor::Admin, a.id, Some("tablet-2"))
            .await
            .unwrap();
        assert_eq!(
            net.rename_node(Actor::Admin, d.id, None).await.unwrap(),
            Some(d)
        );
        let hostinfo = serde_json::json!({"Hostname": "slate"});
        net.update_endpoints(a.id, None, Vec::new(), Some(hostinfo), 0)
            .await
            .unwrap();
        let kept = store.get_node(a.id).await.unwrap().unwrap();
        assert_eq!(
            (kept.given_name.as_str(), kept.hostname.as_str()),
            ("tablet-2", "slate")
        );

        // Handed back to the device, the name is made from the hostname
        // and follows it again.
        let before = store.generation().await.unwrap();
        let auto = net
            .rename_node(Actor::Admin, a.id, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (auto.given_name.as_str(), auto.name_chosen),
            ("slate", false)
        );
        assert!(store.generation().await.unwrap() > before);
        let hostinfo = serde_json::json!({"Hostname": "phone"});
        net.update_endpoints(a.id, None, Vec::new(), Some(hostinfo), 0)
            .await
            .unwrap();
        let following = store.get_node(a.id).await.unwrap().unwrap();
        assert_eq!(following.given_name, "phone-1");
    }
}

#[tokio::test]
async fn a_node_name_must_leave_room_for_the_base_domain() {
    let (setup, user) = Setup::with_alice().await;
    let net = setup
        .key("good", Grant::user(user))
        .config(CoreConfig {
            base_domain: format!("{}.example", "b".repeat(63)).repeat(3),
            ..CoreConfig::default()
        })
        .build();
    let a = authorized(net.register(named(1, "laptop")).await.unwrap());
    assert!(
        net.rename_node(Actor::Admin, a.id, Some(&"a".repeat(40)))
            .await
            .is_ok()
    );
    let err = net
        .rename_node(Actor::Admin, a.id, Some(&"a".repeat(41)))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, CoreError::Plugin(PluginError::Invalid(why)) if why.contains("at most 255")),
        "{err}"
    );
}

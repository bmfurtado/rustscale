//! Subnet routes and exit nodes.

use super::*;

#[tokio::test]
async fn a_router_whose_key_expired_stays_listed_and_serves_nothing() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let net = Setup::on(store.clone())
        .key("good", Grant::user(user))
        .build();
    let router = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let client = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let _online = net.connect(router.id);
    let routes = ["10.1.0.0/16", "0.0.0.0/0", "::/0"];
    advertise(&net, router.id, &routes).await;
    net.set_approved_routes(Actor::Admin, router.id, &nets(&routes))
        .await
        .unwrap();
    assert_eq!(routes_seen(&net, client.id, router.id).await.len(), 3);

    // Its key runs out while it is connected, with its routes approved
    // and advertised as before.
    net.set_node_expiry(Actor::Admin, router.id, Some(SystemTime::now()))
        .await
        .unwrap();
    assert_eq!(expired_peers_of(&net, client.id).await, [router.id]);
    let map = net.netmap(client.id).await.unwrap().unwrap();
    assert!(map.routes.is_empty(), "{:?}", map.routes);
    assert!(net.serving_routes().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_route_is_served_only_once_advertised_and_approved() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(user))
            .build();
        let router = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        let client = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
        let _online = net.connect(router.id);

        // Advertised, not approved: nobody is told.
        advertise(&net, router.id, &["10.1.0.0/16", "192.168.5.0/24"]).await;
        assert!(routes_seen(&net, client.id, router.id).await.is_empty());
        assert!(routes_seen(&net, router.id, router.id).await.is_empty());

        // Approved: only the approved one, to the peer and the node itself.
        let mut changes = net.subscribe();
        changes.borrow_and_update();
        let before = store.generation().await.unwrap();
        let stored = net
            .set_approved_routes(
                Actor::Admin,
                router.id,
                &nets(&["10.1.0.0/16", "172.16.0.0/12"]),
            )
            .await
            .unwrap();
        assert_eq!(
            stored.approved_routes,
            nets(&["10.1.0.0/16", "172.16.0.0/12"])
        );
        assert!(changes.has_changed().unwrap());
        assert!(store.generation().await.unwrap() > before);
        assert_eq!(
            routes_seen(&net, client.id, router.id).await,
            nets(&["10.1.0.0/16"])
        );
        assert_eq!(
            routes_seen(&net, router.id, router.id).await,
            nets(&["10.1.0.0/16"])
        );
        assert_eq!(
            net.serving_routes().await.unwrap(),
            BTreeMap::from([(router.id, nets(&["10.1.0.0/16"]))])
        );

        // An approval given ahead takes effect when the route is advertised.
        advertise(&net, router.id, &["10.1.0.0/16", "172.16.0.0/12"]).await;
        assert_eq!(
            routes_seen(&net, client.id, router.id).await,
            nets(&["10.1.0.0/16", "172.16.0.0/12"])
        );

        // No longer advertised: no longer served, but still approved.
        advertise(&net, router.id, &[]).await;
        assert!(routes_seen(&net, client.id, router.id).await.is_empty());
        let kept = store.get_node(router.id).await.unwrap().unwrap();
        assert_eq!(
            kept.approved_routes,
            nets(&["10.1.0.0/16", "172.16.0.0/12"])
        );

        // Approval withdrawn.
        advertise(&net, router.id, &["10.1.0.0/16"]).await;
        net.set_approved_routes(Actor::Admin, router.id, &[])
            .await
            .unwrap();
        assert!(routes_seen(&net, client.id, router.id).await.is_empty());

        // Setting the same approvals again changes nothing.
        let before = store.generation().await.unwrap();
        net.set_approved_routes(Actor::Admin, router.id, &[])
            .await
            .unwrap();
        assert_eq!(store.generation().await.unwrap(), before);

        assert!(matches!(
            net.set_approved_routes(Actor::Admin, NodeId(99), &[]).await,
            Err(CoreError::Plugin(PluginError::NotFound(_)))
        ));
    }
}

#[tokio::test]
async fn approving_one_exit_route_approves_both_and_needs_no_connection() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let exit = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let client = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    advertise(&net, exit.id, &["0.0.0.0/0", "::/0", "10.9.0.0/24"]).await;

    let stored = net
        .set_approved_routes(Actor::Admin, exit.id, &nets(&["::/0"]))
        .await
        .unwrap();
    assert_eq!(stored.approved_routes, nets(&["0.0.0.0/0", "::/0"]));
    assert!(stored.is_exit_node());
    // An exit node is offered whether or not it is connected: each client
    // chooses its own. The subnet it also advertises was not approved.
    assert_eq!(
        routes_seen(&net, client.id, exit.id).await,
        nets(&["0.0.0.0/0", "::/0"])
    );

    // Listed as serving them, until its key runs out: then it is nobody's
    // peer and serves nothing.
    assert_eq!(
        net.serving_routes().await.unwrap()[&exit.id],
        nets(&["0.0.0.0/0", "::/0"])
    );
    let mut expired = net
        .plugins()
        .store
        .get_node(exit.id)
        .await
        .unwrap()
        .unwrap();
    expired.key_expiry = Some(SystemTime::now() - Duration::from_secs(1));
    net.plugins()
        .store
        .update_node(expired.clone())
        .await
        .unwrap();
    net.plugins().store.bump_generation().await.unwrap();
    assert!(net.serving_routes().await.unwrap().is_empty());
    expired.key_expiry = None;
    net.plugins().store.update_node(expired).await.unwrap();
    net.plugins().store.bump_generation().await.unwrap();

    // Approved for the exit routes but advertising neither: not an exit node.
    advertise(&net, exit.id, &["10.9.0.0/24"]).await;
    assert!(routes_seen(&net, client.id, exit.id).await.is_empty());

    // Advertising one of the two: offered to nobody, as on Tailscale.
    advertise(&net, exit.id, &["0.0.0.0/0"]).await;
    assert!(routes_seen(&net, client.id, exit.id).await.is_empty());
}

#[tokio::test]
async fn approvals_do_not_follow_a_machine_to_another_user_or_other_tags() {
    let store = Arc::new(MemoryStore::new());
    let alice = store.create_user("alice").await.unwrap().id;
    let bob = store.create_user("bob").await.unwrap().id;
    let tagged = Grant {
        tags: ["tag:router".to_owned()].into(),
        ..Grant::user(alice)
    };
    let net = Setup::on(store)
        .key("alice", Grant::user(alice))
        .key("bob", Grant::user(bob))
        .key("tagged", tagged)
        .build();
    let routes = nets(&["0.0.0.0/0", "10.0.0.0/8", "::/0"]);
    let offer = serde_json::json!({"RoutableIPs": ["10.0.0.0/8", "0.0.0.0/0", "::/0"]});
    let login = |machine: u8, node_key: u8, key: &'static str| RegisterInput {
        hostinfo: Some(offer.clone()),
        ..input(machine, node_key, Some(key))
    };

    let router = authorized(net.register(login(1, 1, "alice")).await.unwrap());
    net.set_approved_routes(Actor::Admin, router.id, &routes)
        .await
        .unwrap();
    let _online = net.connect(router.id);
    assert_eq!(net.serving_routes().await.unwrap()[&router.id], routes);

    // The same user logs in again on the machine: the approvals stay.
    let again = authorized(net.register(login(1, 2, "alice")).await.unwrap());
    assert_eq!((again.id, &again.approved_routes), (router.id, &routes));

    // Another user does: they get a node of their own, for which nothing
    // was approved, and the first user's goes on serving its routes.
    let bobs = authorized(net.register(login(1, 3, "bob")).await.unwrap());
    assert_ne!(bobs.id, router.id);
    assert_eq!(bobs.user, Some(bob));
    assert!(bobs.approved_routes.is_empty() && bobs.routes().is_empty());
    let serving = net.serving_routes().await.unwrap();
    assert_eq!(serving.keys().collect::<Vec<_>>(), [&router.id]);

    // Approvals for a user's device do not carry over when the node
    // becomes a tagged one.
    let alices = authorized(net.register(login(2, 4, "alice")).await.unwrap());
    net.set_approved_routes(Actor::Admin, alices.id, &routes)
        .await
        .unwrap();
    let _also_online = net.connect(alices.id);
    assert!(net.serving_routes().await.unwrap().contains_key(&alices.id));
    let as_router = authorized(net.register(login(2, 5, "tagged")).await.unwrap());
    assert_eq!(as_router.id, alices.id);
    assert!(as_router.approved_routes.is_empty());
    assert!(!net.serving_routes().await.unwrap().contains_key(&alices.id));
}

#[tokio::test]
async fn a_shared_subnet_is_served_by_one_connected_router_at_a_time() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let second = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let client = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
    let subnet = nets(&["10.2.0.0/16"]);
    for router in [first.id, second.id] {
        advertise(&net, router, &["10.2.0.0/16"]).await;
        net.set_approved_routes(Actor::Admin, router, &subnet)
            .await
            .unwrap();
    }
    let seen = async || {
        (
            routes_seen(&net, client.id, first.id).await,
            routes_seen(&net, client.id, second.id).await,
        )
    };

    // Nobody connected: nobody serves it.
    assert_eq!(seen().await, (vec![], vec![]));

    // The second router connects first and serves it.
    let second_online = net.connect(second.id);
    assert_eq!(seen().await, (vec![], subnet.clone()));

    // It keeps the route when the first, with the lower id, connects.
    let first_online = net.connect(first.id);
    assert_eq!(seen().await, (vec![], subnet.clone()));
    // The router standing by is told who serves the subnet it shares.
    assert_eq!(routes_seen(&net, first.id, second.id).await, subnet);
    assert!(routes_seen(&net, first.id, first.id).await.is_empty());
    // It still accepts the subnet's traffic itself, ready to take over.
    let standby = net.netmap(first.id).await.unwrap().unwrap();
    assert_eq!(standby.own_routes, subnet);

    // The route moves when its router disconnects, and stays where it
    // moved to when that router comes back.
    let mut changes = net.subscribe();
    changes.borrow_and_update();
    drop(second_online);
    tokio::time::timeout(Duration::from_secs(5), changes.changed())
        .await
        .expect("streams are woken when a router disconnects")
        .unwrap();
    assert_eq!(seen().await, (subnet.clone(), vec![]));
    let _second_online = net.connect(second.id);
    assert_eq!(seen().await, (subnet.clone(), vec![]));

    // It also moves when the router serving it loses its approval.
    net.set_approved_routes(Actor::Admin, first.id, &[])
        .await
        .unwrap();
    assert_eq!(seen().await, (vec![], subnet.clone()));
    drop(first_online);
}

/// Runs a round of probes that only the routers in `answering` answer.
async fn probe(net: &Tailnet, answering: &[&Node]) {
    let sent = Mutex::new(Vec::new());
    let round = net.probe_routers(Duration::from_secs(5), |node, id| {
        sent.lock().unwrap().push((node, id.to_owned()));
        true
    });
    let answers = async {
        // Once the round has told every router.
        tokio::task::yield_now().await;
        for (node, id) in sent.lock().unwrap().drain(..) {
            if let Some(router) = answering.iter().find(|n| n.id == node) {
                assert!(net.probe_answered(&id, &router.machine_key));
            }
        }
    };
    let (round, ()) = tokio::join!(round, answers);
    round.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_shared_subnet_moves_off_a_connected_router_that_stops_answering() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let second = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let client = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
    let subnet = nets(&["10.2.0.0/16"]);
    for router in [first.id, second.id] {
        advertise(&net, router, &["10.2.0.0/16"]).await;
        net.set_approved_routes(Actor::Admin, router, &subnet)
            .await
            .unwrap();
    }
    let seen = async || {
        (
            routes_seen(&net, client.id, first.id).await,
            routes_seen(&net, client.id, second.id).await,
        )
    };
    let _first_online = net.connect(first.id);
    let second_online = net.connect(second.id);
    let _client_online = net.connect(client.id);
    assert_eq!(seen().await, (subnet.clone(), vec![]));

    // A router is not judged by the first probe of its connection.
    probe(&net, &[]).await;
    assert!(net.unhealthy_routers().is_empty());
    assert_eq!(seen().await, (subnet.clone(), vec![]));

    // Both answer: nothing changes and nobody is woken.
    let mut changes = net.subscribe();
    changes.borrow_and_update();
    probe(&net, &[&first, &second]).await;
    assert!(!changes.has_changed().unwrap());

    // The serving router stays connected but stops answering: the
    // subnet moves to the other, and every stream is woken.
    probe(&net, &[&second]).await;
    assert_eq!(net.unhealthy_routers(), BTreeSet::from([first.id]));
    assert!(changes.has_changed().unwrap());
    assert!(net.is_online(first.id));
    assert_eq!(seen().await, (vec![], subnet.clone()));
    // It does not stand by for the subnet either.
    assert_eq!(routes_seen(&net, first.id, second.id).await, subnet);

    // It answers again: it stands by, and the subnet stays where it is.
    probe(&net, &[&first, &second]).await;
    assert!(net.unhealthy_routers().is_empty());
    assert_eq!(seen().await, (vec![], subnet.clone()));

    // A connected router that cannot even be told of its probe, because
    // it stopped reading its map stream, counts as not answering.
    let told = Mutex::new(Vec::new());
    let round = net.probe_routers(Duration::from_secs(5), |node, id| {
        told.lock().unwrap().push(id.to_owned());
        node != second.id
    });
    let answers = async {
        tokio::task::yield_now().await;
        assert!(net.probe_answered(&told.lock().unwrap()[0], &first.machine_key));
    };
    let (round, ()) = tokio::join!(round, answers);
    round.unwrap();
    assert_eq!(seen().await, (subnet.clone(), vec![]));
    probe(&net, &[&second]).await;
    assert_eq!(seen().await, (vec![], subnet.clone()));
    probe(&net, &[&first, &second]).await;

    // Neither answers: nobody serves the subnet.
    probe(&net, &[]).await;
    assert_eq!(seen().await, (vec![], vec![]));
    // The first to answer again takes it.
    probe(&net, &[&first]).await;
    assert_eq!(net.unhealthy_routers(), BTreeSet::from([second.id]));
    assert_eq!(seen().await, (subnet.clone(), vec![]));

    // A router left alone with the subnet while the other is marked is
    // still probed, and loses the subnet too when it stops answering.
    probe(&net, &[]).await;
    assert_eq!(seen().await, (vec![], vec![]));

    // Connecting anew clears the mark: the router has shown it is alive.
    drop(second_online);
    let _second_online = net.connect(second.id);
    assert_eq!(net.unhealthy_routers(), BTreeSet::from([first.id]));
    assert_eq!(seen().await, (vec![], subnet.clone()));
}

#[tokio::test(start_paused = true)]
async fn only_routers_sharing_a_subnet_are_probed() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let second = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let alone = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
    let exit = authorized(net.register(input(4, 4, Some("good"))).await.unwrap());
    let offline = authorized(net.register(input(5, 5, Some("good"))).await.unwrap());
    for (router, routes) in [
        (first.id, vec!["10.2.0.0/16", "10.3.0.0/16"]),
        (second.id, vec!["10.2.0.0/16"]),
        (alone.id, vec!["10.4.0.0/16"]),
        (exit.id, vec!["0.0.0.0/0", "::/0"]),
        (offline.id, vec!["10.2.0.0/16", "10.4.0.0/16"]),
    ] {
        advertise(&net, router, &routes).await;
        net.set_approved_routes(Actor::Admin, router, &nets(&routes))
            .await
            .unwrap();
    }
    let _online: Vec<Connection> = [first.id, second.id, alone.id, exit.id]
        .into_iter()
        .map(|node| net.connect(node))
        .collect();

    let probed = Mutex::new(BTreeSet::new());
    for _ in 0..2 {
        probed.lock().unwrap().clear();
        net.probe_routers(Duration::from_secs(5), |node, _| {
            probed.lock().unwrap().insert(node);
            true
        })
        .await
        .unwrap();
        assert_eq!(
            *probed.lock().unwrap(),
            BTreeSet::from([first.id, second.id])
        );
    }
    // Nobody answered the second round. A router that does not answer
    // loses every subnet it shares and those it has alone.
    assert_eq!(
        net.unhealthy_routers(),
        BTreeSet::from([first.id, second.id])
    );
    assert_eq!(
        net.serving_routes().await.unwrap(),
        BTreeMap::from([
            (alone.id, nets(&["10.4.0.0/16"])),
            (exit.id, nets(&["0.0.0.0/0", "::/0"])),
        ])
    );

    // A marked router that gives up its subnets is forgotten.
    net.set_approved_routes(Actor::Admin, second.id, &[])
        .await
        .unwrap();
    probe(&net, &[]).await;
    assert_eq!(net.unhealthy_routers(), BTreeSet::from([first.id]));
}

#[tokio::test(start_paused = true)]
async fn a_probe_is_answered_only_by_the_machine_it_was_sent_to() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let second = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let subnet = nets(&["10.2.0.0/16"]);
    for router in [first.id, second.id] {
        advertise(&net, router, &["10.2.0.0/16"]).await;
        net.set_approved_routes(Actor::Admin, router, &subnet)
            .await
            .unwrap();
    }
    let _first_online = net.connect(first.id);
    let _second_online = net.connect(second.id);
    probe(&net, &[&first, &second]).await;

    // The second router answers its own probe and the first one's.
    let sent = Mutex::new(Vec::new());
    let round = net.probe_routers(Duration::from_secs(5), |_, id| {
        sent.lock().unwrap().push(id.to_owned());
        true
    });
    let answers = async {
        tokio::task::yield_now().await;
        let answered: Vec<bool> = sent
            .lock()
            .unwrap()
            .iter()
            .map(|id| net.probe_answered(id, &second.machine_key))
            .collect();
        assert_eq!(answered, [false, true]);
    };
    let (round, ()) = tokio::join!(round, answers);
    round.unwrap();
    assert_eq!(net.unhealthy_routers(), BTreeSet::from([first.id]));
    // An answer that comes after the round is over counts for nothing.
    let late = sent.into_inner().unwrap();
    assert!(!net.probe_answered(&late[0], &first.machine_key));
}

/// A router without a session is not probed, so its subnets would stay
/// with it when it stops answering.
#[tokio::test]
async fn a_node_that_reconnects_while_its_old_stream_closes_keeps_its_session() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let runtime = tokio::runtime::Handle::current();
    let node = NodeId(1);
    // The two overlap in a different way each time.
    for round in 0..20_000 {
        let old = net.connect(node);
        let start = std::sync::Barrier::new(2);
        let new = std::thread::scope(|threads| {
            threads.spawn(|| {
                let _runtime = runtime.enter();
                start.wait();
                drop(old);
            });
            start.wait();
            net.connect(node)
        });
        assert!(net.is_online(node));
        assert!(net.health().session(node).is_some(), "round {round}");
        drop(new);
        assert!(net.health().session(node).is_none());
    }
}

#[tokio::test]
async fn every_stream_is_woken_when_a_subnet_moves_to_another_router() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let mut first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let second = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let client = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
    let subnet = nets(&["10.2.0.0/16"]);
    for router in [first.id, second.id] {
        advertise(&net, router, &["10.2.0.0/16"]).await;
        net.set_approved_routes(Actor::Admin, router, &subnet)
            .await
            .unwrap();
    }
    let _first_online = net.connect(first.id);
    assert_eq!(routes_seen(&net, client.id, first.id).await, subnet);
    let _second_online = net.connect(second.id);
    assert_eq!(routes_seen(&net, client.id, first.id).await, subnet);

    // Building a netmap that changes nothing wakes nobody.
    let mut changes = net.subscribe();
    changes.borrow_and_update();
    net.netmap(second.id).await.unwrap().unwrap();
    assert!(!changes.has_changed().unwrap());

    // The serving router's key runs out. Nothing announces that: the
    // first netmap built afterwards finds it, moves the subnet, and
    // wakes the streams that were not building one.
    first = net
        .plugins()
        .store
        .get_node(first.id)
        .await
        .unwrap()
        .unwrap();
    first.key_expiry = Some(SystemTime::now() - Duration::from_secs(1));
    net.plugins()
        .store
        .update_node(first.clone())
        .await
        .unwrap();
    net.plugins().store.bump_generation().await.unwrap();
    assert!(!changes.has_changed().unwrap());
    let own = net.netmap(second.id).await.unwrap().unwrap();
    assert_eq!(own.routes.get(&second.id), Some(&subnet));
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();

    // A woken stream elects the same again and wakes nobody.
    assert_eq!(routes_seen(&net, client.id, second.id).await, subnet);
    assert!(!changes.has_changed().unwrap());
}

#[tokio::test]
async fn a_route_naming_another_nodes_address_is_never_served() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let router = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let victim = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let _online = net.connect(router.id);
    let v4 = format!("{}/32", victim.ipv4.unwrap());
    let v6 = format!("{}/128", victim.ipv6.unwrap());
    let mapped = format!("::ffff:{}/128", victim.ipv4.unwrap());
    let all = [v4.as_str(), v6.as_str(), mapped.as_str(), "192.0.2.7/32"];
    advertise(&net, router.id, &all).await;
    net.set_approved_routes(Actor::Admin, router.id, &nets(&all))
        .await
        .unwrap();
    assert_eq!(
        routes_seen(&net, victim.id, router.id).await,
        nets(&["192.0.2.7/32"])
    );
}

#[tokio::test]
async fn the_policy_approves_routes_as_they_are_advertised_and_when_it_changes() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(user))
            .key(
                "router",
                Grant {
                    tags: ["tag:router".to_owned()].into(),
                    ..Grant::user(user)
                },
            )
            .policy(Arc::new(Permissive(RouteApprover::default())))
            .build();
        let approved = async |node: NodeId| {
            let node = store.get_node(node).await.unwrap().unwrap();
            node.approved_routes
        };

        // Routes a node registers with are approved at once.
        let offers = serde_json::json!({"RoutableIPs": ["10.1.0.0/16", "192.168.1.0/24"]});
        let router = authorized(
            net.register(RegisterInput {
                hostinfo: Some(offers.clone()),
                ..input(1, 1, Some("router"))
            })
            .await
            .unwrap(),
        );
        assert_eq!(router.approved_routes, nets(&["10.1.0.0/16"]));
        // The same offer from a node the policy approves nothing for.
        let plain = authorized(
            net.register(RegisterInput {
                hostinfo: Some(offers),
                ..input(2, 2, Some("good"))
            })
            .await
            .unwrap(),
        );
        assert!(plain.approved_routes.is_empty());

        // Routes advertised later are approved as they are reported, and
        // added to what an administrator approved. A route the
        // administrator dropped that the policy approves comes back with
        // the next report, as under Headscale.
        net.set_approved_routes(Actor::Admin, router.id, &nets(&["192.168.1.0/24"]))
            .await
            .unwrap();
        let all = ["10.1.0.0/16", "10.2.0.0/16", "0.0.0.0/0", "::/0"];
        advertise(&net, router.id, &all).await;
        assert_eq!(
            approved(router.id).await,
            nets(&["10.1.0.0/16", "10.2.0.0/16", "192.168.1.0/24"])
        );
        advertise(&net, plain.id, &all).await;
        assert!(approved(plain.id).await.is_empty());

        // A policy change approves what is already advertised, and wakes
        // the streams with it.
        let before = store.generation().await.unwrap();
        net.set_policy(Actor::Admin, "exits").await.unwrap();
        assert_eq!(
            approved(router.id).await,
            nets(&[
                "0.0.0.0/0",
                "10.1.0.0/16",
                "10.2.0.0/16",
                "192.168.1.0/24",
                "::/0"
            ])
        );
        assert!(store.generation().await.unwrap() > before);
        let _online = net.connect(router.id);
        assert_eq!(
            net.serving_routes().await.unwrap()[&router.id],
            nets(&["0.0.0.0/0", "10.1.0.0/16", "10.2.0.0/16", "::/0"])
        );

        // The policy stops approving exit routes: what is approved
        // stays until an administrator withdraws it, and the exit routes
        // are then not approved again.
        net.set_policy(Actor::Admin, "none").await.unwrap();
        assert_eq!(approved(router.id).await.len(), 5);
        net.set_approved_routes(Actor::Admin, router.id, &[])
            .await
            .unwrap();
        advertise(&net, router.id, &["10.2.0.0/16", "0.0.0.0/0", "::/0"]).await;
        assert_eq!(approved(router.id).await, nets(&["10.2.0.0/16"]));
        assert!(approved(plain.id).await.is_empty());
    }
}

/// Sends every node to the router named in its policy text for all that
/// router can carry, and to no other. It also claims, on every router, a
/// route none of them has.
#[derive(Debug, Default)]
struct Steerer {
    through: Mutex<Option<u64>>,
}

/// The answer of a [`Steerer`].
#[derive(Debug)]
struct Steered {
    nodes: Vec<NodeId>,
    through: Option<NodeId>,
}

impl TailnetPolicy for Steered {
    fn visible_peers(&self, node: NodeId) -> Vec<NodeId> {
        self.nodes.iter().copied().filter(|n| *n != node).collect()
    }
    fn filter_for(&self, _: NodeId) -> Vec<rustscale_types::FilterRule> {
        Vec::new()
    }
    fn peer_routes(&self, _: NodeId, routers: &[RouterRoutes]) -> BTreeMap<NodeId, Vec<IpNet>> {
        routers
            .iter()
            .map(|router| {
                let mut routes = nets(&["10.9.0.0/16"]);
                if Some(router.node) == self.through {
                    routes.extend(router.serving.iter().chain(&router.standby));
                }
                (router.node, routes)
            })
            .collect()
    }
}

impl Differs for Steerer {
    fn set_policy(&self, policy: Option<&str>) {
        *self.through.lock().unwrap() = policy.map(|id| id.parse().unwrap());
    }
    fn evaluate(&self, tailnet: TailnetView<'_>) -> Arc<dyn TailnetPolicy> {
        Arc::new(Steered {
            nodes: tailnet.nodes.iter().map(|n| n.id).collect(),
            through: self.through.lock().unwrap().map(NodeId),
        })
    }
}

#[tokio::test]
async fn the_policy_can_send_a_node_to_a_router_standing_by() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(user))
            .policy(Arc::new(Permissive(Steerer::default())))
            .build();
        let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        let second = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
        let client = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
        let subnet = nets(&["10.2.0.0/16"]);
        for router in [first.id, second.id] {
            advertise(&net, router, &["10.2.0.0/16"]).await;
            net.set_approved_routes(Actor::Admin, router, &subnet)
                .await
                .unwrap();
        }
        let seen = async || {
            (
                routes_seen(&net, client.id, first.id).await,
                routes_seen(&net, client.id, second.id).await,
            )
        };
        let first_online = net.connect(first.id);
        let second_online = net.connect(second.id);

        // The first router serves the subnet and the second stands by.
        // The policy sends the client to either, and the route it makes
        // up for both is on neither.
        net.set_policy(Actor::Admin, &first.id.0.to_string())
            .await
            .unwrap();
        assert_eq!(seen().await, (subnet.clone(), vec![]));
        net.set_policy(Actor::Admin, &second.id.0.to_string())
            .await
            .unwrap();
        assert_eq!(seen().await, (vec![], subnet.clone()));

        // Each router is still told what it serves itself, whatever the
        // policy says of it to others.
        assert_eq!(routes_seen(&net, first.id, first.id).await, subnet);
        assert!(routes_seen(&net, second.id, second.id).await.is_empty());

        // A router that cannot carry the subnet now is nobody's way to
        // it: the client is not sent to one that disconnected, nor to
        // one whose key ran out.
        drop(second_online);
        assert_eq!(seen().await, (vec![], vec![]));
        let _second_online = net.connect(second.id);
        assert_eq!(seen().await, (vec![], subnet.clone()));
        net.set_node_expiry(
            Actor::Admin,
            second.id,
            Some(SystemTime::now() - Duration::from_secs(1)),
        )
        .await
        .unwrap();
        assert_eq!(seen().await, (vec![], vec![]));
        drop(first_online);
    }
}

#[tokio::test]
async fn the_policy_approves_no_routes_for_a_device_until_the_device_is_approved() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store.clone());
    let router = |approves_device| Grant {
        tags: ["tag:router".to_owned()].into(),
        approves_device,
        ..Grant::user(user)
    };
    plugins.auth = vec![
        Arc::new(KeyAuth {
            key: "good",
            grant: router(false),
        }),
        Arc::new(KeyAuth {
            key: "approving",
            grant: router(true),
        }),
    ];
    // Approves a tagged node's routes inside 10.0.0.0/8, and fails the
    // test if asked about a node that is not in its view.
    plugins.policy = Some(Arc::new(Permissive(RouteApprover::default())));
    let net = Tailnet::new(plugins);
    net.set_device_approval(Actor::Admin, true).await.unwrap();
    let approved_routes = async |node: NodeId| {
        let node = store.get_node(node).await.unwrap().unwrap();
        node.approved_routes
    };
    let offers = serde_json::json!({"RoutableIPs": ["10.1.0.0/16"]});
    let join = |machine: u8, key: &'static str| {
        net.register(RegisterInput {
            hostinfo: Some(offers.clone()),
            ..input(machine, machine, Some(key))
        })
    };

    // A waiting router gets nothing approved: not as it registers, not
    // as it advertises, not as it comes back, not as the policy changes.
    let waiting = authorized(join(1, "good").await.unwrap());
    assert!(!waiting.approved && waiting.approved_routes.is_empty());
    advertise(&net, waiting.id, &["10.1.0.0/16", "10.2.0.0/16"]).await;
    authorized(net.register(input(1, 1, None)).await.unwrap());
    net.set_policy(Actor::Admin, "exits").await.unwrap();
    assert!(approved_routes(waiting.id).await.is_empty());

    // The policy is asked once an administrator approves the device.
    let let_in = net
        .set_node_approval(Actor::Admin, waiting.id, true)
        .await
        .unwrap();
    let expected = nets(&["10.1.0.0/16", "10.2.0.0/16"]);
    assert_eq!(let_in.unwrap().approved_routes, expected);
    assert_eq!(approved_routes(waiting.id).await, expected);

    // And for a waiting device that a key approves.
    let second = authorized(join(2, "good").await.unwrap());
    assert!(second.approved_routes.is_empty());
    let rejoined = authorized(
        net.register(RegisterInput {
            hostinfo: Some(offers.clone()),
            ..input(2, 9, Some("approving"))
        })
        .await
        .unwrap(),
    );
    assert_eq!((rejoined.id, rejoined.approved), (second.id, true));
    assert_eq!(rejoined.approved_routes, nets(&["10.1.0.0/16"]));
}

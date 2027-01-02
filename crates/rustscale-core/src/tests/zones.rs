//! DNS zones: what nodes in them are called and told.

use super::*;

const BASE: &str = "ts.example.com";

fn config() -> CoreConfig {
    CoreConfig {
        base_domain: BASE.into(),
        ..CoreConfig::default()
    }
}

/// A tailnet on each store, with the zones `lisbon` and `porto`.
async fn tailnets() -> Vec<Tailnet> {
    let mut nets = Vec::new();
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(store)
            .key("good", Grant::user(user))
            .config(config())
            .build();
        assert!(net.create_zone(Actor::Admin, "lisbon").await.unwrap());
        assert!(net.create_zone(Actor::Admin, "porto").await.unwrap());
        nets.push(net);
    }
    nets
}

async fn join(net: &Tailnet, machine: u8, hostname: &str) -> Node {
    authorized(net.register(named(machine, hostname)).await.unwrap())
}

async fn place(net: &Tailnet, node: &Node, zone: Option<&str>) -> Node {
    net.set_node_zone(Actor::Admin, node.id, zone)
        .await
        .unwrap()
        .unwrap()
}

fn conflict<T: std::fmt::Debug>(result: CoreResult<T>, part: &str) {
    assert!(
        matches!(&result, Err(CoreError::Plugin(PluginError::Conflict(why))) if why.contains(part)),
        "{result:?}"
    );
}

#[tokio::test]
async fn each_zone_has_names_of_its_own() {
    for net in tailnets().await {
        let a = join(&net, 1, "nas").await;
        let b = join(&net, 2, "nas").await;
        let laptop = join(&net, 3, "laptop").await;
        assert_eq!(b.given_name, "nas-1");

        // The name is made again for the zone, where `nas` is free.
        let a = place(&net, &a, Some("lisbon")).await;
        let b = place(&net, &b, Some("porto")).await;
        assert_eq!(
            [a.short_name(), b.short_name()],
            ["nas.lisbon", "nas.porto"]
        );
        let map = net.netmap(laptop.id).await.unwrap().unwrap();
        let mut peers: Vec<_> = map.peers.iter().map(|(peer, _)| map.fqdn(peer)).collect();
        peers.sort();
        assert_eq!(
            peers,
            ["nas.lisbon.ts.example.com", "nas.porto.ts.example.com"]
        );

        // A third `nas` outside any zone has the name to itself; in a
        // zone that has one it is numbered, and back out it is not.
        let c = join(&net, 4, "nas").await;
        assert_eq!(c.short_name(), "nas");
        let c = place(&net, &c, Some("porto")).await;
        assert_eq!(c.short_name(), "nas-1.porto");
        let c = place(&net, &c, None).await;
        assert_eq!(c.short_name(), "nas");

        // A device that changes its hostname, or logs in again, stays in
        // its zone and is named within it.
        let hostinfo = serde_json::json!({"Hostname": "laptop"});
        net.update_endpoints(a.id, None, Vec::new(), Some(hostinfo), 0)
            .await
            .unwrap();
        let map = net.netmap(a.id).await.unwrap().unwrap();
        assert_eq!(map.node.short_name(), "laptop.lisbon");
        let again = RegisterInput {
            node_key: NodeKey::from_bytes([101; 32]),
            ..named(1, "nas")
        };
        let again = authorized(net.register(again).await.unwrap());
        assert_eq!((again.id, again.short_name()), (a.id, "nas.lisbon".into()));
    }
}

#[tokio::test]
async fn a_chosen_name_moves_to_a_zone_or_the_move_is_refused() {
    for net in tailnets().await {
        let a = join(&net, 1, "one").await;
        let b = join(&net, 2, "two").await;
        net.rename_node(Actor::Admin, a.id, Some("nas"))
            .await
            .unwrap();
        let moved = place(&net, &a, Some("lisbon")).await;
        assert_eq!(
            (moved.short_name().as_str(), moved.name_chosen),
            ("nas.lisbon", true)
        );

        // Free outside the zone, taken inside it.
        net.rename_node(Actor::Admin, b.id, Some("nas"))
            .await
            .unwrap();
        conflict(
            net.set_node_zone(Actor::Admin, b.id, Some("lisbon")).await,
            "another node",
        );
        let b = place(&net, &b, Some("porto")).await;
        assert_eq!(b.short_name(), "nas.porto");
        let c = place(&net, &join(&net, 3, "three").await, Some("porto")).await;
        conflict(
            net.rename_node(Actor::Admin, c.id, Some("nas")).await,
            "another node",
        );
        net.rename_node(Actor::Admin, c.id, Some("one"))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_node_in_a_zone_is_told_of_its_zone_first_and_answers_for_the_rest() {
    for net in tailnets().await {
        let nas = join(&net, 1, "nas").await;
        let laptop = join(&net, 2, "laptop").await;
        let before = net.netmap(laptop.id).await.unwrap().unwrap().dns;
        assert!(!before.routes.contains_key(BASE));
        let mut woken = net.subscribe();
        woken.mark_unchanged();
        place(&net, &nas, Some("lisbon")).await;
        assert!(woken.has_changed().unwrap());

        let dns = net.netmap(nas.id).await.unwrap().unwrap().dns;
        assert_eq!(dns.search_domains, ["lisbon.ts.example.com", BASE]);
        assert_eq!(dns.routes.get(BASE), Some(&Vec::new()));
        // Nothing changes for a node in no zone.
        assert_eq!(net.netmap(laptop.id).await.unwrap().unwrap().dns, before);

        // Without MagicDNS nobody answers for the zone.
        net.change_dns(Actor::Admin, |_| DnsChoices {
            magic_dns: Some(false),
            ..DnsChoices::default()
        })
        .await
        .unwrap();
        let map = net.netmap(nas.id).await.unwrap().unwrap();
        assert!(map.dns.search_domains.is_empty() && map.dns.routes.is_empty());
        assert_eq!(map.fqdn(&map.node), "nas.lisbon.ts.example.com");
    }
}

#[tokio::test]
async fn zones_are_created_and_deleted() {
    for net in tailnets().await {
        assert!(!net.create_zone(Actor::Admin, "porto").await.unwrap());
        for bad in ["", "Porto", "a.b", "-a", "a-", "a b", &"z".repeat(64)] {
            assert!(
                matches!(
                    net.create_zone(Actor::Admin, bad).await,
                    Err(CoreError::Plugin(PluginError::Invalid(_)))
                ),
                "{bad:?}"
            );
        }
        // No device directly under the base domain is called like a zone.
        let porto = join(&net, 1, "porto").await;
        assert_eq!(porto.given_name, "porto-1");
        conflict(
            net.rename_node(Actor::Admin, porto.id, Some("porto")).await,
            "DNS zone",
        );
        let faro = join(&net, 2, "faro").await;
        conflict(
            net.create_zone(Actor::Admin, "faro").await,
            "rename it first",
        );
        // Inside a zone it may be.
        let faro = place(&net, &faro, Some("porto")).await;
        assert!(net.create_zone(Actor::Admin, "faro").await.unwrap());
        assert_eq!(faro.short_name(), "faro.porto");

        conflict(
            net.delete_zone(Actor::Admin, "porto").await,
            "move them out",
        );
        assert!(matches!(
            net.set_node_zone(Actor::Admin, faro.id, Some("braga"))
                .await,
            Err(CoreError::Plugin(PluginError::NotFound(_)))
        ));
        assert!(
            net.set_node_zone(Actor::Admin, NodeId(99), None)
                .await
                .unwrap()
                .is_none()
        );
        let out = place(&net, &faro, None).await;
        assert_eq!(out.short_name(), "faro-1", "faro is a zone now");
        assert!(net.delete_zone(Actor::Admin, "porto").await.unwrap());
        assert!(!net.delete_zone(Actor::Admin, "porto").await.unwrap());
        let zones: Vec<_> = net.zones().await.unwrap().into_iter().collect();
        assert_eq!(zones, ["faro", "lisbon"]);
    }
}

#[tokio::test]
async fn a_zone_and_the_base_domain_leave_room_for_names() {
    let (setup, _) = Setup::with_alice().await;
    let net = setup
        .config(CoreConfig {
            base_domain: format!("{}.{}.com", "b".repeat(63), "c".repeat(63)),
            ..CoreConfig::default()
        })
        .build();
    assert!(
        net.create_zone(Actor::Admin, &"z".repeat(57))
            .await
            .unwrap()
    );
    let err = net
        .create_zone(Actor::Admin, &"z".repeat(58))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("at most 189"), "{err}");
}

#[tokio::test]
async fn names_in_a_zone_keep_clear_of_its_dns_records() {
    for net in tailnets().await {
        net.set_extra_records(vec![crate::DnsRecord {
            name: "grafana.lisbon.ts.example.com".into(),
            addr: "100.64.0.9".parse().unwrap(),
        }]);
        let node = join(&net, 1, "grafana").await;
        assert_eq!(node.short_name(), "grafana");
        let node = place(&net, &node, Some("lisbon")).await;
        assert_eq!(node.short_name(), "grafana-1.lisbon");
        let node = place(&net, &node, Some("porto")).await;
        assert_eq!(node.short_name(), "grafana.porto");
        net.rename_node(Actor::Admin, node.id, Some("grafana"))
            .await
            .unwrap();
        conflict(
            net.set_node_zone(Actor::Admin, node.id, Some("lisbon"))
                .await,
            "DNS record",
        );
    }
}

#[tokio::test]
async fn a_zone_has_no_nameservers() {
    let split = |domain: &str| DnsChoices {
        split: Some(
            [(
                domain.to_owned(),
                vec![Resolver::from(ResolverAddr::Ip(
                    "10.0.0.53".parse().unwrap(),
                ))],
            )]
            .into(),
        ),
        ..DnsChoices::default()
    };
    for net in tailnets().await {
        let refused = net
            .change_dns(Actor::Admin, |_| split("porto.ts.example.com"))
            .await;
        assert!(
            matches!(&refused, Err(CoreError::UnusableDns(why)) if why.contains("DNS zone")),
            "{refused:?}"
        );
        net.change_dns(Actor::Admin, |_| split("faro.ts.example.com"))
            .await
            .unwrap();
        conflict(net.create_zone(Actor::Admin, "faro").await, "nameservers");
    }
    // The configuration file gives a zone nameservers after it was made:
    // MagicDNS keeps answering for it.
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let build = |dns| {
        Setup::on(store.clone())
            .key("good", Grant::user(user))
            .config(CoreConfig { dns, ..config() })
            .build()
    };
    let net = build(DnsChoices::default());
    net.create_zone(Actor::Admin, "lisbon").await.unwrap();
    let nas = join(&net, 1, "nas").await;
    place(&net, &nas, Some("lisbon")).await;
    let net = build(split("lisbon.ts.example.com"));
    let dns = net.netmap(nas.id).await.unwrap().unwrap().dns;
    assert!(!dns.routes.contains_key("lisbon.ts.example.com"), "{dns:?}");
    // It does not stand in the way of other changes.
    net.change_dns(Actor::Admin, |_| DnsChoices {
        search_domains: Some(vec!["corp.example.com".into()]),
        ..DnsChoices::default()
    })
    .await
    .unwrap();
}

/// A network with the zone `lisbon` whose keys each grant what is said,
/// on the authority of alice, who is a network admin.
async fn with_keys(store: Arc<dyn Store>) -> (Tailnet, UserId) {
    let alice = store.create_user("alice").await.unwrap().id;
    store
        .set_user_role(alice, Role::NetworkAdmin)
        .await
        .unwrap();
    let placing = |zone: &str| Grant {
        zone: Some(zone.into()),
        ..Grant::user(alice)
    };
    let net = Setup::on(store)
        .key("plain", Grant::user(alice))
        .key("lisbon", placing("lisbon"))
        .key("nowhere", placing("nowhere"))
        .config(config())
        .build();
    assert!(net.create_zone(Actor::Admin, "lisbon").await.unwrap());
    (net, alice)
}

/// `machine` logs in with `key` and a node key it did not have before.
async fn log_in(net: &Tailnet, machine: u8, node_key: u8, key: &str) -> RegisterOutcome {
    let input = RegisterInput {
        node_key: NodeKey::from_bytes([node_key; 32]),
        auth_key: Some(key.into()),
        ..named(machine, "nas")
    };
    net.register(input).await.unwrap()
}

fn denied(outcome: RegisterOutcome, part: &str) {
    assert!(
        matches!(&outcome, RegisterOutcome::Denied { reason } if reason.contains(part)),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_key_places_the_devices_that_join_with_it() {
    for store in both_stores() {
        let (net, alice) = with_keys(store).await;
        let outside = authorized(log_in(&net, 1, 101, "plain").await);
        let inside = authorized(log_in(&net, 2, 102, "lisbon").await);
        assert_eq!(
            [outside.short_name(), inside.short_name()],
            ["nas", "nas.lisbon"]
        );
        let map = net.netmap(inside.id).await.unwrap().unwrap();
        assert_eq!(map.fqdn(&map.node), "nas.lisbon.ts.example.com");

        // A device that logs in again is placed by the key it does so
        // with, and one without a zone leaves it where it is.
        let moved = authorized(log_in(&net, 1, 111, "lisbon").await);
        assert_eq!(
            (moved.id, moved.short_name()),
            (outside.id, "nas-1.lisbon".into())
        );
        let stays = authorized(log_in(&net, 1, 121, "plain").await);
        assert_eq!(stays.short_name(), "nas-1.lisbon");

        // A chosen name is not changed behind the administrator's back.
        place(&net, &moved, None).await;
        net.rename_node(Actor::Admin, moved.id, Some("nas"))
            .await
            .unwrap();
        denied(log_in(&net, 1, 131, "lisbon").await, "\"nas\"");
        net.rename_node(Actor::Admin, moved.id, Some("store"))
            .await
            .unwrap();
        let moved = authorized(log_in(&net, 1, 131, "lisbon").await);
        assert_eq!(moved.short_name(), "store.lisbon");

        denied(log_in(&net, 3, 103, "nowhere").await, "no DNS zone");
        // The key places devices for as long as its creator may.
        net.set_user_role(Actor::Admin, alice, Role::ItAdmin)
            .await
            .unwrap();
        denied(log_in(&net, 3, 103, "lisbon").await, "may not place");
        authorized(log_in(&net, 3, 103, "plain").await);
    }
}

#[tokio::test]
async fn a_key_has_a_zone_only_its_creator_may_place_devices_in() {
    let key = |prefix: &str, created_by, zone: &str| rustscale_plugin_api::NewAuthKey {
        prefix: prefix.into(),
        secret_hash: [1; 32],
        user: None,
        created_by,
        reusable: true,
        ephemeral: false,
        tags: BTreeSet::from(["tag:ci".to_owned()]),
        created_at: SystemTime::now(),
        expires_at: None,
        preapproved: false,
        description: String::new(),
        zone: Some(zone.into()),
    };
    let invalid = |result: CoreResult<rustscale_types::AuthKey>, part: &str| {
        assert!(
            matches!(&result, Err(CoreError::Plugin(PluginError::Invalid(why))) if why.contains(part)),
            "{result:?}"
        );
    };
    for store in both_stores() {
        let (net, alice) = with_keys(store).await;
        let by = Actor::User(alice);
        let create = |by, key| net.create_auth_key(by, None, key);
        invalid(create(by, key("a", by, "porto")).await, "no DNS zone");
        net.set_user_role(Actor::Admin, alice, Role::ItAdmin)
            .await
            .unwrap();
        invalid(create(by, key("b", by, "lisbon")).await, "may not place");
        // Nor does it help to have the administrator make it in their name.
        invalid(
            create(Actor::Admin, key("c", by, "lisbon")).await,
            "may not place",
        );
        net.set_user_role(Actor::Admin, alice, Role::NetworkAdmin)
            .await
            .unwrap();
        let made = create(by, key("d", by, "lisbon")).await.unwrap();
        assert_eq!(made.zone.as_deref(), Some("lisbon"));

        // The zone stays while a key that works has it.
        conflict(net.delete_zone(Actor::Admin, "lisbon").await, "auth key");
        assert!(net.revoke_auth_key(by, made.id).await.unwrap());
        assert!(net.delete_zone(Actor::Admin, "lisbon").await.unwrap());
    }
}

#[tokio::test]
async fn a_zone_the_policy_names_is_not_deleted() {
    for store in both_stores() {
        let net = Setup::on(store)
            .policy(Arc::new(WordPolicy::default()))
            .config(config())
            .build();
        let refused = net.set_policy(Actor::Admin, "lisbon").await;
        assert!(
            matches!(&refused, Err(CoreError::Plugin(PluginError::Invalid(_)))),
            "{refused:?}"
        );
        assert!(net.create_zone(Actor::Admin, "lisbon").await.unwrap());
        assert!(net.create_zone(Actor::Admin, "porto").await.unwrap());
        net.set_policy(Actor::Admin, "lisbon").await.unwrap();
        conflict(net.delete_zone(Actor::Admin, "lisbon").await, "policy");
        assert!(net.delete_zone(Actor::Admin, "porto").await.unwrap());
        net.set_policy(Actor::Admin, "open").await.unwrap();
        assert!(net.delete_zone(Actor::Admin, "lisbon").await.unwrap());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_is_refused_if_its_zone_goes_while_it_is_judged() {
    for store in both_stores() {
        let engine = Arc::new(WordPolicy::default());
        let net = Setup::on(store)
            .policy(engine.clone())
            .config(config())
            .build();
        assert!(net.create_zone(Actor::Admin, "lisbon").await.unwrap());
        *engine.loses_lisbon.lock().unwrap() = Some(net.clone());
        let refused = net.set_policy(Actor::Admin, "lisbon").await;
        assert!(
            matches!(&refused, Err(CoreError::Plugin(PluginError::Invalid(_)))),
            "{refused:?}"
        );
        assert_eq!(net.policy().await.unwrap(), None);
    }
}

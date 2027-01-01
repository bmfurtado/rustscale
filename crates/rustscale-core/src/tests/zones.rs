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
        assert!(net.create_zone("lisbon").await.unwrap());
        assert!(net.create_zone("porto").await.unwrap());
        nets.push(net);
    }
    nets
}

async fn join(net: &Tailnet, machine: u8, hostname: &str) -> Node {
    authorized(net.register(named(machine, hostname)).await.unwrap())
}

async fn place(net: &Tailnet, node: &Node, zone: Option<&str>) -> Node {
    net.set_node_zone(node.id, zone).await.unwrap().unwrap()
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
        net.rename_node(a.id, Some("nas")).await.unwrap();
        let moved = place(&net, &a, Some("lisbon")).await;
        assert_eq!(
            (moved.short_name().as_str(), moved.name_chosen),
            ("nas.lisbon", true)
        );

        // Free outside the zone, taken inside it.
        net.rename_node(b.id, Some("nas")).await.unwrap();
        conflict(
            net.set_node_zone(b.id, Some("lisbon")).await,
            "another node",
        );
        let b = place(&net, &b, Some("porto")).await;
        assert_eq!(b.short_name(), "nas.porto");
        let c = place(&net, &join(&net, 3, "three").await, Some("porto")).await;
        conflict(net.rename_node(c.id, Some("nas")).await, "another node");
        net.rename_node(c.id, Some("one")).await.unwrap();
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
        net.change_dns(|_| DnsChoices {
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
        assert!(!net.create_zone("porto").await.unwrap());
        for bad in ["", "Porto", "a.b", "-a", "a-", "a b", &"z".repeat(64)] {
            assert!(
                matches!(
                    net.create_zone(bad).await,
                    Err(CoreError::Plugin(PluginError::Invalid(_)))
                ),
                "{bad:?}"
            );
        }
        // No device directly under the base domain is called like a zone.
        let porto = join(&net, 1, "porto").await;
        assert_eq!(porto.given_name, "porto-1");
        conflict(net.rename_node(porto.id, Some("porto")).await, "DNS zone");
        let faro = join(&net, 2, "faro").await;
        conflict(net.create_zone("faro").await, "rename it first");
        // Inside a zone it may be.
        let faro = place(&net, &faro, Some("porto")).await;
        assert!(net.create_zone("faro").await.unwrap());
        assert_eq!(faro.short_name(), "faro.porto");

        conflict(net.delete_zone("porto").await, "move them out");
        assert!(matches!(
            net.set_node_zone(faro.id, Some("braga")).await,
            Err(CoreError::Plugin(PluginError::NotFound(_)))
        ));
        assert!(net.set_node_zone(NodeId(99), None).await.unwrap().is_none());
        let out = place(&net, &faro, None).await;
        assert_eq!(out.short_name(), "faro-1", "faro is a zone now");
        assert!(net.delete_zone("porto").await.unwrap());
        assert!(!net.delete_zone("porto").await.unwrap());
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
    assert!(net.create_zone(&"z".repeat(57)).await.unwrap());
    let err = net.create_zone(&"z".repeat(58)).await.unwrap_err();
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
        net.rename_node(node.id, Some("grafana")).await.unwrap();
        conflict(
            net.set_node_zone(node.id, Some("lisbon")).await,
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
                vec![Resolver::Ip("10.0.0.53".parse().unwrap())],
            )]
            .into(),
        ),
        ..DnsChoices::default()
    };
    for net in tailnets().await {
        let refused = net.change_dns(|_| split("porto.ts.example.com")).await;
        assert!(
            matches!(&refused, Err(CoreError::UnusableDns(why)) if why.contains("DNS zone")),
            "{refused:?}"
        );
        net.change_dns(|_| split("faro.ts.example.com"))
            .await
            .unwrap();
        conflict(net.create_zone("faro").await, "nameservers");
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
    net.create_zone("lisbon").await.unwrap();
    let nas = join(&net, 1, "nas").await;
    place(&net, &nas, Some("lisbon")).await;
    let net = build(split("lisbon.ts.example.com"));
    let dns = net.netmap(nas.id).await.unwrap().unwrap().dns;
    assert!(!dns.routes.contains_key("lisbon.ts.example.com"), "{dns:?}");
    // It does not stand in the way of other changes.
    net.change_dns(|_| DnsChoices {
        search_domains: Some(vec!["corp.example.com".into()]),
        ..DnsChoices::default()
    })
    .await
    .unwrap();
}

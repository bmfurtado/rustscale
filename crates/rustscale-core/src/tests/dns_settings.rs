//! The DNS settings clients are sent.

use super::*;

#[tokio::test]
async fn netmap_carries_dns_settings_only_with_magic_dns() {
    let config = |magic_dns| CoreConfig {
        base_domain: "ts.example.com".into(),
        dns: DnsChoices {
            magic_dns: Some(magic_dns),
            ..DnsChoices::default()
        },
        ..CoreConfig::default()
    };
    for magic_dns in [true, false] {
        let (setup, user) = Setup::with_alice().await;
        let net = setup
            .key("good", Grant::user(user))
            .config(config(magic_dns))
            .build();
        let node = authorized(net.register(named(1, "laptop")).await.unwrap());
        let map = net.netmap(node.id).await.unwrap().unwrap();
        // The name is the same either way; only whether clients resolve it differs.
        assert_eq!(map.fqdn(&map.node), "laptop.ts.example.com");
        let search: &[&str] = if magic_dns { &["ts.example.com"] } else { &[] };
        assert_eq!(map.dns.magic_dns, magic_dns);
        assert_eq!(map.dns.search_domains, search);
    }
}

#[tokio::test]
async fn replaced_extra_records_reach_netmaps_and_wake_streams() {
    let record = |name: &str, addr: &str| crate::DnsRecord {
        name: name.into(),
        addr: addr.parse().unwrap(),
    };
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    })];
    let configured = vec![record("grafana.example.com", "100.64.0.9")];
    let config = CoreConfig {
        extra_records: configured.clone(),
        ..CoreConfig::default()
    };
    let net = Tailnet::with_config(plugins, config);
    let node = authorized(net.register(named(1, "laptop")).await.unwrap());
    let sent = |net: &Tailnet| {
        let net = net.clone();
        async move {
            net.netmap(node.id)
                .await
                .unwrap()
                .unwrap()
                .dns
                .extra_records
        }
    };
    assert_eq!(sent(&net).await, configured);

    let mut rx = net.subscribe();
    rx.mark_unchanged();
    // The same records again change nothing and wake nobody.
    assert!(!net.set_extra_records(configured.clone()));
    assert!(!rx.has_changed().unwrap());

    let replaced = vec![
        record("grafana.example.com", "100.64.0.10"),
        record("wiki.example.com", "fd7a:115c:a1e0::9"),
    ];
    assert!(net.set_extra_records(replaced.clone()));
    assert!(rx.has_changed().unwrap());
    assert_eq!(sent(&net).await, replaced);

    assert!(net.set_extra_records(Vec::new()));
    assert_eq!(sent(&net).await, []);
}

/// A store kept across restarts, and what a server with `dns` in its
/// configuration file makes of it.
fn restarted(store: &Arc<MemoryStore>, user: UserId, dns: DnsChoices) -> Tailnet {
    Setup::on(store.clone())
        .key("good", Grant::user(user))
        .config(CoreConfig {
            base_domain: "ts.example.com".into(),
            dns,
            ..CoreConfig::default()
        })
        .build()
}

#[tokio::test]
async fn dns_settings_the_file_leaves_open_are_changed_and_kept() {
    let ip = |s: &str| Resolver::from(ResolverAddr::Ip(s.parse().unwrap()));
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let net = restarted(&store, user, DnsChoices::default());
    let node = authorized(net.register(named(1, "laptop")).await.unwrap());
    let sent = async |net: &Tailnet| net.netmap(node.id).await.unwrap().unwrap().dns;
    assert!(sent(&net).await.magic_dns);

    // A change reaches netmaps and wakes the streams.
    let mut rx = net.subscribe();
    rx.mark_unchanged();
    let chosen = DnsChoices {
        nameservers: Some(vec![ip("9.9.9.9")]),
        search_domains: Some(vec!["corp.example.com".into()]),
        ..DnsChoices::default()
    };
    let (now, changed) = net
        .change_dns(Actor::Admin, |_| chosen.clone())
        .await
        .unwrap();
    assert!(changed);
    assert_eq!(now, net.dns_settings().await.unwrap());
    assert!(rx.has_changed().unwrap());
    assert_eq!(sent(&net).await.resolvers, [ip("9.9.9.9")]);
    assert_eq!(
        sent(&net).await.search_domains,
        ["ts.example.com", "corp.example.com"]
    );

    // The same again changes nothing and wakes nobody. Nor does naming
    // what is so by default.
    rx.mark_unchanged();
    for same in [
        chosen,
        DnsChoices {
            magic_dns: Some(true),
            override_local_dns: Some(true),
            ..DnsChoices::default()
        },
    ] {
        let (after, changed) = net.change_dns(Actor::Admin, |_| same).await.unwrap();
        assert!(!changed);
        assert_eq!(after, now);
        assert!(!rx.has_changed().unwrap());
    }

    // The file comes to say something about one of them: it wins, and
    // the other stays as it was chosen.
    let fixed = DnsChoices {
        nameservers: Some(vec![ip("1.1.1.1")]),
        ..DnsChoices::default()
    };
    let net = restarted(&store, user, fixed);
    let map = sent(&net).await;
    assert_eq!(map.resolvers, [ip("1.1.1.1")]);
    assert_eq!(map.search_domains, ["ts.example.com", "corp.example.com"]);
    // It cannot be given another value, and nothing asked for along
    // with that is done. Its own value is no change.
    let ask = |nameserver: &str| DnsChoices {
        nameservers: Some(vec![ip(nameserver)]),
        search_domains: Some(Vec::new()),
        ..DnsChoices::default()
    };
    let refused = net
        .change_dns(Actor::Admin, |_| ask("9.9.9.9"))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, CoreError::FixedInConfig("dns.nameservers.global")),
        "{refused}"
    );
    assert_eq!(sent(&net).await, map);
    net.change_dns(Actor::Admin, |_| ask("1.1.1.1"))
        .await
        .unwrap();
    assert_eq!(sent(&net).await.search_domains, ["ts.example.com"]);

    // Out of the file again, it is what was chosen last.
    let net = restarted(&store, user, DnsChoices::default());
    assert_eq!(sent(&net).await.resolvers, [ip("9.9.9.9")]);
}

#[tokio::test]
async fn the_base_domain_has_no_nameservers_while_clients_answer_for_it() {
    let own = DnsChoices {
        split: Some(
            [(
                "ts.example.com".to_owned(),
                vec!["10.0.0.53".to_owned().into()],
            )]
            .into(),
        ),
        ..DnsChoices::default()
    };
    let magic = |on| DnsChoices {
        magic_dns: Some(on),
        ..DnsChoices::default()
    };
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let net = restarted(&store, user, DnsChoices::default());
    let refused = net
        .change_dns(Actor::Admin, |_| own.clone())
        .await
        .unwrap_err();
    assert!(matches!(refused, CoreError::UnusableDns(_)), "{refused}");
    // Without MagicDNS it may, and MagicDNS cannot be turned on then.
    net.change_dns(Actor::Admin, |_| magic(false))
        .await
        .unwrap();
    net.change_dns(Actor::Admin, |_| own).await.unwrap();
    assert_eq!(net.dns_settings().await.unwrap().split.len(), 1);
    let refused = net
        .change_dns(Actor::Admin, |_| magic(true))
        .await
        .unwrap_err();
    assert!(matches!(refused, CoreError::UnusableDns(_)), "{refused}");

    // The file can turn it on. The domain is passed over, and does not
    // get in the way of other changes.
    let net = restarted(&store, user, magic(true));
    assert!(net.dns_settings().await.unwrap().split.is_empty());
    let (now, _) = net
        .change_dns(Actor::Admin, |_| DnsChoices {
            search_domains: Some(vec!["corp.example.com".into()]),
            ..DnsChoices::default()
        })
        .await
        .unwrap();
    assert!(now.split.is_empty());
    assert_eq!(now.search_domains, ["corp.example.com"]);
}

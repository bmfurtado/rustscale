use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustscale_plugin_api::{Grant, StaticDerpSource, async_trait};
use rustscale_store_memory::MemoryStore;
use rustscale_types::{DerpRegion, MachineKey, NodeKey, ProviderIdentity, UserId, UserProfile};

use super::*;

/// Authorizes requests carrying a specific key for a user.
#[derive(Debug)]
struct KeyAuth {
    key: &'static str,
    grant: Grant,
}

#[async_trait]
impl AuthProvider for KeyAuth {
    fn name(&self) -> &'static str {
        "test-key"
    }

    async fn authenticate(
        &self,
        _: &StateCtx<'_>,
        r: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        Ok(match r.auth_key.as_deref() {
            Some(k) if k == self.key => AuthDecision::Authorized(self.grant.clone()),
            _ => AuthDecision::NotHandled,
        })
    }
}

#[derive(Debug)]
struct Interactive;

#[async_trait]
impl AuthProvider for Interactive {
    fn name(&self) -> &'static str {
        "test-interactive"
    }

    async fn authenticate(
        &self,
        _: &StateCtx<'_>,
        _: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        Ok(AuthDecision::Interactive {
            url: "https://login.example/abc".into(),
        })
    }
}

fn request(auth_key: Option<&str>) -> RegistrationRequest {
    RegistrationRequest {
        machine_key: MachineKey::from_bytes([1; 32]),
        node_key: NodeKey::from_bytes([2; 32]),
        hostname: "laptop".into(),
        auth_key: auth_key.map(str::to_owned),
    }
}

fn input(machine: u8, node: u8, auth_key: Option<&str>) -> RegisterInput {
    RegisterInput {
        machine_key: MachineKey::from_bytes([machine; 32]),
        node_key: NodeKey::from_bytes([node; 32]),
        hostname: format!("Host {machine}!"),
        hostinfo: None,
        auth_key: auth_key.map(str::to_owned),
        expiry: None,
        followup: None,
    }
}

fn pending(outcome: RegisterOutcome) -> RegistrationId {
    match outcome {
        RegisterOutcome::Pending { registration } => registration,
        other => panic!("expected a pending registration, got {other:?}"),
    }
}

fn followup(machine: u8, node: u8, id: &RegistrationId) -> RegisterInput {
    RegisterInput {
        followup: Some(id.clone()),
        ..input(machine, node, None)
    }
}

fn identity(sub: &str, name: &str) -> Identity {
    Identity {
        profile: UserProfile {
            identity: ProviderIdentity::new("https://idp.example", sub),
            name: name.into(),
            display_name: None,
            email: Some(format!("{name}@example.com")),
            profile_pic_url: None,
        },
        key_expiry: None,
    }
}

async fn tailnet_with_user(grant: impl FnOnce(UserId) -> Grant) -> (Tailnet, UserId) {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: grant(user),
    })];
    (Tailnet::new(plugins), user)
}

fn authorized(outcome: RegisterOutcome) -> Node {
    match outcome {
        RegisterOutcome::Authorized { node, .. } => *node,
        other => panic!("expected authorization, got {other:?}"),
    }
}

#[tokio::test]
async fn auth_chain_uses_first_provider_that_handles_request() {
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.auth = vec![
        Arc::new(KeyAuth {
            key: "k1",
            grant: Grant::user(UserId(7)),
        }),
        Arc::new(Interactive),
    ];
    let net = Tailnet::new(plugins);
    assert_eq!(
        net.authenticate(&request(Some("k1"))).await.unwrap(),
        AuthDecision::Authorized(Grant::user(UserId(7)))
    );
    assert!(matches!(
        net.authenticate(&request(Some("wrong"))).await.unwrap(),
        AuthDecision::Interactive { .. }
    ));
}

#[tokio::test]
async fn auth_chain_denies_when_nothing_handles_request() {
    let net = Tailnet::new(Plugins::with_store(Arc::new(MemoryStore::new())));
    assert!(matches!(
        net.authenticate(&request(Some("k1"))).await.unwrap(),
        AuthDecision::Denied { .. }
    ));
}

#[tokio::test]
async fn registration_allocates_addresses_and_sanitizes_hostname() {
    let (net, user) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert_eq!(a.user, user);
    assert_eq!(a.hostname, "host-1");
    assert_eq!(a.given_name, "host-1");
    assert_eq!(a.ipv4, Some("100.64.0.1".parse().unwrap()));
    assert_eq!(b.ipv4, Some("100.64.0.2".parse().unwrap()));
    assert_eq!(b.ipv6, Some("fd7a:115c:a1e0::2".parse().unwrap()));
}

#[tokio::test]
async fn bad_credentials_are_denied_and_create_nothing() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let outcome = net.register(input(1, 1, Some("bad"))).await.unwrap();
    assert!(matches!(outcome, RegisterOutcome::Denied { .. }));
    assert!(net.plugins().store.list_nodes().await.unwrap().is_empty());
}

#[tokio::test]
async fn known_machine_reattaches_without_credentials_but_others_cannot() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    // Same machine, same node key, no auth key: re-attach.
    let again = authorized(net.register(input(1, 1, None)).await.unwrap());
    assert_eq!(again.id, first.id);

    // A different machine claiming that node key gets nothing, with or
    // without a credential: not even a login, and the node is untouched.
    for key in [None, Some("good")] {
        let outcome = net.register(input(2, 1, key)).await.unwrap();
        assert!(matches!(outcome, RegisterOutcome::Denied { .. }), "{key:?}");
    }
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![again]);
}

#[tokio::test]
async fn a_new_node_key_takes_a_new_login_even_on_a_known_machine() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    // `tailscale up --force-reauth`: a new node key and no credential.
    // The node is not handed over to the new key; the user logs in.
    let id = pending(net.register(input(1, 9, None)).await.unwrap());
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![first.clone()]);

    // The login gives the same node the new key.
    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!((node.id, node.ipv4), (first.id, first.ipv4));
    assert_eq!(node.node_key, NodeKey::from_bytes([9; 32]));
    assert_eq!(net.plugins().store.list_nodes().await.unwrap().len(), 1);

    // A machine that comes back under the key it has, instead of logging
    // in, goes on as it was.
    pending(net.register(input(1, 4, None)).await.unwrap());
    let again = authorized(net.register(input(1, 9, None)).await.unwrap());
    assert_eq!((again.id, again.node_key), (node.id, node.node_key));
}

#[tokio::test]
async fn a_login_url_stops_working_once_the_machine_joined_another_way() {
    let (net, alice) = tailnet_with_user(|user| Grant {
        tags: ["tag:server".to_owned()].into(),
        ..Grant::user(user)
    })
    .await;
    // The machine asks for a login, then joins with a key instead.
    let stale = pending(net.register(input(1, 1, None)).await.unwrap());
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert!(net.pending_registration(&stale).is_none());

    // Whoever kept the URL can no longer take the node over.
    for approval in [
        Approval::Login(identity("sub-1", "mallory")),
        Approval::Admin(alice),
    ] {
        let refused = net.complete_registration(&stale, approval).await;
        assert!(matches!(refused, Err(CoreError::NoSuchRegistration)));
    }
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![node.clone()]);
    assert_eq!(
        (node.user, node.tags.iter().next().map(String::as_str)),
        (alice, Some("tag:server"))
    );

    // The same after the machine came back with the key it has: a
    // different key makes it ask for a login, the old one re-attaches.
    let stale = pending(net.register(input(1, 5, None)).await.unwrap());
    authorized(net.register(input(1, 1, None)).await.unwrap());
    let refused = net
        .complete_registration(&stale, Approval::Admin(alice))
        .await;
    assert!(matches!(refused, Err(CoreError::NoSuchRegistration)));
    assert_eq!(net.plugins().store.list_nodes().await.unwrap(), vec![node]);
}

#[tokio::test]
async fn a_waiting_registration_cannot_switch_to_another_machines_node_key() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let victim = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    // Machine 2 asks with a key of its own, then follows up with the
    // victim's while someone logs in for it.
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(2, 1, &id)).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let result = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await;
    assert!(matches!(result, Err(CoreError::NodeKeyInUse)));
    assert!(matches!(
        waiter.await.unwrap(),
        RegisterOutcome::Denied { .. }
    ));
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![victim]);
}

#[tokio::test]
async fn reauth_with_new_key_keeps_addresses() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let second = authorized(net.register(input(1, 5, Some("good"))).await.unwrap());
    assert_eq!((second.id, second.ipv4), (first.id, first.ipv4));
}

#[tokio::test]
async fn logout_expires_the_callers_own_node_and_keeps_it() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let peer = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let logout = |machine, node| RegisterInput {
        expiry: Some(SystemTime::now() - Duration::from_secs(1)),
        ..input(machine, node, None)
    };
    let stored = async || net.plugins().store.list_nodes().await.unwrap();

    // Another machine naming the node's key changes nothing.
    assert_eq!(
        net.register(logout(3, 1)).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    assert_eq!(stored().await, vec![peer.clone(), node.clone()]);

    // The machine's own logout keeps the node, with its key expired as
    // of now, and cuts it off from its peers.
    let before = SystemTime::now();
    assert_eq!(
        net.register(logout(1, 1)).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    let logged_out = net
        .plugins()
        .store
        .get_node(node.id)
        .await
        .unwrap()
        .unwrap();
    let expiry = logged_out.key_expiry.unwrap();
    assert!(
        expiry >= before && expiry <= SystemTime::now(),
        "{expiry:?}"
    );
    assert_eq!(
        Node {
            key_expiry: None,
            ..logged_out
        },
        node
    );
    assert!(net.netmap(peer.id).await.unwrap().unwrap().peers.is_empty());

    // The key it had no longer re-attaches, and logging out again does
    // not move the expiry.
    assert!(matches!(
        net.register(input(1, 1, None)).await.unwrap(),
        RegisterOutcome::Pending { .. }
    ));
    net.register(logout(1, 1)).await.unwrap();
    let again = net
        .plugins()
        .store
        .get_node(node.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.key_expiry, Some(expiry));

    // Logging in again gives the machine its node back, addresses and all.
    let back = authorized(net.register(input(1, 7, Some("good"))).await.unwrap());
    assert_eq!(
        (back.id, back.ipv4, back.ipv6, &back.given_name),
        (node.id, node.ipv4, node.ipv6, &node.given_name)
    );
    assert_eq!(back.key_expiry, None);
    assert_eq!(net.netmap(peer.id).await.unwrap().unwrap().peers.len(), 1);
}

#[tokio::test]
async fn logout_removes_an_ephemeral_node_and_leaves_a_tagged_one_alone() {
    let logout = RegisterInput {
        expiry: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(123)),
        ..input(1, 1, None)
    };

    let (net, _) = tailnet_with_user(|user| Grant {
        ephemeral: true,
        ..Grant::user(user)
    })
    .await;
    authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!(
        net.register(logout.clone()).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    assert!(net.plugins().store.list_nodes().await.unwrap().is_empty());

    // A tagged node belongs to its tags and has no login to end.
    let (net, _) = tailnet_with_user(|user| Grant {
        tags: ["tag:server".to_owned()].into(),
        ..Grant::user(user)
    })
    .await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!(
        net.register(logout).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    assert_eq!(net.plugins().store.list_nodes().await.unwrap(), vec![node]);
}

#[tokio::test]
async fn an_administrator_can_expire_a_node_and_restore_it() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let peer = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let node = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let peers = async || net.netmap(peer.id).await.unwrap().unwrap().peers.len();
    assert_eq!(peers().await, 1);
    let mut woken = net.subscribe();
    woken.mark_unchanged();

    // Expired now: cut off, and made to log in again.
    let now = SystemTime::now();
    let expired = net.set_node_expiry(node.id, Some(now)).await.unwrap();
    assert_eq!(expired.unwrap().key_expiry, Some(now));
    assert!(woken.has_changed().unwrap());
    assert_eq!(peers().await, 0);
    assert!(matches!(
        net.register(input(2, 2, None)).await.unwrap(),
        RegisterOutcome::Pending { .. }
    ));

    // A later time, or none at all, brings it back as it was.
    let later = now + Duration::from_secs(3600);
    for expiry in [Some(later), None] {
        let set = net.set_node_expiry(node.id, expiry).await.unwrap().unwrap();
        assert_eq!(set.key_expiry, expiry);
        assert_eq!(peers().await, 1);
        let back = authorized(net.register(input(2, 2, None)).await.unwrap());
        assert_eq!((back.id, back.key_expiry), (node.id, expiry));
    }

    let missing = net.set_node_expiry(NodeId(99), None).await.unwrap();
    assert_eq!(missing, None);
}

#[tokio::test]
async fn sessions_are_bound_to_the_machine_key() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let own = net
        .node_for_session(&node.machine_key, &node.node_key)
        .await
        .unwrap();
    assert_eq!(own.map(|n| n.id), Some(node.id));
    let other = net
        .node_for_session(&MachineKey::from_bytes([2; 32]), &node.node_key)
        .await
        .unwrap();
    assert!(other.is_none());
}

#[tokio::test]
async fn netmap_lists_peers_with_online_state_and_allows_all_without_policy() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    let map = net.netmap(a.id).await.unwrap().unwrap();
    assert_eq!(map.peers.len(), 1);
    assert_eq!((map.peers[0].0.id, map.peers[0].1), (b.id, false));
    assert_eq!(map.filter, [rustscale_types::FilterRule::allow_all()]);

    let conn = net.connect(b.id);
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers[0].1);
    drop(conn);
    assert!(!net.is_online(b.id));
}

/// A registration from `machine` whose device calls itself `hostname`.
fn named(machine: u8, hostname: &str) -> RegisterInput {
    RegisterInput {
        hostname: hostname.into(),
        ..input(machine, machine, Some("good"))
    }
}

#[tokio::test]
async fn nodes_sharing_a_hostname_get_distinct_names() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let register = async |machine: u8, hostname: &str| {
        authorized(net.register(named(machine, hostname)).await.unwrap())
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
    assert_eq!(register(2, "laptop").await.given_name, "laptop-1");

    // A deleted node's name goes to the next node that asks for it.
    assert!(net.delete_node(second.id).await.unwrap());
    assert_eq!(register(5, "laptop").await.given_name, "laptop-1");
    assert!(net.delete_node(first.id).await.unwrap());
    assert_eq!(register(6, "laptop").await.given_name, "laptop");

    // Logging in under another hostname renames the node.
    assert_eq!(register(3, "desktop").await.given_name, "desktop");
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
        net.update_endpoints(node, None, Vec::new(), Some(hostinfo))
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
    )
    .await
    .unwrap();
    let kept = net.plugins().store.get_node(a.id).await.unwrap().unwrap();
    assert_eq!(kept.given_name, "phone-1");
}

#[tokio::test]
async fn a_name_an_administrator_gives_a_node_is_kept() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        plugins.auth = vec![Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        })];
        let net = Tailnet::new(plugins);
        let a = authorized(net.register(named(1, "laptop")).await.unwrap());
        let b = authorized(net.register(named(2, "phone")).await.unwrap());
        let mut woken = net.subscribe();
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();

        let renamed = net.rename_node(a.id, "db").await.unwrap().unwrap();
        assert_eq!(
            (renamed.given_name.as_str(), renamed.hostname.as_str()),
            ("db", "laptop")
        );
        assert_eq!(
            renamed,
            Node {
                given_name: "db".into(),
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
            net.rename_node(a.id, "phone").await,
            Err(CoreError::Plugin(PluginError::Conflict(_)))
        ));
        for bad in ["", "Db", "my db", "db.example", "-db", &"d".repeat(64)] {
            assert!(
                matches!(
                    net.rename_node(a.id, bad).await,
                    Err(CoreError::Plugin(PluginError::Invalid(_)))
                ),
                "{bad:?}"
            );
        }
        assert_eq!(net.rename_node(NodeId(99), "ghost").await.unwrap(), None);
        assert_eq!(net.rename_node(a.id, "db").await.unwrap(), Some(renamed));
        assert_eq!(store.generation().await.unwrap(), before);
        assert!(!woken.has_changed().unwrap());

        // The name stays when the device is renamed, and when it
        // registers again; only the hostname follows the device.
        let hostinfo = serde_json::json!({"Hostname": "Work Laptop"});
        net.update_endpoints(a.id, None, Vec::new(), Some(hostinfo))
            .await
            .unwrap();
        let reported = store.get_node(a.id).await.unwrap().unwrap();
        assert_eq!(
            (reported.given_name.as_str(), reported.hostname.as_str()),
            ("db", "work-laptop")
        );
        let again = authorized(net.register(named(1, "tablet")).await.unwrap());
        assert_eq!(
            (again.id, again.given_name.as_str(), again.hostname.as_str()),
            (a.id, "db", "tablet")
        );

        // The name the node gave up is free, the one it took is not.
        let c = authorized(net.register(named(3, "laptop")).await.unwrap());
        assert_eq!(c.given_name, "laptop");
        let d = authorized(net.register(named(4, "db")).await.unwrap());
        assert_eq!(d.given_name, "db-1");
        // Renamed back to its hostname, the node follows the device again.
        net.rename_node(a.id, "tablet").await.unwrap().unwrap();
        let hostinfo = serde_json::json!({"Hostname": "slate"});
        net.update_endpoints(a.id, None, Vec::new(), Some(hostinfo))
            .await
            .unwrap();
        let following = store.get_node(a.id).await.unwrap().unwrap();
        assert_eq!(following.given_name, "slate");
    }
}

#[tokio::test]
async fn a_node_name_must_leave_room_for_the_base_domain() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    })];
    let config = CoreConfig {
        base_domain: format!("{}.example", "b".repeat(63)).repeat(3),
        ..CoreConfig::default()
    };
    let net = Tailnet::with_config(plugins, config);
    let a = authorized(net.register(named(1, "laptop")).await.unwrap());
    assert!(net.rename_node(a.id, &"a".repeat(40)).await.is_ok());
    let err = net.rename_node(a.id, &"a".repeat(41)).await.unwrap_err();
    assert!(
        matches!(&err, CoreError::Plugin(PluginError::Invalid(why)) if why.contains("at most 255")),
        "{err}"
    );
}

#[tokio::test]
async fn an_administrator_sets_the_tags_the_policy_defines() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let tags = |names: &[&str]| -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    };
    let mut woken = net.subscribe();
    woken.mark_unchanged();
    let before = store.generation().await.unwrap();

    let tagged = net
        .set_node_tags(a.id, tags(&["tag:web", "tag:prod"]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tagged,
        Node {
            tags: tags(&["tag:prod", "tag:web"]),
            ..a.clone()
        }
    );
    assert!(store.generation().await.unwrap() > before);
    assert!(woken.has_changed().unwrap());
    // The node itself is told its tags.
    let map = net.netmap(a.id).await.unwrap().unwrap();
    assert_eq!(map.node.tags, tags(&["tag:prod", "tag:web"]));

    // The new set replaces the old one.
    let retagged = net
        .set_node_tags(a.id, tags(&["tag:db"]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retagged.tags, tags(&["tag:db"]));

    // Refusals and the same tags again change nothing.
    let before = store.generation().await.unwrap();
    woken.mark_unchanged();
    let invalid = async |wanted: &[&str]| match net.set_node_tags(a.id, tags(wanted)).await {
        Err(CoreError::Plugin(PluginError::Invalid(why))) => why,
        other => panic!("{wanted:?} should be refused, got {other:?}"),
    };
    assert!(invalid(&[]).await.contains("at least one tag"));
    assert!(invalid(&["web"]).await.contains("tag:name"));
    assert!(invalid(&["tag:web", "tag:"]).await.contains("tag:name"));
    assert_eq!(
        net.set_node_tags(NodeId(99), tags(&["tag:db"]))
            .await
            .unwrap(),
        None
    );
    net.set_node_tags(a.id, tags(&["tag:db"])).await.unwrap();
    assert_eq!(store.generation().await.unwrap(), before);
    assert!(!woken.has_changed().unwrap());

    // A tag the policy in force does not define is refused, judged by
    // the policy the store holds even if the engine has not been handed
    // it yet.
    store.set_policy(Some("closed")).await.unwrap();
    assert_eq!(invalid(&["tag:web"]).await, "tag:web is not defined");
    let kept = store.get_node(a.id).await.unwrap().unwrap();
    assert_eq!(kept.tags, tags(&["tag:db"]));
}

#[tokio::test]
async fn tags_an_administrator_set_last_until_the_node_logs_in_anew() {
    let (net, user) = tailnet_with_user(Grant::user).await;
    let tags = |names: &[&str]| -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    };
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    net.set_node_tags(a.id, tags(&["tag:web"])).await.unwrap();

    // The same device coming back with its untagged key, under the node
    // key it has, keeps the tags; so does re-attaching with no key.
    let again = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!((again.id, &again.tags), (a.id, &tags(&["tag:web"])));
    let reattached = authorized(net.register(input(1, 1, None)).await.unwrap());
    assert_eq!(reattached.tags, tags(&["tag:web"]));

    // A new login, with a new node key and an untagged key, makes the
    // node its user's again.
    let anew = authorized(net.register(input(1, 3, Some("good"))).await.unwrap());
    assert_eq!((anew.id, anew.user, &anew.tags), (a.id, user, &tags(&[])));
}

#[tokio::test]
async fn tags_the_policy_no_longer_defines_are_not_kept_at_a_login() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let web: BTreeSet<String> = ["tag:web".to_owned()].into();
    net.set_node_tags(a.id, web.clone()).await.unwrap();
    let again = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!(again.tags, web);

    // The policy stops defining the tag: the same device coming back is
    // its user's node again, and stays so if the tag returns.
    net.set_policy("closed").await.unwrap();
    let again = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!((again.id, again.user), (a.id, a.user));
    assert!(again.tags.is_empty(), "{:?}", again.tags);
}

#[tokio::test]
async fn the_key_of_a_node_an_administrator_tags_no_longer_expires() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let web: BTreeSet<String> = ["tag:web".to_owned()].into();
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert!(node.key_expiry.unwrap() > SystemTime::now());

    let tagged = net.set_node_tags(node.id, web.clone()).await.unwrap();
    assert_eq!(tagged.unwrap().key_expiry, None);
    let own = net.netmap(node.id).await.unwrap().unwrap();
    assert_eq!(own.node.key_expiry, None);

    // A key that had already run out stays so when the node is tagged:
    // the device is let back in by a login, not by the tags.
    let gone = Some(SystemTime::now() - Duration::from_secs(1));
    let expired = net.set_node_expiry(node.id, gone).await.unwrap().unwrap();
    assert_eq!(expired.key_expiry, gone);
    let other: BTreeSet<String> = ["tag:db".to_owned()].into();
    let retagged = net.set_node_tags(node.id, other.clone()).await.unwrap();
    assert_eq!(retagged.unwrap().key_expiry, gone);

    // The same user logging in on it again, under the node key it has,
    // keeps the tags, and the login does not give the key an expiry.
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (back, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(
        (back.id, &back.tags, back.key_expiry),
        (node.id, &other, None)
    );
}

#[tokio::test]
async fn tags_kept_at_a_login_are_judged_by_the_stored_policy() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    let web: BTreeSet<String> = ["tag:web".to_owned()].into();
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    let (node, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    net.set_node_tags(node.id, web.clone()).await.unwrap();
    net.set_node_expiry(node.id, Some(SystemTime::now() - Duration::from_secs(1)))
        .await
        .unwrap();

    // The policy that drops the tag reaches the store while the login is
    // under way, and the engine has not been handed it when the login
    // completes.
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    store.set_policy(Some("closed")).await.unwrap();
    let (back, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!(back.id, node.id);
    assert!(back.tags.is_empty(), "{:?}", back.tags);
    assert!(back.key_expiry.unwrap() > SystemTime::now());
}

#[tokio::test]
async fn a_login_for_another_user_does_not_inherit_a_nodes_tags() {
    let store = Arc::new(MemoryStore::new());
    let alice = store.create_user("alice").await.unwrap().id;
    let bob = store.create_user("bob").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![
        Arc::new(KeyAuth {
            key: "alice",
            grant: Grant::user(alice),
        }),
        Arc::new(KeyAuth {
            key: "bob",
            grant: Grant::user(bob),
        }),
    ];
    let net = Tailnet::new(plugins);
    let prod: BTreeSet<String> = ["tag:prod".to_owned()].into();

    // Another user's untagged key, under the node key the node has,
    // takes the node without its tags.
    let a = authorized(net.register(input(1, 1, Some("alice"))).await.unwrap());
    net.set_node_tags(a.id, prod.clone()).await.unwrap();
    let taken = authorized(net.register(input(1, 1, Some("bob"))).await.unwrap());
    assert_eq!((taken.id, taken.user), (a.id, bob));
    assert!(taken.tags.is_empty(), "{:?}", taken.tags);
}

#[tokio::test]
async fn a_login_with_tags_replaces_the_tags_a_node_has() {
    let (net, _) = tailnet_with_user(|user| Grant {
        user,
        tags: ["tag:ci".to_owned()].into(),
        ephemeral: false,
    })
    .await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let web: BTreeSet<String> = ["tag:web".to_owned()].into();
    net.set_node_tags(a.id, web.clone()).await.unwrap();
    // Under the same node key or a new one, the login's tags win.
    for node_key in [1, 2] {
        net.set_node_tags(a.id, web.clone()).await.unwrap();
        let again = authorized(
            net.register(input(1, node_key, Some("good")))
                .await
                .unwrap(),
        );
        assert_eq!(again.tags, ["tag:ci".to_owned()].into());
    }
}

#[tokio::test]
async fn nodes_missing_an_address_are_given_the_next_free_one() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        plugins.auth = vec![Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        })];
        let net = Tailnet::new(plugins);
        let a = authorized(net.register(named(1, "a")).await.unwrap());
        let b = authorized(net.register(named(2, "b")).await.unwrap());
        let c = authorized(net.register(named(3, "c")).await.unwrap());
        assert_eq!(c.ipv4, Some("100.64.0.3".parse().unwrap()));

        // Nothing is missing: nothing happens.
        let before = store.generation().await.unwrap();
        assert!(net.backfill_addresses().await.unwrap().is_empty());
        assert_eq!(store.generation().await.unwrap(), before);

        // As a database from elsewhere might be: a has no IPv6 address,
        // b has neither.
        store
            .update_node(Node {
                ipv6: None,
                ..a.clone()
            })
            .await
            .unwrap();
        store
            .update_node(Node {
                ipv4: None,
                ipv6: None,
                ..b.clone()
            })
            .await
            .unwrap();
        store.bump_generation().await.unwrap();
        let mut woken = net.subscribe();
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();

        let changes = net.backfill_addresses().await.unwrap();
        assert_eq!(
            changes,
            [
                "assigned IPv6 fd7a:115c:a1e0::1 to node 1 (a)",
                "assigned IPv4 100.64.0.2 to node 2 (b)",
                "assigned IPv6 fd7a:115c:a1e0::2 to node 2 (b)",
            ]
        );
        assert!(store.generation().await.unwrap() > before);
        assert!(woken.has_changed().unwrap());
        // Every node is as it was registered: only what was missing was
        // filled in, and no two nodes share an address.
        assert_eq!(
            store.list_nodes().await.unwrap(),
            vec![a.clone(), b.clone(), c]
        );
        // Peers are told the addresses.
        let map = net.netmap(a.id).await.unwrap().unwrap();
        let peer = &map.peers.iter().find(|(n, _)| n.id == b.id).unwrap().0;
        assert_eq!((peer.ipv4, peer.ipv6), (b.ipv4, b.ipv6));
        assert!(net.backfill_addresses().await.unwrap().is_empty());
    }
}

/// Clients send map requests that overlap. One that says nothing about
/// the hostname must not write back the name the node had when it started.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_map_requests_do_not_undo_a_rename() {
    // A store that really suspends between reading and writing a node.
    let store = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    })];
    let net = Tailnet::new(plugins);
    let node = authorized(net.register(named(1, "web-0")).await.unwrap());

    for round in 1..=200u16 {
        let hostname = format!("web-{round}");
        let rename = {
            let (net, hostinfo) = (net.clone(), serde_json::json!({"Hostname": hostname}));
            tokio::spawn(async move {
                net.update_endpoints(node.id, None, Vec::new(), Some(hostinfo))
                    .await
            })
        };
        let endpoints = {
            let net = net.clone();
            let endpoint = std::net::SocketAddr::from(([192, 0, 2, 1], round));
            tokio::spawn(async move {
                net.update_endpoints(node.id, None, vec![endpoint], None)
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
async fn netmap_carries_dns_settings_only_with_magic_dns() {
    let config = |magic_dns| CoreConfig {
        base_domain: "ts.example.com".into(),
        magic_dns,
        ..CoreConfig::default()
    };
    for magic_dns in [true, false] {
        let store = Arc::new(MemoryStore::new());
        let user = store.create_user("alice").await.unwrap().id;
        let mut plugins = Plugins::with_store(store);
        plugins.auth = vec![Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        })];
        let net = Tailnet::with_config(plugins, config(magic_dns));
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
async fn a_node_is_not_given_the_name_of_an_extra_record() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    })];
    let mut config = CoreConfig {
        base_domain: "ts.example.com".into(),
        ..CoreConfig::default()
    };
    config.dns.extra_records = vec![crate::DnsRecord {
        name: "grafana.ts.example.com".into(),
        addr: "100.64.0.9".parse().unwrap(),
    }];
    let net = Tailnet::with_config(plugins, config);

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
    )
    .await
    .unwrap();
    let map = net.netmap(second.id).await.unwrap().unwrap();
    assert_eq!(map.node.given_name, "grafana-2");
    // Registering again does not move a name it may keep.
    let again = authorized(net.register(named(1, "Grafana")).await.unwrap());
    assert_eq!(again.given_name, "grafana-1");

    // An administrator cannot give a node the record's name either.
    let refused = net.rename_node(first.id, "grafana").await.unwrap_err();
    assert!(
        matches!(&refused, CoreError::Plugin(PluginError::Conflict(why)) if why.contains("DNS record")),
        "{refused}"
    );
    let kept = net.netmap(first.id).await.unwrap().unwrap();
    assert_eq!(kept.node.given_name, "grafana-1");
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
    )
    .await
    .unwrap();
    assert!(!rx.has_changed().unwrap());
}

#[tokio::test]
async fn ephemeral_nodes_are_removed_when_their_stream_ends() {
    let (net, _) = tailnet_with_user(|u| Grant {
        user: u,
        tags: BTreeSet::new(),
        ephemeral: true,
    })
    .await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let mut rx = net.subscribe();
    drop(net.connect(node.id));
    // Removal happens on a spawned task; wait for its notification.
    for _ in 0..10 {
        if net
            .plugins()
            .store
            .get_node(node.id)
            .await
            .unwrap()
            .is_none()
        {
            return;
        }
        let _ = tokio::time::timeout(Duration::from_millis(100), rx.changed()).await;
    }
    panic!("ephemeral node was not removed");
}

#[tokio::test]
async fn derp_sources_are_merged_in_order() {
    let region = |id, code: &str| DerpRegion {
        id,
        code: code.into(),
        name: code.into(),
        avoid: false,
        no_measure_no_home: false,
        nodes: vec![],
    };
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.derp = vec![
        Arc::new(StaticDerpSource(DerpMap {
            regions: vec![region(1, "upstream")],
        })),
        Arc::new(StaticDerpSource(DerpMap {
            regions: vec![region(1, "override")],
        })),
    ];
    let map = Tailnet::new(plugins).derp_map().await.unwrap();
    assert_eq!(map.regions.len(), 1);
    assert_eq!(map.regions[0].code, "override");
}

#[tokio::test]
async fn registration_without_credentials_waits_for_a_login() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let mut first = input(1, 1, None);
    first.hostinfo = Some(serde_json::json!({"OS": "linux", "Hostname": "ignored"}));
    let id = pending(net.register(first).await.unwrap());
    assert!(net.plugins().store.list_nodes().await.unwrap().is_empty());
    let shown = net.pending_registration(&id).unwrap();
    assert_eq!(
        (shown.hostname.as_str(), shown.os.as_str()),
        ("Host 1!", "linux")
    );
    assert_eq!(shown.machine_key, MachineKey::from_bytes([1; 32]));

    // The client asks again and is held until the login completes.
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 1, &id)).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!waiter.is_finished());

    let (node, user) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(user.name, "bob");
    assert_eq!(
        user.provider,
        Some(ProviderIdentity::new("https://idp.example", "sub-1"))
    );
    assert_eq!(node.hostname, "host-1");
    assert_eq!(authorized(waiter.await.unwrap()), node);

    // Completed once: the id is spent, and the node now re-attaches.
    assert!(matches!(
        net.complete_registration(&id, Approval::Login(identity("sub-2", "eve")))
            .await,
        Err(CoreError::NoSuchRegistration)
    ));
    assert!(net.pending_registration(&id).is_none());
    let again = authorized(net.register(followup(1, 1, &id)).await.unwrap());
    assert_eq!((again.id, again.user), (node.id, user.id));
}

#[tokio::test]
async fn unknown_credentials_do_not_start_a_login() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let outcome = net.register(input(1, 1, Some("bad"))).await.unwrap();
    assert!(matches!(outcome, RegisterOutcome::Denied { .. }));
}

#[tokio::test]
async fn only_the_machine_that_asked_can_wait_on_a_registration() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let id = pending(net.register(input(1, 1, None)).await.unwrap());

    // Another machine presenting the id gets a registration of its own
    // and learns nothing about the first.
    let other = pending(net.register(followup(2, 2, &id)).await.unwrap());
    assert_ne!(other, id);

    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(node.machine_key, MachineKey::from_bytes([1; 32]));
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(
        net.pending_registration(&other).unwrap().machine_key,
        MachineKey::from_bytes([2; 32])
    );
}

#[tokio::test]
async fn the_node_key_of_the_latest_followup_is_registered() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 7, &id)).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(node.node_key, NodeKey::from_bytes([7; 32]));
    assert_eq!(authorized(waiter.await.unwrap()).id, node.id);
}

#[tokio::test(start_paused = true)]
async fn pending_registrations_expire() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 1, &id)).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_secs(14 * 60)).await;
    assert!(!waiter.is_finished());
    assert!(net.pending_registration(&id).is_some());

    tokio::time::sleep(Duration::from_secs(2 * 60)).await;
    // The held request ends with a new login URL, and the old one is dead.
    let fresh = pending(waiter.await.unwrap());
    assert_ne!(fresh, id);
    assert!(net.pending_registration(&id).is_none());
    assert!(matches!(
        net.complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
            .await,
        Err(CoreError::NoSuchRegistration)
    ));
    assert!(net.plugins().store.list_nodes().await.unwrap().is_empty());
}

#[tokio::test]
async fn pending_registrations_are_bounded() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let mut last = None;
    for n in 0..10_001u32 {
        let mut request = input(1, 1, None);
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&n.to_be_bytes());
        request.machine_key = MachineKey::from_bytes(key);
        last = Some(net.register(request).await.unwrap());
    }
    assert!(matches!(last, Some(RegisterOutcome::Denied { .. })));
}

#[tokio::test]
async fn a_machine_holds_one_pending_registration_however_often_it_asks() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = pending(net.register(input(1, 1, None)).await.unwrap());
    for _ in 0..10_001 {
        // The login URL it was first given stays the one that works.
        assert_eq!(
            pending(net.register(input(1, 1, None)).await.unwrap()),
            first
        );
    }

    // Asking again with a new node key or hostname updates what is waiting.
    let mut renamed = input(1, 7, None);
    renamed.hostname = "renamed".into();
    assert_eq!(pending(net.register(renamed).await.unwrap()), first);
    let waiting = net.pending_registration(&first).unwrap();
    assert_eq!(waiting.node_key, NodeKey::from_bytes([7; 32]));
    assert_eq!(waiting.hostname, "renamed");

    // The table is not full: another machine can still ask.
    let other = pending(net.register(input(2, 2, None)).await.unwrap());
    assert_ne!(other, first);
    assert!(net.pending_registration(&other).is_some());
}

#[tokio::test]
async fn logins_are_matched_to_users_by_issuer_and_subject_only() {
    let (net, alice) = tailnet_with_user(Grant::user).await;
    // The provider reports the local user's name and an email: it still
    // gets a user of its own.
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    let (first, user) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "alice")))
        .await
        .unwrap();
    assert_ne!(user.id, alice);

    // The same identity on a second device, renamed at the provider.
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (second, same) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "alice.smith")))
        .await
        .unwrap();
    assert_eq!(same.id, user.id);
    assert_eq!(same.name, "alice.smith");
    assert_eq!((first.user, second.user), (user.id, user.id));
    assert_eq!(net.plugins().store.list_users().await.unwrap().len(), 2);
}

#[tokio::test]
async fn an_administrator_can_approve_a_pending_registration() {
    let (net, alice) = tailnet_with_user(Grant::user).await;
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    assert!(
        net.complete_registration(&id, Approval::Admin(UserId(99)))
            .await
            .is_err()
    );
    // A failed approval spends the id too; the client gets a new one.
    let id = pending(net.register(followup(1, 1, &id)).await.unwrap());
    let (node, user) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!((node.user, user.id), (alice, alice));
}

#[tokio::test]
async fn interactive_logins_expire_and_pre_auth_keys_do_not() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let by_key = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!(by_key.key_expiry, None);

    let before = SystemTime::now();
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (by_login, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    let expiry = by_login.key_expiry.unwrap();
    let default = CoreConfig::DEFAULT_NODE_EXPIRY;
    assert!(expiry >= before + default && expiry <= SystemTime::now() + default);

    // The provider can set the expiry itself.
    let at = SystemTime::now() + Duration::from_secs(600);
    let id = pending(net.register(input(3, 3, None)).await.unwrap());
    let mut short = identity("sub-2", "carol");
    short.key_expiry = Some(at);
    let (node, _) = net
        .complete_registration(&id, Approval::Login(short))
        .await
        .unwrap();
    assert_eq!(node.key_expiry, Some(at));

    // With expiry disabled, logins do not expire either.
    let store = Arc::new(MemoryStore::new());
    let config = CoreConfig {
        node_expiry: None,
        ..CoreConfig::default()
    };
    let net = Tailnet::with_config(Plugins::with_store(store), config);
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(node.key_expiry, None);
}

#[tokio::test]
async fn an_expired_node_must_log_in_again_and_is_cut_off_meanwhile() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let peer = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (mut node, user) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(net.netmap(peer.id).await.unwrap().unwrap().peers.len(), 1);

    // Written behind the core's back, so the generation is moved by
    // hand: netmaps are built from what the store held at a generation.
    node.key_expiry = Some(SystemTime::now() - Duration::from_secs(1));
    net.plugins().store.update_node(node.clone()).await.unwrap();
    net.plugins().store.bump_generation().await.unwrap();

    // Neither side sees the other.
    assert!(net.netmap(peer.id).await.unwrap().unwrap().peers.is_empty());
    let own = net.netmap(node.id).await.unwrap().unwrap();
    assert!(own.peers.is_empty());
    assert_eq!(own.node.key_expiry, node.key_expiry);

    // Presenting the old key, or a new one, no longer re-attaches.
    assert!(matches!(
        net.register(input(2, 2, None)).await.unwrap(),
        RegisterOutcome::Pending { .. }
    ));
    let id = pending(net.register(input(2, 8, None)).await.unwrap());

    // Logging in again keeps the node and its addresses and renews the key.
    let (renewed, same) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!((renewed.id, renewed.ipv4), (node.id, node.ipv4));
    assert_eq!(same.id, user.id);
    assert_eq!(renewed.node_key, NodeKey::from_bytes([8; 32]));
    assert!(renewed.key_expiry.unwrap() > SystemTime::now());
    assert_eq!(net.netmap(peer.id).await.unwrap().unwrap().peers.len(), 1);
}

/// A policy engine with a two-word language: `open` lets everyone see
/// everyone, `closed` isolates every node and knows no tags, anything
/// else is refused.
#[derive(Debug, Default)]
struct WordPolicy {
    closed: Mutex<bool>,
}

impl PolicyEngine for WordPolicy {
    fn name(&self) -> &'static str {
        "test-word"
    }

    fn check(&self, _: &Ctx, text: &str) -> PluginResult<()> {
        match text {
            "open" | "closed" => Ok(()),
            other => Err(PluginError::Invalid(format!("unknown word {other:?}"))),
        }
    }

    fn set_policy(&self, ctx: &Ctx, text: Option<&str>) -> PluginResult<()> {
        if let Some(text) = text {
            self.check(ctx, text)?;
        }
        *self.closed.lock().unwrap() = text == Some("closed");
        Ok(())
    }

    fn check_tags(&self, _: &Ctx, tags: &BTreeSet<String>) -> PluginResult<()> {
        match tags.first() {
            Some(tag) if *self.closed.lock().unwrap() => {
                Err(PluginError::Invalid(format!("{tag} is not defined")))
            }
            _ => Ok(()),
        }
    }

    fn filter_for(
        &self,
        _: &Ctx,
        _: rustscale_plugin_api::TailnetView<'_>,
        _: NodeId,
    ) -> PluginResult<Vec<rustscale_types::FilterRule>> {
        Ok(Vec::new())
    }

    fn visible_peers(
        &self,
        _: &Ctx,
        view: rustscale_plugin_api::TailnetView<'_>,
        node: NodeId,
    ) -> PluginResult<Vec<NodeId>> {
        if *self.closed.lock().unwrap() {
            return Ok(Vec::new());
        }
        Ok(view
            .nodes
            .iter()
            .map(|n| n.id)
            .filter(|id| *id != node)
            .collect())
    }
}

async fn tailnet_with_policy_engine(store: Arc<MemoryStore>) -> Tailnet {
    let user = store.create_user("alice").await.unwrap();
    let mut plugins = Plugins::with_store(store);
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user.id),
    }));
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    Tailnet::new(plugins)
}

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
    net.set_policy("closed").await.unwrap();
    assert!(changes.has_changed().unwrap());
    assert_eq!(net.policy().await.unwrap().as_deref(), Some("closed"));
    assert_eq!(store.policy().await.unwrap().as_deref(), Some("closed"));
    assert!(net.netmap(a.id).await.unwrap().unwrap().peers.is_empty());
}

#[tokio::test]
async fn a_refused_policy_changes_nothing() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    net.set_policy("closed").await.unwrap();

    let mut changes = net.subscribe();
    changes.borrow_and_update();
    assert!(net.check_policy("open").is_ok());
    assert!(net.check_policy("ajar").is_err());
    let err = net.set_policy("ajar").await.unwrap_err();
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
    net.set_policy("closed").await.unwrap();

    // A new process: same store, fresh engine.
    let mut plugins = Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>);
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    let restarted = Tailnet::new(plugins);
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
    let without_engine = Tailnet::new(Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>));
    assert!(without_engine.load_policy().await.is_err());
    assert!(without_engine.set_policy("open").await.is_err());
    assert!(without_engine.check_policy("open").is_err());

    // Nothing stored and no engine is the plain allow-all server.
    let empty = Tailnet::new(Plugins::with_store(Arc::new(MemoryStore::new())));
    empty.load_policy().await.unwrap();
}

#[tokio::test]
async fn registration_is_denied_when_the_policy_refuses_the_credentials_tags() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap();
    let mut plugins = Plugins::with_store(store.clone());
    plugins.auth.push(Arc::new(KeyAuth {
        key: "tagged",
        grant: Grant {
            tags: BTreeSet::from(["tag:ci".to_owned()]),
            ..Grant::user(user.id)
        },
    }));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "plain",
        grant: Grant::user(user.id),
    }));
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    let net = Tailnet::new(plugins);

    // Accepted while the policy knows the tag.
    let node = authorized(net.register(input(1, 1, Some("tagged"))).await.unwrap());
    assert!(node.tags.contains("tag:ci"));

    // The policy changes after the credential was issued: the same
    // credential no longer registers a node, and nothing is stored.
    net.set_policy("closed").await.unwrap();
    assert_eq!(
        net.register(input(2, 2, Some("tagged"))).await.unwrap(),
        RegisterOutcome::Denied {
            reason: "tag:ci is not defined".into()
        }
    );
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);

    // Credentials without tags are unaffected.
    authorized(net.register(input(3, 3, Some("plain"))).await.unwrap());

    // Without a policy engine nothing restricts tags.
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.store.create_user("alice").await.unwrap();
    plugins.auth.push(Arc::new(KeyAuth {
        key: "tagged",
        grant: Grant {
            tags: BTreeSet::from(["tag:ci".to_owned()]),
            ..Grant::user(UserId(1))
        },
    }));
    authorized(
        Tailnet::new(plugins)
            .register(input(1, 1, Some("tagged")))
            .await
            .unwrap(),
    );
}

/// Authorizes everyone and remembers the time its operation ran at.
#[derive(Debug)]
struct Clock {
    user: UserId,
    asked_at: Mutex<Option<SystemTime>>,
}

#[async_trait]
impl AuthProvider for Clock {
    fn name(&self) -> &'static str {
        "test-clock"
    }

    async fn authenticate(
        &self,
        ctx: &StateCtx<'_>,
        _: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        *self.asked_at.lock().unwrap() = Some(ctx.base().now());
        Ok(AuthDecision::Authorized(Grant::user(self.user)))
    }
}

#[tokio::test]
async fn credentials_are_judged_after_the_wait_for_a_login_not_before() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let clock = Arc::new(Clock {
        user,
        asked_at: Mutex::new(None),
    });
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![clock.clone()];
    let net = Tailnet::new(plugins);

    // A request with no credential waits for a login; none comes while
    // the client asks again, this time with a key.
    let id = net
        .inner
        .pending
        .insert(&input(1, 1, None))
        .unwrap()
        .unwrap();
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move {
            let held = RegisterInput {
                auth_key: Some("a key that expires during the wait".into()),
                ..followup(1, 1, &id)
            };
            net.register(held).await.unwrap()
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiter.is_finished());
    assert_eq!(*clock.asked_at.lock().unwrap(), None);

    // The wait ends without a login.
    let wait_ended = SystemTime::now();
    net.inner
        .pending
        .remove_machine(&MachineKey::from_bytes([1; 32]));
    authorized(waiter.await.unwrap());
    let asked_at = clock.asked_at.lock().unwrap().unwrap();
    assert!(
        asked_at >= wait_ended,
        "the key was judged at a time from before the wait"
    );
}

/// Spends the single-use key `one` in the store, as a pre-auth key
/// provider does, and grants `user` the tag `tag:ci`.
#[derive(Debug)]
struct Spender {
    user: UserId,
}

#[async_trait]
impl AuthProvider for Spender {
    fn name(&self) -> &'static str {
        "test-spender"
    }

    async fn authenticate(
        &self,
        ctx: &StateCtx<'_>,
        _: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        let key = ctx.store().auth_key_by_prefix("one").await?.unwrap();
        if !ctx.store().mark_auth_key_used(key.id).await? {
            return Ok(AuthDecision::Denied {
                reason: "already used".into(),
            });
        }
        Ok(AuthDecision::Authorized(Grant {
            tags: BTreeSet::from(["tag:ci".to_owned()]),
            ..Grant::user(self.user)
        }))
    }
}

/// A tailnet over `store` whose only credential is the single-use key
/// of [`Spender`], granted to `user` (who may not exist).
async fn tailnet_with_single_use_key(store: Arc<dyn Store>, user: Option<UserId>) -> Tailnet {
    let alice = store.create_user("alice").await.unwrap().id;
    store
        .create_auth_key(rustscale_plugin_api::NewAuthKey {
            prefix: "one".into(),
            secret_hash: [0; 32],
            user: alice,
            reusable: false,
            ephemeral: false,
            tags: BTreeSet::new(),
            created_at: SystemTime::UNIX_EPOCH,
            expires_at: None,
        })
        .await
        .unwrap();
    let mut plugins = Plugins::with_store(store);
    plugins.auth.push(Arc::new(Spender {
        user: user.unwrap_or(alice),
    }));
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    Tailnet::new(plugins)
}

async fn key_is_used(net: &Tailnet) -> bool {
    let store = &net.plugins().store;
    store.auth_key_by_prefix("one").await.unwrap().unwrap().used
}

fn both_stores() -> [Arc<dyn Store>; 2] {
    [
        Arc::new(MemoryStore::new()),
        Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap()),
    ]
}

/// A registration is one transaction: when the policy refuses the tags
/// after the provider has spent the key, the key is not used up.
#[tokio::test]
async fn a_refused_registration_does_not_use_up_its_credential() {
    for store in both_stores() {
        let net = tailnet_with_single_use_key(store, None).await;
        let store = &net.plugins().store;
        net.set_policy("closed").await.unwrap();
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
        net.set_policy("open").await.unwrap();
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
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        plugins.auth.push(Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        }));
        plugins.policy = Some(Arc::new(WordPolicy::default()));
        let net = Tailnet::new(plugins);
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
        net.set_node_expiry(a.id, Some(later)).await.unwrap();
        moved("a new key expiry", true).await;
        net.set_node_expiry(NodeId(99), None).await.unwrap();
        moved("a key expiry for a node that is not there", false).await;

        let endpoint = std::net::SocketAddr::from(([192, 0, 2, 1], 1));
        net.update_endpoints(a.id, None, vec![endpoint], None)
            .await
            .unwrap();
        moved("new endpoints", true).await;
        net.update_endpoints(a.id, None, vec![endpoint], None)
            .await
            .unwrap();
        moved("the same endpoints again", false).await;

        net.set_policy("closed").await.unwrap();
        moved("a policy change", true).await;
        net.set_policy("ajar").await.unwrap_err();
        moved("a refused policy", false).await;

        assert!(net.delete_node(a.id).await.unwrap());
        moved("a deleted node", true).await;
        assert!(!net.delete_node(a.id).await.unwrap());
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
    net.set_policy("open").await.unwrap();
    net.set_policy("closed").await.unwrap();
    let engine = net.policy_engine().unwrap();
    let tags = BTreeSet::from(["tag:ci".to_owned()]);
    assert!(net.check_tags(&tags).is_err());

    // The first change, arriving after the second.
    net.give_engine(&net.ctx(), engine, 1, Some("open"))
        .unwrap();
    assert!(net.check_tags(&tags).is_err());
    // A newer one is taken.
    net.give_engine(&net.ctx(), engine, 3, Some("open"))
        .unwrap();
    assert!(net.check_tags(&tags).is_ok());
}

/// Policy changes made at once leave the engine enforcing the one the
/// store kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_changes_at_once_leave_the_engine_and_the_store_agreeing() {
    let store = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
    store.create_user("alice").await.unwrap();
    let mut plugins = Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>);
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    let net = Tailnet::new(plugins);
    let tags = BTreeSet::from(["tag:ci".to_owned()]);

    for round in 0..50 {
        let changes: Vec<_> = ["open", "closed", "open", "closed"]
            .into_iter()
            .map(|word| {
                let net = net.clone();
                tokio::spawn(async move { net.set_policy(word).await })
            })
            .collect();
        for change in changes {
            change.await.unwrap().unwrap();
        }
        let stored = store.policy().await.unwrap();
        assert_eq!(
            net.check_tags(&tags).is_err(),
            stored.as_deref() == Some("closed"),
            "round {round}: the store holds {stored:?}"
        );
    }
}

/// Registrations arriving together each get their own addresses and
/// name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registrations_at_once_get_distinct_addresses() {
    let store = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    }));
    let net = Tailnet::new(plugins);

    let registering: Vec<_> = (1..=40u8)
        .map(|machine| {
            let net = net.clone();
            tokio::spawn(async move { net.register(named(machine, "web")).await })
        })
        .collect();
    let mut nodes = Vec::new();
    for registration in registering {
        nodes.push(authorized(registration.await.unwrap().unwrap()));
    }
    let distinct = |values: Vec<String>| values.into_iter().collect::<BTreeSet<_>>().len();
    assert_eq!(
        distinct(nodes.iter().map(|n| format!("{:?}", n.ipv4)).collect()),
        40
    );
    assert_eq!(
        distinct(nodes.iter().map(|n| format!("{:?}", n.ipv6)).collect()),
        40
    );
    assert_eq!(
        distinct(nodes.iter().map(|n| n.given_name.clone()).collect()),
        40
    );
}

/// Netmaps of one generation are built from one reading of the store,
/// and a new one is read once the generation has moved.
#[tokio::test]
async fn netmaps_of_a_generation_share_one_snapshot() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        plugins.auth.push(Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        }));
        let net = Tailnet::new(plugins);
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
        store.create_user("bob").await.unwrap();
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
            vec![(a, true)]
        );
        drop(online);
    }
}

/// A snapshot is of one moment: read while nodes register, it never
/// holds the nodes of one generation under the number of another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_is_of_one_generation() {
    let store = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>);
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    }));
    let net = Tailnet::new(plugins);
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

#[tokio::test]
async fn a_user_created_through_the_core_is_seen_at_once() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let before = net.snapshot().await.unwrap();
    let bob = net.create_user("bob").await.unwrap();
    let after = net.snapshot().await.unwrap();
    assert!(after.generation > before.generation);
    assert!(after.users.contains(&bob));
    // A name that is taken changes nothing.
    assert!(matches!(
        net.create_user("bob").await,
        Err(CoreError::Plugin(PluginError::Conflict(_)))
    ));
    assert!(Arc::ptr_eq(&after, &net.snapshot().await.unwrap()));
}

#[tokio::test]
async fn renaming_a_user_renames_them_to_their_peers() {
    for store in both_stores() {
        let alice = store.create_user("alice").await.unwrap().id;
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        plugins.auth.push(Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(alice),
        }));
        let net = Tailnet::new(plugins);
        let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        let known_as = async || {
            let map = net.netmap(node.id).await.unwrap().unwrap();
            (map.user.name.clone(), map.login_names[&alice].clone())
        };
        assert_eq!(known_as().await, ("alice".into(), "alice".into()));
        let mut woken = net.subscribe();
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();

        let renamed = net.rename_user(alice, "alicia").await.unwrap();
        assert_eq!(renamed.name, "alicia");
        assert!(store.generation().await.unwrap() > before);
        assert!(woken.has_changed().unwrap());
        assert_eq!(known_as().await, ("alicia".into(), "alicia".into()));

        // Refusals change nothing and wake nobody.
        net.create_user("bob").await.unwrap();
        let carol = store
            .upsert_provider_user(UserProfile {
                identity: ProviderIdentity::new("https://idp.example", "sub-1"),
                name: "carol".into(),
                display_name: None,
                email: None,
                profile_pic_url: None,
            })
            .await
            .unwrap();
        let before = store.generation().await.unwrap();
        woken.mark_unchanged();
        assert!(matches!(
            net.rename_user(alice, "bob").await,
            Err(CoreError::Plugin(PluginError::Conflict(_)))
        ));
        assert!(matches!(
            net.rename_user(carol.id, "caroline").await,
            Err(CoreError::Plugin(PluginError::Invalid(_)))
        ));
        assert!(matches!(
            net.rename_user(UserId(99), "nobody").await,
            Err(CoreError::Plugin(PluginError::NotFound(_)))
        ));
        assert_eq!(store.generation().await.unwrap(), before);
        assert!(!woken.has_changed().unwrap());
        assert_eq!(known_as().await.0, "alicia");
    }
}

#[tokio::test]
async fn a_user_is_deleted_with_their_keys_once_their_nodes_are_gone() {
    for store in both_stores() {
        let alice = store.create_user("alice").await.unwrap().id;
        let bob = store.create_user("bob").await.unwrap().id;
        let key = |user, prefix: &str| rustscale_plugin_api::NewAuthKey {
            prefix: prefix.into(),
            secret_hash: [0; 32],
            user,
            reusable: true,
            ephemeral: false,
            tags: BTreeSet::new(),
            created_at: SystemTime::UNIX_EPOCH,
            expires_at: None,
        };
        store.create_auth_key(key(alice, "a1")).await.unwrap();
        store.create_auth_key(key(alice, "a2")).await.unwrap();
        let bobs = store.create_auth_key(key(bob, "b1")).await.unwrap();
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        // A tagged node: it still belongs to the user who registered it.
        plugins.auth.push(Arc::new(KeyAuth {
            key: "good",
            grant: Grant {
                user: alice,
                tags: ["tag:server".to_owned()].into(),
                ephemeral: false,
            },
        }));
        let net = Tailnet::new(plugins);
        let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        let mut woken = net.subscribe();
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();

        // While the user has a node, nothing of theirs is removed.
        let refused = net.delete_user(alice).await.unwrap_err();
        assert!(
            matches!(&refused, CoreError::Plugin(PluginError::Conflict(why)) if why.contains("1 node")),
            "{refused}"
        );
        assert_eq!(store.list_auth_keys().await.unwrap().len(), 3);
        assert!(store.get_user(alice).await.unwrap().is_some());
        assert_eq!(store.generation().await.unwrap(), before);
        assert!(!woken.has_changed().unwrap());

        assert!(net.delete_node(node.id).await.unwrap());
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();
        assert!(net.delete_user(alice).await.unwrap());
        assert!(store.get_user(alice).await.unwrap().is_none());
        // Their keys went with them; nobody else's did.
        assert_eq!(store.list_auth_keys().await.unwrap(), vec![bobs]);
        assert!(store.generation().await.unwrap() > before);
        assert!(woken.has_changed().unwrap());
        assert!(
            !net.snapshot()
                .await
                .unwrap()
                .users
                .iter()
                .any(|u| u.id == alice)
        );

        // Deleting a user who is gone changes nothing.
        let before = store.generation().await.unwrap();
        assert!(!net.delete_user(alice).await.unwrap());
        assert_eq!(store.generation().await.unwrap(), before);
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
        assert!(ctx.store().mark_auth_key_used(key.id).await?);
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
            user: alice,
            reusable: false,
            ephemeral: false,
            tags: BTreeSet::new(),
            created_at: SystemTime::UNIX_EPOCH,
            expires_at: None,
        })
        .await
        .unwrap();
    let mut plugins = Plugins::with_store(store);
    plugins.auth.push(Arc::new(Stuck));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(alice),
    }));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "ephemeral",
        grant: Grant {
            ephemeral: true,
            ..Grant::user(alice)
        },
    }));
    let config = CoreConfig {
        operation_timeout: timeout,
        ..CoreConfig::default()
    };
    Tailnet::with_config(plugins, config)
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
        net.update_endpoints(node.id, None, vec![endpoint], None),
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
    let store: Arc<dyn Store> = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
    let net = tailnet_with_a_stuck_provider(Arc::clone(&store), Duration::from_millis(300)).await;

    let err = net.register(input(1, 1, Some("stuck"))).await.unwrap_err();
    assert!(matches!(err, CoreError::TimedOut), "{err}");
    assert!(!key_is_used(&net).await);
    let node = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert_eq!(net.netmap(node.id).await.unwrap().unwrap().node, node);
}

/// An ephemeral node whose stream ends while the store is held for
/// longer than the limit is still removed, once the store is free.
#[tokio::test(start_paused = true)]
async fn an_ephemeral_node_is_removed_even_if_the_first_attempt_times_out() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let net = tailnet_with_a_stuck_provider(Arc::clone(&store), Duration::from_secs(10)).await;
    let node = authorized(net.register(input(2, 2, Some("ephemeral"))).await.unwrap());
    let online = net.connect(node.id);

    // Something holds the store for longer than two limits.
    let held = store.begin().await.unwrap();
    drop(online);
    tokio::time::sleep(Duration::from_secs(25)).await;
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

/// Building a netmap only reads. While the store is busy for longer
/// than the limit it waits, rather than fail and have the node's map
/// stream closed.
#[tokio::test(start_paused = true)]
async fn a_netmap_waits_out_a_busy_store() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let net = tailnet_with_a_stuck_provider(Arc::clone(&store), Duration::from_secs(10)).await;
    let node = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    let held = store.begin().await.unwrap();
    let building = tokio::spawn({
        let net = net.clone();
        async move { net.netmap(node.id).await }
    });
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert!(!building.is_finished());
    drop(held);
    assert_eq!(building.await.unwrap().unwrap().unwrap().node, node);
}

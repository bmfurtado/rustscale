use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustscale_plugin_api::{
    Grant, NewWebSession, StaticDerpSource, TagGiver, TailnetView, WebSession, async_trait,
};
use rustscale_store_memory::MemoryStore;
use rustscale_types::{DerpRegion, MachineKey, NodeKey, ProviderIdentity, UserId, UserProfile};

use super::*;

mod credentials;
mod saving;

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
        role: None,
        email_unknown: false,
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

/// A credential that gives tags and names no user: its node belongs to
/// its tags alone, and to nobody who logs in on the machine.
#[tokio::test]
async fn a_tagged_node_needs_no_user() {
    let store = Arc::new(MemoryStore::new());
    let alice = store.create_user("alice").await.unwrap().id;
    let tags: BTreeSet<String> = ["tag:server".to_owned()].into();
    let nobodys = |tags: &BTreeSet<String>| Grant {
        user: None,
        tags: tags.clone(),
        tags_by: Actor::Admin,
        ephemeral: false,
        approves_device: false,
    };
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![
        Arc::new(KeyAuth {
            key: "tagged",
            grant: nobodys(&tags),
        }),
        Arc::new(KeyAuth {
            key: "plain",
            grant: Grant::user(alice),
        }),
        Arc::new(KeyAuth {
            key: "neither",
            grant: nobodys(&BTreeSet::new()),
        }),
    ];
    // A policy under which anyone may give `tag:server`, so that what
    // is refused below is refused for whose the node is.
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    let net = Tailnet::new(plugins);
    net.set_policy("open").await.unwrap();
    let stored = async || net.plugins().store.list_nodes().await.unwrap();

    let outcome = net.register(input(1, 1, Some("tagged"))).await.unwrap();
    let RegisterOutcome::Authorized { node, user } = outcome else {
        panic!("expected authorization, got {outcome:?}");
    };
    assert_eq!(user, None);
    assert_eq!(
        (node.user, &node.tags, node.key_expiry),
        (None, &tags, None)
    );
    assert_eq!(stored().await, vec![(*node).clone()]);

    // It is told its map, and its peers are told about it, with only
    // the users there are.
    let peer = authorized(net.register(input(2, 2, Some("plain"))).await.unwrap());
    let own = net.netmap(node.id).await.unwrap().unwrap();
    assert_eq!(own.user, None);
    let ids = |map: &NetMap| -> Vec<UserId> { map.users.iter().map(|u| u.id).collect() };
    assert_eq!(ids(&own), [alice]);
    assert_eq!(own.peers.len(), 1);
    let theirs = net.netmap(peer.id).await.unwrap().unwrap();
    assert_eq!(ids(&theirs), [alice]);
    assert_eq!(theirs.peers[0].0.id, node.id);

    // The credential renews its node. A user's key on the same machine
    // does not take it over: nobody put it there for them to take back.
    let again = authorized(net.register(input(1, 3, Some("tagged"))).await.unwrap());
    assert_eq!((again.id, again.user), (node.id, None));
    let hers = authorized(net.register(input(1, 4, Some("plain"))).await.unwrap());
    assert_ne!(hers.id, node.id);
    assert_eq!((hers.user, hers.tags.is_empty()), (Some(alice), true));
    assert_eq!(stored().await.len(), 3);

    // Nor does a login on that machine. Asking for tags would need the
    // machine's tagged node, which is not hers: she is refused. Without
    // tags her login renews her own node. The tagged node stays as it
    // is, with no user, through both.
    let untouched = net.plugins().store.get_node(node.id).await.unwrap();
    let id = pending(
        net.register(asking_for(&["tag:server"], 1, 6, None))
            .await
            .unwrap(),
    );
    let refused = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, CoreError::MachineTaggedByAnother),
        "{refused:?}"
    );
    let id = pending(net.register(input(1, 7, None)).await.unwrap());
    let (renewed, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!((renewed.id, renewed.user), (hers.id, Some(alice)));
    assert!(renewed.tags.is_empty());
    assert_eq!(
        net.plugins().store.get_node(node.id).await.unwrap(),
        untouched
    );
    assert_eq!(untouched.unwrap().user, None);
    assert_eq!(stored().await.len(), 3);

    // A person with no node on such a machine gets one of their own,
    // not the tagged one.
    let bob = net.plugins().store.create_user("bob").await.unwrap().id;
    let tagged_only = authorized(net.register(input(4, 8, Some("tagged"))).await.unwrap());
    let id = pending(net.register(input(4, 9, None)).await.unwrap());
    let (his, _) = net
        .complete_registration(&id, Approval::Admin(bob))
        .await
        .unwrap();
    assert_ne!(his.id, tagged_only.id);
    assert_eq!((his.user, his.tags.is_empty()), (Some(bob), true));
    let id = pending(
        net.register(asking_for(&["tag:server"], 4, 10, None))
            .await
            .unwrap(),
    );
    let refused = net
        .complete_registration(&id, Approval::Admin(bob))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, CoreError::MachineTaggedByAnother),
        "{refused:?}"
    );
    let kept = net.plugins().store.get_node(tagged_only.id).await.unwrap();
    assert_eq!(kept.unwrap().user, None);
    net.delete_node(his.id).await.unwrap();
    net.delete_node(tagged_only.id).await.unwrap();
    assert!(net.delete_user(bob).await.unwrap());

    // Neither a user nor tags: nobody would own the node.
    let refused = net.register(input(3, 5, Some("neither"))).await;
    assert!(
        matches!(refused, Err(CoreError::Plugin(PluginError::Invalid(_)))),
        "{refused:?}"
    );
    assert_eq!(stored().await.len(), 3);

    // A node that belongs to nobody keeps no user from being removed.
    net.delete_node(peer.id).await.unwrap();
    net.delete_node(hers.id).await.unwrap();
    assert!(net.delete_user(alice).await.unwrap());
    assert_eq!(stored().await.len(), 1);
}

#[tokio::test]
async fn registration_allocates_addresses_and_sanitizes_hostname() {
    let (net, user) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert_eq!(a.user, Some(user));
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

/// A device that sends an auth key at every start comes back as it was
/// under the node key it has, whatever that auth key is worth by now.
#[tokio::test]
async fn a_known_machine_comes_back_whatever_auth_key_it_sends() {
    for store in both_stores() {
        let net = tailnet_with_single_use_key(store, None).await;
        let store = &net.plugins().store;
        net.set_policy("open").await.unwrap();
        let alice = store.list_users().await.unwrap()[0].id;
        let id = pending(net.register(input(1, 1, None)).await.unwrap());
        let (node, _) = net
            .complete_registration(&id, Approval::Admin(alice))
            .await
            .unwrap();
        // What an administrator set stays.
        let expiry = SystemTime::now() + Duration::from_secs(3600);
        net.set_node_expiry(node.id, Some(expiry)).await.unwrap();
        let node = store.get_node(node.id).await.unwrap().unwrap();

        // A key that is still good, for other tags, is neither applied
        // nor used up, and an unknown one is no reason to refuse.
        for key in ["k", "unknown"] {
            let again = authorized(net.register(input(1, 1, Some(key))).await.unwrap());
            assert_eq!(again, node, "{key}");
        }
        assert!(!key_is_used(&net).await);

        // `--force-reauth` comes with a new node key, and applies it.
        let again = authorized(net.register(input(1, 2, Some("k"))).await.unwrap());
        assert_eq!(again.id, node.id);
        assert_eq!(again.tags, BTreeSet::from(["tag:ci".to_owned()]));
        assert!(key_is_used(&net).await);

        // Spent, it still lets nobody down who is known by a node key.
        let back = authorized(net.register(input(1, 2, Some("k"))).await.unwrap());
        assert_eq!(back, again);

        // Another machine, a new node key, and the device itself once
        // its node key expired need an auth key that is accepted.
        let spent = RegisterOutcome::Denied {
            reason: "already used".into(),
        };
        for (machine, node_key) in [(2, 3), (1, 3)] {
            let outcome = net.register(input(machine, node_key, Some("k"))).await;
            assert_eq!(outcome.unwrap(), spent, "{machine} {node_key}");
        }
        let outcome = net.register(input(2, 2, Some("k"))).await.unwrap();
        assert!(matches!(outcome, RegisterOutcome::Denied { .. }));
        let now = SystemTime::now();
        net.set_node_expiry(node.id, Some(now)).await.unwrap();
        let outcome = net.register(input(1, 2, Some("k"))).await.unwrap();
        assert_eq!(outcome, spent);
        assert_eq!(store.list_nodes().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_new_node_key_takes_a_new_login_even_on_a_known_machine() {
    let (net, alice) = tailnet_with_user(Grant::user).await;
    let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());

    // `tailscale up --force-reauth`: a new node key and no credential.
    // The node is not handed over to the new key; the user logs in.
    let id = pending(net.register(input(1, 9, None)).await.unwrap());
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![first.clone()]);

    // The login gives the same node the new key.
    let (node, _) = net
        .complete_registration(&id, Approval::Admin(alice))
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
        (Some(alice), Some("tag:server"))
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

/// Logs in on machine `machine` under node key `key` as the provider
/// user `sub`.
async fn log_in(net: &Tailnet, machine: u8, key: u8, sub: &str) -> Node {
    let id = pending(net.register(input(machine, key, None)).await.unwrap());
    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity(sub, sub)))
        .await
        .unwrap();
    node
}

#[tokio::test]
async fn another_user_on_the_same_machine_gets_a_node_of_their_own() {
    let net = Tailnet::new(Plugins::with_store(Arc::new(MemoryStore::new())));
    let alices = log_in(&net, 1, 1, "alice").await;

    // Bob logs in on the machine: a new node, under his name, with its
    // own addresses and name. Alice's is as it was.
    let bobs = log_in(&net, 1, 2, "bob").await;
    assert_ne!(bobs.id, alices.id);
    assert_ne!(bobs.user, alices.user);
    assert_ne!((bobs.ipv4, bobs.ipv6), (alices.ipv4, alices.ipv6));
    assert_eq!(
        (&*alices.given_name, &*bobs.given_name),
        ("host-1", "host-1-1")
    );
    let stored = async || net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(stored().await, vec![alices.clone(), bobs.clone()]);

    // Switching back needs no login: each node answers to its own key.
    let back = authorized(net.register(input(1, 1, None)).await.unwrap());
    assert_eq!(back.id, alices.id);
    let back = authorized(net.register(input(1, 2, None)).await.unwrap());
    assert_eq!(back.id, bobs.id);

    // Each logging in again renews their own node.
    let again = log_in(&net, 1, 3, "alice").await;
    assert_eq!((again.id, again.ipv4), (alices.id, alices.ipv4));
    let again = log_in(&net, 1, 4, "bob").await;
    assert_eq!((again.id, again.ipv4), (bobs.id, bobs.ipv4));
    assert_eq!(stored().await.len(), 2);

    // Logging out ends one login, not the other.
    let logout = RegisterInput {
        expiry: Some(SystemTime::UNIX_EPOCH),
        ..input(1, 4, None)
    };
    net.register(logout).await.unwrap();
    let now = SystemTime::now();
    let expired: Vec<bool> = stored()
        .await
        .iter()
        .map(|node| key_expired(node, now))
        .collect();
    assert_eq!(expired, [false, true]);
}

#[tokio::test]
async fn a_node_key_cannot_be_claimed_for_another_node_of_the_machine() {
    let net = Tailnet::new(Plugins::with_store(Arc::new(MemoryStore::new())));
    let alices = log_in(&net, 1, 1, "alice").await;

    // Bob logs in on the machine under the key of Alice's node: he gets
    // neither her node nor one of his own.
    let id = pending(net.register(input(1, 5, None)).await.unwrap());
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 1, &id)).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let result = net
        .complete_registration(&id, Approval::Login(identity("bob", "bob")))
        .await;
    assert!(matches!(result, Err(CoreError::NodeKeyInUse)), "{result:?}");
    waiter.abort();
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes, vec![alices]);
}

#[tokio::test]
async fn a_tagged_key_takes_over_the_machines_node_unless_it_cannot_tell_which() {
    let store = Arc::new(MemoryStore::new());
    let ops = store.create_user("ops").await.unwrap().id;
    let dev = store.create_user("dev").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    let tagged_by = |key, user| {
        Arc::new(KeyAuth {
            key,
            grant: Grant {
                tags: ["tag:server".to_owned()].into(),
                ..Grant::user(user)
            },
        })
    };
    plugins.auth = vec![
        tagged_by("tagged", ops),
        tagged_by("tagged-by-dev", dev),
        Arc::new(KeyAuth {
            key: "plain",
            grant: Grant::user(ops),
        }),
    ];
    let net = Tailnet::new(plugins);
    let stored = async || net.plugins().store.list_nodes().await.unwrap();

    // One user's node becomes the tagged node, keeping its addresses
    // and losing its expiry.
    let alices = log_in(&net, 1, 1, "alice").await;
    let tagged = authorized(net.register(input(1, 2, Some("tagged"))).await.unwrap());
    assert_eq!((tagged.id, tagged.ipv4), (alices.id, alices.ipv4));
    assert_eq!((tagged.user, tagged.key_expiry), (Some(ops), None));
    assert!(!tagged.tags.is_empty());

    // Someone logging in beside it gets a node of their own, and the
    // tagged key goes on renewing the tagged one.
    let bobs = log_in(&net, 1, 3, "bob").await;
    assert_ne!(bobs.id, tagged.id);
    let again = authorized(net.register(input(1, 4, Some("tagged"))).await.unwrap());
    assert_eq!(again.id, tagged.id);
    assert_eq!(stored().await.len(), 2);

    // Whoever tagged it can take it back as their own.
    let plain = authorized(net.register(input(1, 5, Some("plain"))).await.unwrap());
    assert_eq!((plain.id, plain.user), (tagged.id, Some(ops)));
    assert!(plain.tags.is_empty() && plain.key_expiry.is_some());

    // Now the machine has nodes of two users and none that is tagged:
    // the tagged key of someone with no node there cannot know which to
    // take over.
    let before = stored().await;
    let outcome = net
        .register(input(1, 6, Some("tagged-by-dev")))
        .await
        .unwrap();
    assert!(refusal(outcome).contains("nodes of several users"));
    assert_eq!(stored().await, before);

    // The key of a user who has one takes that one.
    let again = authorized(net.register(input(1, 7, Some("tagged"))).await.unwrap());
    assert_eq!((again.id, again.user), (plain.id, Some(ops)));
    assert!(!again.tags.is_empty());
    assert_eq!(stored().await.len(), 2);
}

fn asking_for(tags: &[&str], machine: u8, node: u8, auth_key: Option<&str>) -> RegisterInput {
    RegisterInput {
        hostinfo: Some(serde_json::json!({ "RequestTags": tags })),
        ..input(machine, node, auth_key)
    }
}

fn refusal(outcome: RegisterOutcome) -> String {
    match outcome {
        RegisterOutcome::Denied { reason } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_client_gets_the_tags_it_asks_for_when_its_user_owns_them() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    net.set_policy("open").await.unwrap();
    let stored = async || net.plugins().store.list_nodes().await.unwrap();

    // The login page is told which tags the device asks for.
    let request = asking_for(&["tag:server", "tag:db"], 1, 1, None);
    let id = pending(net.register(request).await.unwrap());
    let shown = net.pending_registration(&id).unwrap();
    let wanted: BTreeSet<String> = ["tag:db".to_owned(), "tag:server".to_owned()].into();
    assert_eq!(shown.request_tags, wanted);

    // Approved by a user who owns them, the node is tagged: it keeps
    // the user as the one who tagged it and its key does not expire.
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 1, &id)).await.unwrap() }
    });
    let (node, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!(
        (&node.tags, node.user, node.key_expiry),
        (&wanted, Some(alice), None)
    );
    assert_eq!(authorized(waiter.await.unwrap()).tags, wanted);

    // Logging in again without asking for tags makes it the user's own
    // device again, with an expiry.
    let id = pending(net.register(input(1, 2, None)).await.unwrap());
    let (plain, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!((plain.id, plain.user), (node.id, Some(alice)));
    assert!(plain.tags.is_empty() && plain.key_expiry.is_some());

    assert_eq!(stored().await.len(), 1);
}

#[tokio::test]
async fn a_first_login_gives_tags_to_the_user_it_creates() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    net.set_policy("open").await.unwrap();
    let users_before = store.list_users().await.unwrap().len();

    // The provider's login runs out in an hour, and bob has never
    // logged in before.
    let mut bob = identity("bob", "bob");
    bob.key_expiry = Some(SystemTime::now() + Duration::from_secs(3600));

    // A tag that is not his refuses the device and does not create him.
    let id = pending(
        net.register(asking_for(&["tag:notyours"], 1, 1, None))
            .await
            .unwrap(),
    );
    net.complete_registration(&id, Approval::Login(bob.clone()))
        .await
        .unwrap_err();
    assert_eq!(store.list_users().await.unwrap().len(), users_before);

    // A tag he may give is given in the login that creates him, and the
    // tagged node's key does not expire with his login.
    let id = pending(
        net.register(asking_for(&["tag:server"], 1, 1, None))
            .await
            .unwrap(),
    );
    let (node, user) = net
        .complete_registration(&id, Approval::Login(bob.clone()))
        .await
        .unwrap();
    assert_eq!(node.tags, ["tag:server".to_owned()].into());
    assert_eq!((node.user, node.key_expiry), (Some(user.id), None));
    assert_eq!(store.list_users().await.unwrap().len(), users_before + 1);

    // Without tags his login makes the node his own again, expiring
    // when the provider says.
    let id = pending(net.register(input(1, 2, None)).await.unwrap());
    let (plain, _) = net
        .complete_registration(&id, Approval::Login(bob.clone()))
        .await
        .unwrap();
    assert_eq!((plain.id, plain.key_expiry), (node.id, bob.key_expiry));
    assert!(plain.tags.is_empty());
}

#[tokio::test]
async fn a_login_asking_for_tags_leaves_other_users_nodes_alone() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    net.set_policy("open").await.unwrap();
    let bob = store.create_user("bob").await.unwrap().id;
    let approve = async |request: RegisterInput, user| {
        let id = pending(net.register(request).await.unwrap());
        net.complete_registration(&id, Approval::Admin(user)).await
    };

    // Alice has the only node on the machine. Bob, who owns the tag he
    // asks for, gets a node of his own; hers is not taken over.
    let (hers, _) = approve(input(1, 1, None), alice).await.unwrap();
    let (his, _) = approve(asking_for(&["tag:any"], 1, 2, None), bob)
        .await
        .unwrap();
    assert_ne!(his.id, hers.id);
    assert_ne!(his.ipv4, hers.ipv4);
    assert_eq!(
        (his.user, &his.tags),
        (Some(bob), &["tag:any".to_owned()].into())
    );
    let kept = store.get_node(hers.id).await.unwrap().unwrap();
    assert_eq!(
        (kept.user, &kept.tags, kept.node_key, kept.key_expiry),
        (
            Some(alice),
            &BTreeSet::new(),
            hers.node_key,
            hers.key_expiry
        )
    );

    // The machine's tagged node is Bob's. Alice asking for a tag would
    // need it, and is refused and told why; nothing changes.
    let before = store.list_nodes().await.unwrap();
    let generation = store.generation().await.unwrap();
    let id = pending(
        net.register(asking_for(&["tag:server"], 1, 3, None))
            .await
            .unwrap(),
    );
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 3, &id)).await.unwrap() }
    });
    tokio::task::yield_now().await;
    let refused = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, CoreError::MachineTaggedByAnother),
        "{refused:?}"
    );
    assert_eq!(refusal(waiter.await.unwrap()), refused.to_string());
    assert_eq!(store.list_nodes().await.unwrap(), before);
    assert_eq!(store.generation().await.unwrap(), generation);

    // Bob asking again renews the node he tagged, and Alice asking for
    // tags on a machine where she has the only node tags her own.
    let (again, _) = approve(asking_for(&["tag:server"], 1, 4, None), bob)
        .await
        .unwrap();
    assert_eq!((again.id, again.user), (his.id, Some(bob)));
    assert_eq!(again.tags, ["tag:server".to_owned()].into());
    let (plain, _) = approve(input(2, 5, None), alice).await.unwrap();
    let (tagged, _) = approve(asking_for(&["tag:db"], 2, 6, None), alice)
        .await
        .unwrap();
    assert_eq!((tagged.id, tagged.user), (plain.id, Some(alice)));
    assert_eq!(store.list_nodes().await.unwrap().len(), 3);
}

#[tokio::test]
async fn tags_a_user_does_not_own_refuse_the_registration_and_tell_the_client() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    // With no policy set nobody owns a tag, though the engine would
    // refuse nobody.
    let request = asking_for(&["tag:server"], 1, 1, None);
    let id = pending(net.register(request).await.unwrap());
    let refused = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap_err();
    let words = "requested tags [tag:server] are invalid or not permitted";
    assert!(refused.to_string().contains(words), "{refused}");

    net.set_policy("open").await.unwrap();
    let generation = store.generation().await.unwrap();

    let request = asking_for(&["tag:notyours"], 1, 1, None);
    let id = pending(net.register(request).await.unwrap());
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 1, &id)).await.unwrap() }
    });
    tokio::task::yield_now().await;
    let refused = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap_err();
    let not_yours = "requested tags [tag:notyours] are invalid or not permitted";
    assert!(
        matches!(&refused, CoreError::Plugin(PluginError::Invalid(reason)) if reason == not_yours),
        "{refused:?}"
    );
    // The client is told so instead of being sent to log in again, and
    // nothing was stored.
    assert_eq!(refusal(waiter.await.unwrap()), not_yours);
    assert!(net.pending_registration(&id).is_none());
    assert!(store.list_nodes().await.unwrap().is_empty());
    assert_eq!(store.generation().await.unwrap(), generation);

    // Beside a key of that user the same tag is refused in the same
    // words.
    net.set_policy("open").await.unwrap();
    let outcome = net
        .register(asking_for(&["tag:notyours"], 1, 1, Some("good")))
        .await
        .unwrap();
    assert_eq!(refusal(outcome), not_yours);
    assert!(store.list_nodes().await.unwrap().is_empty());

    // Without a policy engine nobody owns any tag.
    let net = Tailnet::new(Plugins::with_store(Arc::new(MemoryStore::new())));
    let request = asking_for(&["tag:server"], 1, 1, None);
    let id = pending(net.register(request).await.unwrap());
    let refused = net
        .complete_registration(&id, Approval::Login(identity("alice", "alice")))
        .await
        .unwrap_err();
    assert!(refused.to_string().contains(words), "{refused}");
    // The user who logged in is not created for a refused device.
    assert!(net.plugins().store.list_users().await.unwrap().is_empty());
}

#[test]
fn requested_tags_are_read_from_hostinfo_and_marked_when_not_kept_whole() {
    let read = |hostinfo: serde_json::Value| crate::pending::requested_tags(Some(&hostinfo));
    let whole = |tags: &[&str]| crate::pending::RequestedTags {
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        cut: false,
    };
    assert_eq!(crate::pending::requested_tags(None), whole(&[]));
    assert_eq!(read(serde_json::json!({ "OS": "linux" })), whole(&[]));
    assert_eq!(read(serde_json::json!({ "RequestTags": null })), whole(&[]));
    assert_eq!(read(serde_json::json!({ "RequestTags": [] })), whole(&[]));
    // Repeats are one tag, however many there are.
    let mut repeated = vec!["tag:a"; 40];
    repeated.push("tag:b");
    assert_eq!(
        read(serde_json::json!({ "RequestTags": repeated })),
        whole(&["tag:a", "tag:b"])
    );
    let most: Vec<String> = (0..32).map(|n| format!("tag:{n}")).collect();
    assert!(!read(serde_json::json!({ "RequestTags": most })).cut);

    // What is not kept whole is marked, so that it is refused and never
    // granted in part: too many tags, a name too long, not a name.
    let many: Vec<String> = (0..33).map(|n| format!("tag:{n}")).collect();
    let kept = read(serde_json::json!({ "RequestTags": many }));
    assert_eq!((kept.tags.len(), kept.cut), (32, true));
    let long = format!("tag:{}", "x".repeat(125));
    let kept = read(serde_json::json!({ "RequestTags": [long] }));
    assert_eq!(kept.tags.first().unwrap().chars().count(), 128);
    assert!(kept.cut);
    let fits = format!("tag:{}", "x".repeat(124));
    assert!(!read(serde_json::json!({ "RequestTags": [fits] })).cut);
    let kept = read(serde_json::json!({ "RequestTags": ["tag:a", 7] }));
    assert_eq!((kept.tags.len(), kept.cut), (1, true));
    assert!(read(serde_json::json!({ "RequestTags": "tag:a" })).cut);
}

#[tokio::test]
async fn tags_changed_after_they_were_shown_cannot_be_confirmed() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    net.set_policy("open").await.unwrap();

    // Alice is shown a device that asks for no tags. Before she
    // confirms, the same machine asks for one she happens to own.
    let shown = pending(net.register(input(1, 1, None)).await.unwrap());
    assert!(
        net.pending_registration(&shown)
            .unwrap()
            .request_tags
            .is_empty()
    );
    let changed = pending(
        net.register(asking_for(&["tag:prod"], 1, 1, None))
            .await
            .unwrap(),
    );
    assert_ne!(changed, shown);
    // What she was shown is gone, so her confirmation gives nothing.
    assert!(net.pending_registration(&shown).is_none());
    let refused = net
        .complete_registration(&shown, Approval::Admin(alice))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, CoreError::NoSuchRegistration),
        "{refused:?}"
    );
    assert!(store.list_nodes().await.unwrap().is_empty());

    // The same when tags are dropped or exchanged; asking again for the
    // same tags, in any order, keeps the registration and its URL.
    let two = |a, b| asking_for(&[a, b], 1, 2, None);
    let first = pending(net.register(two("tag:a", "tag:b")).await.unwrap());
    let again = pending(net.register(two("tag:b", "tag:a")).await.unwrap());
    assert_eq!(again, first);
    let other = pending(net.register(two("tag:a", "tag:c")).await.unwrap());
    assert_ne!(other, first);
    let none = pending(net.register(input(1, 2, None)).await.unwrap());
    assert_ne!(none, other);
    assert!(net.pending_registration(&other).is_none());

    // The registration that is left gives exactly what it shows.
    let (node, _) = net
        .complete_registration(&none, Approval::Admin(alice))
        .await
        .unwrap();
    assert!(node.tags.is_empty());
}

#[tokio::test]
async fn a_request_for_more_tags_than_are_kept_is_refused_not_granted_in_part() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    net.set_policy("open").await.unwrap();
    // Every tag is alice's to give under this policy, and still the
    // device is refused: 33 were asked for and 32 kept.
    let many: Vec<String> = (0..33).map(|n| format!("tag:{n:02}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let id = pending(net.register(asking_for(&many, 1, 1, None)).await.unwrap());
    let shown = net.pending_registration(&id).unwrap();
    assert_eq!(
        (shown.request_tags.len(), shown.request_tags_cut),
        (32, true)
    );
    let refused = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap_err();
    assert!(
        refused.to_string().contains("are invalid or not permitted"),
        "{refused}"
    );
    assert!(store.list_nodes().await.unwrap().is_empty());

    // The same beside a key.
    let outcome = net
        .register(asking_for(&many, 1, 1, Some("good")))
        .await
        .unwrap();
    assert!(refusal(outcome).contains("are invalid or not permitted"));
    assert!(store.list_nodes().await.unwrap().is_empty());
}

#[tokio::test]
async fn asking_for_tags_a_key_already_gives_changes_nothing() {
    let store = Arc::new(MemoryStore::new());
    let ops = store.create_user("ops").await.unwrap().id;
    let mut plugins = Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>);
    plugins.auth.push(Arc::new(KeyAuth {
        key: "tagged",
        grant: Grant {
            tags: ["tag:db".to_owned(), "tag:server".to_owned()].into(),
            ..Grant::user(ops)
        },
    }));
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    let net = Tailnet::new(plugins);

    // Some of the key's own tags: the node gets what the key gives.
    let outcome = net
        .register(asking_for(&["tag:server"], 1, 1, Some("tagged")))
        .await
        .unwrap();
    let node = authorized(outcome);
    assert_eq!(
        node.tags,
        ["tag:db".to_owned(), "tag:server".to_owned()].into()
    );

    // A tag beyond them that the key's tags do not own refuses the
    // registration and names that tag, though the policy would let the
    // key's user give it.
    let outcome = net
        .register(asking_for(&["tag:server", "tag:web"], 2, 2, Some("tagged")))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        "requested tags [tag:web] are invalid or not permitted"
    );
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);
}

#[tokio::test]
async fn tags_a_key_may_give_replace_the_keys_own_when_asked_for() {
    let store = Arc::new(MemoryStore::new());
    let ops = store.create_user("ops").await.unwrap().id;
    let mut plugins = Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>);
    plugins.auth.push(Arc::new(KeyAuth {
        key: "tagged",
        grant: Grant {
            tags: ["tag:ci".to_owned()].into(),
            ..Grant::user(ops)
        },
    }));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "plain",
        grant: Grant::user(ops),
    }));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "nobody",
        grant: Grant {
            user: None,
            tags: ["tag:ci".to_owned()].into(),
            tags_by: Actor::Admin,
            ephemeral: false,
            approves_device: false,
        },
    }));
    // A key for `ops` made by another user.
    let maker = store.create_user("maker").await.unwrap().id;
    plugins.auth.push(Arc::new(KeyAuth {
        key: "made-by-another",
        grant: Grant {
            tags_by: Actor::User(maker),
            ..Grant::user(ops)
        },
    }));
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    let net = Tailnet::new(plugins);
    let tags =
        |tags: &[&str]| -> BTreeSet<String> { tags.iter().map(|t| (*t).to_owned()).collect() };

    // Without a stored policy nobody owns a tag, and nothing replaces
    // what a key gives.
    let outcome = net
        .register(asking_for(&["tag:owned"], 1, 1, Some("tagged")))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        "requested tags [tag:owned] are invalid or not permitted"
    );
    net.set_policy("open").await.unwrap();

    // A tag the key's tags own replaces them: the node gets what it
    // asked for and not the key's tag.
    let node = authorized(
        net.register(asking_for(&["tag:owned"], 1, 1, Some("tagged")))
            .await
            .unwrap(),
    );
    assert_eq!(node.tags, tags(&["tag:owned"]));
    // So does a mix of the key's tags and tags they own.
    let node = authorized(
        net.register(asking_for(&["tag:ci", "tag:owned"], 2, 2, Some("tagged")))
            .await
            .unwrap(),
    );
    assert_eq!(node.tags, tags(&["tag:ci", "tag:owned"]));
    // A tagged key stands for its tags alone, also when it has no user.
    let node = authorized(
        net.register(asking_for(&["tag:owned"], 3, 3, Some("nobody")))
            .await
            .unwrap(),
    );
    assert_eq!((node.user, node.tags), (None, tags(&["tag:owned"])));
    // What its user owns does not count for a tagged key: one tag the
    // key's tags do not own refuses the whole request.
    let outcome = net
        .register(asking_for(&["tag:owned", "tag:web"], 4, 4, Some("tagged")))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        "requested tags [tag:web] are invalid or not permitted"
    );

    // A key without tags gives the tags its user owns: the node is a
    // tagged node, kept under the user who vouched for it.
    let node = authorized(
        net.register(asking_for(&["tag:web"], 5, 5, Some("plain")))
            .await
            .unwrap(),
    );
    assert_eq!((node.user, node.tags), (Some(ops), tags(&["tag:web"])));
    assert_eq!(node.key_expiry, None);
    // And refuses the ones they do not.
    let outcome = net
        .register(asking_for(
            &["tag:web", "tag:notyours"],
            6,
            6,
            Some("plain"),
        ))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        "requested tags [tag:notyours] are invalid or not permitted"
    );
    // As at a login, the tags a user's key gives this way never take
    // over the tagged node someone else put on the machine.
    let theirs = store.list_nodes().await.unwrap();
    let outcome = net
        .register(asking_for(&["tag:web"], 3, 9, Some("plain")))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        CoreError::MachineTaggedByAnother.to_string()
    );
    assert_eq!(store.list_nodes().await.unwrap(), theirs);
    // A tagged key is made to do so, as before.
    let node = authorized(
        net.register(asking_for(&["tag:owned"], 3, 9, Some("tagged")))
            .await
            .unwrap(),
    );
    assert_eq!((node.id, node.user), (theirs[2].id, Some(ops)));

    // A key one user made for another gives only what both own:
    // `tag:opsonly` is the key's user's to give and not its maker's.
    let outcome = net
        .register(asking_for(&["tag:opsonly"], 7, 7, Some("made-by-another")))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        "requested tags [tag:opsonly] are invalid or not permitted"
    );
    let node = authorized(
        net.register(asking_for(&["tag:opsonly"], 7, 7, Some("plain")))
            .await
            .unwrap(),
    );
    assert_eq!(node.tags, tags(&["tag:opsonly"]));
    let node = authorized(
        net.register(asking_for(&["tag:web"], 8, 8, Some("made-by-another")))
            .await
            .unwrap(),
    );
    assert_eq!(node.tags, tags(&["tag:web"]));
    assert_eq!(store.list_nodes().await.unwrap().len(), 6);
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
            key_expiry: node.key_expiry,
            ..logged_out
        },
        node
    );
    assert_eq!(expired_peers_of(&net, peer.id).await, vec![node.id]);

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
    assert!(back.key_expiry > Some(SystemTime::now()));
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

/// The peers `observer` is told about whose key has expired. Every peer
/// it is told about must be one or the other: expired and offline, or
/// neither.
async fn expired_peers_of(net: &Tailnet, observer: NodeId) -> Vec<NodeId> {
    let netmap = net.netmap(observer).await.unwrap().unwrap();
    assert_eq!(netmap.peers.len(), 1, "{:?}", netmap.peers);
    let now = SystemTime::now();
    let mut expired = Vec::new();
    for (peer, online) in &netmap.peers {
        if crate::key_expired(peer, now) {
            assert!(!online, "an expired peer is shown online");
            expired.push(peer.id);
        }
    }
    expired
}

#[tokio::test]
async fn an_administrator_can_expire_a_node_and_restore_it() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let peer = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let node = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let expired_peers = async || expired_peers_of(&net, peer.id).await;
    assert!(expired_peers().await.is_empty());
    let mut woken = net.subscribe();
    woken.mark_unchanged();

    // Expired now: cut off, and made to log in again.
    let now = SystemTime::now();
    let expired = net.set_node_expiry(node.id, Some(now)).await.unwrap();
    assert_eq!(expired.unwrap().key_expiry, Some(now));
    assert!(woken.has_changed().unwrap());
    assert_eq!(expired_peers().await, vec![node.id]);
    assert!(matches!(
        net.register(input(2, 2, None)).await.unwrap(),
        RegisterOutcome::Pending { .. }
    ));

    // A later time, or none at all, brings it back as it was.
    let later = now + Duration::from_secs(3600);
    for expiry in [Some(later), None] {
        let set = net.set_node_expiry(node.id, expiry).await.unwrap().unwrap();
        assert_eq!(set.key_expiry, expiry);
        assert!(expired_peers().await.is_empty());
        let back = authorized(net.register(input(2, 2, None)).await.unwrap());
        assert_eq!((back.id, back.key_expiry), (node.id, expiry));
    }

    let missing = net.set_node_expiry(NodeId(99), None).await.unwrap();
    assert_eq!(missing, None);
}

/// Switching a key's expiry off keeps the time it had, and switching it
/// on gives that time back, passed or not. A login or an expiry set by
/// hand starts over.
#[tokio::test]
async fn a_key_whose_expiry_is_switched_on_again_expires_when_it_was_to() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let first = node.key_expiry.unwrap();
    let off = async || net.set_node_expiry(node.id, None).await.unwrap().unwrap();
    let on = async || net.resume_node_expiry(node.id).await.unwrap().unwrap();

    // Switched on when it already is: nothing changes, nobody is woken.
    let mut woken = net.subscribe();
    woken.mark_unchanged();
    assert_eq!(on().await.key_expiry, Some(first));
    assert!(!woken.has_changed().unwrap());
    // Switched off twice, it still has the time from before.
    for _ in 0..2 {
        let node = off().await;
        assert_eq!(
            (node.key_expiry, node.paused_key_expiry),
            (None, Some(first))
        );
    }
    woken.mark_unchanged();
    let node_on = on().await;
    assert_eq!(
        (node_on.key_expiry, node_on.paused_key_expiry),
        (Some(first), None)
    );
    assert!(woken.has_changed().unwrap());

    // A time that passes meanwhile has passed.
    let past = SystemTime::now() - Duration::from_secs(60);
    net.set_node_expiry(node.id, Some(past)).await.unwrap();
    off().await;
    authorized(net.register(input(1, 1, None)).await.unwrap());
    assert_eq!(on().await.key_expiry, Some(past));
    assert!(matches!(
        net.register(input(1, 1, None)).await.unwrap(),
        RegisterOutcome::Pending { .. }
    ));

    // A new login while it is off, or logging out, forgets the old time.
    off().await;
    let again = authorized(net.register(input(1, 2, Some("good"))).await.unwrap());
    assert!(again.key_expiry.unwrap() > SystemTime::now());
    assert_eq!(again.paused_key_expiry, None);
    off().await;
    let logout = RegisterInput {
        expiry: Some(SystemTime::UNIX_EPOCH),
        ..input(1, 2, None)
    };
    net.register(logout).await.unwrap();
    let out = net
        .plugins()
        .store
        .get_node(node.id)
        .await
        .unwrap()
        .unwrap();
    assert!(out.key_expiry.unwrap() <= SystemTime::now());
    assert_eq!(out.paused_key_expiry, None);

    assert_eq!(net.resume_node_expiry(NodeId(99)).await.unwrap(), None);
}

/// A key that never was to expire is given the configured lifetime, and
/// without one it cannot be made to.
#[tokio::test]
async fn a_key_that_never_expired_is_given_the_configured_lifetime() {
    for lifetime in [Some(Duration::from_secs(3600)), None] {
        let store = Arc::new(MemoryStore::new());
        let user = store.create_user("alice").await.unwrap().id;
        let mut plugins = Plugins::with_store(store);
        plugins.auth = vec![Arc::new(KeyAuth {
            key: "good",
            grant: Grant {
                tags: ["tag:server".to_owned()].into(),
                ..Grant::user(user)
            },
        })];
        let config = CoreConfig {
            node_expiry: lifetime,
            ..CoreConfig::default()
        };
        let net = Tailnet::with_config(plugins, config);
        let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        assert_eq!((node.key_expiry, node.paused_key_expiry), (None, None));
        let before = SystemTime::now();
        let resumed = net.resume_node_expiry(node.id).await;
        match lifetime {
            Some(lifetime) => {
                let expiry = resumed.unwrap().unwrap().key_expiry.unwrap();
                assert!(expiry >= before + lifetime);
                assert!(expiry <= SystemTime::now() + lifetime);
            }
            None => assert!(
                matches!(&resumed, Err(CoreError::Plugin(PluginError::Invalid(_)))),
                "{resumed:?}"
            ),
        }
    }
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
    // Reaching a node is not being let in over SSH: that takes a rule.
    assert!(map.ssh.is_empty());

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
    assert!(net.delete_node(second.id).await.unwrap());
    assert_eq!(register(5, "laptop").await.given_name, "laptop-1");
    assert!(net.delete_node(first.id).await.unwrap());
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
    let config = CoreConfig {
        base_domain: "ts.example.com".into(),
        extra_records: vec![crate::DnsRecord {
            name: "grafana.ts.example.com".into(),
            addr: "100.64.0.9".parse().unwrap(),
        }],
        ..CoreConfig::default()
    };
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
        .rename_node(first.id, Some("grafana"))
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
    let mut plugins = Plugins::with_store(store.clone());
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    })];
    let config = CoreConfig {
        base_domain: "ts.example.com".into(),
        dns,
        ..CoreConfig::default()
    };
    Tailnet::with_config(plugins, config)
}

#[tokio::test]
async fn dns_settings_the_file_leaves_open_are_changed_and_kept() {
    let ip = |s: &str| Resolver::Ip(s.parse().unwrap());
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
    let (now, changed) = net.change_dns(|_| chosen.clone()).await.unwrap();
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
        let (after, changed) = net.change_dns(|_| same).await.unwrap();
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
    let refused = net.change_dns(|_| ask("9.9.9.9")).await.unwrap_err();
    assert!(
        matches!(refused, CoreError::FixedInConfig("dns.nameservers.global")),
        "{refused}"
    );
    assert_eq!(sent(&net).await, map);
    net.change_dns(|_| ask("1.1.1.1")).await.unwrap();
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
    let refused = net.change_dns(|_| own.clone()).await.unwrap_err();
    assert!(matches!(refused, CoreError::UnusableDns(_)), "{refused}");
    // Without MagicDNS it may, and MagicDNS cannot be turned on then.
    net.change_dns(|_| magic(false)).await.unwrap();
    net.change_dns(|_| own).await.unwrap();
    assert_eq!(net.dns_settings().await.unwrap().split.len(), 1);
    let refused = net.change_dns(|_| magic(true)).await.unwrap_err();
    assert!(matches!(refused, CoreError::UnusableDns(_)), "{refused}");

    // The file can turn it on. The domain is passed over, and does not
    // get in the way of other changes.
    let net = restarted(&store, user, magic(true));
    assert!(net.dns_settings().await.unwrap().split.is_empty());
    let (now, _) = net
        .change_dns(|_| DnsChoices {
            search_domains: Some(vec!["corp.example.com".into()]),
            ..DnsChoices::default()
        })
        .await
        .unwrap();
    assert!(now.split.is_empty());
    assert_eq!(now.search_domains, ["corp.example.com"]);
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
        0,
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
        0,
    )
    .await
    .unwrap();
    assert!(!rx.has_changed().unwrap());
}

const INACTIVITY: Duration = CoreConfig::DEFAULT_EPHEMERAL_INACTIVITY_TIMEOUT;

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
    assert_eq!(
        net.plugins().store.get_node(node.id).await.unwrap(),
        Some(node.clone())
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
        ephemeral_inactivity_timeout: Duration::from_secs(90),
        ..CoreConfig::default()
    };
    let net = Tailnet::with_config(plugins, config);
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
        ProviderIdentity::new("https://idp.example", "sub-1")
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
    assert_eq!((again.id, again.user), (node.id, Some(user.id)));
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
    assert_eq!((first.user, second.user), (Some(user.id), Some(user.id)));
    assert_eq!(net.plugins().store.list_users().await.unwrap().len(), 2);
}

/// A login whose provider could not be asked for the email leaves the
/// email it would have cleared, and the user with it, alone.
#[tokio::test]
async fn a_login_does_not_clear_an_email_the_provider_could_not_be_asked_for() {
    for store in both_stores() {
        let net = Tailnet::new(Plugins::with_store(Arc::clone(&store)));
        let mut unanswered = identity("sub-1", "alice");
        unanswered.profile.email = None;
        unanswered.profile.name = "renamed".into();
        unanswered.role = Some(Role::Admin);
        unanswered.email_unknown = true;

        // Someone new has no email to lose.
        let id = pending(net.register(input(1, 1, None)).await.unwrap());
        net.complete_registration(&id, Approval::Login(unanswered.clone()))
            .await
            .unwrap();
        let id = pending(net.register(input(2, 2, None)).await.unwrap());
        let (_, alice) = net
            .complete_registration(&id, Approval::Login(identity("sub-1", "alice")))
            .await
            .unwrap();
        assert_eq!(alice.email.as_deref(), Some("alice@example.com"));

        let id = pending(net.register(input(3, 3, None)).await.unwrap());
        assert!(matches!(
            net.complete_registration(&id, Approval::Login(unanswered.clone()))
                .await,
            Err(CoreError::ProviderSilent)
        ));
        assert!(matches!(
            net.console_sign_in(unanswered.clone()).await,
            Err(CoreError::ProviderSilent)
        ));
        assert_eq!(
            store.get_user(alice.id).await.unwrap().as_ref(),
            Some(&alice)
        );
        assert_eq!(store.list_nodes().await.unwrap().len(), 2);

        // A provider that says there is none is believed.
        unanswered.email_unknown = false;
        net.console_sign_in(unanswered).await.unwrap();
        let user = store.get_user(alice.id).await.unwrap().unwrap();
        assert_eq!(user.email, None);
    }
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
    assert_eq!((node.user, user.id), (Some(alice), alice));
}

#[tokio::test]
async fn nodes_of_users_expire_and_tagged_nodes_do_not() {
    let default = CoreConfig::DEFAULT_NODE_EXPIRY;
    let expires_by_default = |node: &Node, before: SystemTime| {
        let expiry = node.key_expiry.unwrap();
        assert!(expiry >= before + default && expiry <= SystemTime::now() + default);
    };

    // However the node joined: with a pre-auth key,
    let (net, alice) = tailnet_with_user(Grant::user).await;
    let before = SystemTime::now();
    let by_key = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    expires_by_default(&by_key, before);

    // through a login,
    let before = SystemTime::now();
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (by_login, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    expires_by_default(&by_login, before);

    // or by an administrator's approval.
    let before = SystemTime::now();
    let id = pending(net.register(input(4, 4, None)).await.unwrap());
    let (by_admin, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    expires_by_default(&by_admin, before);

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

    // Joining again starts the lifetime anew.
    let before = SystemTime::now();
    let again = authorized(net.register(input(1, 6, Some("good"))).await.unwrap());
    assert_eq!(again.id, by_key.id);
    expires_by_default(&again, before);
    assert!(again.key_expiry > by_key.key_expiry);

    // A tagged node belongs to no person who could log in again: its
    // key does not expire, even on a machine whose node had an expiry.
    let (net, _) = tailnet_with_user(|user| Grant {
        tags: ["tag:server".to_owned()].into(),
        ..Grant::user(user)
    })
    .await;
    let tagged = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!(tagged.key_expiry, None);
    let mut expired = tagged.clone();
    expired.key_expiry = Some(SystemTime::now() - Duration::from_secs(1));
    net.plugins().store.update_node(expired).await.unwrap();
    let back = authorized(net.register(input(1, 2, Some("good"))).await.unwrap());
    assert_eq!((back.id, back.key_expiry), (tagged.id, None));

    // With expiry disabled, nothing expires.
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    })];
    let config = CoreConfig {
        node_expiry: None,
        ..CoreConfig::default()
    };
    let net = Tailnet::with_config(plugins, config);
    let by_key = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert_eq!(by_key.key_expiry, None);
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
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

    // It is told about nobody. Its peer still sees it, as expired and
    // offline even while its client is connected.
    let _connected = net.connect(node.id);
    assert_eq!(expired_peers_of(&net, peer.id).await, vec![node.id]);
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

/// The answer of a test engine that shows no node to another.
#[derive(Debug)]
struct Isolated;

impl TailnetPolicy for Isolated {
    fn visible_peers(&self, _: NodeId) -> Vec<NodeId> {
        Vec::new()
    }
    fn filter_for(&self, _: NodeId) -> Vec<rustscale_types::FilterRule> {
        Vec::new()
    }
}

/// A policy engine with a two-word language: `open` lets everyone see
/// everyone, `closed` isolates every node and knows no tags, anything
/// else is refused.
#[derive(Debug, Default)]
struct WordPolicy {
    closed: Mutex<bool>,
    /// Whether the SSH rule holds connections for a check instead of
    /// letting them in: the policy `checking`.
    checking: Mutex<bool>,
    /// How often it was asked what its policy means.
    asked: Mutex<usize>,
}

/// What a [`WordPolicy`] that is not closed means for a tailnet.
#[derive(Debug)]
struct Open {
    nodes: Vec<Node>,
    checking: bool,
}

impl TailnetPolicy for Open {
    fn visible_peers(&self, node: NodeId) -> Vec<NodeId> {
        let ids = self.nodes.iter().map(|n| n.id);
        ids.filter(|id| *id != node).collect()
    }

    fn filter_for(&self, _: NodeId) -> Vec<rustscale_types::FilterRule> {
        Vec::new()
    }

    /// Every other node may log in as root; while `checking`, after a
    /// check.
    fn ssh_rules_for(&self, node: NodeId) -> Vec<rustscale_types::SshRule> {
        vec![rustscale_types::SshRule {
            principals: self
                .nodes
                .iter()
                .filter(|n| n.id != node)
                .filter_map(|n| n.ipv4.map(std::net::IpAddr::V4))
                .collect(),
            ssh_users: [("root".to_owned(), "root".to_owned())].into(),
            action: match self.checking {
                true => rustscale_types::SshAction::Check,
                false => rustscale_types::SshAction::Accept,
            },
            check_period: None,
            accept_env: Vec::new(),
        }]
    }
}

impl PolicyEngine for WordPolicy {
    fn name(&self) -> &'static str {
        "test-word"
    }

    fn check(&self, _: &Ctx, _: Option<TailnetView<'_>>, text: &str) -> PluginResult<()> {
        match text {
            "open" | "closed" | "checking" => Ok(()),
            other => Err(PluginError::Invalid(format!("unknown word {other:?}"))),
        }
    }

    fn set_policy(&self, ctx: &Ctx, text: Option<&str>) -> PluginResult<()> {
        if let Some(text) = text {
            self.check(ctx, None, text)?;
        }
        *self.closed.lock().unwrap() = text == Some("closed");
        *self.checking.lock().unwrap() = text == Some("checking");
        Ok(())
    }

    fn check_tags(
        &self,
        _: &Ctx,
        users: &[User],
        by: TagGiver<'_>,
        tags: &BTreeSet<String>,
    ) -> PluginResult<()> {
        // `tag:notyours` is nobody's to give; while the policy is
        // `closed` no tag is defined at all.
        if let (Some(tag), TagGiver::User(_)) = (tags.get("tag:notyours"), by) {
            return Err(rustscale_plugin_api::tags_not_permitted([tag]));
        }
        // `tag:opsonly` is given only by the user called `ops`.
        if let (Some(tag), TagGiver::User(id)) = (tags.get("tag:opsonly"), by)
            && !users.iter().any(|user| user.id == id && user.name == "ops")
        {
            return Err(rustscale_plugin_api::tags_not_permitted([tag]));
        }
        // Tags own nothing but themselves and `tag:owned`.
        if let TagGiver::Holding(held) = by {
            let beyond: Vec<&String> = tags
                .iter()
                .filter(|tag| !held.contains(*tag) && *tag != "tag:owned")
                .collect();
            if !beyond.is_empty() {
                return Err(rustscale_plugin_api::tags_not_permitted(beyond));
            }
        }
        match tags.first() {
            Some(tag) if *self.closed.lock().unwrap() => {
                Err(PluginError::Invalid(format!("{tag} is not defined")))
            }
            _ => Ok(()),
        }
    }
    fn evaluate(&self, _: &Ctx, view: TailnetView<'_>) -> PluginResult<Arc<dyn TailnetPolicy>> {
        *self.asked.lock().unwrap() += 1;
        if *self.closed.lock().unwrap() {
            return Ok(Arc::new(Isolated));
        }
        Ok(Arc::new(Open {
            nodes: view.nodes.to_vec(),
            checking: *self.checking.lock().unwrap(),
        }))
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
    net.set_policy("closed").await.unwrap();
    assert!(net.netmap(a.id).await.unwrap().unwrap().ssh.is_empty());
    net.set_policy("open").await.unwrap();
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
    let store = Arc::new(MemoryStore::new());
    let alice = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![
        Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(alice),
        }),
        Arc::new(KeyAuth {
            key: "tagged",
            grant: Grant {
                user: None,
                tags: ["tag:server".to_owned()].into(),
                tags_by: Actor::Admin,
                ephemeral: false,
                approves_device: false,
            },
        }),
    ];
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    let net = Tailnet::new(plugins);
    net.set_policy("checking").await.unwrap();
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
    net.set_policy("closed").await.unwrap();

    let mut changes = net.subscribe();
    changes.borrow_and_update();
    assert!(net.check_policy("open").await.is_ok());
    assert!(net.check_policy("ajar").await.is_err());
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
    assert!(without_engine.check_policy("open").await.is_err());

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
        request: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        if request.auth_key.as_deref() != Some("k") {
            return Ok(AuthDecision::NotHandled);
        }
        let key = ctx.store().auth_key_by_prefix("one").await?.unwrap();
        if !ctx
            .store()
            .mark_auth_key_used(key.id, SystemTime::now())
            .await?
        {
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
            user: Some(alice),
            created_by: Actor::Admin,
            reusable: false,
            ephemeral: false,
            tags: BTreeSet::new(),
            created_at: SystemTime::UNIX_EPOCH,
            expires_at: None,
            preapproved: false,
            description: String::new(),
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
    store
        .auth_key_by_prefix("one")
        .await
        .unwrap()
        .unwrap()
        .used_at
        .is_some()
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
        net.update_endpoints(a.id, None, vec![endpoint], None, 0)
            .await
            .unwrap();
        moved("new endpoints", true).await;
        net.update_endpoints(a.id, None, vec![endpoint], None, 0)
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
            net.check_tags(Actor::Admin, &tags).await.is_err(),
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

    net.set_policy("closed").await.unwrap();
    asked();
    assert_eq!((peers(&a).await, peers(&c).await), (0, 0));
    assert!(asked() <= 1);

    // An engine given another policy for the same tailnet is asked again.
    let snapshot = net.snapshot().await.unwrap();
    let ctx = net.ctx();
    let answer = async || net.policy_for(&ctx, &snapshot).await.unwrap();
    assert!(answer().await.visible_peers(a.id).is_empty());
    engine.set_policy(&ctx, Some("open")).unwrap();
    *net.engine_policy() = Some(99);
    assert_eq!(answer().await.visible_peers(a.id).len(), 2);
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
    let bob = net
        .create_user("bob", LocalProfile::default())
        .await
        .unwrap();
    let after = net.snapshot().await.unwrap();
    assert!(after.generation > before.generation);
    assert!(after.users.contains(&bob));
    // A name that is taken changes nothing.
    assert!(matches!(
        net.create_user("bob", LocalProfile::default()).await,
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
            (
                map.user.unwrap().name.clone(),
                map.login_names[&alice].clone(),
            )
        };
        assert_eq!(known_as().await, ("alice".into(), "alice@local".into()));
        let mut woken = net.subscribe();
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();

        let renamed = net.rename_user(alice, "alicia").await.unwrap();
        assert_eq!(renamed.name, "alicia");
        assert!(store.generation().await.unwrap() > before);
        assert!(woken.has_changed().unwrap());
        assert_eq!(known_as().await, ("alicia".into(), "alicia@local".into()));

        // Refusals change nothing and wake nobody.
        net.create_user("bob", LocalProfile::default())
            .await
            .unwrap();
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

        // A user from before names were limited is called what a user
        // "dave" would be known by: that name waits until they give it up.
        let old = store.create_user("dave@local").await.unwrap();
        for refused in [
            net.create_user("dave", LocalProfile::default()).await,
            net.rename_user(alice, "dave").await,
        ] {
            assert!(matches!(
                refused,
                Err(CoreError::Plugin(PluginError::Conflict(_)))
            ));
        }
        // They may take it themselves.
        let renamed = net.rename_user(old.id, "dave").await.unwrap();
        assert_eq!(renamed.name, "dave");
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
            user: Some(user),
            created_by: Actor::Admin,
            reusable: true,
            ephemeral: false,
            tags: BTreeSet::new(),
            created_at: SystemTime::UNIX_EPOCH,
            expires_at: None,
            preapproved: false,
            description: String::new(),
        };
        store.create_auth_key(key(alice, "a1")).await.unwrap();
        store.create_auth_key(key(alice, "a2")).await.unwrap();
        let bobs = store.create_auth_key(key(bob, "b1")).await.unwrap();
        // A key alice made for bob's nodes: it carries her right to its
        // tags, so it goes when she does.
        let by_alice = rustscale_plugin_api::NewAuthKey {
            created_by: Actor::User(alice),
            ..key(bob, "b2")
        };
        store.create_auth_key(by_alice).await.unwrap();
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        // A tagged node: it still belongs to the user who registered it.
        plugins.auth.push(Arc::new(KeyAuth {
            key: "good",
            grant: Grant {
                tags: ["tag:server".to_owned()].into(),
                tags_by: Actor::Admin,
                ..Grant::user(alice)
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
        assert_eq!(store.list_auth_keys().await.unwrap().len(), 4);
        assert!(store.get_user(alice).await.unwrap().is_some());
        assert_eq!(store.generation().await.unwrap(), before);
        assert!(!woken.has_changed().unwrap());

        assert!(net.delete_node(node.id).await.unwrap());
        woken.mark_unchanged();
        let before = store.generation().await.unwrap();
        assert!(net.delete_user(alice).await.unwrap());
        assert!(store.get_user(alice).await.unwrap().is_none());
        // Their keys went with them, the one they made for bob
        // included; nobody else's did.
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
    let store: Arc<dyn Store> = Arc::new(rustscale_store_sqlite::SqliteStore::in_memory().unwrap());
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

/// A role decides who is in the policy's role autogroups, so changing
/// one is a change every node has to hear about.
#[tokio::test]
async fn changing_a_role_moves_the_generation_and_wakes_map_streams() {
    let store = Arc::new(MemoryStore::new());
    let net = Tailnet::new(Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>));
    let alice = net
        .create_user("alice", LocalProfile::default())
        .await
        .unwrap();
    assert_eq!(alice.role, Role::Member);
    let before = store.generation().await.unwrap();
    let mut rx = net.subscribe();

    net.set_user_role(alice.id, Role::Admin).await.unwrap();
    assert_eq!(
        store.get_user(alice.id).await.unwrap().unwrap().role,
        Role::Admin
    );
    assert!(store.generation().await.unwrap() > before);
    assert!(rx.has_changed().unwrap());
    rx.borrow_and_update();

    // A user who does not exist changes nothing and wakes nobody.
    let before = store.generation().await.unwrap();
    assert!(net.set_user_role(UserId(42), Role::Admin).await.is_err());
    assert_eq!(store.generation().await.unwrap(), before);
    assert!(!rx.has_changed().unwrap());
}

#[tokio::test]
async fn only_an_owner_changes_who_is_one_and_nobody_changes_themselves() {
    let store = Arc::new(MemoryStore::new());
    let net = Tailnet::new(Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>));
    let user = async |name, role| {
        let user = net.create_user(name, LocalProfile::default()).await;
        let id = user.unwrap().id;
        net.set_user_role(id, role).await.unwrap();
        id
    };
    let olga = user("olga", Role::Owner).await;
    let adam = user("adam", Role::Admin).await;
    let bob = user("bob", Role::Member).await;
    let set = async |by, user, role| net.set_user_role_by(by, user, role).await;

    let client = Actor::OAuthClient(rustscale_types::OAuthClientId(1));
    for by in [Actor::User(adam), client] {
        set(by, bob, Role::Auditor).await.unwrap();
        for (user, role) in [(bob, Role::Owner), (olga, Role::Member)] {
            let refused = set(by, user, role).await;
            assert!(matches!(refused, Err(CoreError::NotAnOwner)), "{by:?}");
        }
    }
    for own in [olga, adam] {
        let refused = set(Actor::User(own), own, Role::Member).await;
        assert!(matches!(refused, Err(CoreError::OwnRole)));
    }
    let missing = set(Actor::User(adam), UserId(99), Role::Admin).await;
    assert!(matches!(
        missing,
        Err(CoreError::Plugin(PluginError::NotFound(_)))
    ));

    // It is who is an Owner now that counts, not who was when the
    // request came in.
    set(Actor::User(olga), adam, Role::Owner).await.unwrap();
    set(Actor::User(adam), olga, Role::Admin).await.unwrap();
    let refused = set(Actor::User(olga), adam, Role::Member).await;
    assert!(matches!(refused, Err(CoreError::NotAnOwner)));
    let adam = store.get_user(adam).await.unwrap().unwrap();
    assert_eq!(adam.role, Role::Owner);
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

/// Where the identity provider decides roles, each login sets the role
/// in the transaction that admits the node; where it does not, a login
/// leaves the role an administrator set.
#[tokio::test]
async fn a_login_sets_the_role_the_provider_gives_and_otherwise_keeps_it() {
    for store in both_stores() {
        let net = Tailnet::new(Plugins::with_store(Arc::clone(&store)));
        let role = async || store.list_users().await.unwrap()[0].role;
        let log_in = async |node_key: u8, role: Option<Role>| {
            let id = pending(net.register(input(1, node_key, None)).await.unwrap());
            let identity = Identity {
                role,
                ..identity("sub-1", "alice")
            };
            let (_, user) = net
                .complete_registration(&id, Approval::Login(identity))
                .await
                .unwrap();
            user
        };

        // A first login without a word on the role: a member.
        assert_eq!(log_in(1, None).await.role, Role::Member);
        // The provider's word is stored, and the answer to the client
        // already carries it.
        assert_eq!(log_in(2, Some(Role::Admin)).await.role, Role::Admin);
        assert_eq!(role().await, Role::Admin);
        // No word: what is stored stays, as it does for a role set by hand.
        assert_eq!(log_in(3, None).await.role, Role::Admin);
        let user = store.list_users().await.unwrap()[0].id;
        net.set_user_role(user, Role::Auditor).await.unwrap();
        assert_eq!(log_in(4, None).await.role, Role::Auditor);
        // The provider's word replaces a role set by hand, and takes a
        // role away by saying member.
        assert_eq!(log_in(5, Some(Role::Member)).await.role, Role::Member);
        assert_eq!(role().await, Role::Member);
        assert_eq!(store.list_users().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn new_and_missing_addresses_are_picked_at_random_when_configured() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store.clone());
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    })];
    let config = CoreConfig {
        ip_allocation: IpAllocation::Random,
        ..CoreConfig::default()
    };
    let (v4, v6) = (config.ipv4_prefix, config.ipv6_prefix);
    let net = Tailnet::with_config(plugins, config);
    let a = authorized(net.register(named(1, "a")).await.unwrap());
    let b = authorized(net.register(named(2, "b")).await.unwrap());
    // The lowest address of an 80-bit range is not what a pick gives.
    let first: std::net::Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
    for node in [&a, &b] {
        assert!(v4.contains(&node.ipv4.unwrap()) && v6.contains(&node.ipv6.unwrap()));
        assert_ne!(node.ipv6, Some(first));
    }
    assert_ne!(a.ipv6, b.ipv6);

    // An address that is filled in later is picked the same way.
    store
        .update_node(Node {
            ipv6: None,
            ..a.clone()
        })
        .await
        .unwrap();
    store.bump_generation().await.unwrap();
    assert_eq!(net.backfill_addresses().await.unwrap().len(), 1);
    let filled = store.get_node(a.id).await.unwrap().unwrap().ipv6.unwrap();
    assert!(v6.contains(&filled));
    assert!(filled != first && Some(filled) != b.ipv6);
}

fn nets(routes: &[&str]) -> Vec<IpNet> {
    routes.iter().map(|r| r.parse().unwrap()).collect()
}

/// Have `node` report that it offers `routes`, as a client does in a map
/// request.
async fn advertise(net: &Tailnet, node: NodeId, routes: &[&str]) {
    let hostinfo = serde_json::json!({"RoutableIPs": routes});
    net.update_endpoints(node, None, Vec::new(), Some(hostinfo), 0)
        .await
        .unwrap();
}

/// The routes `viewer` is told `of` serves.
async fn routes_seen(net: &Tailnet, viewer: NodeId, of: NodeId) -> Vec<IpNet> {
    let map = net.netmap(viewer).await.unwrap().unwrap();
    map.routes.get(&of).cloned().unwrap_or_default()
}

#[tokio::test]
async fn a_router_whose_key_expired_stays_listed_and_serves_nothing() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store.clone());
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    }));
    let net = Tailnet::new(plugins);
    let router = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let client = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let _online = net.connect(router.id);
    let routes = ["10.1.0.0/16", "0.0.0.0/0", "::/0"];
    advertise(&net, router.id, &routes).await;
    net.set_approved_routes(router.id, &nets(&routes))
        .await
        .unwrap();
    assert_eq!(routes_seen(&net, client.id, router.id).await.len(), 3);

    // Its key runs out while it is connected, with its routes approved
    // and advertised as before.
    net.set_node_expiry(router.id, Some(SystemTime::now()))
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
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        plugins.auth.push(Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        }));
        let net = Tailnet::new(plugins);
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
            .set_approved_routes(router.id, &nets(&["10.1.0.0/16", "172.16.0.0/12"]))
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
        net.set_approved_routes(router.id, &[]).await.unwrap();
        assert!(routes_seen(&net, client.id, router.id).await.is_empty());

        // Setting the same approvals again changes nothing.
        let before = store.generation().await.unwrap();
        net.set_approved_routes(router.id, &[]).await.unwrap();
        assert_eq!(store.generation().await.unwrap(), before);

        assert!(matches!(
            net.set_approved_routes(NodeId(99), &[]).await,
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
        .set_approved_routes(exit.id, &nets(&["::/0"]))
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
        Arc::new(KeyAuth {
            key: "tagged",
            grant: tagged,
        }),
    ];
    let net = Tailnet::new(plugins);
    let routes = nets(&["0.0.0.0/0", "10.0.0.0/8", "::/0"]);
    let offer = serde_json::json!({"RoutableIPs": ["10.0.0.0/8", "0.0.0.0/0", "::/0"]});
    let login = |machine: u8, node_key: u8, key: &'static str| RegisterInput {
        hostinfo: Some(offer.clone()),
        ..input(machine, node_key, Some(key))
    };

    let router = authorized(net.register(login(1, 1, "alice")).await.unwrap());
    net.set_approved_routes(router.id, &routes).await.unwrap();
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
    net.set_approved_routes(alices.id, &routes).await.unwrap();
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
        net.set_approved_routes(router, &subnet).await.unwrap();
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
    net.set_approved_routes(first.id, &[]).await.unwrap();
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
        net.set_approved_routes(router, &subnet).await.unwrap();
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
        net.set_approved_routes(router, &nets(&routes))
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
    net.set_approved_routes(second.id, &[]).await.unwrap();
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
        net.set_approved_routes(router, &subnet).await.unwrap();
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
        net.set_approved_routes(router, &subnet).await.unwrap();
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
    net.set_approved_routes(router.id, &nets(&all))
        .await
        .unwrap();
    assert_eq!(
        routes_seen(&net, victim.id, router.id).await,
        nets(&["192.0.2.7/32"])
    );
}

/// Approves, for tagged nodes only, the advertised routes inside
/// `10.0.0.0/8`, and the exit routes while its policy is `exits`.
#[derive(Debug, Default)]
struct RouteApprover {
    exits: Mutex<bool>,
}

impl PolicyEngine for RouteApprover {
    fn name(&self) -> &'static str {
        "test-approver"
    }
    fn check(&self, _: &Ctx, _: Option<TailnetView<'_>>, _: &str) -> PluginResult<()> {
        Ok(())
    }
    fn set_policy(&self, _: &Ctx, text: Option<&str>) -> PluginResult<()> {
        *self.exits.lock().unwrap() = text == Some("exits");
        Ok(())
    }
    fn check_tags(
        &self,
        _: &Ctx,
        _: &[User],
        _: TagGiver<'_>,
        _: &BTreeSet<String>,
    ) -> PluginResult<()> {
        Ok(())
    }
    fn auto_approved_routes(
        &self,
        _: &Ctx,
        view: TailnetView<'_>,
        node: NodeId,
    ) -> PluginResult<Vec<IpNet>> {
        let node = view.nodes.iter().find(|n| n.id == node).unwrap();
        let ten: IpNet = "10.0.0.0/8".parse().unwrap();
        let exits = *self.exits.lock().unwrap();
        Ok(node
            .advertised_routes()
            .into_iter()
            .filter(|_| !node.tags.is_empty())
            .filter(|route| match route.prefix_len() {
                0 => exits,
                _ => ten.contains(route),
            })
            .collect())
    }
    fn evaluate(&self, _: &Ctx, _: TailnetView<'_>) -> PluginResult<Arc<dyn TailnetPolicy>> {
        Ok(Arc::new(Isolated))
    }
}

#[tokio::test]
async fn the_policy_approves_routes_as_they_are_advertised_and_when_it_changes() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        plugins.auth.push(Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        }));
        plugins.auth.push(Arc::new(KeyAuth {
            key: "router",
            grant: Grant {
                tags: ["tag:router".to_owned()].into(),
                ..Grant::user(user)
            },
        }));
        plugins.policy = Some(Arc::new(RouteApprover::default()));
        let net = Tailnet::new(plugins);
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
        net.set_approved_routes(router.id, &nets(&["192.168.1.0/24"]))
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
        net.set_policy("exits").await.unwrap();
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
        net.set_policy("none").await.unwrap();
        assert_eq!(approved(router.id).await.len(), 5);
        net.set_approved_routes(router.id, &[]).await.unwrap();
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

impl PolicyEngine for Steerer {
    fn name(&self) -> &'static str {
        "test-steerer"
    }
    fn check(&self, _: &Ctx, _: Option<TailnetView<'_>>, _: &str) -> PluginResult<()> {
        Ok(())
    }
    fn set_policy(&self, _: &Ctx, text: Option<&str>) -> PluginResult<()> {
        *self.through.lock().unwrap() = text.map(|id| id.parse().unwrap());
        Ok(())
    }
    fn check_tags(
        &self,
        _: &Ctx,
        _: &[User],
        _: TagGiver<'_>,
        _: &BTreeSet<String>,
    ) -> PluginResult<()> {
        Ok(())
    }
    fn evaluate(&self, _: &Ctx, view: TailnetView<'_>) -> PluginResult<Arc<dyn TailnetPolicy>> {
        Ok(Arc::new(Steered {
            nodes: view.nodes.iter().map(|n| n.id).collect(),
            through: self.through.lock().unwrap().map(NodeId),
        }))
    }
}

#[tokio::test]
async fn the_policy_can_send_a_node_to_a_router_standing_by() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        plugins.auth.push(Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        }));
        plugins.policy = Some(Arc::new(Steerer::default()));
        let net = Tailnet::new(plugins);
        let first = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        let second = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
        let client = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
        let subnet = nets(&["10.2.0.0/16"]);
        for router in [first.id, second.id] {
            advertise(&net, router, &["10.2.0.0/16"]).await;
            net.set_approved_routes(router, &subnet).await.unwrap();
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
        net.set_policy(&first.id.0.to_string()).await.unwrap();
        assert_eq!(seen().await, (subnet.clone(), vec![]));
        net.set_policy(&second.id.0.to_string()).await.unwrap();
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
        net.set_node_expiry(second.id, Some(SystemTime::now() - Duration::from_secs(1)))
            .await
            .unwrap();
        assert_eq!(seen().await, (vec![], vec![]));
        drop(first_online);
    }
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

        let renamed = net.rename_node(a.id, Some("db")).await.unwrap().unwrap();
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
            net.rename_node(a.id, Some("phone")).await,
            Err(CoreError::Plugin(PluginError::Conflict(_)))
        ));
        for bad in ["", "Db", "my db", "db.example", "-db", &"d".repeat(64)] {
            assert!(
                matches!(
                    net.rename_node(a.id, Some(bad)).await,
                    Err(CoreError::Plugin(PluginError::Invalid(_)))
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            net.rename_node(NodeId(99), Some("ghost")).await.unwrap(),
            None
        );
        assert_eq!(
            net.rename_node(a.id, Some("db")).await.unwrap(),
            Some(renamed)
        );
        assert_eq!(net.rename_node(b.id, None).await.unwrap(), Some(b.clone()));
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
        // A chosen name that looks like one made from the hostname is
        // kept all the same.
        net.rename_node(a.id, Some("tablet-2")).await.unwrap();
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
        let auto = net.rename_node(a.id, None).await.unwrap().unwrap();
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
    assert!(net.rename_node(a.id, Some(&"a".repeat(40))).await.is_ok());
    let err = net
        .rename_node(a.id, Some(&"a".repeat(41)))
        .await
        .unwrap_err();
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
            tags_given: true,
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
async fn tags_an_administrator_set_last_until_the_next_login() {
    let (net, user) = tailnet_with_user(Grant::user).await;
    let web: BTreeSet<String> = ["tag:web".to_owned()].into();
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    net.set_node_tags(a.id, web.clone()).await.unwrap();

    // The device coming back under the key it has is no login: it is
    // the tagged node it was, whether or not it sends its auth key.
    for key in [None, Some("good")] {
        let back = authorized(net.register(input(1, 1, key)).await.unwrap());
        assert_eq!((back.id, &back.tags), (a.id, &web), "{key:?}");
    }

    // A login as a user makes it that user's node again.
    let login = input(1, 2, Some("good"));
    let again = authorized(net.register(login).await.unwrap());
    assert_eq!((again.id, again.user), (a.id, Some(user)));
    assert!(again.tags.is_empty(), "{:?}", again.tags);
}

#[tokio::test]
async fn tagging_a_node_leaves_its_key_expiry_alone() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    let expiry = node.key_expiry;
    assert!(expiry.unwrap() > SystemTime::now());
    let web: BTreeSet<String> = ["tag:web".to_owned()].into();
    let tagged = net.set_node_tags(node.id, web).await.unwrap().unwrap();
    assert_eq!(tagged.key_expiry, expiry);

    // The login it still has is ended by logging out, as before it was
    // tagged.
    let logout = RegisterInput {
        expiry: Some(SystemTime::UNIX_EPOCH),
        ..input(2, 2, None)
    };
    assert_eq!(
        net.register(logout).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    let stored = net.store().get_node(node.id).await.unwrap().unwrap();
    assert!(stored.key_expiry.unwrap() <= SystemTime::now());
    assert_eq!(stored.tags, tagged.tags);
}

#[tokio::test]
async fn tagging_a_node_approves_its_routes_anew() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let mut plugins = Plugins::with_store(Arc::clone(&store));
        plugins.auth.push(Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        }));
        plugins.policy = Some(Arc::new(RouteApprover::default()));
        let net = Tailnet::new(plugins);
        let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        advertise(&net, node.id, &["10.1.0.0/16", "192.168.0.0/24"]).await;
        // The policy approves nothing for an untagged node; an
        // administrator approves one route by hand.
        net.set_approved_routes(node.id, &nets(&["192.168.0.0/24"]))
            .await
            .unwrap();
        let tags = |name: &str| -> BTreeSet<String> { [name.to_owned()].into() };

        // Tagged, the node is another the policy has to judge: it keeps
        // no approval from before and gets those the policy gives its
        // tags.
        let tagged = net
            .set_node_tags(node.id, tags("tag:router"))
            .await
            .unwrap();
        assert_eq!(tagged.unwrap().approved_routes, nets(&["10.1.0.0/16"]));
        let stored = store.get_node(node.id).await.unwrap().unwrap();
        assert_eq!(stored.approved_routes, nets(&["10.1.0.0/16"]));

        // The same tags again change nothing, also not what was
        // approved by hand since.
        net.set_approved_routes(node.id, &nets(&["10.1.0.0/16", "192.168.0.0/24"]))
            .await
            .unwrap();
        let same = net
            .set_node_tags(node.id, tags("tag:router"))
            .await
            .unwrap();
        assert_eq!(same.unwrap().approved_routes.len(), 2);
        let other = net.set_node_tags(node.id, tags("tag:edge")).await.unwrap();
        assert_eq!(other.unwrap().approved_routes, nets(&["10.1.0.0/16"]));
    }
}

#[tokio::test]
async fn logging_out_ends_the_login_of_a_node_an_administrator_tagged() {
    let tags = |name: &str| -> BTreeSet<String> { [name.to_owned()].into() };
    let logout = |n: u8| RegisterInput {
        expiry: Some(SystemTime::UNIX_EPOCH),
        ..input(n, n, None)
    };
    let (net, _) = tailnet_with_user(Grant::user).await;
    let stored = async |id| net.store().get_node(id).await.unwrap().unwrap();

    // A user's node whose key never expires, tagged and tagged again:
    // it still holds its user's login, and logging out ends that.
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    net.set_node_expiry(node.id, None).await.unwrap();
    net.set_node_tags(node.id, tags("tag:web")).await.unwrap();
    let tagged = net.set_node_tags(node.id, tags("tag:db")).await.unwrap();
    assert_eq!(tagged.unwrap().key_expiry, None);
    assert_eq!(
        net.register(logout(1)).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    let out = stored(node.id).await;
    assert!(out.key_expiry.unwrap() <= SystemTime::now());
    assert_eq!(out.tags, tags("tag:db"));

    // A node that logged in with tags holds no user's login, also when
    // an administrator has changed its tags since.
    let (net, _) = tailnet_with_user(|user| Grant {
        tags: tags("tag:web"),
        ..Grant::user(user)
    })
    .await;
    let stored = async |id| net.store().get_node(id).await.unwrap().unwrap();
    let node = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    net.set_node_tags(node.id, tags("tag:db")).await.unwrap();
    net.register(logout(2)).await.unwrap();
    assert_eq!(stored(node.id).await.key_expiry, None);
}

#[tokio::test]
async fn a_machine_is_not_given_a_second_tagged_node() {
    let net = Tailnet::new(Plugins::with_store(Arc::new(MemoryStore::new())));
    let alices = log_in(&net, 1, 1, "alice").await;
    let bobs = log_in(&net, 1, 2, "bob").await;
    let tags = |name: &str| -> BTreeSet<String> { [name.to_owned()].into() };
    net.set_node_tags(alices.id, tags("tag:web")).await.unwrap();
    let second = net.set_node_tags(bobs.id, tags("tag:web")).await;
    assert!(
        matches!(second, Err(CoreError::Plugin(PluginError::Conflict(_)))),
        "{second:?}"
    );
    let stored = net.store().get_node(bobs.id).await.unwrap().unwrap();
    assert_eq!(stored, bobs);
    // The tagged node's own tags can still be changed.
    let changed = net.set_node_tags(alices.id, tags("tag:db")).await.unwrap();
    assert_eq!(changed.unwrap().tags, tags("tag:db"));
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

impl PolicyEngine for Attributor {
    fn name(&self) -> &'static str {
        "test-attributor"
    }
    fn check(&self, _: &Ctx, _: Option<TailnetView<'_>>, _: &str) -> PluginResult<()> {
        Ok(())
    }
    fn set_policy(&self, _: &Ctx, _: Option<&str>) -> PluginResult<()> {
        Ok(())
    }
    fn check_tags(
        &self,
        _: &Ctx,
        _: &[User],
        _: TagGiver<'_>,
        _: &BTreeSet<String>,
    ) -> PluginResult<()> {
        Ok(())
    }
    fn evaluate(&self, _: &Ctx, _: TailnetView<'_>) -> PluginResult<Arc<dyn TailnetPolicy>> {
        Ok(Arc::new(Attributed(
            [
                "drive:share",
                "https",
                "https://tailscale.com/cap/file-sharing",
                "https://tailscale.com/cap/is-admin",
            ]
            .map(str::to_owned)
            .into(),
        )))
    }
}

#[tokio::test]
async fn no_policy_engine_can_give_a_node_the_servers_own_capabilities() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::default());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(Arc::clone(&store));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant {
            tags: ["tag:server".to_owned()].into(),
            ..Grant::user(user)
        },
    }));
    plugins.policy = Some(Arc::new(Attributor));
    let net = Tailnet::new(plugins);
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

/// A console sign-in admits the holders of a role that opens the
/// console, stores the provider's word on the role as a device login
/// does, and makes no user of a stranger without such a role.
#[tokio::test]
async fn a_console_sign_in_admits_administrators_and_leaves_no_trace_of_strangers() {
    for store in both_stores() {
        let net = Tailnet::new(Plugins::with_store(Arc::clone(&store)));
        let sign_in = async |sub: &str, role: Option<Role>| {
            let identity = Identity {
                role,
                ..identity(sub, sub)
            };
            net.console_sign_in(identity).await.unwrap()
        };

        // Nobody the tailnet knows, and no role from the provider.
        assert_eq!(sign_in("eve", None).await, ConsoleSignIn::NotAdministrator);
        let member = Some(Role::Member);
        assert_eq!(
            sign_in("eve", member).await,
            ConsoleSignIn::NotAdministrator
        );
        assert_eq!(store.list_users().await.unwrap(), []);

        // Nobody the tailnet knows, with a role from the provider: an
        // administrator's first sign-in needs no device.
        let ConsoleSignIn::Administrator(alice) = sign_in("alice", Some(Role::ItAdmin)).await
        else {
            panic!("an IT admin opens the console");
        };
        assert_eq!(alice.role, Role::ItAdmin);
        assert_eq!(
            store.list_users().await.unwrap(),
            std::slice::from_ref(&alice)
        );

        // No word on the role: the stored one decides.
        assert_eq!(
            sign_in("alice", None).await,
            ConsoleSignIn::Administrator(alice.clone())
        );
        net.set_user_role(alice.id, Role::Member).await.unwrap();
        assert_eq!(
            sign_in("alice", None).await,
            ConsoleSignIn::NotAdministrator
        );
        net.set_user_role(alice.id, Role::Auditor).await.unwrap();
        let ConsoleSignIn::Administrator(auditor) = sign_in("alice", None).await else {
            panic!("an auditor opens the console");
        };
        assert_eq!(auditor.role, Role::Auditor);

        // The provider takes the role away: the sign-in it refuses is
        // the one that stores it.
        assert_eq!(
            sign_in("alice", member).await,
            ConsoleSignIn::NotAdministrator
        );
        assert_eq!(store.list_users().await.unwrap()[0].role, Role::Member);
        assert_eq!(store.list_users().await.unwrap().len(), 1);
    }
}

/// Nodes are told when a console sign-in changes a role, since role
/// autogroups feed their packet filters, and are left alone when it
/// changes nothing.
#[tokio::test]
async fn a_console_sign_in_tells_nodes_only_when_it_changes_something() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let net = Tailnet::new(Plugins::with_store(Arc::clone(&store)));
    let admin = Identity {
        role: Some(Role::Admin),
        ..identity("sub-1", "alice")
    };
    net.console_sign_in(admin.clone()).await.unwrap();
    let generation = store.generation().await.unwrap();
    let mut changes = net.subscribe();
    changes.mark_unchanged();

    net.console_sign_in(admin.clone()).await.unwrap();
    assert_eq!(store.generation().await.unwrap(), generation);
    assert!(!changes.has_changed().unwrap());

    let demoted = Identity {
        role: Some(Role::Auditor),
        ..admin
    };
    net.console_sign_in(demoted).await.unwrap();
    assert!(store.generation().await.unwrap() > generation);
    assert!(changes.has_changed().unwrap());
}

/// A console session lasts until it runs out, goes unused for too long,
/// is closed, or its user loses the role or is removed. The role comes
/// from the user as they are at each use.
#[tokio::test(start_paused = true)]
async fn a_console_session_ends_with_its_time_its_use_and_its_users_role() {
    let hour = Duration::from_secs(3600);
    let config = CoreConfig {
        web_session_lifetime: 10 * hour,
        web_session_idle_timeout: Some(2 * hour),
        ..CoreConfig::default()
    };
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let net = Tailnet::with_config(Plugins::with_store(Arc::clone(&store)), config);
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();

    // A member gets no session, and neither does nobody.
    assert_eq!(net.open_web_session(alice.id, [1; 32]).await.unwrap(), None);
    assert_eq!(
        net.open_web_session(UserId(99), [1; 32]).await.unwrap(),
        None
    );
    assert_eq!(store.list_web_sessions().await.unwrap(), []);

    net.set_user_role(alice.id, Role::Admin).await.unwrap();
    net.set_user_role(bob.id, Role::Auditor).await.unwrap();
    let (session, user) = net
        .open_web_session(alice.id, [1; 32])
        .await
        .unwrap()
        .unwrap();
    assert_eq!((user.id, user.role), (alice.id, Role::Admin));
    assert_eq!(
        net.web_session(&[2; 32], SessionUse::Person).await.unwrap(),
        None
    );
    let found = net
        .web_session(&[1; 32], SessionUse::Person)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found, (session.clone(), user));

    // The role is the user's of the moment.
    net.set_user_role(alice.id, Role::NetworkAdmin)
        .await
        .unwrap();
    let (_, user) = net
        .web_session(&[1; 32], SessionUse::Person)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.role, Role::NetworkAdmin);

    // Losing the role ends the session there and then, and regaining
    // it does not bring the session back: not even when the browser
    // made no request in between.
    net.set_user_role(alice.id, Role::Member).await.unwrap();
    assert_eq!(store.list_web_sessions().await.unwrap(), []);
    net.set_user_role(alice.id, Role::Admin).await.unwrap();
    assert_eq!(
        net.web_session(&[1; 32], SessionUse::Person).await.unwrap(),
        None
    );
    assert_eq!(store.list_web_sessions().await.unwrap(), []);

    // Removing the user ends theirs and nobody else's.
    net.open_web_session(alice.id, [3; 32])
        .await
        .unwrap()
        .unwrap();
    let (bobs, _) = net
        .open_web_session(bob.id, [4; 32])
        .await
        .unwrap()
        .unwrap();
    assert!(net.delete_user(alice.id).await.unwrap());
    assert_eq!(
        net.web_session(&[3; 32], SessionUse::Person).await.unwrap(),
        None
    );
    assert!(
        net.web_session(&[4; 32], SessionUse::Person)
            .await
            .unwrap()
            .is_some()
    );
    let listed = net.web_sessions().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].0.id, listed[0].1.id), (bobs.id, bob.id));

    // Closed by id, once.
    assert!(net.close_web_session(bobs.id).await.unwrap());
    assert!(!net.close_web_session(bobs.id).await.unwrap());
    assert_eq!(
        net.web_session(&[4; 32], SessionUse::Person).await.unwrap(),
        None
    );
}

/// The clock side of a console session, on a store whose times the test
/// sets: the core reads the time of each use from its context.
#[tokio::test]
async fn a_console_session_runs_out_and_times_out_when_unused() {
    let hour = Duration::from_secs(3600);
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let bob = store.create_user("bob").await.unwrap();
    store.set_user_role(bob.id, Role::Auditor).await.unwrap();
    let net_with = |idle| {
        let config = CoreConfig {
            web_session_lifetime: 10 * hour,
            web_session_idle_timeout: idle,
            ..CoreConfig::default()
        };
        Tailnet::with_config(Plugins::with_store(Arc::clone(&store)), config)
    };
    let now = SystemTime::now();
    let put = async |token: u8, created: Duration, seen: Duration, expires_in: Duration| {
        let session = store
            .create_web_session(NewWebSession {
                user: bob.id,
                token_hash: [token; 32],
                created_at: now - created,
                expires_at: now + expires_in,
            })
            .await
            .unwrap();
        store
            .touch_web_session(session.id, now - seen)
            .await
            .unwrap();
        session.id
    };

    // Without an idle timeout only the lifetime counts. A session that
    // has just run out is ended and cleared away.
    let net = net_with(None);
    put(1, 9 * hour, 9 * hour, hour).await;
    put(2, 11 * hour, hour / 60, Duration::ZERO).await;
    let (unused, _) = net
        .web_session(&[1; 32], SessionUse::Person)
        .await
        .unwrap()
        .unwrap();
    // Its use is noted, so it is no longer idle.
    assert!(unused.last_seen >= now);
    assert_eq!(
        net.web_session(&[2; 32], SessionUse::Person).await.unwrap(),
        None
    );
    assert_eq!(store.list_web_sessions().await.unwrap().len(), 1);

    // With one, a session unused for that long is over although its
    // lifetime is not, and one used within it goes on.
    let net = net_with(Some(2 * hour));
    put(3, 5 * hour, 3 * hour, 5 * hour).await;
    let fresh = put(4, 5 * hour, hour, 5 * hour).await;
    assert_eq!(
        net.web_session(&[3; 32], SessionUse::Person).await.unwrap(),
        None
    );
    let (used, _) = net
        .web_session(&[4; 32], SessionUse::Person)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(used.id, fresh);
    assert!(used.last_seen >= now);

    // A page that refreshes itself is answered and does not put the end
    // off.
    let left_open = put(9, 5 * hour, hour, 5 * hour).await;
    let before = now - hour;
    for _ in 0..2 {
        let (session, _) = (net.web_session(&[9; 32], SessionUse::Background).await)
            .unwrap()
            .unwrap();
        assert_eq!((session.id, session.last_seen), (left_open, before));
    }
    put(8, 5 * hour, 2 * hour, 5 * hour).await;
    let ended = net.web_session(&[8; 32], SessionUse::Background).await;
    assert_eq!(ended.unwrap(), None);

    // Use within the last minute is not written again.
    let seen = used.last_seen;
    let (again, _) = net
        .web_session(&[4; 32], SessionUse::Person)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.last_seen, seen);

    // One that ended without its browser coming back is not listed as
    // signed in, whether it ran out or went unused.
    put(5, 11 * hour, 11 * hour, Duration::ZERO).await;
    put(7, 5 * hour, 3 * hour, 5 * hour).await;
    let listed = net.web_sessions().await.unwrap();
    assert!(listed.iter().any(|(session, _)| session.id == fresh));
    let ended = |session: &WebSession| [[5; 32], [7; 32]].contains(&session.token_hash);
    assert!(!listed.iter().any(|(session, _)| ended(session)));

    // Opening a session clears such ones away.
    let held = store.list_web_sessions().await.unwrap();
    assert_eq!(held.iter().filter(|session| ended(session)).count(), 2);
    net.open_web_session(bob.id, [6; 32])
        .await
        .unwrap()
        .unwrap();
    let left = store.list_web_sessions().await.unwrap();
    assert!(!left.iter().any(ended));
    let new = left.iter().find(|session| session.token_hash == [6; 32]);
    let lifetime = new
        .unwrap()
        .expires_at
        .duration_since(new.unwrap().created_at);
    assert_eq!(lifetime.unwrap(), 10 * hour);
}

/// A tailnet where new devices wait for approval if `waits`. The key
/// `good` lets a device join as alice; the key `approving` does too, and
/// approves the device.
async fn tailnet_with_device_approval(waits: bool) -> (Tailnet, UserId) {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![
        Arc::new(KeyAuth {
            key: "good",
            grant: Grant::user(user),
        }),
        Arc::new(KeyAuth {
            key: "approving",
            grant: Grant {
                approves_device: true,
                ..Grant::user(user)
            },
        }),
    ];
    let net = Tailnet::new(plugins);
    assert_eq!(net.set_device_approval(waits).await.unwrap(), waits);
    (net, user)
}

/// The ids of the peers `viewer` is told about.
async fn peers_of(net: &Tailnet, viewer: NodeId) -> Vec<NodeId> {
    let map = net.netmap(viewer).await.unwrap().unwrap();
    map.peers.iter().map(|(peer, _)| peer.id).collect()
}

/// Whether each of the stored nodes is approved, in order of id.
async fn approvals(net: &Tailnet) -> Vec<bool> {
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    nodes.iter().map(|node| node.approved).collect()
}

#[tokio::test]
async fn a_new_device_waits_for_approval_and_is_told_about_nobody() {
    let (net, _) = tailnet_with_device_approval(true).await;
    let member = authorized(net.register(input(1, 1, Some("approving"))).await.unwrap());
    assert!(member.approved);
    let other = authorized(net.register(input(2, 2, Some("approving"))).await.unwrap());
    let newcomer = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
    assert!(!newcomer.approved);

    // The newcomer is registered and knows who it is, and nothing else
    // of the tailnet: no peers, no rules, no names or resolvers, no
    // capabilities. It is still told the relays, to stay connected.
    let map = net.netmap(newcomer.id).await.unwrap().unwrap();
    assert_eq!((map.node.id, map.node.approved), (newcomer.id, false));
    assert_eq!(map.user.unwrap().name, "alice");
    assert!(map.peers.is_empty());
    assert!(map.filter.is_empty());
    assert!(map.ssh.is_empty());
    assert!(map.routes.is_empty());
    assert_eq!(map.dns, DnsConfig::default());
    assert!(map.capabilities.is_empty());
    assert_eq!(map.derp, net.netmap(member.id).await.unwrap().unwrap().derp);
    // And nobody is told of it, though it is connected.
    let _online = net.connect(newcomer.id);
    assert_eq!(peers_of(&net, member.id).await, [other.id]);

    // Approved, it is a node like the others, without logging in again.
    let mut woken = net.subscribe();
    woken.borrow_and_update();
    let approved = net.set_node_approval(newcomer.id, true).await.unwrap();
    assert!(approved.unwrap().approved);
    assert!(woken.has_changed().unwrap());
    assert_eq!(peers_of(&net, newcomer.id).await, [member.id, other.id]);
    assert_eq!(peers_of(&net, member.id).await, [other.id, newcomer.id]);
    let map = net.netmap(newcomer.id).await.unwrap().unwrap();
    assert_eq!(map.filter, [rustscale_types::FilterRule::allow_all()]);
    assert!(map.dns.magic_dns);
    assert!(map.capabilities.contains_key(crate::netmap::CAP_SSH));

    // Approving it again changes nothing and wakes nobody.
    woken.borrow_and_update();
    net.set_node_approval(newcomer.id, true).await.unwrap();
    assert!(!woken.has_changed().unwrap());

    // The approval can be taken back: the node is cut off again.
    let waiting = net.set_node_approval(newcomer.id, false).await.unwrap();
    assert!(!waiting.unwrap().approved);
    assert!(peers_of(&net, newcomer.id).await.is_empty());
    assert_eq!(peers_of(&net, member.id).await, [other.id]);

    // There is no approving a node that does not exist.
    let missing = net.set_node_approval(NodeId(99), true).await.unwrap();
    assert!(missing.is_none());
}

#[tokio::test]
async fn the_setting_is_switched_while_running_and_changes_no_registered_device() {
    let (net, _) = tailnet_with_device_approval(false).await;
    let store = net.plugins().store.clone();
    assert!(!net.device_approval().await.unwrap());
    let early = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert!(early.approved);

    // Switched on, the next new device waits. The one let in before
    // stays in, also when it comes back with a new node key.
    // Switching tells no client anything, so the generation stays.
    let generation = store.generation().await.unwrap();
    assert!(net.set_device_approval(true).await.unwrap());
    assert!(net.device_approval().await.unwrap());
    assert!(!net.set_device_approval(true).await.unwrap());
    assert_eq!(store.generation().await.unwrap(), generation);
    let waiting = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert!(!waiting.approved);
    let again = authorized(net.register(input(1, 11, Some("good"))).await.unwrap());
    assert_eq!((again.id, again.approved), (early.id, true));

    // The setting is the store's, so it holds for a server started on
    // the same store.
    let restarted = Tailnet::new(Plugins::with_store(store.clone()));
    assert!(restarted.device_approval().await.unwrap());

    // Switched off, new devices join at once, and the one that waits
    // still waits for its approval.
    assert!(net.set_device_approval(false).await.unwrap());
    assert!(!restarted.device_approval().await.unwrap());
    let late = authorized(net.register(input(3, 3, Some("good"))).await.unwrap());
    assert!(late.approved);
    assert_eq!(approvals(&net).await, [true, false, true]);
    assert_eq!(peers_of(&net, early.id).await, [late.id]);
}

#[tokio::test]
async fn devices_join_approved_unless_new_devices_are_to_wait() {
    let (net, _) = tailnet_with_device_approval(false).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert!(a.approved && b.approved);
    assert_eq!(peers_of(&net, a.id).await, [b.id]);

    // An administrator can still take one device's approval back.
    net.set_node_approval(b.id, false).await.unwrap();
    assert!(peers_of(&net, a.id).await.is_empty());
    assert!(peers_of(&net, b.id).await.is_empty());
}

#[tokio::test]
async fn a_device_keeps_its_decision_when_it_comes_back_or_logs_in_again() {
    let (net, _) = tailnet_with_device_approval(true).await;
    let waiting = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert!(!waiting.approved);

    // Coming back with its node key, or joining again with a key that
    // approves nothing, leaves it waiting.
    let back = authorized(net.register(input(1, 1, None)).await.unwrap());
    assert!(!back.approved);
    let again = authorized(net.register(input(1, 5, Some("good"))).await.unwrap());
    assert_eq!((again.id, again.approved), (waiting.id, false));

    // Once approved it stays so through the same.
    net.set_node_approval(waiting.id, true).await.unwrap();
    let back = authorized(net.register(input(1, 5, None)).await.unwrap());
    assert!(back.approved);
    let again = authorized(net.register(input(1, 6, Some("good"))).await.unwrap());
    assert_eq!((again.id, again.approved), (waiting.id, true));

    // Its key running out and a new login change nothing about it either.
    net.set_node_expiry(waiting.id, Some(SystemTime::now()))
        .await
        .unwrap();
    let renewed = authorized(net.register(input(1, 7, Some("good"))).await.unwrap());
    assert_eq!((renewed.id, renewed.approved), (waiting.id, true));

    // A device all of whose nodes were removed is a new device.
    net.delete_node(waiting.id).await.unwrap();
    let new = authorized(net.register(input(1, 8, Some("good"))).await.unwrap());
    assert!(!new.approved);
}

#[tokio::test]
async fn approval_belongs_to_the_device_and_all_its_nodes_share_it() {
    let (net, alice) = tailnet_with_device_approval(true).await;

    // Two people log in on one machine. A login approves nothing: both
    // of the machine's nodes wait.
    let first = log_in(&net, 1, 1, "bob").await;
    let second = log_in(&net, 1, 2, "carol").await;
    assert_eq!(approvals(&net).await, [false, false]);

    // Approving either approves the device, and so both.
    net.set_node_approval(second.id, true).await.unwrap();
    assert_eq!(approvals(&net).await, [true, true]);
    // Whoever logs in on it next needs no approval of their own.
    let third = log_in(&net, 1, 3, "dave").await;
    assert!(third.approved);

    // Taking the approval back takes it from all three.
    let mut woken = net.subscribe();
    woken.borrow_and_update();
    net.set_node_approval(first.id, false).await.unwrap();
    assert_eq!(approvals(&net).await, [false, false, false]);
    assert!(woken.has_changed().unwrap());
    // A login on the waiting device waits with it.
    let fourth = log_in(&net, 1, 4, "erin").await;
    assert!(!fourth.approved);

    // A key that approves the devices joining with it approves this one
    // again: the node that used it and the others.
    let joined = authorized(net.register(input(1, 5, Some("approving"))).await.unwrap());
    assert_eq!(joined.user, Some(alice));
    assert_eq!(approvals(&net).await, [true; 5]);

    // Another machine is another device.
    let elsewhere = log_in(&net, 2, 9, "bob").await;
    assert!(!elsewhere.approved);
}

#[tokio::test]
async fn an_administrator_who_registers_a_device_approves_it() {
    let (net, alice) = tailnet_with_device_approval(true).await;

    // Someone logging in at the identity provider is not a review.
    let by_login = log_in(&net, 1, 1, "bob").await;
    assert!(!by_login.approved);

    // An administrator assigning the waiting device to a user is one.
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (by_admin, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert!(by_admin.approved);

    // Also for a device that was waiting: its other node is approved too.
    let id = pending(net.register(input(1, 3, None)).await.unwrap());
    net.complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!(approvals(&net).await, [true, true, true]);
}

#[tokio::test]
async fn a_router_that_waits_for_approval_serves_no_routes() {
    let (net, _) = tailnet_with_device_approval(true).await;
    let client = authorized(net.register(input(1, 1, Some("approving"))).await.unwrap());
    let router = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let _online = net.connect(router.id);
    let routes = ["10.1.0.0/16", "0.0.0.0/0", "::/0"];
    advertise(&net, router.id, &routes).await;
    net.set_approved_routes(router.id, &nets(&routes))
        .await
        .unwrap();

    // Its routes are approved and advertised, but the device is not part
    // of the tailnet.
    assert!(net.serving_routes().await.unwrap().is_empty());
    assert!(
        net.netmap(client.id)
            .await
            .unwrap()
            .unwrap()
            .routes
            .is_empty()
    );
    let own = net.netmap(router.id).await.unwrap().unwrap();
    assert!(own.own_routes.is_empty() && own.routes.is_empty());

    net.set_node_approval(router.id, true).await.unwrap();
    assert_eq!(routes_seen(&net, client.id, router.id).await.len(), 3);
    assert_eq!(net.serving_routes().await.unwrap().len(), 1);

    net.set_node_approval(router.id, false).await.unwrap();
    assert!(net.serving_routes().await.unwrap().is_empty());
    assert!(
        net.netmap(client.id)
            .await
            .unwrap()
            .unwrap()
            .routes
            .is_empty()
    );
}

fn ping(url: &str) -> Ping {
    Ping {
        url: url.to_owned(),
        url_is_noise: true,
        types: String::new(),
        payload: Vec::new(),
        log: false,
    }
}

#[tokio::test]
async fn a_ping_reaches_every_open_stream_of_its_node_and_no_other() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    // Nothing is kept for a node without a stream.
    assert!(!net.send_ping(a.id, ping("https://control/1")));
    let mut first = net.connect(a.id);
    let mut second = net.connect(a.id);
    let mut other = net.connect(b.id);

    assert!(net.send_ping(a.id, ping("https://control/2")));
    assert_eq!(first.next_ping().await.url, "https://control/2");
    assert_eq!(second.next_ping().await.url, "https://control/2");
    let nothing = tokio::time::timeout(Duration::from_millis(50), other.next_ping());
    assert!(nothing.await.is_err(), "a ping reached another node");

    // A closed stream takes none, and the one left still does.
    drop(first);
    assert!(net.send_ping(a.id, ping("https://control/3")));
    assert_eq!(second.next_ping().await.url, "https://control/3");
    drop(second);
    assert!(!net.send_ping(a.id, ping("https://control/4")));
    assert!(!net.is_online(a.id));
}

#[tokio::test]
async fn a_stream_that_stops_taking_pings_holds_only_a_few() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let mut stuck = net.connect(a.id);

    let taken = (0..100)
        .filter(|n| net.send_ping(a.id, ping(&format!("https://control/{n}"))))
        .count();
    assert!(
        taken < 100,
        "every ping was kept for a stream that reads none"
    );
    // The ones kept come out in the order they were sent.
    for n in 0..taken {
        assert_eq!(stuck.next_ping().await.url, format!("https://control/{n}"));
    }
    assert!(net.send_ping(a.id, ping("https://control/again")));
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
    plugins.policy = Some(Arc::new(RouteApprover::default()));
    let net = Tailnet::new(plugins);
    net.set_device_approval(true).await.unwrap();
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
    net.set_policy("exits").await.unwrap();
    assert!(approved_routes(waiting.id).await.is_empty());

    // The policy is asked once an administrator approves the device.
    let let_in = net.set_node_approval(waiting.id, true).await.unwrap();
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

/// A tailnet reached at `http://control:8080`, with two nodes of one
/// user. The first reports a client version and whether its control
/// server may update it; the second reports neither.
async fn tailnet_to_update(allows_update: bool) -> (Tailnet, Node, Node) {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(store);
    plugins.auth = vec![Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    })];
    let config = CoreConfig {
        server_url: "http://control:8080".to_owned(),
        ..CoreConfig::default()
    };
    let net = Tailnet::with_config(plugins, config);
    let mut asked = input(1, 1, Some("good"));
    asked.hostinfo = Some(serde_json::json!({
        "IPNVersion": "1.90.1-t1",
        "AllowsUpdate": allows_update,
    }));
    let asked = authorized(net.register(asked).await.unwrap());
    let other = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    (net, asked, other)
}

/// The id a client answers `ping` under, after checking that the ping
/// is a request to update, written as a client reads one.
fn update_request_id(ping: &Ping) -> String {
    assert_eq!(ping.types, "c2n");
    assert!(ping.url_is_noise);
    assert_eq!(
        ping.payload,
        b"POST /update HTTP/1.1\r\nHost: control\r\nContent-Length: 0\r\n\r\n"
    );
    let id = ping
        .url
        .strip_prefix("https://control:8080/machine/c2n-response?id=");
    id.unwrap_or_else(|| panic!("unexpected answer URL {}", ping.url))
        .to_owned()
}

/// The response a client writes for a request to update.
fn update_response(json: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{json}\n"
    )
    .into_bytes()
}

#[tokio::test]
async fn a_client_that_starts_updating_is_updating_until_its_version_changes() {
    let (net, node, _) = tailnet_to_update(true).await;
    let mut stream = net.connect(node.id);
    assert!(!net.client_updating(&node));

    let asking = tokio::spawn({
        let net = net.clone();
        async move { net.update_client(node.id).await.unwrap() }
    });
    let id = update_request_id(&stream.next_ping().await);
    assert_eq!(id.len(), 32, "the id is 16 random bytes");
    let started = update_response(r#"{"Enabled":true,"Supported":true,"Started":true}"#);
    assert!(
        net.answer_c2n(&node.machine_key, &id, started.clone())
            .await
            .unwrap()
    );
    assert_eq!(asking.await.unwrap(), Some(ClientUpdate::Started));
    // An answer is taken once.
    assert!(
        !net.answer_c2n(&node.machine_key, &id, started)
            .await
            .unwrap()
    );

    assert!(net.client_updating(&node));
    // The updated client reports its new version when it is back.
    let hostinfo = serde_json::json!({"IPNVersion": "1.92.0-t2", "AllowsUpdate": true});
    net.update_endpoints(node.id, None, Vec::new(), Some(hostinfo), 0)
        .await
        .unwrap();
    let updated = net
        .plugins()
        .store
        .get_node(node.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client_version(&updated), Some("1.92.0-t2"));
    assert!(!net.client_updating(&updated));
}

#[tokio::test(start_paused = true)]
async fn an_update_that_never_shows_stops_counting_as_under_way() {
    let (net, node, _) = tailnet_to_update(true).await;
    let mut stream = net.connect(node.id);
    let asking = tokio::spawn({
        let net = net.clone();
        async move { net.update_client(node.id).await.unwrap() }
    });
    let id = update_request_id(&stream.next_ping().await);
    let started = update_response(r#"{"Started":true}"#);
    assert!(
        net.answer_c2n(&node.machine_key, &id, started)
            .await
            .unwrap()
    );
    assert_eq!(asking.await.unwrap(), Some(ClientUpdate::Started));

    tokio::time::advance(CLIENT_UPDATE_WINDOW - Duration::from_secs(1)).await;
    assert!(net.client_updating(&node));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!net.client_updating(&node));
}

#[tokio::test(start_paused = true)]
async fn only_a_connected_device_that_allows_updates_is_asked() {
    let (net, node, other) = tailnet_to_update(false).await;
    assert_eq!(net.update_client(NodeId(99)).await.unwrap(), None);

    // Not connected: nothing could carry the request.
    assert_eq!(
        net.update_client(node.id).await.unwrap(),
        Some(ClientUpdate::NotConnected)
    );
    // Connected, but the device does not allow it, or does not say.
    let mut stream = net.connect(node.id);
    let mut other_stream = net.connect(other.id);
    for id in [node.id, other.id] {
        assert_eq!(
            net.update_client(id).await.unwrap(),
            Some(ClientUpdate::NotAllowed)
        );
    }
    for stream in [&mut stream, &mut other_stream] {
        let asked = tokio::time::timeout(Duration::from_secs(60), stream.next_ping());
        assert!(
            asked.await.is_err(),
            "a device that does not allow it was asked"
        );
    }
    assert!(!net.client_updating(&node));
}

#[tokio::test(start_paused = true)]
async fn a_refusal_a_bad_answer_and_silence_are_told_apart() {
    let (net, node, _) = tailnet_to_update(true).await;
    let mut stream = net.connect(node.id);
    let mut ask = async |answer: Option<Vec<u8>>| {
        let asking = tokio::spawn({
            let net = net.clone();
            async move { net.update_client(node.id).await.unwrap() }
        });
        let id = update_request_id(&stream.next_ping().await);
        if let Some(answer) = answer {
            assert!(
                net.answer_c2n(&node.machine_key, &id, answer)
                    .await
                    .unwrap()
            );
        }
        let outcome = asking.await.unwrap().unwrap();
        // Whatever the outcome, nothing waits under the id afterwards.
        let late = update_response(r#"{"Started":true}"#);
        assert!(!net.answer_c2n(&node.machine_key, &id, late).await.unwrap());
        outcome
    };

    // The client's own reason is passed on, made safe to print.
    let refused = update_response(r#"{"Enabled":true,"Err":"not\u001b[2K supported"}"#);
    assert_eq!(
        ask(Some(refused)).await,
        ClientUpdate::Refused("not\u{fffd}[2K supported".to_owned())
    );
    // A client that says neither that it started nor why not.
    assert_eq!(
        ask(Some(update_response("{}"))).await,
        ClientUpdate::Refused(String::new())
    );
    for bad in [
        &b"HTTP/1.1 400 Bad Request\r\nContent-Length: 4\r\n\r\nnope"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nnot json",
        b"not an HTTP response",
    ] {
        assert_eq!(ask(Some(bad.to_vec())).await, ClientUpdate::BadAnswer);
    }
    // No answer: the wait ends by itself.
    let before = tokio::time::Instant::now();
    assert_eq!(ask(None).await, ClientUpdate::NoAnswer);
    assert_eq!(before.elapsed(), Duration::from_secs(10));
    assert!(!net.client_updating(&node));
}

#[tokio::test]
async fn an_answer_counts_only_from_the_machine_that_was_asked() {
    let (net, node, other) = tailnet_to_update(true).await;
    let mut stream = net.connect(node.id);
    let _other_stream = net.connect(other.id);
    let asking = tokio::spawn({
        let net = net.clone();
        async move { net.update_client(node.id).await.unwrap() }
    });
    let id = update_request_id(&stream.next_ping().await);

    // Another node of the tailnet, a machine the server has never seen
    // and a wrong id: none of them answers for the node asked.
    let started = update_response(r#"{"Started":true}"#);
    let stranger = MachineKey::from_bytes([9; 32]);
    for (machine, id) in [
        (&other.machine_key, id.as_str()),
        (&stranger, id.as_str()),
        (&node.machine_key, "0123456789abcdef0123456789abcdef"),
        (&node.machine_key, ""),
    ] {
        assert!(!net.answer_c2n(machine, id, started.clone()).await.unwrap());
    }
    assert!(!asking.is_finished());
    assert!(!net.client_updating(&node));

    // The node's own answer still arrives after those.
    let refused = update_response(r#"{"Err":"busy"}"#);
    assert!(
        net.answer_c2n(&node.machine_key, &id, refused)
            .await
            .unwrap()
    );
    assert_eq!(
        asking.await.unwrap(),
        Some(ClientUpdate::Refused("busy".to_owned()))
    );
}

#[tokio::test]
async fn a_node_is_asked_once_however_many_ask_at_the_same_time() {
    let (net, node, _) = tailnet_to_update(true).await;
    let mut stream = net.connect(node.id);
    let asking: Vec<_> = (0..5)
        .map(|_| {
            let net = net.clone();
            tokio::spawn(async move { net.update_client(node.id).await.unwrap() })
        })
        .collect();
    let id = update_request_id(&stream.next_ping().await);
    // Every caller is waiting before the one answer comes.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = update_response(r#"{"Started":true}"#);
    assert!(
        net.answer_c2n(&node.machine_key, &id, started)
            .await
            .unwrap()
    );
    for asking in asking {
        assert_eq!(asking.await.unwrap(), Some(ClientUpdate::Started));
    }
    let more = tokio::time::timeout(Duration::from_millis(100), stream.next_ping());
    assert!(more.await.is_err(), "the node was asked more than once");

    // A caller that gives up does not end the request for the others.
    let gives_up = tokio::spawn({
        let net = net.clone();
        async move { net.update_client(node.id).await.unwrap() }
    });
    let id = update_request_id(&stream.next_ping().await);
    gives_up.abort();
    let stays = tokio::spawn({
        let net = net.clone();
        async move { net.update_client(node.id).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let refused = update_response(r#"{"Err":"later"}"#);
    assert!(
        net.answer_c2n(&node.machine_key, &id, refused)
            .await
            .unwrap()
    );
    assert_eq!(
        stays.await.unwrap(),
        Some(ClientUpdate::Refused("later".to_owned()))
    );
}

#[tokio::test]
async fn a_newer_client_is_known_only_for_devices_the_list_covers() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let register = async |n: u8, hostinfo: serde_json::Value| {
        let mut input = input(n, n, Some("good"));
        input.hostinfo = Some(hostinfo);
        authorized(net.register(input).await.unwrap())
    };
    let json = |os: &str, version: &str| serde_json::json!({"OS": os, "IPNVersion": version});
    let old_linux = register(1, json("linux", "1.90.4-t1a2b3c")).await;
    let current_linux = register(2, json("linux", "1.92.3-t1a2b3c")).await;
    let ahead_linux = register(3, json("linux", "1.93.12-pre")).await;
    let windows = register(4, json("windows", "1.92.1")).await;
    let mac = register(5, json("macOS", "1.92.1")).await;
    let phone = register(6, json("iOS", "1.2.3")).await;
    let synology = register(
        7,
        serde_json::json!({"OS": "linux", "Distro": "synology", "IPNVersion": "1.80.0"}),
    )
    .await;
    let silent = register(8, serde_json::json!({"OS": "linux"})).await;
    let forged = register(9, json("linux", "1.0\u{1b}[2K")).await;
    let all = [
        &old_linux,
        &current_linux,
        &ahead_linux,
        &windows,
        &mac,
        &phone,
        &synology,
        &silent,
        &forged,
    ];

    // Until the tailnet is told which clients are newest, none is known
    // to be out of date.
    assert!(all.iter().all(|node| !net.update_available(node)));

    net.set_newest_clients(NewestClients {
        tarballs: "1.92.3".to_owned(),
        msis: "1.92.2".to_owned(),
        mac_zips: "1.92.1".to_owned(),
        ..NewestClients::default()
    });
    let out_of_date: Vec<_> = all
        .iter()
        .filter(|node| net.update_available(node))
        .collect();
    // Linux behind the tarball, Windows behind its installer. Not: a
    // client at or ahead of the newest, a phone, a kind of device the
    // list names no client for, a device that reports no version or
    // something that is not one.
    assert_eq!(
        out_of_date.iter().map(|node| node.id).collect::<Vec<_>>(),
        [old_linux.id, windows.id]
    );

    // A later list replaces the earlier one.
    net.set_newest_clients(NewestClients {
        spks: "1.92.0".to_owned(),
        ..NewestClients::default()
    });
    assert!(net.update_available(&synology));
    assert!(!net.update_available(&old_linux));
}

/// A policy engine that takes one relay region out of the configured
/// ones.
#[derive(Debug)]
struct RelayRemover(u32);

/// The answer of a [`RelayRemover`], which takes out this region.
#[derive(Debug)]
struct WithoutRelay(u32);

impl TailnetPolicy for WithoutRelay {
    fn visible_peers(&self, _: NodeId) -> Vec<NodeId> {
        Vec::new()
    }
    fn filter_for(&self, _: NodeId) -> Vec<rustscale_types::FilterRule> {
        Vec::new()
    }
    fn derp_map(&self, mut configured: DerpMap) -> DerpMap {
        configured.regions.retain(|region| region.id != self.0);
        configured
    }
}

impl PolicyEngine for RelayRemover {
    fn name(&self) -> &'static str {
        "test-relay-remover"
    }
    fn check(&self, _: &Ctx, _: Option<TailnetView<'_>>, _: &str) -> PluginResult<()> {
        Ok(())
    }
    fn set_policy(&self, _: &Ctx, _: Option<&str>) -> PluginResult<()> {
        Ok(())
    }
    fn check_tags(
        &self,
        _: &Ctx,
        _: &[User],
        _: TagGiver<'_>,
        _: &BTreeSet<String>,
    ) -> PluginResult<()> {
        Ok(())
    }
    fn evaluate(&self, _: &Ctx, _: TailnetView<'_>) -> PluginResult<Arc<dyn TailnetPolicy>> {
        Ok(Arc::new(WithoutRelay(self.0)))
    }
}

#[tokio::test]
async fn the_policy_engine_has_the_last_word_on_the_relays_nodes_are_sent() {
    let region = |id| DerpRegion {
        id,
        code: format!("r{id}"),
        name: String::new(),
        avoid: false,
        no_measure_no_home: false,
        nodes: vec![],
    };
    let store: Arc<dyn Store> = Arc::new(MemoryStore::default());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(Arc::clone(&store));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    }));
    // Two sources, so the engine is asked about the merged map.
    plugins.derp = vec![
        Arc::new(StaticDerpSource(DerpMap {
            regions: vec![region(1)],
        })),
        Arc::new(StaticDerpSource(DerpMap {
            regions: vec![region(2)],
        })),
    ];
    plugins.policy = Some(Arc::new(RelayRemover(2)));
    let net = Tailnet::new(plugins);

    let ids = |map: &DerpMap| map.regions.iter().map(|r| r.id).collect::<Vec<_>>();
    assert_eq!(ids(&net.derp_map().await.unwrap()), [1]);
    // What the configuration yields can still be told apart from what
    // the policy leaves of it.
    assert_eq!(ids(&net.configured_derp_map().await.unwrap()), [1, 2]);
    assert!(!net.warn_if_policy_leaves_no_relays().await);
    // A node's netmap carries the same map.
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let map = net.netmap(node.id).await.unwrap().unwrap();
    assert_eq!(ids(&map.derp), [1]);

    // An engine that takes the only configured relay away leaves
    // clients without one, which is reported as the policy's doing.
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::default()));
    plugins.derp = vec![Arc::new(StaticDerpSource(DerpMap {
        regions: vec![region(2)],
    }))];
    plugins.policy = Some(Arc::new(RelayRemover(2)));
    let net = Tailnet::new(plugins);
    assert!(net.derp_map().await.unwrap().regions.is_empty());
    assert!(net.warn_if_policy_leaves_no_relays().await);
}

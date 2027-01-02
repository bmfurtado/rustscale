//! Devices that wait for an administrator's approval.

use super::*;

/// A tailnet where new devices wait for approval if `waits`. The key
/// `good` lets a device join as alice; the key `approving` does too, and
/// approves the device.
async fn tailnet_with_device_approval(waits: bool) -> (Tailnet, UserId) {
    let (setup, user) = Setup::with_alice().await;
    let net = setup
        .key("good", Grant::user(user))
        .key(
            "approving",
            Grant {
                approves_device: true,
                ..Grant::user(user)
            },
        )
        .build();
    assert_eq!(
        net.set_device_approval(Actor::Admin, waits).await.unwrap(),
        waits
    );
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
    let approved = net
        .set_node_approval(Actor::Admin, newcomer.id, true)
        .await
        .unwrap();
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
    net.set_node_approval(Actor::Admin, newcomer.id, true)
        .await
        .unwrap();
    assert!(!woken.has_changed().unwrap());

    // The approval can be taken back: the node is cut off again.
    let waiting = net
        .set_node_approval(Actor::Admin, newcomer.id, false)
        .await
        .unwrap();
    assert!(!waiting.unwrap().approved);
    assert!(peers_of(&net, newcomer.id).await.is_empty());
    assert_eq!(peers_of(&net, member.id).await, [other.id]);

    // There is no approving a node that does not exist.
    let missing = net
        .set_node_approval(Actor::Admin, NodeId(99), true)
        .await
        .unwrap();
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
    assert!(net.set_device_approval(Actor::Admin, true).await.unwrap());
    assert!(net.device_approval().await.unwrap());
    assert!(!net.set_device_approval(Actor::Admin, true).await.unwrap());
    assert_eq!(store.generation().await.unwrap(), generation);
    let waiting = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    assert!(!waiting.approved);
    let again = authorized(net.register(input(1, 11, Some("good"))).await.unwrap());
    assert_eq!((again.id, again.approved), (early.id, true));

    // The setting is the store's, so it holds for a server started on
    // the same store.
    let restarted = Setup::on(store.clone()).build();
    assert!(restarted.device_approval().await.unwrap());

    // Switched off, new devices join at once, and the one that waits
    // still waits for its approval.
    assert!(net.set_device_approval(Actor::Admin, false).await.unwrap());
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
    net.set_node_approval(Actor::Admin, b.id, false)
        .await
        .unwrap();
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
    net.set_node_approval(Actor::Admin, waiting.id, true)
        .await
        .unwrap();
    let back = authorized(net.register(input(1, 5, None)).await.unwrap());
    assert!(back.approved);
    let again = authorized(net.register(input(1, 6, Some("good"))).await.unwrap());
    assert_eq!((again.id, again.approved), (waiting.id, true));

    // Its key running out and a new login change nothing about it either.
    net.set_node_expiry(Actor::Admin, waiting.id, Some(SystemTime::now()))
        .await
        .unwrap();
    let renewed = authorized(net.register(input(1, 7, Some("good"))).await.unwrap());
    assert_eq!((renewed.id, renewed.approved), (waiting.id, true));

    // A device all of whose nodes were removed is a new device.
    net.delete_node(Actor::Admin, waiting.id).await.unwrap();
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
    net.set_node_approval(Actor::Admin, second.id, true)
        .await
        .unwrap();
    assert_eq!(approvals(&net).await, [true, true]);
    // Whoever logs in on it next needs no approval of their own.
    let third = log_in(&net, 1, 3, "dave").await;
    assert!(third.approved);

    // Taking the approval back takes it from all three.
    let mut woken = net.subscribe();
    woken.borrow_and_update();
    net.set_node_approval(Actor::Admin, first.id, false)
        .await
        .unwrap();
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
    net.set_approved_routes(Actor::Admin, router.id, &nets(&routes))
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

    net.set_node_approval(Actor::Admin, router.id, true)
        .await
        .unwrap();
    assert_eq!(routes_seen(&net, client.id, router.id).await.len(), 3);
    assert_eq!(net.serving_routes().await.unwrap().len(), 1);

    net.set_node_approval(Actor::Admin, router.id, false)
        .await
        .unwrap();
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

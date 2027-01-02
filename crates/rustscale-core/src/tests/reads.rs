//! What front ends are shown of the tailnet.

use super::*;

/// Maps are built from nodes without a `Hostinfo` clients cannot read
/// and without approved routes that are never served. Listings show the
/// same nodes, not the stored rows.
#[tokio::test]
async fn a_node_is_listed_as_clients_are_told_of_it() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let router = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let victim = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let taken = format!("{}/32", victim.ipv4.unwrap());
    let all = [taken.as_str(), "192.0.2.7/32"];
    advertise(&net, router.id, &all).await;
    net.set_approved_routes(Actor::Admin, router.id, &nets(&all))
        .await
        .unwrap();
    // A store can hold a `Hostinfo` from before the server checked them.
    let store = &net.plugins().store;
    let mut stored = store.get_node(router.id).await.unwrap().unwrap();
    assert_eq!(stored.approved_routes, nets(&all));
    stored.hostinfo = Some(serde_json::json!({"OS": 5}));
    store.update_node(stored.clone()).await.unwrap();

    let shown = Node {
        hostinfo: None,
        approved_routes: nets(&["192.0.2.7/32"]),
        ..stored
    };
    assert_eq!(net.node(router.id).await.unwrap(), Some(shown.clone()));
    let by_key = net.node_by_key(&router.node_key).await.unwrap();
    assert_eq!(by_key, Some(shown.clone()));
    assert_eq!(net.nodes().await.unwrap()[0], shown);
    let members = net.members().await.unwrap();
    assert_eq!(members.nodes[0], shown);
    assert_eq!(members.nodes.len(), 2);
    assert_eq!(members.users, store.list_users().await.unwrap());
    assert_eq!(net.node(NodeId(9)).await.unwrap(), None);
}

/// Devices that wait for approval are listed too, and a machine is
/// known by any node on it.
#[tokio::test]
async fn nodes_that_wait_for_approval_are_listed() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    net.set_device_approval(Actor::Admin, true).await.unwrap();
    let waiting = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    assert!(!waiting.approved);
    let ids = |nodes: Vec<Node>| nodes.iter().map(|node| node.id).collect::<Vec<_>>();
    assert_eq!(ids(net.nodes().await.unwrap()), [waiting.id]);
    assert_eq!(ids(net.members().await.unwrap().nodes), [waiting.id]);
    assert!(net.has_machine(&waiting.machine_key).await.unwrap());
    let other = input(2, 2, None).machine_key;
    assert!(!net.has_machine(&other).await.unwrap());
}

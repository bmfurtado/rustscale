//! When nodes and their users were last seen.

use super::*;
use crate::Presence;

const ONLINE: Presence = Presence {
    online: true,
    last_seen: None,
};

/// How `observer` is told of its only peer.
async fn peer_of(net: &Tailnet, observer: NodeId) -> (Option<SystemTime>, bool) {
    let netmap = net.netmap(observer).await.unwrap().unwrap();
    assert_eq!(netmap.peers.len(), 1, "{:?}", netmap.peers);
    let (peer, online) = &netmap.peers[0];
    (peer.last_seen, *online)
}

/// What the store says of when `node` and its user alice were last seen,
/// once it says that the node was after `than`.
async fn stored_after(
    store: &Arc<dyn Store>,
    node: NodeId,
    than: Option<SystemTime>,
) -> (SystemTime, Option<SystemTime>) {
    let written = async {
        loop {
            let found = store.get_node(node).await.unwrap().unwrap();
            if let Some(at) = found.last_seen.filter(|at| Some(*at) > than) {
                return at;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let at = tokio::time::timeout(Duration::from_secs(10), written).await;
    let alice = store.list_users().await.unwrap().remove(0);
    (at.expect("the time is written"), alice.last_seen)
}

#[tokio::test]
async fn a_node_that_disconnects_is_last_seen_then() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let setup = || {
            Setup::on(Arc::clone(&store))
                .key("good", Grant::user(user))
                .build()
        };
        let net = setup();
        let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
        let generation = store.generation().await.unwrap();

        // Nobody has seen a node that never connected, and one that is
        // connected is seen now.
        assert_eq!(peer_of(&net, a.id).await, (None, false));
        let (one, other) = (net.connect(b.id), net.connect(b.id));
        assert_eq!(peer_of(&net, a.id).await, (None, true));
        assert_eq!(net.presence(&b), ONLINE);
        let now = SystemTime::now();
        assert_eq!(net.presence(&b).seen_by(now), Some(now));
        drop(one);
        assert_eq!(net.presence(&b), ONLINE);

        // Its peers are told at once, before the store is written to.
        let before = SystemTime::now();
        drop(other);
        let (told, online) = peer_of(&net, a.id).await;
        let told = told.unwrap();
        assert!(!online && told >= before && told <= SystemTime::now());
        let stored = stored_after(&store, b.id, None).await;
        assert_eq!(stored, (told, Some(told)));
        // That a node was seen changes no map, so none is built anew.
        assert_eq!(store.generation().await.unwrap(), generation);

        // A server that starts again tells the same.
        let net = setup();
        assert_eq!(peer_of(&net, a.id).await, (Some(told), false));
        // Back online and gone again, it has another time.
        let back = net.connect(b.id);
        assert_eq!(peer_of(&net, a.id).await, (None, true));
        drop(back);
        let (again, _) = peer_of(&net, a.id).await;
        assert!(again.unwrap() > told);
        assert_eq!(
            stored_after(&store, b.id, Some(told)).await.0,
            again.unwrap()
        );
    }
}

/// A server that is killed has written down who was connected a while
/// before.
#[tokio::test]
async fn connected_nodes_are_noted_as_seen_while_they_are() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let store = &net.plugins().store;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    net.note_connected_nodes().await.unwrap();
    assert_eq!(store.list_users().await.unwrap()[0].last_seen, None);

    let _online = net.connect(b.id);
    let before = SystemTime::now();
    net.note_connected_nodes().await.unwrap();
    let (at, alice) = stored_after(store, b.id, None).await;
    assert!(at >= before);
    assert_eq!(alice, Some(at));
    let other = store.get_node(a.id).await.unwrap().unwrap();
    assert_eq!(other.last_seen, None);
    // It is still seen now, whatever the store holds.
    assert_eq!(peer_of(&net, a.id).await, (None, true));
}

/// A connected node whose key expired is shown offline, but it has not
/// gone: no time is given.
#[tokio::test]
async fn a_connected_node_with_an_expired_key_has_no_last_seen_time() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let _online = net.connect(b.id);
    net.note_connected_nodes().await.unwrap();
    let past = SystemTime::now() - Duration::from_secs(1);
    net.set_node_expiry(b.id, Some(past)).await.unwrap();
    assert_eq!(peer_of(&net, a.id).await, (None, false));
}

/// A tagged node is nobody's, so its user is not seen with it. A node
/// deleted while connected leaves its user seen.
#[tokio::test]
async fn users_are_seen_with_their_own_nodes_only() {
    let (setup, alice) = Setup::with_alice().await;
    let tagged = Grant {
        tags: ["tag:web".to_owned()].into(),
        ..Grant::user(alice)
    };
    let net = (setup.key("good", Grant::user(alice)))
        .auth(Arc::new(KeyAuth {
            key: "tagged",
            grant: tagged,
        }))
        .build();
    let store = &net.plugins().store;
    let server = authorized(net.register(input(1, 1, Some("tagged"))).await.unwrap());
    assert_eq!(server.user, Some(alice));
    drop(net.connect(server.id));
    let (_, seen) = stored_after(store, server.id, None).await;
    assert_eq!(seen, None);

    let laptop = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    let _online = net.connect(laptop.id);
    assert!(net.delete_node(laptop.id).await.unwrap());
    let alice = store.get_user(alice).await.unwrap().unwrap();
    assert!(alice.last_seen.is_some());
}

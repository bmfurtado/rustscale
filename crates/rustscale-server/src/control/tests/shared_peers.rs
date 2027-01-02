//! Peers written once and shared by the maps of all devices that see them.

use super::*;
use crate::control::map_response;
use crate::tailcfg::{MapResponse, Node};

/// Three devices of one user, with nobody connected.
async fn three_devices() -> Server {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    for node in 1..=3 {
        let mut client = server.connect(node).await;
        client
            .register(node, &format!("node-{node}"), Some(&key))
            .await;
    }
    server
}

impl Server {
    async fn whole_map(&self, node: u64) -> MapResponse {
        let netmap = self.state.tailnet.netmap(NodeId(node)).await;
        self.written(&netmap.unwrap().unwrap())
    }

    fn written(&self, netmap: &rustscale_core::NetMap) -> MapResponse {
        map_response(netmap, "http://localhost", &self.state.written_peers)
    }
}

fn peer(map: &MapResponse, id: u64) -> &Arc<Node> {
    let peers = map.peers.as_ref().unwrap();
    peers.iter().find(|peer| peer.id == id).unwrap()
}

#[tokio::test]
async fn a_change_to_one_node_rewrites_only_that_peer() {
    let server = three_devices().await;
    let tailnet = &server.state.tailnet;
    let before = [server.whole_map(1).await, server.whole_map(2).await];
    assert!(Arc::ptr_eq(peer(&before[0], 3), peer(&before[1], 3)));

    tailnet
        .rename_node(Actor::Admin, NodeId(3), Some("renamed"))
        .await
        .unwrap();
    let after = [server.whole_map(1).await, server.whole_map(2).await];
    for map in &after {
        assert_eq!(peer(map, 3).name, "renamed.rustscale.internal.");
    }
    assert!(Arc::ptr_eq(peer(&after[0], 3), peer(&after[1], 3)));
    assert!(Arc::ptr_eq(peer(&before[0], 2), peer(&after[0], 2)));
    // What a client was sent before stays as it was sent.
    assert_eq!(peer(&before[0], 3).name, "node-3.rustscale.internal.");

    // Going online moves nothing in the store, and is told all the same.
    let online = tailnet.connect(NodeId(3));
    assert_eq!(peer(&server.whole_map(1).await, 3).online, Some(true));
    drop(online);
    let left = [server.whole_map(1).await, server.whole_map(2).await];
    assert_eq!(peer(&left[0], 3).online, Some(false));
    assert!(Arc::ptr_eq(peer(&left[0], 3), peer(&left[1], 3)));
    // Gone again, it was last seen later. That is all there is to tell
    // from before, and it is told.
    drop(tailnet.connect(NodeId(3)));
    let again = server.whole_map(1).await;
    assert!(peer(&again, 3).last_seen > peer(&left[0], 3).last_seen);
    assert!(peer(&left[0], 3).last_seen.is_some());
}

#[tokio::test]
async fn devices_that_see_a_peer_differently_are_each_told_their_own() {
    let server = three_devices().await;
    let netmap = async |node| {
        let netmap = server.state.tailnet.netmap(NodeId(node)).await;
        netmap.unwrap().unwrap()
    };
    let plain = netmap(1).await;
    let mut routed = netmap(2).await;
    routed
        .routes
        .insert(NodeId(3), vec!["10.1.0.0/16".parse().unwrap()]);
    let mut capable = routed.clone();
    capable.peer_capabilities.insert(
        NodeId(3),
        [("suggest-exit-node".to_owned(), Vec::new())].into(),
    );

    // In turns, so that each is asked for right after another was written.
    for _ in 0..2 {
        let map = server.written(&plain);
        assert_eq!(peer(&map, 3).allowed_ips, peer(&map, 3).addresses);
        assert!(peer(&map, 3).cap_map.is_empty());
        let map = server.written(&routed);
        assert_eq!(peer(&map, 3).primary_routes, ["10.1.0.0/16"]);
        assert!(peer(&map, 3).cap_map.is_empty());
        let map = server.written(&capable);
        assert_eq!(peer(&map, 3).primary_routes, ["10.1.0.0/16"]);
        assert!(peer(&map, 3).cap_map.contains_key("suggest-exit-node"));
    }
}

#[tokio::test]
async fn a_peer_expires_without_a_change_to_it() {
    let server = three_devices().await;
    let expiry = SystemTime::now() + Duration::from_secs(60);
    let mut netmap = server
        .state
        .tailnet
        .netmap(NodeId(1))
        .await
        .unwrap()
        .unwrap();
    for (peer, _) in &mut netmap.peers {
        Arc::make_mut(peer).key_expiry = Some(expiry);
    }
    let written = &server.state.written_peers;
    let expired = |now| written.of(&netmap, now).iter().all(|peer| peer.expired);
    assert!(!expired(expiry - Duration::from_secs(1)));
    assert!(expired(expiry));
}

#[tokio::test]
async fn deleted_nodes_are_forgotten() {
    let server = three_devices().await;
    let map = server.whole_map(1).await;
    let other = server.whole_map(2).await;
    assert_eq!(server.state.written_peers.len(), 3);
    drop((map, other));
    server
        .state
        .tailnet
        .delete_node(Actor::Admin, NodeId(3))
        .await
        .unwrap();
    let _map = server.whole_map(1).await;
    assert_eq!(server.state.written_peers.len(), 1);
}

/// Peers nobody holds are looked for once after each change, by the
/// first map built, and not by every stream's map: one that a stream
/// still held then goes after the next change.
#[tokio::test]
async fn unused_peers_are_looked_for_once_for_each_change() {
    let server = three_devices().await;
    let map = server.whole_map(1).await;
    let other = server.whole_map(2).await;
    assert_eq!(server.state.written_peers.len(), 3);
    drop(map);
    server
        .state
        .tailnet
        .delete_node(Actor::Admin, NodeId(3))
        .await
        .unwrap();
    // The other stream has not built its new map yet.
    let _map = server.whole_map(1).await;
    assert_eq!(server.state.written_peers.len(), 3);
    drop(other);
    let other = server.whole_map(2).await;
    assert_eq!(server.state.written_peers.len(), 3);

    // A change that leaves the peers of this map as they are.
    let tailnet = &server.state.tailnet;
    tailnet
        .rename_node(Actor::Admin, NodeId(1), Some("box"))
        .await
        .unwrap();
    drop(other);
    let _map = server.whole_map(1).await;
    assert_eq!(server.state.written_peers.len(), 1);
}

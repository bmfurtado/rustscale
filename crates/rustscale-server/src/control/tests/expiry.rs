//! Logging out, and keys that expire.

use super::*;

#[tokio::test]
async fn logout_keeps_the_node_with_its_key_expired() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;

    // What clients send to log out: a time long past.
    let res = a
        .post(
            "/machine/register",
            json!({"NodeKey": node_key(1), "Expiry": "1970-01-01T00:02:03Z"}),
        )
        .await;
    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["NodeKeyExpired"], true);
    let nodes = server
        .state
        .tailnet
        .plugins()
        .store
        .list_nodes()
        .await
        .unwrap();
    assert_eq!(nodes.len(), 1);
    // Expired as of the logout, not as of the time the client named.
    let expiry = nodes[0].key_expiry.unwrap();
    let age = SystemTime::now().duration_since(expiry).unwrap();
    assert!(age < Duration::from_secs(60), "{expiry:?}");

    // The key it had is not let back in; the node is sent to log in.
    let again = a.register(1, "node-a", None).await;
    assert_ne!(again["MachineAuthorized"], true, "{again}");
    assert!(
        again["AuthURL"]
            .as_str()
            .is_some_and(|url| url.contains("/register/")),
        "{again}"
    );
}

#[tokio::test]
async fn a_node_whose_key_expires_is_cut_off_while_connected() {
    let server = server().await;
    let key = server.auth_key("bob", Default::default()).await;
    let mut a = server.connect(1).await;
    let mut b = server.connect(2).await;
    assert_eq!(
        b.register(2, "b", Some(&key)).await["MachineAuthorized"],
        true
    );

    let res = a.register(1, "a", None).await;
    let id = registration_of(&res["AuthURL"]);
    let mut short = alice();
    short.key_expiry = Some(std::time::SystemTime::now() + Duration::from_secs(2));
    let login = rustscale_core::Approval::Login(short);
    let tailnet = &server.state.tailnet;
    let (node, _) = tailnet.complete_registration(&id, login).await.unwrap();

    let mut own = a.map_stream(1, "").await;
    let mut peer = b.map_stream(2, "").await;
    let first = own.next().await.unwrap();
    assert!(first["Node"].get("Expired").is_none(), "{first}");
    // Each side sees the other, possibly after an update or two.
    let mut saw_peer = false;
    while !saw_peer {
        let map = peer.next().await.unwrap();
        saw_peer = map["Peers"].as_array().is_some_and(|p| p.len() == 1);
    }

    // Nothing else changes; the expiry alone must produce new maps. The
    // peer goes on being told about the node, as expired and offline
    // though its stream is still open.
    loop {
        let map = peer.next().await.unwrap();
        let listed = &map["Peers"][0];
        assert_eq!(listed["ID"], node.id.0, "{map}");
        if listed["Expired"] == true {
            assert_eq!(listed["Online"], false, "{map}");
            break;
        }
        assert!(listed.get("Expired").is_none(), "{map}");
    }
    loop {
        let map = own.next().await.unwrap();
        if map["Node"]["Expired"] == true {
            assert_eq!(map["PeersRemoved"], json!([1]), "{map}");
            break;
        }
    }

    // Its old key no longer gets it back in: it has to log in again.
    let mut again = server.connect(1).await;
    let res = again.register(1, "a", None).await;
    assert_eq!(res["MachineAuthorized"], false);
    assert!(!res["AuthURL"].as_str().unwrap().is_empty());
}

/// A key that runs out changes nothing stored, and for a node that is
/// not connected nothing else about it changes either. Its peers are
/// still told.
#[tokio::test]
async fn a_node_whose_key_expires_while_it_is_away_is_shown_expired_to_its_peer() {
    let server = server().await;
    let key = server.auth_key("bob", Default::default()).await;
    let mut a = server.connect(1).await;
    let mut b = server.connect(2).await;
    assert_eq!(
        b.register(2, "b", Some(&key)).await["MachineAuthorized"],
        true
    );
    let res = a.register(1, "a", None).await;
    let id = registration_of(&res["AuthURL"]);
    let mut short = alice();
    short.key_expiry = Some(std::time::SystemTime::now() + Duration::from_secs(2));
    let login = rustscale_core::Approval::Login(short);
    let tailnet = &server.state.tailnet;
    let (node, _) = tailnet.complete_registration(&id, login).await.unwrap();

    let mut peer = b.map_stream(2, "").await;
    loop {
        let map = peer.next().await.unwrap();
        let listed = &map["Peers"][0];
        assert_eq!(listed["ID"], node.id.0, "{map}");
        assert_eq!(listed["Online"], false, "{map}");
        if listed["Expired"] == true {
            break;
        }
    }
}

/// A client keeps the time a peer was last seen when the peer comes back.
/// Should the peer's key then expire while it is connected, it is shown
/// offline without a time, and the one the client kept has to go.
#[tokio::test]
async fn a_connected_peer_that_expires_is_sent_whole() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    for node in 1..=2 {
        let mut client = server.connect(node).await;
        client
            .register(node, &format!("node-{node}"), Some(&key))
            .await;
    }
    let tailnet = &server.state.tailnet;
    drop(tailnet.connect(NodeId(2)));
    let mut a = server.connect(1).await;
    let mut stream = a.map_stream(1, "").await;
    let first = stream.raw().await.unwrap();
    assert!(first["Peers"][0]["LastSeen"].is_string(), "{first:#}");
    let _online = tailnet.connect(NodeId(2));
    let online = stream.raw().await.unwrap();
    assert_eq!(
        online["PeersChangedPatch"],
        json!([{"NodeID": 2, "Online": true}])
    );

    let past = SystemTime::now() - Duration::from_secs(1);
    tailnet
        .set_node_expiry(Actor::Admin, NodeId(2), Some(past))
        .await
        .unwrap();
    let expired = stream.raw().await.unwrap();
    assert!(expired.get("PeersChangedPatch").is_none(), "{expired:#}");
    let peer = &expired["PeersChanged"][0];
    assert_eq!(peer["ID"], 2, "{expired:#}");
    assert_eq!(peer["Online"], false, "{expired:#}");
    assert_eq!(peer["Expired"], true, "{expired:#}");
    assert!(peer.get("LastSeen").is_none(), "{expired:#}");
}

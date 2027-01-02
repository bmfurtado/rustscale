//! What an open map stream is sent, and when.

use super::*;

#[tokio::test]
async fn map_stream_sends_self_then_peer_updates() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;

    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "zstd").await;

    let first = stream_a.next().await.unwrap();
    assert_eq!(first["Node"]["Name"], "node-a.rustscale.internal.");
    assert_eq!(first["Node"]["Key"], node_key(1));
    assert_eq!(
        first["Node"]["Addresses"],
        json!(["100.64.0.1/32", "fd7a:115c:a1e0::1/128"])
    );
    assert_eq!(first["Node"]["AllowedIPs"], first["Node"]["Addresses"]);
    assert_eq!(first["Node"]["MachineAuthorized"], true);
    assert_eq!(first["Node"]["HomeDERP"], 7);
    assert_eq!(first["Domain"], "rustscale.internal");
    // MagicDNS is on, and bare names are tried under the base domain.
    assert_eq!(first["DNSConfig"]["Proxied"], true);
    // An exit node looks up none of the tailnet's names for others.
    assert_eq!(
        first["DNSConfig"]["ExitNodeFilteredSet"],
        json!([".rustscale.internal"])
    );
    assert_eq!(first["DNSConfig"]["Domains"], json!(["rustscale.internal"]));
    // The client answers lookups of the nodes' addresses itself: their
    // reverse zones are routed to no resolver. Nothing else is set.
    let dns = first["DNSConfig"].as_object().unwrap();
    assert_eq!(dns.len(), 4, "{dns:?}");
    let zones = dns["Routes"].as_object().unwrap();
    assert_eq!(zones.len(), 65, "{zones:?}");
    assert_eq!(zones["64.100.in-addr.arpa"], json!([]));
    assert_eq!(zones["127.100.in-addr.arpa"], json!([]));
    assert_eq!(zones["0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"], json!([]));
    // A map says the node asking for it is connected.
    assert_eq!(first["Node"]["Online"], true);
    assert_eq!(first["UserProfiles"][0]["LoginName"], "alice@local");
    // Without a policy every address may reach every address and port.
    assert_eq!(
        first["PacketFilter"],
        json!([{
            "SrcIPs": ["*"],
            "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}],
        }])
    );
    // The node may run its SSH server, and so far it lets nobody in. The
    // empty policy is spelled out: a client keeps the rules it has when
    // none is sent.
    assert_eq!(
        first["Node"]["CapMap"],
        json!({
            "default-auto-update": [false],
            "https://tailscale.com/cap/file-sharing": [],
            "https://tailscale.com/cap/ssh": [],
            "ssh-env-vars": [],
        })
    );
    // The node's own client version, as it gave it in this request.
    assert_eq!(first["Node"]["Cap"], 130);
    assert_eq!(first["SSHPolicy"], json!({"rules": []}));
    assert!(first["DERPMap"]["Regions"].is_object());

    // A second node joins: the first stream learns about it, online, with
    // the endpoints and disco key it reported.
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let mut stream_b = b.map_stream(2, "").await;
    let update = stream_a
        .until("peer b online with endpoints", |m| {
            m["Peers"][0]["Online"] == true && m["Peers"][0]["Endpoints"].is_array()
        })
        .await;
    let peer = &update["Peers"][0];
    assert_eq!(peer["Key"], node_key(2));
    assert_eq!(peer["Addresses"][0], "100.64.0.2/32");
    assert_eq!(peer["Endpoints"], json!(["192.0.2.2:41641"]));
    assert_eq!(peer["DiscoKey"], format!("discokey:{}", "02".repeat(32)));

    // The uncompressed stream carries the same data.
    let seen_by_b = stream_b
        .until("peer a", |m| m["Peers"][0]["Key"] == node_key(1))
        .await;
    assert_eq!(seen_by_b["Node"]["Key"], node_key(2));

    // An endpoint update on a separate request reaches the peer's stream.
    let res = b
        .post(
            "/machine/map",
            json!({"NodeKey": node_key(2), "OmitPeers": true, "Endpoints": ["198.51.100.9:1"]}),
        )
        .await;
    assert_eq!(res.status(), 200);
    stream_a
        .until("new endpoints", |m| {
            m["Peers"][0]["Endpoints"] == json!(["198.51.100.9:1"])
        })
        .await;

    // Closing b's stream marks it offline for a.
    drop(stream_b);
    drop(b);
    stream_a
        .until("peer b offline", |m| m["Peers"][0]["Online"] == false)
        .await;
}

#[tokio::test]
async fn nodes_with_one_hostname_get_distinct_dns_names_and_follow_renames() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;

    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    let mut b = server.connect(2).await;
    b.register(2, "Laptop", Some(&key)).await;
    let mut stream_b = b.map_stream(2, "").await;

    let first = stream_a.next().await.unwrap();
    assert_eq!(first["Node"]["Name"], "laptop.rustscale.internal.");
    let seen_by_b = stream_b
        .until("peer a", |m| m["Peers"][0]["Key"] == node_key(1))
        .await;
    assert_eq!(seen_by_b["Node"]["Name"], "laptop-1.rustscale.internal.");
    assert_eq!(seen_by_b["Peers"][0]["Name"], "laptop.rustscale.internal.");

    // The device is given another hostname: its next map request says so,
    // and the peer's stream gets the new name.
    let res = b
        .post(
            "/machine/map",
            json!({
                "NodeKey": node_key(2),
                "OmitPeers": true,
                "Hostinfo": {"Hostname": "Build Box", "NetInfo": {"PreferredDERP": 7}},
            }),
        )
        .await;
    assert_eq!(res.status(), 200);
    stream_a
        .until("renamed peer", |m| {
            m["Peers"][0]["Name"] == "build-box.rustscale.internal."
        })
        .await;
    stream_b
        .until("own new name", |m| {
            m["Node"]["Name"] == "build-box.rustscale.internal."
        })
        .await;
}

#[tokio::test]
async fn removed_peers_and_deleted_nodes_are_signalled() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "zstd").await;
    let mut stream_b = b.map_stream(2, "zstd").await;
    stream_a.until("peer b", |m| m["Peers"][0]["ID"] == 2).await;

    // Clients read an empty Peers list as "unchanged", so losing the last
    // peer has to be sent as PeersRemoved.
    assert!(
        server
            .state
            .tailnet
            .delete_node(Actor::Admin, NodeId(2))
            .await
            .unwrap()
    );
    stream_a
        .until("peer b removed", |m| m["PeersRemoved"] == json!([2]))
        .await;

    // The deleted node's own stream ends with an expired self node, which
    // is what makes a client stop and ask for a new login.
    let last = stream_b
        .until("expired self", |m| m["Node"]["Expired"] == true)
        .await;
    assert_eq!(last["Node"]["Key"], node_key(2));
    assert!(stream_b.next().await.is_none());
}

#[tokio::test]
async fn an_open_stream_is_sent_only_what_changed() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "zstd").await;
    // The first response is the whole map.
    let first = stream_a.raw().await.unwrap();
    for field in [
        "Node",
        "DERPMap",
        "DNSConfig",
        "PacketFilter",
        "UserProfiles",
        "Domain",
    ] {
        assert!(first.get(field).is_some(), "{field} missing: {first:#}");
    }

    // A node joins: it is sent whole, and nothing else is.
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let joined = stream_a.raw().await.unwrap();
    assert_eq!(fields(&joined), ["PeersChanged"], "{joined:#}");
    assert_eq!(joined["PeersChanged"].as_array().unwrap().len(), 1);
    assert_eq!(
        joined["PeersChanged"][0]["Name"],
        "node-b.rustscale.internal."
    );
    assert_eq!(joined["PeersChanged"][0]["Online"], false);

    // It connects, reporting where it can be reached: only those
    // fields of it are sent.
    let stream_b = b.map_stream(2, "zstd").await;
    let sent = raw_until(&mut stream_a, "b online", |m| {
        m["PeersChangedPatch"][0]["Online"] == true
    })
    .await;
    let mut patched = std::collections::BTreeSet::new();
    for response in &sent {
        assert_eq!(fields(response), ["PeersChangedPatch"], "{response:#}");
        assert_eq!(response["PeersChangedPatch"].as_array().unwrap().len(), 1);
        let patch = response["PeersChangedPatch"][0].as_object().unwrap();
        assert_eq!(patch["NodeID"], 2);
        patched.extend(patch.keys().cloned());
    }
    let patched: Vec<&str> = patched.iter().map(String::as_str).collect();
    // Its first map request also says which version its client is.
    assert_eq!(
        patched,
        ["Cap", "DiscoKey", "Endpoints", "NodeID", "Online"]
    );
    assert_eq!(sent[0]["PeersChangedPatch"][0]["Cap"], 130);
    assert_eq!(
        sent[0]["PeersChangedPatch"][0]["Endpoints"],
        json!(["192.0.2.2:41641"])
    );

    // It disconnects.
    drop(stream_b);
    drop(b);
    let offline = stream_a.raw().await.unwrap();
    assert_eq!(fields(&offline), ["PeersChangedPatch"], "{offline:#}");
    let patch = offline["PeersChangedPatch"][0].as_object().unwrap();
    assert_eq!(
        patch.keys().collect::<Vec<_>>(),
        ["LastSeen", "NodeID", "Online"]
    );
    assert_eq!(patch["Online"], false);
    let seen = crate::tailcfg::parse_time(patch["LastSeen"].as_str().unwrap()).unwrap();
    assert!(
        seen.elapsed().unwrap() < Duration::from_secs(60),
        "{patch:?}"
    );

    // It comes back: that is all its peer is told, which keeps the time.
    let again = server.state.tailnet.connect(NodeId(2));
    let online = stream_a.raw().await.unwrap();
    assert_eq!(
        online["PeersChangedPatch"],
        json!([{"NodeID": 2, "Online": true}])
    );
    drop(again);
    let offline = stream_a.raw().await.unwrap();
    let later = offline["PeersChangedPatch"][0]["LastSeen"]
        .as_str()
        .unwrap();
    assert!(crate::tailcfg::parse_time(later).unwrap() > seen);

    // The policy changes: the filter is sent, and the peers are not.
    let policy = r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:22"]}]}"#;
    server
        .state
        .tailnet
        .set_policy(Actor::Admin, policy)
        .await
        .unwrap();
    let filtered = stream_a.raw().await.unwrap();
    assert_eq!(fields(&filtered), ["PacketFilter"], "{filtered:#}");

    // The node is deleted.
    assert!(
        server
            .state
            .tailnet
            .delete_node(Actor::Admin, NodeId(2))
            .await
            .unwrap()
    );
    let removed = stream_a.raw().await.unwrap();
    assert_eq!(fields(&removed), ["PeersRemoved"], "{removed:#}");
    assert_eq!(removed["PeersRemoved"], json!([2]));
}

#[tokio::test]
async fn a_change_a_patch_cannot_say_sends_the_peer_whole() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    stream_a.until("peer b", |m| m["Peers"][0]["ID"] == 2).await;

    // The device is renamed: a patch has no field for a name.
    let renamed = json!({
        "Version": 130,
        "NodeKey": node_key(2),
        "OmitPeers": true,
        "Hostinfo": {"Hostname": "renamed", "OS": "linux", "NetInfo": {"PreferredDERP": 7}},
    });
    assert_eq!(b.post("/machine/map", renamed).await.status(), 200);
    let sent = stream_a.raw().await.unwrap();
    assert_eq!(fields(&sent), ["PeersChanged"], "{sent:#}");
    assert_eq!(
        sent["PeersChanged"][0]["Name"],
        "renamed.rustscale.internal."
    );
    assert_eq!(sent["PeersChanged"][0]["ID"], 2);

    // The device moves to another home relay: that is part of the
    // Hostinfo a patch does not carry.
    let moved = json!({
        "Version": 130,
        "NodeKey": node_key(2),
        "OmitPeers": true,
        "Hostinfo": {"Hostname": "renamed", "OS": "linux", "NetInfo": {"PreferredDERP": 9}},
    });
    assert_eq!(b.post("/machine/map", moved).await.status(), 200);
    let sent = stream_a.raw().await.unwrap();
    assert_eq!(fields(&sent), ["PeersChanged"], "{sent:#}");
    assert_eq!(sent["PeersChanged"][0]["HomeDERP"], 9);
    assert_eq!(
        sent["PeersChanged"][0]["Hostinfo"]["NetInfo"]["PreferredDERP"],
        9
    );
}

/// Every change in the tailnet wakes every stream. One that leaves a
/// client's map as it is sends it nothing.
#[tokio::test]
async fn a_change_that_leaves_a_clients_map_as_it_is_sends_nothing() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut stream = a.map_stream(1, "").await;
    stream.raw().await.unwrap();
    server.state.tailnet.notify_changed();
    a.taken().await;
    // The next thing the client hears is a change that does concern it.
    let policy = r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:22"]}]}"#;
    server
        .state
        .tailnet
        .set_policy(Actor::Admin, policy)
        .await
        .unwrap();
    let next = stream.raw().await.unwrap();
    assert_eq!(fields(&next), ["PacketFilter"], "{next:#}");
}

#[test]
fn peer_changes_name_every_peer_that_differs() {
    let peer = |id: u64, name: &str, online: bool| {
        Arc::new(crate::tailcfg::Node {
            id,
            name: name.into(),
            online: Some(online),
            ..Default::default()
        })
    };
    // Per id: gone, unchanged, renamed, gone online or new. Every id
    // takes every turn, so that each happens first, last and in between.
    for turn in 0..5 {
        let (mut old, mut new) = (Vec::new(), Vec::new());
        let (mut changed, mut patched, mut removed) = (Vec::new(), Vec::new(), Vec::new());
        for id in 1..=9 {
            if (id + turn) % 5 != 4 {
                old.push(peer(id, "a", false));
            }
            match (id + turn) % 5 {
                0 => removed.push(id),
                1 => new.push(peer(id, "a", false)),
                2 => {
                    new.push(peer(id, "b", false));
                    changed.push(id);
                }
                3 => {
                    new.push(peer(id, "a", true));
                    patched.push(id);
                }
                _ => {
                    new.push(peer(id, "a", false));
                    changed.push(id);
                }
            }
        }
        let changes = crate::control::peer_changes(&new, &old);
        let ids =
            |peers: &[Arc<crate::tailcfg::Node>]| peers.iter().map(|p| p.id).collect::<Vec<_>>();
        assert_eq!(ids(&changes.changed), changed, "turn {turn}");
        let patches: Vec<u64> = changes.patched.iter().map(|p| p.node_id).collect();
        assert_eq!(patches, patched, "turn {turn}");
        assert_eq!(changes.removed, removed, "turn {turn}");

        assert_eq!(crate::control::peer_changes(&[], &old).removed, ids(&old));
        assert_eq!(
            ids(&crate::control::peer_changes(&new, &[]).changed),
            ids(&new)
        );
    }
}

#[tokio::test]
async fn nodes_are_told_each_others_client_versions_and_who_administers() {
    let server = server().await;
    let tailnet = &server.state.tailnet;
    tailnet
        .set_policy(Actor::Admin, r#"{"tagOwners": {"tag:web": ["alice@"]}, "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#)
        .await
        .unwrap();
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let admin = "https://tailscale.com/cap/is-admin";

    // An old client and a new one of the same user, a Member.
    let mut a = server.connect(1).await;
    a.register(1, "old", Some(&key)).await;
    let mut stream_a = a.map_stream_as(1, "", 95).await;
    let first = stream_a.next().await.unwrap();
    assert_eq!(first["Node"]["Cap"], 95);
    assert!(first["Node"]["CapMap"].get(admin).is_none());

    let mut b = server.connect(2).await;
    b.register(2, "new", Some(&key)).await;
    let mut stream_b = b.map_stream_as(2, "", 130).await;
    // Each is told the other's version, not its own.
    let on_new = stream_b
        .until("the old client", |m| m["Peers"][0]["Cap"] == 95)
        .await;
    assert_eq!(on_new["Node"]["Cap"], 130);
    let on_old = stream_a
        .until("the new client", |m| m["Peers"][0]["Cap"] == 130)
        .await;
    assert_eq!(on_old["Node"]["Cap"], 95);
    // The version is kept with the node.
    let stored = tailnet.plugins().store.get_node(NodeId(2)).await.unwrap();
    assert_eq!(stored.unwrap().cap_version, Some(130));

    // The user becomes an administrator: their devices are told so.
    let alice = tailnet.plugins().store.list_users().await.unwrap()[0].id;
    for (role, administers) in [
        (rustscale_types::Role::Admin, true),
        (rustscale_types::Role::Auditor, false),
        (rustscale_types::Role::Owner, true),
        (rustscale_types::Role::BillingAdmin, false),
        (rustscale_types::Role::ItAdmin, true),
        (rustscale_types::Role::Member, false),
        (rustscale_types::Role::NetworkAdmin, true),
    ] {
        tailnet
            .set_user_role(Actor::Admin, alice, role)
            .await
            .unwrap();
        let seen = stream_a
            .until("the role", |m| {
                m["Node"]["CapMap"].get(admin).is_some() == administers
            })
            .await;
        assert_eq!(
            seen["Node"]["CapMap"].get(admin),
            administers.then_some(&json!([])),
            "{role}"
        );
        // Nothing of it is told to peers.
        assert!(seen["Peers"][0]["CapMap"].get(admin).is_none());
    }

    // A tagged device has nobody behind it, whoever's key brought it.
    let mut c = server.connect(3).await;
    c.register(3, "web", Some(&web_key)).await;
    let on_web = c.map_stream(3, "").await.next().await.unwrap();
    assert!(on_web["Node"]["CapMap"].get(admin).is_none());
}

/// A policy engine that lets every node reach every other, and fails to
/// answer while it is told to.
#[derive(Debug, Default)]
struct Faulty(AtomicBool);

impl rustscale_plugin_api::PolicyEngine for Faulty {
    fn name(&self) -> &'static str {
        "faulty"
    }

    fn check(
        &self,
        _: &rustscale_plugin_api::Ctx,
        _: Option<rustscale_plugin_api::TailnetView<'_>>,
        _: &str,
    ) -> rustscale_plugin_api::PluginResult<()> {
        Ok(())
    }

    fn set_policy(
        &self,
        _: &rustscale_plugin_api::Ctx,
        _: Option<&str>,
    ) -> rustscale_plugin_api::PluginResult<()> {
        Ok(())
    }

    fn check_tags(
        &self,
        _: &rustscale_plugin_api::Ctx,
        _: &[rustscale_types::User],
        _: rustscale_plugin_api::TagGiver<'_>,
        _: &std::collections::BTreeSet<String>,
    ) -> rustscale_plugin_api::PluginResult<()> {
        Ok(())
    }

    fn evaluate(
        &self,
        _: &rustscale_plugin_api::Ctx,
        view: rustscale_plugin_api::TailnetView<'_>,
    ) -> rustscale_plugin_api::PluginResult<Arc<dyn rustscale_plugin_api::TailnetPolicy>> {
        if self.0.load(Ordering::Relaxed) {
            return Err(rustscale_plugin_api::PluginError::Backend {
                plugin: "faulty",
                source: "no answer".into(),
            });
        }
        Ok(Arc::new(rustscale_plugin_api::AllowAll::new(view)))
    }
}

#[tokio::test]
async fn a_map_that_cannot_be_built_leaves_streams_open_and_is_built_again() {
    pause_clock();
    let engine = Arc::new(Faulty::default());
    let store = Arc::new(rustscale_store_memory::MemoryStore::new());
    let mut plugins = rustscale_core::Plugins::with_store(store);
    plugins
        .auth
        .push(Arc::new(rustscale_auth_preauth::PreAuthKeys::new()));
    plugins.policy = Some(engine.clone());
    let server = serve(AppState::new(
        rustscale_core::Tailnet::new(plugins),
        Arc::new(ControlKey::generate().unwrap()),
        "http://localhost",
    ))
    .await;
    let key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                reusable: true,
                ..Default::default()
            },
        )
        .await;
    let failed = || async {
        let scrape = crate::metrics::scrape(&server.state).await;
        crate::metrics::sample(&scrape, "rustscale_map_builds_failed_total").unwrap()
    };

    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    let first = stream_a.next().await.unwrap();
    assert_eq!(first["Node"]["Key"], node_key(1));
    assert_eq!(failed().await, 0.0);

    // The engine stops answering, and a second node joins: the first
    // one's map cannot be built, and neither can the second one's.
    engine.0.store(true, Ordering::Relaxed);
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let mut stream_b = b.map_stream(2, "").await;
    // Long enough for the waits between tries to have become the
    // longest.
    tokio::time::sleep(Duration::from_secs(120)).await;
    let tries = failed().await;
    // Each stream tried after 1, 2, 4, 8, 16 and then every 30 seconds:
    // more than once, and not in a loop.
    assert!((8.0..=20.0).contains(&tries), "{tries} tries");
    // Both nodes are still connected.
    assert_eq!(server.state.tailnet.connected_nodes(), 2);

    // Once the engine answers again, both are sent what they missed,
    // with nothing else having to change.
    engine.0.store(false, Ordering::Relaxed);
    tokio::time::sleep(LONGEST_MAP_RETRY).await;
    let with_peer = stream_a
        .until("the second node as a peer", |m| {
            m["Peers"][0]["Key"] == node_key(2)
        })
        .await;
    assert_eq!(with_peer["Node"]["Key"], node_key(1));
    // The second node's stream was kept alive meanwhile.
    let first = stream_b
        .until("its first map", |m| m["Node"]["Key"] == node_key(2))
        .await;
    assert_eq!(first["Peers"][0]["Key"], node_key(1));
}

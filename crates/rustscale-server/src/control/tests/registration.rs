//! Registering nodes, with a key or through a login page.

use super::*;

#[tokio::test]
async fn register_over_noise_with_preauth_key() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut client = server.connect(1).await;

    let res = client.register(1, "Laptop One", Some(&key)).await;
    assert_eq!(res["MachineAuthorized"], true, "{res}");
    assert_eq!(res["User"]["DisplayName"], "alice");
    assert_eq!(res["Login"]["LoginName"], "alice@local");
    assert!(res.get("Error").is_none());

    let nodes = server
        .state
        .tailnet
        .plugins()
        .store
        .list_nodes()
        .await
        .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].hostname, "laptop-one");
    // The machine key is the one the Noise handshake authenticated.
    let expected = x25519_dalek::PublicKey::from(&StaticSecret::from([1; 32])).to_bytes();
    assert_eq!(nodes[0].machine_key.as_bytes(), &expected);
}

#[tokio::test]
async fn register_refusals_are_reported_in_the_error_field() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    let mut b = server.connect(2).await;

    // Without a key the client is sent to log in, which is not an error.
    let res = a.register(1, "a", None).await;
    assert!(res.get("Error").is_none(), "{res}");
    assert!(!res["AuthURL"].as_str().unwrap().is_empty(), "{res}");
    assert_eq!(res["MachineAuthorized"], false);

    // The real key with its last hex digit changed.
    let last = if key.ends_with('0') { '1' } else { '0' };
    let forged = format!("{}{last}", &key[..key.len() - 1]);
    let res = a.register(1, "a", Some(&forged)).await;
    assert!(!res["Error"].as_str().unwrap().is_empty(), "{res}");

    assert_eq!(
        a.register(1, "a", Some(&key)).await["MachineAuthorized"],
        true
    );
    // The key was single-use.
    let res = b.register(2, "b", Some(&key)).await;
    assert!(!res["Error"].as_str().unwrap().is_empty(), "{res}");
    assert_eq!(
        server
            .state
            .tailnet
            .plugins()
            .store
            .list_nodes()
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn a_device_that_waits_for_approval_is_told_so_and_joins_once_approved() {
    let server = server().await;
    let tailnet = &server.state.tailnet;
    assert!(
        tailnet
            .set_device_approval(Actor::Admin, true)
            .await
            .unwrap()
    );
    let key = |preapproved| rustscale_auth_preauth::KeyOptions {
        reusable: true,
        preapproved,
        ..Default::default()
    };
    let approving = server.auth_key("alice", key(true)).await;
    let plain = server.auth_key("alice", key(false)).await;

    let mut a = server.connect(1).await;
    let res = a.register(1, "node-a", Some(&approving)).await;
    assert_eq!(res["MachineAuthorized"], true, "{res}");
    let mut stream_a = a.map_stream(1, "zstd").await;
    let first = stream_a.next().await.unwrap();
    assert_eq!(first["Node"]["MachineAuthorized"], true);

    // The device is registered, and told it is not authorized yet: that
    // is what makes a client say it waits for an administrator.
    let mut b = server.connect(2).await;
    let res = b.register(2, "node-b", Some(&plain)).await;
    assert!(res.get("Error").is_none(), "{res}");
    assert_ne!(res["MachineAuthorized"], true, "{res}");
    assert_eq!(res["User"]["DisplayName"], "alice");
    // It can open its map stream, which says the same and nothing of
    // the tailnet: no peers, no rules, no names or resolvers.
    let mut stream_b = b.map_stream(2, "zstd").await;
    let waiting = stream_b.next().await.unwrap();
    assert_eq!(waiting["Node"]["Key"], node_key(2));
    assert_ne!(waiting["Node"]["MachineAuthorized"], true, "{waiting}");
    assert!(waiting["Node"].get("CapMap").is_none(), "{waiting}");
    assert_eq!(waiting["Peers"], json!([]));
    assert_eq!(waiting["PacketFilter"], json!([]));
    assert_eq!(waiting["SSHPolicy"], json!({"rules": []}));
    assert_eq!(waiting["DNSConfig"], json!({}));
    assert!(waiting["DERPMap"]["Regions"].is_object());

    // Approved, the same stream is told so, and each learns of the
    // other. The device did not register again.
    let approved = server
        .state
        .tailnet
        .set_node_approval(Actor::Admin, NodeId(2), true);
    assert!(approved.await.unwrap().unwrap().approved);
    let joined = stream_b
        .until("approved with peer a", |m| {
            m["Node"]["MachineAuthorized"] == true && m["Peers"][0]["Key"] == node_key(1)
        })
        .await;
    assert_eq!(joined["DNSConfig"]["Proxied"], true);
    assert_ne!(joined["PacketFilter"], json!([]));
    assert!(joined["Node"]["CapMap"].is_object());
    stream_a
        .until("peer b", |m| m["Peers"][0]["Key"] == node_key(2))
        .await;

    // The approval taken back, it is cut off again, and gone for the
    // other, while its stream stays open.
    let unapproved = server
        .state
        .tailnet
        .set_node_approval(Actor::Admin, NodeId(2), false);
    unapproved.await.unwrap();
    let cut_off = stream_b
        .until("waiting again", |m| m["Node"]["MachineAuthorized"] != true)
        .await;
    assert_eq!(cut_off["Peers"], json!([]));
    assert_eq!(cut_off["PeersRemoved"], json!([1]));
    assert_eq!(cut_off["PacketFilter"], json!([]));
    assert_eq!(cut_off["DNSConfig"], json!({}));
    stream_a
        .until("peer b removed", |m| m["PeersRemoved"] == json!([2]))
        .await;

    // Registering again with its node key does not let it back in.
    let res = b.register(2, "node-b", None).await;
    assert_ne!(res["MachineAuthorized"], true, "{res}");
}

#[tokio::test]
async fn a_new_node_key_without_a_credential_is_sent_to_log_in() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;

    // `tailscale up --force-reauth`: a new node key that names the old.
    let res = a
        .post(
            "/machine/register",
            json!({
                "NodeKey": node_key(2),
                "OldNodeKey": node_key(1),
                "Hostinfo": {"Hostname": "node-a"},
            }),
        )
        .await;
    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_ne!(body["MachineAuthorized"], true, "{body}");
    assert!(
        body["AuthURL"]
            .as_str()
            .is_some_and(|url| url.contains("/register/")),
        "{body}"
    );
    // The node still answers to the key it has.
    let back = a.register(1, "node-a", None).await;
    assert_eq!(back["MachineAuthorized"], true, "{back}");
}

#[tokio::test]
async fn interactive_registration_holds_the_followup_until_login_completes() {
    let server = server().await;
    let mut a = server.connect(1).await;

    let res = a.register(1, "laptop", None).await;
    assert_eq!(res["MachineAuthorized"], false);
    let url = res["AuthURL"].as_str().unwrap().to_owned();
    let id = registration_of(&res["AuthURL"]);
    let shown = server.state.tailnet.pending_registration(&id).unwrap();
    assert_eq!(
        (shown.hostname.as_str(), shown.os.as_str()),
        ("laptop", "linux")
    );

    // The client asks again with the URL and gets no answer yet.
    let mut same = a.another();
    let waiting = tokio::spawn(async move {
        let res = a.register_with(1, "laptop", None, &url).await;
        (a, res)
    });
    same.taken().await;
    assert!(
        !waiting.is_finished(),
        "the follow-up returned before the login"
    );

    let login = rustscale_core::Approval::Login(alice());
    let tailnet = &server.state.tailnet;
    let (node, user) = tailnet.complete_registration(&id, login).await.unwrap();
    let (mut a, res) = waiting.await.unwrap();
    assert_eq!(res["MachineAuthorized"], true, "{res}");
    assert_eq!(res["AuthURL"], "");
    assert_eq!(res["User"]["ID"], user.id.0);
    assert_eq!(res["User"]["DisplayName"], "Alice Example");
    assert_eq!(res["Login"]["LoginName"], "alice@example.com");
    assert_eq!(res["Login"]["Provider"], "oidc");

    // The node works like any other, and its map shows the key expiry
    // and the user's profile.
    let mut stream = a.map_stream(1, "").await;
    let map = stream.next().await.unwrap();
    assert_eq!(map["Node"]["ID"], node.id.0);
    assert!(map["Node"]["KeyExpiry"].as_str().unwrap().starts_with("20"));
    assert!(map["Node"].get("Expired").is_none());
    let profile = &map["UserProfiles"][0];
    assert_eq!(profile["LoginName"], "alice@example.com");
    assert_eq!(profile["DisplayName"], "Alice Example");
    assert_eq!(profile["ProfilePicURL"], "https://idp.example/alice.png");
}

#[tokio::test]
async fn a_login_whose_address_is_a_local_users_name_is_not_shown_under_it() {
    let server = server().await;
    // A local user named like an address joins with a key.
    let key = server
        .auth_key("alice@example.com", Default::default())
        .await;
    let mut a = server.connect(1).await;
    let res = a.register(1, "a", Some(&key)).await;
    assert_eq!(res["Login"]["LoginName"], "alice@example.com@local");

    // Someone logs in whose provider gives them that address.
    let mut b = server.connect(2).await;
    let res = b.register(2, "b", None).await;
    let url = res["AuthURL"].as_str().unwrap().to_owned();
    let id = registration_of(&res["AuthURL"]);
    let login = rustscale_core::Approval::Login(alice());
    let tailnet = &server.state.tailnet;
    tailnet.complete_registration(&id, login).await.unwrap();
    let res = b.register_with(2, "b", None, &url).await;
    assert_eq!(res["MachineAuthorized"], true, "{res}");
    assert_eq!(res["Login"]["LoginName"], "https://idp.example#alice");

    // Peers are told the two apart as well.
    let mut stream = a.map_stream(1, "").await;
    let map = stream.next().await.unwrap();
    let mut names: Vec<_> = map["UserProfiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["LoginName"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["alice@example.com@local", "https://idp.example#alice"]
    );
}

#[tokio::test]
async fn followups_are_bound_to_the_machine_that_started_the_login() {
    let server = server().await;
    let mut a = server.connect(1).await;
    let mut b = server.connect(2).await;
    let res = a.register(1, "a", None).await;
    let url = res["AuthURL"].as_str().unwrap().to_owned();
    let id = registration_of(&res["AuthURL"]);

    // Another machine that learned the URL gets a login of its own, at
    // once, instead of waiting on the first machine's.
    let res = b.register_with(2, "b", None, &url).await;
    let other = registration_of(&res["AuthURL"]);
    assert_ne!(other, id);
    assert_eq!(res["MachineAuthorized"], false);

    // A follow-up for a login the server does not know, as after a
    // restart, or a URL that is not one of ours, is answered at once
    // with the machine's own login, never with the one it named.
    let unknown = format!("http://localhost/register/{}", "ab".repeat(32));
    for followup in [unknown.as_str(), "https://evil.example/register/x", "junk"] {
        let res = a.register_with(1, "a", None, followup).await;
        assert_eq!(registration_of(&res["AuthURL"]), id, "{followup}");
        assert_eq!(res["MachineAuthorized"], false);
    }

    // Completing the first login registers the first machine only.
    let login = rustscale_core::Approval::Login(alice());
    let tailnet = &server.state.tailnet;
    let (node, _) = tailnet.complete_registration(&id, login).await.unwrap();
    assert_eq!(
        node.machine_key,
        rustscale_types::MachineKey::from_bytes(
            x25519_dalek::PublicKey::from(&StaticSecret::from([1; 32])).to_bytes()
        )
    );
    assert_eq!(tailnet.plugins().store.list_nodes().await.unwrap().len(), 1);
}

#[test]
fn a_provider_users_chosen_name_is_never_their_login_name() {
    let local = rustscale_types::User::local(rustscale_types::UserId(1), "alice");
    assert_eq!(local.login_name(&[]), "alice@local");

    let mut posing = local.clone();
    posing.provider = rustscale_types::ProviderIdentity::new("https://idp.example", "sub-9");
    assert_eq!(posing.login_name(&[]), "https://idp.example#sub-9");
    assert_eq!(crate::control::display_name(&posing), "alice");

    posing.email = Some("mallory@example.com".into());
    assert_eq!(posing.login_name(&[]), "mallory@example.com");
}

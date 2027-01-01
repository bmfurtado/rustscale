//! Users, their roles and how clients show them.

use super::*;

/// The login names `node` shows for itself and for its peers, sorted.
fn login_names(node: &TailscaleNode) -> Vec<String> {
    let status = node.status().unwrap();
    let users = status["User"].as_object().cloned().unwrap_or_default();
    let mut names: Vec<String> = users
        .values()
        .filter_map(|user| user["LoginName"].as_str().map(str::to_owned))
        .collect();
    names.sort();
    names
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_show_the_profile_a_user_was_created_with() {
    require_docker!();
    let (net, _relay, server) = setup();
    let picture = "https://example.com/alice.png";
    let created = server
        .admin(&[
            "users",
            "create",
            "alice",
            "--display-name",
            "Alice Example",
            "--email",
            "alice@example.com",
            "--picture-url",
            picture,
        ])
        .unwrap();
    assert_eq!(created["display_name"], "Alice Example");
    server.create_user("bob").unwrap();
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    server.join(&a, &server.create_auth_key("alice", &[]).unwrap());
    server.join(&b, &server.create_auth_key("bob", &[]).unwrap());
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    // The login is the name; the display name and picture are the ones
    // given, to the user's own client and to a peer's.
    assert_eq!(
        a.account().unwrap(),
        ("alice@local".to_owned(), "Alice Example".to_owned())
    );
    let status = b.status().unwrap();
    let users = status["User"].as_object().unwrap();
    let alice = users
        .values()
        .find(|u| u["LoginName"] == "alice@local")
        .unwrap();
    assert_eq!(alice["DisplayName"], "Alice Example");
    assert_eq!(alice["ProfilePicURL"], picture);
    // A user created with a name only is shown by it.
    assert_eq!(
        b.account().unwrap(),
        ("bob@local".to_owned(), "bob".to_owned())
    );

    let named = |filter: &[&str]| {
        let mut args = vec!["users", "list"];
        args.extend_from_slice(filter);
        let users = server.admin(&args).unwrap();
        let names = users.as_array().unwrap().iter().map(|u| u["name"].clone());
        names.collect::<Vec<_>>()
    };
    assert_eq!(named(&[]), ["alice", "bob"]);
    assert_eq!(named(&["--email", "alice@example.com"]), ["alice"]);
    assert_eq!(named(&["--name", "bob"]), ["bob"]);
    assert_eq!(named(&["--identifier", "2"]), ["bob"]);
    assert!(named(&["--name", "bob", "--identifier", "1"]).is_empty());
    assert!(named(&["--name", "bob", "--email", "alice@example.com"]).is_empty());
    assert!(named(&["--email", "nobody@example.com"]).is_empty());
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_renamed_user_is_renamed_on_clients_and_a_user_with_nodes_is_not_destroyed() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    server.join(&a, &server.create_auth_key("alice", &[]).unwrap());
    server.join(&b, &server.create_auth_key("bob", &[]).unwrap());
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    assert_eq!(a.account().unwrap().0, "alice@local");
    assert_eq!(login_names(&b), ["alice@local", "bob@local"]);

    // Connected clients learn the new name, the user's own and its peers.
    let renamed = server
        .admin(&["users", "rename", "--name", "alice", "--new-name", "alicia"])
        .unwrap();
    assert_eq!(renamed["name"], "alicia");
    server.eventually(Duration::from_secs(30), || {
        (a.account().unwrap().0 == "alicia@local"
            && login_names(&b) == ["alicia@local", "bob@local"])
        .then_some(())
        .ok_or_else(|| {
            format!(
                "clients still show the old name: {:?} and {:?}",
                a.account().unwrap(),
                login_names(&b)
            )
        })
    });
    let nodes = server.nodes().unwrap();
    let owners: Vec<_> = nodes.iter().map(|n| n["user"].clone()).collect();
    assert_eq!(owners, ["alicia@local", "bob@local"], "{nodes:?}");
    let out = a.ping(&b.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");

    // Not without a yes, and not while the user has a node.
    server.create_auth_key("bob", &["--reusable"]).unwrap();
    let unconfirmed = server
        .admin(&["users", "destroy", "--name", "bob"])
        .unwrap_err();
    assert!(
        unconfirmed.to_string().contains("not confirmed"),
        "{unconfirmed}"
    );
    let refused = server
        .admin(&["users", "destroy", "--name", "bob", "--force"])
        .unwrap_err();
    assert!(refused.to_string().contains("1 node"), "{refused}");
    assert_eq!(server.users().unwrap().len(), 2);
    assert_eq!(login_names(&a), ["alicia@local", "bob@local"]);

    let node_b = nodes.iter().find(|n| n["hostname"] == "node-b").unwrap();
    server
        .admin(&["nodes", "delete", &node_b["id"].to_string()])
        .unwrap();
    server
        .admin(&["users", "destroy", "--name", "bob", "--force"])
        .unwrap();
    let users = server.users().unwrap();
    let names: Vec<_> = users.iter().map(|u| u["name"].clone()).collect();
    assert_eq!(names, ["alicia"], "{users:?}");
    // Bob's key went with bob.
    let keys = server.admin(&["preauthkeys", "list"]).unwrap();
    let key_owners: Vec<_> = keys
        .as_array()
        .unwrap()
        .iter()
        .map(|k| &k["user"])
        .collect();
    assert_eq!(key_owners, ["alicia@local"], "{keys}");

    // The node left over stays connected, alone.
    a.wait_for_peer_names(&[], Duration::from_secs(30)).unwrap();
    assert_eq!(a.backend_state().unwrap(), "Running");
    assert_eq!(a.account().unwrap().0, "alicia@local");
}

/// Bob registers a tagged device with his key and is then deleted with
/// `delete_bob`. Alice's phone, which joins only then, connects to the
/// device. Returns the accounts her laptop showed the device under
/// before, and her phone after. `None` if one never learns the account,
/// which happens under Headscale now and then (see
/// `accounts_with_a_tagged_node_on_headscale`).
fn a_tagged_device_outlives_bob(
    net: &Network,
    login_server: &str,
    alice_key: &str,
    bob_tagged_key: &str,
    delete_bob: &dyn Fn(),
) -> Option<[String; 2]> {
    let join = |name: &str, key: &str| {
        let node = TailscaleNode::start(net, name).unwrap();
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(up.success, "{}", up.output);
        node
    };
    // A client can know a peer for a moment before the peer's account.
    let account_of_web = |node: &TailscaleNode| {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let accounts = node.peer_accounts().unwrap();
            match accounts.get("web") {
                Some(account) if !account.is_empty() => return Some(account.clone()),
                _ if Instant::now() >= deadline => return None,
                _ => {}
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    };
    let web = join("web", bob_tagged_key);
    let laptop = join("laptop", alice_key);
    let before = account_of_web(&laptop)?;

    delete_bob();

    let phone = join("phone", alice_key);
    let after = account_of_web(&phone)?;
    for node in [&laptop, &phone] {
        let out = node.ping(&web.ipv4().unwrap()).unwrap();
        assert!(out.contains("pong"), "{out}");
    }
    Some([before, after])
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_deleted_user_leaves_their_tagged_devices_as_on_headscale() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let alice = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let tagged = server
        .create_auth_key("bob", &["--tag", "tag:web"])
        .unwrap();
    let ours = a_tagged_device_outlives_bob(&net, &server.login_server(), &alice, &tagged, &|| {
        server
            .admin(&["users", "destroy", "--name", "bob", "--force"])
            .unwrap();
    })
    .expect("rustscale never told a client its tagged peer's account");
    let users = server.users().unwrap();
    let names: Vec<_> = users.iter().map(|u| u["name"].clone()).collect();
    assert_eq!(names, ["alice"], "{users:?}");
    let nodes = server.nodes().unwrap();
    let web = nodes.iter().find(|n| n["hostname"] == "web").unwrap();
    assert_eq!(web["user"], serde_json::Value::Null, "{web}");

    let on_headscale = || {
        let net = Network::create().unwrap();
        let hs = Headscale::start(&net).unwrap();
        let alice = hs.create_user("alice").unwrap();
        let bob = hs.create_user("bob").unwrap();
        let alice_key = hs.create_auth_key(alice).unwrap();
        let tagged = hs.create_tagged_auth_key(bob, &["tag:web"]).unwrap();
        let shown =
            a_tagged_device_outlives_bob(&net, &hs.login_server(), &alice_key, &tagged, &|| {
                hs.delete_user(bob).unwrap();
            })?;
        assert_eq!(hs.users().unwrap().len(), 1);
        Some(shown)
    };
    let theirs = (0..3)
        .find_map(|_| on_headscale())
        .expect("three Headscales in a row never told a client its tagged peer's account");

    assert_eq!(ours, theirs);
    assert_eq!(ours, ["tagged-devices", "tagged-devices"]);
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn role_autogroups_follow_the_roles_users_hold() {
    require_docker!();
    let (net, _relay, server) = setup();
    for user in ["alice", "bob"] {
        server.create_user(user).unwrap();
    }
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    server
        .set_policy(
            r#"{
                "tagOwners": {"tag:web": []},
                "acls": [
                    {"action": "accept", "src": ["autogroup:admin"], "dst": ["tag:web:8080"]},
                ],
            }"#,
        )
        .unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();

    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let phone = TailscaleNode::start(&net, "phone").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    server.join(&laptop, &alice);
    server.join(&phone, &bob);
    server.join(&web, &tagged);
    let web_ip = web.ipv4().unwrap();
    web.serve_greeting(8080, "open").unwrap();
    let wait = Duration::from_secs(30);
    let reach = |from: &TailscaleNode| from.read_greeting(&web_ip, 8080, Duration::from_secs(10));
    let context = || format!("Server log:\n{}", server.logs());
    let role = |user: &str, role: &str| {
        server
            .admin(&["users", "set-role", user, role])
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    };

    // Everyone is a member: nobody is in autogroup:admin.
    for node in [&laptop, &phone, &web] {
        node.wait_for_peer_names(&[], wait)
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    }
    assert!(reach(&laptop).is_err());

    // Alice becomes an admin: her laptop, and only hers, gets through,
    // without anyone reconnecting.
    role("alice", "admin");
    laptop
        .wait_for_peer_names(&["web"], wait)
        .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    web.wait_for_peer_names(&["laptop"], wait).unwrap();
    assert_eq!(
        reach(&laptop).unwrap_or_else(|e| panic!("{e}\n{}", context())),
        "open"
    );
    phone.wait_for_peer_names(&[], wait).unwrap();
    assert!(reach(&phone).is_err());

    // An Owner is an admin to the policy, as on Tailscale: alice's
    // laptop still gets through once bob's phone does too.
    role("alice", "owner");
    role("bob", "admin");
    phone
        .wait_for_peer_names(&["web"], wait)
        .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    web.wait_for_peer_names(&["laptop", "phone"], wait).unwrap();
    laptop.wait_for_peer_names(&["web"], wait).unwrap();
    assert_eq!(reach(&phone).unwrap(), "open");
    assert_eq!(reach(&laptop).unwrap(), "open");

    // The Owner's role moves to bob: his phone stays, and alice's
    // laptop, a member's again, is shut out.
    role("bob", "owner");
    role("alice", "member");
    laptop.wait_for_peer_names(&[], wait).unwrap();
    web.wait_for_peer_names(&["phone"], wait).unwrap();
    assert_eq!(reach(&phone).unwrap(), "open");
    assert!(reach(&laptop).is_err());

    let users = server.users().unwrap();
    let roles: Vec<_> = users.iter().map(|u| u["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["member", "owner"]);
}

/// Two people use one machine: the second logs in beside the first, and
/// the first switches back. Returns what could be observed.
fn two_accounts_on_one_machine(
    net: &Network,
    login_server: &str,
    alices_login: &str,
    approve: &dyn Fn(&str, &str),
    nodes: &dyn Fn() -> Vec<Listed>,
    logs: &dyn Fn() -> String,
) -> serde_json::Value {
    let a = TailscaleNode::start(net, "node-a").unwrap();
    // By address, as in `join_by_address`: the client logs in twice.
    let login_server = &a.with_address(login_server).unwrap();
    let running = || {
        a.wait_running(Duration::from_secs(60))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    };
    let url = a
        .start_login(login_server, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    approve("alice", &url);
    running();
    let alices_address = a.ipv4().unwrap();
    let alices = nodes();

    let url = a
        .start_login_as_another_account(login_server, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    approve("bob", &url);
    running();
    let bobs_address = a.ipv4().unwrap();
    let account_after_second_login = a.account().unwrap().0;
    let both = nodes();

    a.switch_account(alices_login).unwrap();
    running();
    let after_switch = nodes();
    let ids = |listed: &[Listed]| listed.iter().map(|node| node.id).collect::<Vec<_>>();
    let addresses = |listed: &[Listed]| {
        let mut all: Vec<_> = listed.iter().map(|node| node.ipv4.clone()).collect();
        all.sort();
        all
    };
    let mut expected = vec![alices_address.clone(), bobs_address.clone()];
    expected.sort();
    serde_json::json!({
        "nodes after each step": (alices.len(), both.len(), after_switch.len()),
        "the first node is kept": ids(&both).contains(&alices[0].id),
        "each has an address of its own": bobs_address != alices_address,
        "the server lists both addresses": addresses(&both) == expected,
        "account after the second login": account_after_second_login,
        "account after switching back": a.account().unwrap().0,
        "address after switching back is the first": a.ipv4().unwrap() == alices_address,
        "nodes are the same after switching back": ids(&after_switch) == ids(&both),
        "any expired": after_switch.iter().any(|node| node.expired),
    })
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn another_user_on_the_same_machine_gets_a_second_node_as_on_headscale() {
    require_docker!();
    let ours = std::thread::spawn(|| {
        // No expiry, as Headscale has by default.
        let net = Network::create().unwrap();
        let relay = EmbeddedRelay::new().unwrap();
        let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
        let config = format!("[node]\nexpiry = \"0\"\n{}", relay.rustscale_config());
        let server = RustscaleProcess::start(bin, &config).unwrap();
        server.create_user("alice").unwrap();
        server.create_user("bob").unwrap();
        two_accounts_on_one_machine(
            &net,
            &server.login_server(),
            "alice@local",
            &|user, url| {
                server.register_node(user, url).unwrap();
            },
            &|| rustscale_nodes(&server),
            &|| server.logs(),
        )
    });

    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    hs.create_user("alice").unwrap();
    hs.create_user("bob").unwrap();
    let theirs = two_accounts_on_one_machine(
        &net,
        &hs.login_server(),
        "alice",
        &|user, url| hs.register_node(user, url).unwrap(),
        &|| headscale_nodes(&hs),
        &|| hs.logs(),
    );
    let mut ours = ours.join().unwrap();
    // Headscale shows a user it created by the bare name.
    for account in [
        "account after the second login",
        "account after switching back",
    ] {
        let login = ours[account].as_str().unwrap();
        ours[account] = login.strip_suffix("@local").unwrap().into();
    }
    assert_eq!(ours, theirs);
    assert_eq!(
        ours,
        serde_json::json!({
            "nodes after each step": [1, 2, 2],
            "the first node is kept": true,
            "each has an address of its own": true,
            "the server lists both addresses": true,
            "account after the second login": "bob",
            "account after switching back": "alice",
            "address after switching back is the first": true,
            "nodes are the same after switching back": true,
            "any expired": false,
        })
    );
}

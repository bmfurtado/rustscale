//! Tagged devices, and who may give a tag.

use super::*;

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn tags_set_by_an_administrator_decide_what_the_policy_allows() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    server.join(&laptop, &server.create_auth_key("alice", &[]).unwrap());
    let bob = server.create_auth_key("bob", &[]).unwrap();
    let login_server = server.join_by_address(&web, &bob);
    let web_ip = web.ipv4().unwrap();
    web.serve_greeting(8080, "open").unwrap();
    let wait = Duration::from_secs(30);
    let reach = |from: &TailscaleNode| from.read_greeting(&web_ip, 8080, Duration::from_secs(10));

    // Only nodes tagged as web servers may be reached, and bob's node is
    // not tagged: alice's laptop is told about nobody.
    server
        .set_policy(
            r#"{
                "tagOwners": {"tag:web": ["alice@"], "tag:prod": ["alice@"]},
                "acls": [{"action": "accept", "src": ["alice@local"], "dst": ["tag:web:8080"]}],
            }"#,
        )
        .unwrap();
    laptop.wait_for_peer_names(&[], wait).unwrap();
    assert!(reach(&laptop).is_err());
    let id = node_id(&server, "web").to_string();
    let tag = |tags: &str| server.admin(&["nodes", "tag", "--identifier", &id, "--tags", tags]);

    // A tag the policy does not define, or no tag at all, is refused.
    let err = tag("tag:web,tag:nope").unwrap_err();
    assert!(err.to_string().contains("tag:nope is not defined"), "{err}");
    let err = tag("web").unwrap_err();
    assert!(err.to_string().contains("tag:name"), "{err}");
    assert_eq!(server.nodes().unwrap()[1]["tags"], serde_json::json!([]));

    // Tagged, the node is what the rule is about: the laptop sees it and
    // gets through, and the node reports its own tags.
    let tagged = tag("tag:web,tag:prod").unwrap();
    assert_eq!(tagged["tags"], serde_json::json!(["tag:prod", "tag:web"]));
    laptop
        .wait_for_peer_names(&["web"], wait)
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert_eq!(
        reach(&laptop).unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs())),
        "open"
    );
    let own_tags = || web.status().unwrap()["Self"]["Tags"].clone();
    server.eventually(wait, || {
        (own_tags() == serde_json::json!(["tag:prod", "tag:web"]))
            .then_some(())
            .ok_or_else(|| format!("web reports tags {}", own_tags()))
    });
    let peer_tags = laptop.status().unwrap()["Peer"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()["Tags"]
        .clone();
    assert_eq!(peer_tags, serde_json::json!(["tag:prod", "tag:web"]));

    // Tags are replaced, not added to: without the web tag the rule no
    // longer covers the node.
    let retagged = tag("tag:prod").unwrap();
    assert_eq!(retagged["tags"], serde_json::json!(["tag:prod"]));
    laptop.wait_for_peer_names(&[], wait).unwrap();
    assert!(reach(&laptop).is_err());

    // Someone logging in on the node again makes it that user's node:
    // the tags an administrator set do not outlast the login.
    let key = server.create_auth_key("bob", &[]).unwrap();
    let up = web
        .up_again(&login_server, &key, Duration::from_secs(60))
        .unwrap();
    assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());
    // The command can return while the client still says "running" from
    // before, a moment ahead of the new login.
    server.wait_until("the login takes the tags away", wait, || {
        let nodes = server.nodes().unwrap();
        let node = nodes.iter().find(|n| n["hostname"] == "web").unwrap();
        assert_eq!(node["user"], "bob@local");
        node["tags"] == serde_json::json!([])
    });
    server.eventually(wait, || {
        (own_tags().is_null())
            .then_some(())
            .ok_or_else(|| format!("web reports tags {}", own_tags()))
    });
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn keys_for_tags_the_policy_does_not_define_register_nothing() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server
        .set_policy(r#"{"tagOwners": {"tag:web": [], "tag:old": []}, "acls": []}"#)
        .unwrap();

    // A tag the policy does not define is refused when the key is made.
    let err = server
        .create_auth_key("alice", &["--tag", "tag:db"])
        .unwrap_err();
    assert!(err.to_string().contains("tag:db is not defined"), "{err}");
    let web_key = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();
    let old_key = server
        .create_auth_key("alice", &["--tag", "tag:old"])
        .unwrap();

    // The policy drops a tag after a key for it was handed out.
    server
        .set_policy(r#"{"tagOwners": {"tag:web": []}, "acls": []}"#)
        .unwrap();

    let web = TailscaleNode::start(&net, "web").unwrap();
    let old = TailscaleNode::start(&net, "old").unwrap();
    server.join(&web, &web_key);
    let up = old
        .up(&server.login_server(), &old_key, Duration::from_secs(15))
        .unwrap();
    assert!(
        !up.success,
        "a key for a tag the policy no longer defines was accepted: {}",
        up.output
    );

    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    assert_eq!(nodes[0]["hostname"], "web");
    assert_eq!(nodes[0]["tags"], serde_json::json!(["tag:web"]));

    // The refusal did not use up the single-use key: once the policy
    // defines the tag again, a client registers with it. The refused
    // client is stopped first, because it keeps retrying with the key.
    drop(old);
    server
        .set_policy(r#"{"tagOwners": {"tag:web": [], "tag:old": []}, "acls": []}"#)
        .unwrap();
    let old_again = TailscaleNode::start(&net, "old-again").unwrap();
    server.join(&old_again, &old_key);
    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 2, "{nodes:?}");
    assert_eq!(nodes[1]["tags"], serde_json::json!(["tag:old"]));
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_key_carries_a_tag_only_while_its_creator_may_apply_it() {
    require_docker!();
    let (net, _relay, server) = setup();
    for user in ["alice", "bob"] {
        server.create_user(user).unwrap();
    }
    let owned_by = |owner: &str| {
        format!(r#"{{"tagOwners": {{"tag:web": ["{owner}"], "tag:db": []}}, "acls": []}}"#)
    };
    server.set_policy(&owned_by("alice@")).unwrap();

    // Made on a user's behalf, a key may carry only that user's tags.
    for (user, tag) in [("bob", "tag:web"), ("alice", "tag:db")] {
        let err = server
            .create_auth_key("alice", &["--as", user, "--tag", tag])
            .unwrap_err();
        assert!(
            err.to_string().contains("are invalid or not permitted"),
            "{err}"
        );
    }
    let flags = ["--as", "alice", "--tag", "tag:web", "--reusable"];
    let key = server.create_auth_key("bob", &flags).unwrap();
    let keys = server.admin(&["preauthkeys", "list"]).unwrap();
    assert_eq!(keys[0]["user"], "bob@local");
    assert_eq!(keys[0]["created_by"], "alice@local");

    let first = TailscaleNode::start(&net, "first").unwrap();
    server.join(&first, &key);

    // The tag goes to someone else: the same key registers nothing more,
    // and the client is told why.
    server.set_policy(&owned_by("bob@")).unwrap();
    let second = TailscaleNode::start(&net, "second").unwrap();
    let up = second
        .up(&server.login_server(), &key, Duration::from_secs(15))
        .unwrap();
    assert!(
        !up.success,
        "a key whose creator lost the tag was accepted: {}",
        up.output
    );
    assert!(
        up.output
            .contains("requested tags [tag:web] are invalid or not permitted"),
        "the client was not told why: {}",
        up.output
    );
    drop(second);

    // A role that applies any tag gives it back, for as long as it is
    // held.
    let role = |role: &str| {
        let user = server.admin(&["users", "set-role", "alice", role]).unwrap();
        assert_eq!(user["role"], role);
    };
    role("network-admin");
    let third = TailscaleNode::start(&net, "third").unwrap();
    server.join(&third, &key);
    role("auditor");
    let fourth = TailscaleNode::start(&net, "fourth").unwrap();
    let up = fourth
        .up(&server.login_server(), &key, Duration::from_secs(15))
        .unwrap();
    assert!(
        !up.success,
        "a key whose creator was demoted was accepted: {}",
        up.output
    );

    // The nodes registered while the creator had the tag keep it.
    let nodes = server.nodes().unwrap();
    let registered: Vec<_> = nodes
        .iter()
        .map(|n| (n["hostname"].as_str().unwrap(), n["tags"].clone()))
        .collect();
    let web = serde_json::json!(["tag:web"]);
    assert_eq!(registered, [("first", web.clone()), ("third", web)]);
}

type Accounts = ((String, String), std::collections::BTreeMap<String, String>);

/// The account a tagged node reports for itself, and the accounts its
/// user's laptop shows its peers under, after both join a server.
/// `None` when the laptop is never told its peer's account.
fn accounts_with_a_tagged_node(
    net: &Network,
    login_server: &str,
    user_key: &str,
    tagged_key: &str,
) -> Option<Accounts> {
    let laptop = TailscaleNode::start(net, "laptop").unwrap();
    let web = TailscaleNode::start(net, "web").unwrap();
    for (node, key) in [(&laptop, user_key), (&web, tagged_key)] {
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(up.success, "{}", up.output);
    }
    laptop.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    // A client can know a new peer for a moment before it knows the
    // peer's account, and shows none meanwhile. What is compared is
    // the account once the client has it.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let accounts = laptop.peer_accounts().unwrap();
        if accounts.values().all(|account| !account.is_empty()) {
            return Some((web.account().unwrap(), accounts));
        }
        if Instant::now() >= deadline {
            eprintln!("the laptop never learned its peer's account: {accounts:?}");
            return None;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// [`accounts_with_a_tagged_node`] under Headscale.
///
/// Now and then (about one start in twenty on a busy machine, with
/// Headscale 0.29.8) Headscale gives the laptop its tagged peer but
/// never the account the peer is under, not even after the laptop
/// reconnects. Such a Headscale shows nothing to compare with, so a new
/// one is started. rustscale gets no second try.
fn accounts_with_a_tagged_node_on_headscale() -> Accounts {
    for _ in 0..3 {
        let net = Network::create().unwrap();
        let hs = Headscale::start(&net).unwrap();
        let user = hs.create_user("alice").unwrap();
        let alice = hs.create_auth_key(user).unwrap();
        let tagged = hs.create_tagged_auth_key(user, &["tag:web"]).unwrap();
        if let Some(accounts) =
            accounts_with_a_tagged_node(&net, &hs.login_server(), &alice, &tagged)
        {
            return accounts;
        }
    }
    panic!("three Headscales in a row never told the laptop its tagged peer's account");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_tagged_node_is_shown_to_clients_as_a_tagged_device_as_on_headscale() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();
    let ours = accounts_with_a_tagged_node(&net, &server.login_server(), &alice, &tagged)
        .expect("rustscale never told the laptop its tagged peer's account");

    let theirs = accounts_with_a_tagged_node_on_headscale();

    assert_eq!(ours, theirs);
    // Not alice, whose key registered it.
    let (web, as_laptop_sees) = ours;
    assert_eq!(web.0, "tagged-devices");
    assert_eq!(as_laptop_sees["web"], "tagged-devices");
}

/// A key that gives tags and belongs to no user joins a node that is
/// nobody's: clients see it as Headscale's clients see a tagged node,
/// and the server lists it under no user.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_tagged_key_without_a_user_joins_a_tagged_device_as_on_headscale() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let tagged = server.create_tagged_auth_key(&["tag:web"]).unwrap();
    let ours = accounts_with_a_tagged_node(&net, &server.login_server(), &alice, &tagged)
        .expect("rustscale never told the laptop its tagged peer's account");
    let owners: std::collections::BTreeMap<String, serde_json::Value> = server
        .nodes()
        .unwrap()
        .iter()
        .map(|node| {
            let hostname = node["hostname"].as_str().unwrap().to_owned();
            (hostname, node["user"].clone())
        })
        .collect();

    let theirs = accounts_with_a_tagged_node_on_headscale();

    assert_eq!(ours, theirs);
    let (web, as_laptop_sees) = ours;
    assert_eq!(web.0, "tagged-devices");
    assert_eq!(as_laptop_sees["web"], "tagged-devices");
    assert_eq!(owners["laptop"], "alice@local");
    // The administrator is shown that it has no user at all.
    assert_eq!(owners["web"], serde_json::Value::Null);
}

/// Clients ask for tags with `tailscale up --advertise-tags` and users
/// approve them: one who owns the tag, one who does not, and the owner
/// for a tag the policy does not define. `approve` says whether the
/// server let the user approve the device at the login URL. A last
/// client asks for the tag beside `key`, a pre-auth key without tags
/// of the user who does not own it.
fn ask_for_tags(
    net: &Network,
    login_server: &str,
    key: &str,
    approve: &dyn Fn(&str, &str) -> bool,
    nodes: &dyn Fn() -> Vec<Listed>,
    logs: &dyn Fn() -> String,
) -> serde_json::Value {
    let ask = |hostname: &str, tag: &str, user: &str| {
        let node = TailscaleNode::start(net, hostname).unwrap();
        let url = node
            .start_login_asking_for_tags(login_server, &[tag], Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
        (approve(user, &url), node)
    };

    let (approved, server) = ask("server", "tag:server", "alice");
    assert!(approved, "Server log:\n{}", logs());
    server
        .wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let status = server.status().unwrap();
    let expiry = status["Self"]["KeyExpiry"].as_str().unwrap_or_default();

    let (by_another_user, rogue) = ask("rogue", "tag:server", "bob");
    let (undefined_tag, other) = ask("other", "tag:undefined", "alice");
    // Neither is let in, however long it waits.
    std::thread::sleep(Duration::from_secs(10));
    let states = (
        rogue.backend_state().unwrap(),
        other.backend_state().unwrap(),
    );
    assert!(!states.0.contains("Running") && !states.1.contains("Running"));

    let keyed = TailscaleNode::start(net, "keyed").unwrap();
    let with_key = keyed
        .up_asking_for_tags(login_server, key, &["tag:server"], Duration::from_secs(30))
        .unwrap();
    let listed: Vec<String> = nodes().into_iter().map(|node| node.hostname).collect();
    serde_json::json!({
        "tags the client reports": status["Self"]["Tags"],
        "key of the tagged node expires": !expiry.is_empty() && !expiry.starts_with("0001-"),
        "a user who does not own the tag may approve": by_another_user,
        "a tag the policy does not define is given": undefined_tag,
        "a key without the tag gives it": with_key.success,
        "nodes": listed,
    })
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_get_the_tags_they_ask_for_only_from_an_owner_as_on_headscale() {
    require_docker!();
    const POLICY: &str = r#"{
        "tagOwners": {"tag:server": ["alice@"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
    }"#;

    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    server.set_policy(POLICY).unwrap();
    let ours = ask_for_tags(
        &net,
        &server.login_server(),
        &server.create_auth_key("bob", &[]).unwrap(),
        &|user, url| match server.register_node(user, url) {
            Ok(_) => true,
            Err(e) => {
                let e = format!("{e:#}");
                assert!(e.contains("are invalid or not permitted"), "{e}");
                false
            }
        },
        &|| rustscale_nodes(&server),
        &|| server.logs(),
    );
    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    assert_eq!(nodes[0]["tags"], serde_json::json!(["tag:server"]));
    assert!(nodes[0].get("key_expiry").is_none(), "{nodes:?}");

    // Asking for a tag the key gives anyway is not asking for more. The
    // Headscale release compared with here refuses it; Tailscale and
    // Headscale's development branch let it through, as rustscale does.
    let tagged_key = server
        .create_auth_key("alice", &["--tag", "tag:server"])
        .unwrap();
    let same = TailscaleNode::start(&net, "same").unwrap();
    let up = same
        .up_asking_for_tags(
            &server.login_server(),
            &tagged_key,
            &["tag:server"],
            Duration::from_secs(60),
        )
        .unwrap();
    assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());
    let status = same.status().unwrap();
    assert_eq!(status["Self"]["Tags"], serde_json::json!(["tag:server"]));

    // Tags a key may give take the place of the key's own, as on
    // Tailscale and Headscale's development branch; the Headscale
    // release refuses every one of these. A key without tags gives the
    // tags its user owns, a tagged key the tags its own tags own.
    server
        .set_policy(
            r#"{
                "tagOwners": {
                    "tag:server": ["alice@"],
                    "tag:ci": ["alice@"],
                    "tag:deploy": ["tag:ci"],
                    "tag:shared": ["autogroup:tagged"],
                },
                "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
            }"#,
        )
        .unwrap();
    let alices_key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let ci_key = server
        .create_auth_key("alice", &["--reusable", "--tag", "tag:ci"])
        .unwrap();
    let join = |hostname: &str, key: &str, tag: &str| {
        let node = TailscaleNode::start(&net, hostname).unwrap();
        let up = node
            .up_asking_for_tags(&server.login_server(), key, &[tag], Duration::from_secs(60))
            .unwrap();
        (node, up)
    };
    for (hostname, key, tag) in [
        ("owned", &alices_key, "tag:server"),
        ("deploy", &ci_key, "tag:deploy"),
        // `autogroup:tagged` is a key with any tag.
        ("shared", &ci_key, "tag:shared"),
    ] {
        let (node, up) = join(hostname, key, tag);
        assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());
        let status = node.status().unwrap();
        assert_eq!(status["Self"]["Tags"], serde_json::json!([tag]));
    }
    // What the user behind a tagged key owns does not count: alice owns
    // `tag:server`, `tag:ci` does not. Nor is a user's key without tags
    // one of `autogroup:tagged`.
    for (hostname, key, tag) in [
        ("refused", &ci_key, "tag:server"),
        ("untagged", &alices_key, "tag:shared"),
    ] {
        let (_refused, up) = join(hostname, key, tag);
        assert!(!up.success, "{}", up.output);
        let why = format!("requested tags [{tag}] are invalid or not permitted");
        assert!(up.output.contains(&why), "{}", up.output);
    }
    let tagged: Vec<(String, serde_json::Value)> = server
        .nodes()
        .unwrap()
        .iter()
        .map(|node| {
            (
                node["hostname"].as_str().unwrap().to_owned(),
                node["tags"].clone(),
            )
        })
        .collect();
    assert_eq!(
        tagged,
        [
            ("server".to_owned(), serde_json::json!(["tag:server"])),
            ("same".to_owned(), serde_json::json!(["tag:server"])),
            ("owned".to_owned(), serde_json::json!(["tag:server"])),
            ("deploy".to_owned(), serde_json::json!(["tag:deploy"])),
            ("shared".to_owned(), serde_json::json!(["tag:shared"])),
        ]
    );

    let net = Network::create().unwrap();
    let setup = rustscale_harness::HeadscaleSetup {
        policy: Some(POLICY),
        ..Default::default()
    };
    let hs = Headscale::start_with(&net, &setup).unwrap();
    hs.create_user("alice").unwrap();
    let bob = hs.create_user("bob").unwrap();
    let theirs = ask_for_tags(
        &net,
        &hs.login_server(),
        &hs.create_auth_key(bob).unwrap(),
        &|user, url| match hs.register_node(user, url) {
            Ok(()) => true,
            Err(e) => {
                let e = format!("{e:#}");
                assert!(e.contains("are invalid or not permitted"), "{e}");
                false
            }
        },
        &|| headscale_nodes(&hs),
        &|| hs.logs(),
    );
    assert_eq!(
        ours,
        serde_json::json!({
            "tags the client reports": ["tag:server"],
            "key of the tagged node expires": false,
            "a user who does not own the tag may approve": false,
            "a tag the policy does not define is given": false,
            "a key without the tag gives it": false,
            "nodes": ["server"],
        })
    );
    assert_eq!(
        ours, theirs,
        "rustscale (left) and Headscale (right) differ"
    );
}

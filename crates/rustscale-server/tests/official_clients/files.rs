//! Taildrop and Taildrive.

use super::*;

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_node_sends_files_to_its_users_other_nodes_with_taildrop() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let alice = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    // No policy is set, so nothing has to define the tag.
    let tagged = server
        .create_auth_key("alice", &["--reusable", "--tag", "tag:web"])
        .unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    let c = TailscaleNode::start(&net, "node-c").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    let web2 = TailscaleNode::start(&net, "web2").unwrap();
    server.join(&a, &alice);
    server.join(&b, &alice);
    server.join(&c, &bob);
    server.join(&web, &tagged);
    server.join(&web2, &tagged);
    for node in [&a, &b, &web, &web2] {
        node.wait_for_peers(4, Duration::from_secs(30)).unwrap();
    }

    // Files go to the same user's nodes only, as on Tailscale.
    assert_eq!(a.file_targets().unwrap(), ["node-b"]);
    assert_eq!(c.file_targets().unwrap(), [""; 0]);
    // A tagged node is nobody's own: not the user's who registered it,
    // and not another tagged node's.
    let refused = web.file_targets().unwrap_err().to_string();
    assert!(refused.contains("file sharing not enabled"), "{refused}");
    let refused = a.send_file("hello.txt", "hello", "web").unwrap_err();
    assert!(
        refused.to_string().contains("can't send to web"),
        "{refused}"
    );
    let refused = web.send_file("hello.txt", "hello", "node-a").unwrap_err();
    assert!(
        refused.to_string().contains("can't send to node-a"),
        "{refused}"
    );
    let refused = web.send_file("hello.txt", "hello", "web2").unwrap_err();
    assert!(
        refused.to_string().contains("can't send to web2"),
        "{refused}"
    );

    a.send_file("hello.txt", "hello from node-a", "node-b")
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert_eq!(b.receive_file("hello.txt").unwrap(), "hello from node-a");
    let refused = a.send_file("hello.txt", "hello", "node-c").unwrap_err();
    assert!(
        refused.to_string().contains("can't send to node-c"),
        "{refused}"
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn with_taildrop_turned_off_no_node_can_send_files() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let config = format!("[taildrop]\nenabled = false\n{}", relay.rustscale_config());
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    server.join(&a, &key);
    server.join(&b, &key);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    let refused = a.file_targets().unwrap_err().to_string();
    assert!(refused.contains("file sharing not enabled"), "{refused}");
    let refused = a
        .send_file("hello.txt", "hello", "node-b")
        .unwrap_err()
        .to_string();
    assert!(refused.contains("can't send to node-b"), "{refused}");
}

/// What Taildrop looks like to the clients of a server: two nodes of one
/// user and one of another join, and each of the three reports whom it
/// may send files to; then the first sends its user's other node a file.
fn taildrop_as_clients_see_it(
    net: &Network,
    login_server: &str,
    alice: &str,
    bob: &str,
) -> (Vec<Vec<String>>, String) {
    let nodes: Vec<TailscaleNode> = ["node-a", "node-b", "node-c"]
        .iter()
        .map(|name| TailscaleNode::start(net, name).unwrap())
        .collect();
    for (node, key) in nodes.iter().zip([alice, alice, bob]) {
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(up.success, "{}", up.output);
    }
    for node in &nodes {
        node.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    }
    let targets = nodes.iter().map(|n| n.file_targets().unwrap()).collect();
    nodes[0].send_file("hello.txt", "hello", "node-b").unwrap();
    (targets, nodes[1].receive_file("hello.txt").unwrap())
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn taildrop_looks_the_same_to_clients_as_on_headscale() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let alice = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    let ours = taildrop_as_clients_see_it(&net, &server.login_server(), &alice, &bob);

    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    let alice = hs
        .create_auth_key(hs.create_user("alice").unwrap())
        .unwrap();
    let bob = hs.create_auth_key(hs.create_user("bob").unwrap()).unwrap();
    let theirs = taildrop_as_clients_see_it(&net, &hs.login_server(), &alice, &bob);

    assert_eq!(ours, theirs);
    let only = |name: &str| vec![name.to_owned()];
    assert_eq!(ours.0, [only("node-b"), only("node-a"), Vec::new()]);
    assert_eq!(ours.1, "hello");
}

/// The policy the Taildrive tests run under: alice's devices may share
/// folders, alice reads and writes the share `docs` on them, bob only
/// reads it, and nobody is given the share `private`.
const DRIVE_POLICY: &str = r#"{
    "nodeAttrs": [
        {"target": ["alice@"], "attr": ["drive:share"]},
        {"target": ["*"], "attr": ["drive:access"]},
    ],
    "grants": [
        {"src": ["*"], "dst": ["*"], "ip": ["*"]},
        {
            "src": ["alice@"],
            "dst": ["alice@"],
            "app": {"tailscale.com/cap/drive": [{"shares": ["docs"], "access": "rw"}]},
        },
        {
            "src": ["bob@"],
            "dst": ["alice@"],
            "app": {"tailscale.com/cap/drive": [{"shares": ["docs"], "access": "ro"}]},
        },
    ],
}"#;

/// Alice's `nas` shares two folders with Taildrive; her `laptop` and
/// bob's `guest` then read and write them. Gives what each attempt came
/// to, by what was attempted.
fn taildrive_as_clients_see_it(
    net: &Network,
    login_server: &str,
    alice: &str,
    bob: &str,
) -> std::collections::BTreeMap<String, String> {
    let nodes: Vec<TailscaleNode> = ["nas", "laptop", "guest"]
        .iter()
        .map(|name| TailscaleNode::start(net, name).unwrap())
        .collect();
    for (node, key) in nodes.iter().zip([alice, alice, bob]) {
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(up.success, "{}", up.output);
    }
    for node in &nodes {
        node.wait_for_peers(2, Duration::from_secs(30)).unwrap();
    }
    let (nas, laptop, guest) = (&nodes[0], &nodes[1], &nodes[2]);
    nas.share_folder("docs", "/srv/docs", "hello.txt", "hello-from-the-nas")
        .unwrap();
    nas.share_folder("private", "/srv/private", "diary.txt", "dear-diary")
        .unwrap();

    // The status of an answer, and what it carried when it was a file.
    let outcome = |answer: anyhow::Result<String>| {
        let answer = answer.unwrap();
        let status = answer.split_whitespace().nth(1).unwrap_or_default();
        match answer.split_once("\r\n\r\n") {
            Some((_, body)) if status == "200" => format!("{status} {body}"),
            _ => status.to_owned(),
        }
    };
    let mut seen = std::collections::BTreeMap::new();
    for (who, node) in [("alice", laptop), ("bob", guest)] {
        let mut attempt = |what: &str, method: &str, path: &str, contents: &str| {
            let came_to = outcome(node.taildrive("nas", method, path, contents));
            seen.insert(format!("{who} {what}"), came_to);
        };
        attempt("reads the shared file", "GET", "docs/hello.txt", "");
        let file = format!("docs/from-{who}.txt");
        attempt("writes a file", "PUT", &file, "written");
        attempt("reads what was written", "GET", &file, "");
        attempt("reads a share not given", "GET", "private/diary.txt", "");
    }
    // Bob's device has no `drive:share` attribute: its client refuses
    // to share a folder at all.
    let shared = guest.share_folder("mine", "/srv/mine", "note.txt", "bobs");
    // In the client's own words, which name the missing attribute.
    const NOT_ENABLED: &str =
        "taildrive sharing not enabled, please add the attribute \"drive:share\"";
    let came_to = match shared {
        Ok(()) => "shared".to_owned(),
        Err(e) if format!("{e:#}").contains(NOT_ENABLED) => {
            "refused for want of drive:share".to_owned()
        }
        Err(e) => format!("{e:#}"),
    };
    seen.insert("bob shares a folder".to_owned(), came_to);
    seen
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn folders_shared_with_taildrive_are_read_and_written_as_the_policy_grants() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    server.set_policy(DRIVE_POLICY).unwrap();
    let alice = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    let ours = taildrive_as_clients_see_it(&net, &server.login_server(), &alice, &bob);

    let net = Network::create().unwrap();
    let setup = rustscale_harness::HeadscaleSetup {
        policy: Some(DRIVE_POLICY),
        ..Default::default()
    };
    let hs = Headscale::start_with(&net, &setup).unwrap();
    let alice = hs.create_user("alice").unwrap();
    let bob = hs.create_user("bob").unwrap();
    let (alice, bob) = (
        hs.create_auth_key(alice).unwrap(),
        hs.create_auth_key(bob).unwrap(),
    );
    let theirs = taildrive_as_clients_see_it(&net, &hs.login_server(), &alice, &bob);
    assert_eq!(
        ours, theirs,
        "rustscale (left) and Headscale (right) differ"
    );
    let expected = [
        ("alice reads the shared file", "200 hello-from-the-nas"),
        ("alice writes a file", "201"),
        ("alice reads what was written", "200 written"),
        ("alice reads a share not given", "404"),
        ("bob reads the shared file", "200 hello-from-the-nas"),
        // Bob's grant is to read: nothing of his is written.
        ("bob writes a file", "403"),
        ("bob reads what was written", "404"),
        ("bob reads a share not given", "404"),
        ("bob shares a folder", "refused for want of drive:share"),
    ];
    let expected = expected
        .iter()
        .map(|(what, came_to)| ((*what).to_owned(), (*came_to).to_owned()))
        .collect();
    assert_eq!(ours, expected);
}

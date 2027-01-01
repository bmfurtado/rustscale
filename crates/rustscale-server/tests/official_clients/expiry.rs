//! Logging out and key expiry.

use super::*;

/// A control server as the scenario below drives it: rustscale or the
/// reference Headscale.
struct Control<'a> {
    login_server: String,
    /// A reusable pre-auth key.
    key: String,
    nodes: Box<dyn Fn() -> Vec<Listed> + 'a>,
    /// The administrator's `nodes expire`.
    expire: Box<dyn Fn(u64) + 'a>,
    logs: Box<dyn Fn() -> String + 'a>,
}

impl Control<'_> {
    fn node(&self, hostname: &str) -> Listed {
        let nodes = (self.nodes)();
        let found = nodes.iter().find(|node| node.hostname == hostname);
        found
            .unwrap_or_else(|| panic!("no {hostname} in {nodes:?}"))
            .clone()
    }
}

/// Wait until `observer` no longer lists `hostname` as a peer it can
/// use: gone from its list, or listed as expired. Says which, and for
/// an expired one whether it is shown online.
fn wait_cut_off(observer: &TailscaleNode, hostname: &str, logs: &dyn Fn() -> String) -> String {
    let logs = || format!("Server log:\n{}", logs());
    eventually(Duration::from_secs(45), logs, || {
        match observer.peer(hostname).unwrap() {
            None => Ok("not listed".into()),
            Some(peer) if peer["Expired"] == true => {
                let online = if peer["Online"] == true {
                    "online"
                } else {
                    "offline"
                };
                Ok(format!("listed as expired, {online}"))
            }
            Some(peer) => Err(format!(
                "{} still lists {hostname}: {peer:#}",
                observer.hostname()
            )),
        }
    })
}

/// A user logs a node out, an administrator expires another, and both
/// log in again. Returns what could be observed, for comparing servers.
fn log_out_expire_and_return(net: &Network, control: &Control<'_>) -> serde_json::Value {
    let logs = &control.logs;
    let a = TailscaleNode::start(net, "node-a").unwrap();
    let b = TailscaleNode::start(net, "node-b").unwrap();
    let c = TailscaleNode::start(net, "node-c").unwrap();
    // By address, so that the clients can log in again right away: they
    // redial a server with a name on port 443 only if they dialled it
    // less than two minutes before, and the test servers do not listen
    // there. Waiting is not enough. A client of 1.86 may dial twice for
    // one login.
    let login_server = a.with_address(&control.login_server).unwrap();
    for node in [&a, &b, &c] {
        let up = node
            .up(&login_server, &control.key, Duration::from_secs(60))
            .unwrap();
        assert!(up.success, "{}\nServer log:\n{}", up.output, logs());
    }
    c.wait_for_peers(2, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let (a_first, b_first) = (control.node("node-a"), control.node("node-b"));
    assert!(
        !a_first.expired && !b_first.expired,
        "{a_first:?} {b_first:?}"
    );

    // The user of node-b logs out. The node stays, expired, and the
    // others are cut off from it.
    b.logout().unwrap();
    b.wait_for_state("NeedsLogin", Duration::from_secs(30))
        .unwrap();
    let after_logout = wait_cut_off(&c, "node-b", logs);
    let b_logged_out = control.node("node-b");

    // An administrator expires node-a: its client is told at once and
    // asks to log in.
    (control.expire)(a_first.id);
    a.wait_for_state("NeedsLogin", Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let after_expire = wait_cut_off(&c, "node-a", logs);
    let a_expired = control.node("node-a");
    assert_eq!(c.backend_state().unwrap(), "Running");
    let listed_while_out = (control.nodes)().len();

    // Both log in again and are the nodes they were.
    for node in [&a, &b] {
        let up = node
            .up_again(&login_server, &control.key, Duration::from_secs(60))
            .unwrap();
        assert!(up.success, "{}\nServer log:\n{}", up.output, logs());
    }
    c.wait_for_peers(2, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let (a_back, b_back) = (control.node("node-a"), control.node("node-b"));
    let out = c
        .ping(&b.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    assert!(out.contains("pong"), "{out}");

    serde_json::json!({
        "peer after logout": after_logout,
        "peer after nodes expire": after_expire,
        "logged-out node kept": b_logged_out.id == b_first.id,
        "logged-out node expired": b_logged_out.expired,
        "expired node expired": a_expired.expired,
        "nodes while both are out": listed_while_out,
        "nodes after both returned": (control.nodes)().len(),
        "same nodes after logging in again": (a_back.id, b_back.id) == (a_first.id, b_first.id),
        "same addresses after logging in again":
            (&a_back.ipv4, &b_back.ipv4) == (&a_first.ipv4, &b_first.ipv4)
            && a.ipv4().unwrap() == a_first.ipv4
            && b.ipv4().unwrap() == b_first.ipv4,
        "expired after logging in again": a_back.expired || b_back.expired,
    })
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn logout_and_nodes_expire_keep_the_node_as_headscale_does() {
    require_docker!();
    let ours = std::thread::spawn(|| {
        let (net, _relay, server) = setup();
        server.create_user("alice").unwrap();
        let control = Control {
            login_server: server.login_server(),
            key: server.create_auth_key("alice", &["--reusable"]).unwrap(),
            nodes: Box::new(|| rustscale_nodes(&server)),
            expire: Box::new(|id| {
                server.expire_node(id).unwrap();
            }),
            logs: Box::new(|| server.logs()),
        };
        log_out_expire_and_return(&net, &control)
    });

    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    let user = hs.create_user("alice").unwrap();
    let control = Control {
        login_server: hs.login_server(),
        key: hs.create_auth_key(user).unwrap(),
        nodes: Box::new(|| headscale_nodes(&hs)),
        expire: Box::new(|id| hs.expire_node(id).unwrap()),
        logs: Box::new(|| hs.logs()),
    };
    let theirs = log_out_expire_and_return(&net, &control);
    let ours = ours.join().unwrap();

    assert_eq!(ours, theirs);
    assert_eq!(
        ours,
        serde_json::json!({
            // Peers go on being told about a node whose key expired, and
            // their clients stop talking to it.
            "peer after logout": "listed as expired, offline",
            "peer after nodes expire": "listed as expired, offline",
            "logged-out node kept": true,
            "logged-out node expired": true,
            "expired node expired": true,
            "nodes while both are out": 3,
            "nodes after both returned": 3,
            "same nodes after logging in again": true,
            "same addresses after logging in again": true,
            "expired after logging in again": false,
        })
    );
}

/// `tailscale up --force-reauth` on a node that is logged in, with
/// nobody there to approve it at first. Returns what could be observed.
fn force_a_new_login(
    net: &Network,
    login_server: &str,
    approve: &dyn Fn(&str),
    nodes: &dyn Fn() -> Vec<Listed>,
    logs: &dyn Fn() -> String,
) -> serde_json::Value {
    let a = TailscaleNode::start(net, "node-a").unwrap();
    // By address, as in `join_by_address`: the client logs in twice.
    let login_server = &a.with_address(login_server).unwrap();
    let login = || {
        a.start_login(login_server, Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()))
    };
    let first_url = login();
    approve(&first_url);
    a.wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let first = nodes();
    let address = a.ipv4().unwrap();

    // Asked to log in again, the client is given a new login URL
    // rather than being let through on the strength of its old key.
    let second_url = login();
    assert_ne!(second_url, first_url);
    // Before 1.90 a client is on its way between two states here, so
    // there is no one state to compare.
    let state_while_waiting = tailscale_is_at_least(90).then(|| a.backend_state().unwrap());
    let nodes_while_waiting = nodes();

    approve(&second_url);
    a.wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", logs()));
    let after = nodes();
    serde_json::json!({
        "state while waiting for the new login": state_while_waiting,
        "nodes before, while waiting, after":
            (first.len(), nodes_while_waiting.len(), after.len()),
        "same node": first[0].id == after[0].id,
        "same address": first[0].ipv4 == after[0].ipv4 && a.ipv4().unwrap() == address,
        "expired": (first[0].expired, nodes_while_waiting[0].expired, after[0].expired),
    })
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn forcing_a_new_login_goes_through_the_login_page_as_on_headscale() {
    require_docker!();
    let ours = std::thread::spawn(|| {
        // No expiry, as Headscale has by default.
        let net = Network::create().unwrap();
        let relay = EmbeddedRelay::new().unwrap();
        let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
        let config = format!("[node]\nexpiry = \"0\"\n{}", relay.rustscale_config());
        let server = RustscaleProcess::start(bin, &config).unwrap();
        server.create_user("alice").unwrap();
        force_a_new_login(
            &net,
            &server.login_server(),
            &|url| {
                server.register_node("alice", url).unwrap();
            },
            &|| rustscale_nodes(&server),
            &|| server.logs(),
        )
    });

    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    hs.create_user("alice").unwrap();
    let theirs = force_a_new_login(
        &net,
        &hs.login_server(),
        &|url| hs.register_node("alice", url).unwrap(),
        &|| headscale_nodes(&hs),
        &|| hs.logs(),
    );
    let ours = ours.join().unwrap();
    assert_eq!(ours, theirs);
    assert_eq!(
        ours,
        serde_json::json!({
            // Not checked before 1.90.
            "state while waiting for the new login": tailscale_is_at_least(90).then_some("Running"),
            "nodes before, while waiting, after": [1, 1, 1],
            "same node": true,
            "same address": true,
            "expired": [false, false, false],
        })
    );
}

/// Join a node with an ordinary pre-auth key and another with a tagged
/// one, and say whether each client is told its key expires.
fn key_expiry_by_kind_of_key(
    net: &Network,
    login_server: &str,
    key: &str,
    tagged_key: &str,
    logs: &dyn Fn() -> String,
) -> serde_json::Value {
    let expires = |hostname: &str, key: &str| {
        let node = TailscaleNode::start(net, hostname).unwrap();
        let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
        assert!(up.success, "{}\nServer log:\n{}", up.output, logs());
        let status = node.status().unwrap();
        // Clients report no expiry as none at all or as the year 1.
        let expiry = status["Self"]["KeyExpiry"].as_str().unwrap_or_default();
        !expiry.is_empty() && !expiry.starts_with("0001-")
    };
    serde_json::json!({
        "key of a user's node expires": expires("laptop", key),
        "key of a tagged node expires": expires("server", tagged_key),
    })
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn nodes_joined_with_a_key_expire_unless_tagged_as_on_headscale() {
    require_docker!();
    const POLICY: &str = r#"{
        "tagOwners": {"tag:server": []},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
    }"#;

    // rustscale with its default expiry of 180 days.
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.set_policy(POLICY).unwrap();
    let ours = key_expiry_by_kind_of_key(
        &net,
        &server.login_server(),
        &server.create_auth_key("alice", &[]).unwrap(),
        &server
            .create_auth_key("alice", &["--tag", "tag:server"])
            .unwrap(),
        &|| server.logs(),
    );
    let nodes = server.nodes().unwrap();
    let listed = |hostname: &str| {
        let node = nodes.iter().find(|n| n["hostname"] == hostname);
        node.unwrap_or_else(|| panic!("no {hostname} in {nodes:?}"))
            .clone()
    };
    assert!(listed("laptop")["key_expiry"].is_string(), "{nodes:?}");
    assert!(listed("server").get("key_expiry").is_none(), "{nodes:?}");

    // Headscale told to expire keys after as long.
    let net = Network::create().unwrap();
    let hs = Headscale::start_with_node_expiry(&net, "180d").unwrap();
    let user = hs.create_user("alice").unwrap();
    let theirs = key_expiry_by_kind_of_key(
        &net,
        &hs.login_server(),
        &hs.create_auth_key(user).unwrap(),
        &hs.create_tagged_auth_key(user, &["tag:server"]).unwrap(),
        &|| hs.logs(),
    );

    assert_eq!(ours, theirs);
    assert_eq!(
        ours,
        serde_json::json!({
            "key of a user's node expires": true,
            "key of a tagged node expires": false,
        })
    );
}

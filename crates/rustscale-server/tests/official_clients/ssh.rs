//! Tailscale SSH.

use super::*;

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_check_rule_holds_an_ssh_login_until_an_administrator_vouches_for_it() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let policy = |period: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": ["alice@"]}},
                "acls": [{{"action": "accept", "src": ["*"], "dst": ["tag:web:*"]}}],
                "ssh": [
                    {{"action": "check", "src": ["alice@"], "dst": ["tag:web"],
                      "users": ["root"]{period}}},
                    {{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                      "users": ["deploy"]}},
                ],
            }}"#
        )
    };
    server.set_policy(&policy("")).unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();
    let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
    let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
    server.join(&laptop, &alice);
    server.join(&web, &tagged);
    web.add_local_user("deploy").unwrap();
    web.enable_ssh()
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let wait = Duration::from_secs(30);
    laptop.wait_for_peer_names(&["web"], wait).unwrap();
    let context = || {
        format!(
            "Server log:\n{}\nweb log:\n{}",
            server.logs(),
            web.container().logs()
        )
    };

    // The rule without a check lets the laptop in as soon as the web
    // server's SSH server is up and has its rules.
    let name = eventually(wait, context, || {
        match laptop.ssh("deploy", "web", "whoami", Duration::from_secs(20)) {
            Ok(SshLogin::In(name)) => Ok(name),
            other => Err(format!("{other:?}")),
        }
    });
    assert_eq!(name, "deploy");

    let waiting = || -> Vec<serde_json::Value> {
        let listed = server.admin(&["ssh-checks", "list"]).unwrap();
        listed.as_array().cloned().unwrap_or_default()
    };
    // Log in as root, and decide the connection once the web server has
    // asked about it. Gives how the login ended.
    let login_as_root = |decision: &str| {
        std::thread::scope(|scope| {
            let login =
                scope.spawn(|| laptop.ssh_output("root", "web", "whoami", Duration::from_secs(60)));
            let check = eventually(wait, context, || {
                let unasked = "the web server never asked about the connection";
                assert!(!login.is_finished(), "{unasked}\n{}", context());
                match waiting().as_slice() {
                    [check] => Ok(check.clone()),
                    _ => Err(unasked.to_owned()),
                }
            });
            assert_eq!(
                (&check["user"], &check["source"], &check["destination"]),
                (
                    &serde_json::json!("alice@local"),
                    &serde_json::json!("laptop"),
                    &serde_json::json!("web")
                ),
                "{check}"
            );
            assert_eq!(check["local_user"], "root");
            let id = check["id"].as_str().unwrap().to_owned();
            // The page the person is sent to tells them what to ask an
            // administrator for.
            let (status, page) =
                rustscale_harness::http_get(server.port(), &format!("/ssh/check/{id}")).unwrap();
            assert_eq!(status, 200, "{page}");
            assert!(
                page.contains(&format!("rustscale ssh-checks approve {id}")),
                "{page}"
            );
            // Held means held: the login has not gone through yet.
            assert!(!login.is_finished());
            server.admin(&["ssh-checks", decision, &id]).unwrap();
            let out = login.join().unwrap().unwrap();
            (
                id,
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).trim().to_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        })
    };

    // Root needs a check. The person connecting is shown where to go,
    // and gets in once an administrator has vouched for them.
    let (id, success, stdout, stderr) = login_as_root("approve");
    assert!(success, "{stderr}\n{}", context());
    assert_eq!(stdout, "root");
    let link = format!("{}/ssh/check/{id}", server.login_server());
    assert!(stderr.contains(&link), "{stderr:?} does not show {link}");

    // Within the rule's period the laptop is let in without being asked
    // again.
    assert_eq!(
        laptop
            .ssh("root", "web", "whoami", Duration::from_secs(20))
            .unwrap_or_else(|e| panic!("{e}\n{}", context())),
        SshLogin::In("root".to_owned())
    );
    assert_eq!(waiting(), Vec::<serde_json::Value>::new());

    // A rule that asks every time does, and a connection the
    // administrator turns away is refused.
    server
        .set_policy(&policy(r#", "checkPeriod": "always""#))
        .unwrap();
    let (_, success, stdout, stderr) = login_as_root("deny");
    assert!(!success, "logged in as {stdout:?}\n{}", context());
    assert!(
        stderr.contains("The connection was not approved."),
        "{stderr:?}"
    );
    // The login without a check still works.
    assert_eq!(
        laptop
            .ssh("deploy", "web", "whoami", Duration::from_secs(20))
            .unwrap_or_else(|e| panic!("{e}\n{}", context())),
        SshLogin::In("deploy".to_owned())
    );
}

/// A person who proved themselves is not asked again because the server
/// was restarted: the proof is in the database.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn an_ssh_check_approval_outlasts_a_server_restart() {
    require_docker!();
    let (net, _relay, mut server) = setup();
    server.create_user("alice").unwrap();
    server
        .set_policy(
            r#"{
                "tagOwners": {"tag:web": ["alice@"]},
                "acls": [{"action": "accept", "src": ["*"], "dst": ["tag:web:*"]}],
                "ssh": [
                    {"action": "check", "src": ["alice@"], "dst": ["tag:web"], "users": ["root"]},
                    {"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                     "users": ["deploy"]},
                ],
            }"#,
        )
        .unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();
    let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
    let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
    server.join_by_address(&laptop, &alice);
    server.join_by_address(&web, &tagged);
    web.add_local_user("deploy").unwrap();
    web.enable_ssh()
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let wait = Duration::from_secs(30);
    laptop.wait_for_peer_names(&["web"], wait).unwrap();
    // The login nobody is asked about tells when the web server's SSH
    // server is up and has its rules.
    server.eventually(wait, || {
        match laptop.ssh("deploy", "web", "whoami", Duration::from_secs(20)) {
            Ok(SshLogin::In(_)) => Ok(()),
            other => Err(format!("{other:?}")),
        }
    });

    // Root is held, and let in once an administrator vouches.
    let approve = |link: &str| {
        let id = link.rsplit('/').next().unwrap();
        server.admin(&["ssh-checks", "approve", id]).unwrap();
    };
    let held = laptop
        .ssh_held("root", "web", "whoami", Duration::from_secs(60), &approve)
        .unwrap();
    assert!(held.link.is_some(), "the login was not held: {held:?}");
    assert!(held.success, "{held:?}\nServer log:\n{}", server.logs());

    // See `nodes_survive_a_server_restart` for why the clients are
    // frozen across the restart.
    for node in [&laptop, &web] {
        node.container().pause().unwrap();
    }
    server.restart().unwrap();
    for node in [&laptop, &web] {
        node.container().unpause().unwrap();
    }

    // Once both are back, root gets in without anyone being asked.
    let waiting = || -> Vec<serde_json::Value> {
        let listed = server.admin(&["ssh-checks", "list"]).unwrap();
        listed.as_array().cloned().unwrap_or_default()
    };
    let logs = || {
        let (server, web) = (server.logs(), web.container().logs());
        format!("Server log:\n{server}\nweb log:\n{web}")
    };
    let name = eventually(Duration::from_secs(120), logs, || {
        let login = laptop.ssh("root", "web", "whoami", Duration::from_secs(20));
        assert_eq!(
            waiting(),
            Vec::<serde_json::Value>::new(),
            "the person was asked again after the restart"
        );
        match login {
            Ok(SshLogin::In(name)) => Ok(name),
            other => Err(format!("{other:?}")),
        }
    });
    assert_eq!(name, "root");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn ssh_rules_decide_who_logs_in_as_whom() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    // Everyone may reach the web server on every port. Whether its SSH
    // server lets them in is a separate matter.
    let policy = |ssh: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": ["alice@"]}},
                "acls": [{{"action": "accept", "src": ["*"], "dst": ["tag:web:*"]}}],
                {ssh}
            }}"#
        )
    };
    server.set_policy(&policy("")).unwrap();
    let alice = server.create_auth_key("alice", &[]).unwrap();
    let bob = server.create_auth_key("bob", &[]).unwrap();
    let tagged = server
        .create_auth_key("alice", &["--tag", "tag:web"])
        .unwrap();

    let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
    let phone = TailscaleNode::start_with_ssh(&net, "phone").unwrap();
    let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
    server.join(&laptop, &alice);
    server.join(&phone, &bob);
    server.join(&web, &tagged);
    web.add_local_user("deploy").unwrap();
    // The server lets every node run an SSH server; a client refuses to
    // turn it on otherwise.
    web.enable_ssh()
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let wait = Duration::from_secs(30);
    laptop.wait_for_peer_names(&["web"], wait).unwrap();
    phone.wait_for_peer_names(&["web"], wait).unwrap();

    let context = || {
        format!(
            "Server log:\n{}\nweb log:\n{}",
            server.logs(),
            web.container().logs()
        )
    };
    let login =
        |from: &TailscaleNode, user: &str| from.ssh(user, "web", "whoami", Duration::from_secs(20));
    // Rules reach the web server a moment after the policy is set. Either
    // way its SSH server must answer: an attempt that fails for any other
    // reason than the policy is neither a login nor a refusal, and is
    // repeated until the server answers or the test fails.
    let attempt = |from: &TailscaleNode, user: &str| {
        eventually(wait, context, || {
            login(from, user).map_err(|e| e.to_string())
        })
    };
    let let_in = |from: &TailscaleNode, user: &str| {
        eventually(wait, context, || match attempt(from, user) {
            SshLogin::In(name) => Ok(name),
            SshLogin::Refused(why) => Err(why),
        })
    };
    let refused = |from: &TailscaleNode, user: &str| {
        eventually(wait, context, || match attempt(from, user) {
            SshLogin::In(name) => Err(format!("{} still logs in as {name}", from.hostname())),
            SshLogin::Refused(_) => Ok(()),
        });
    };

    // Reaching port 22 is not enough: with no SSH rule nobody gets in.
    refused(&laptop, "deploy");
    refused(&laptop, "root");

    // Alice's devices may log in as deploy, and only as deploy.
    server
        .set_policy(&policy(
            r#""ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                        "users": ["deploy"]}],"#,
        ))
        .unwrap();
    assert_eq!(let_in(&laptop, "deploy"), "deploy");
    refused(&laptop, "root");
    refused(&phone, "deploy");

    // The rule now names root instead: the login as deploy stops working.
    server
        .set_policy(&policy(
            r#""ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                        "users": ["root"]}],"#,
        ))
        .unwrap();
    assert_eq!(let_in(&laptop, "root"), "root");
    refused(&laptop, "deploy");
    refused(&phone, "root");

    // autogroup:nonroot lets a member in under any name but root's.
    server
        .set_policy(&policy(
            r#""ssh": [{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:web"],
                        "users": ["autogroup:nonroot"]}],"#,
        ))
        .unwrap();
    assert_eq!(let_in(&phone, "deploy"), "deploy");
    refused(&phone, "root");
    // Nor under a number: the web server looks a name up with `getent`,
    // which reads a number as a user id, and zero is root's. The server
    // refuses the name `0`. Every other spelling is the client's to
    // refuse, and it does since 1.104 (see note 0010).
    let numbers: &[&str] = if tailscale_is_at_least(104) {
        &["0", "00", "000", "+0"]
    } else {
        &["0"]
    };
    for number in numbers {
        refused(&phone, number);
    }

    // Taking the rules out of the policy shuts everyone out again.
    server.set_policy(&policy("")).unwrap();
    refused(&phone, "deploy");
    refused(&laptop, "root");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn an_ssh_rule_opens_a_dns_zone_but_nobodys_own_device_to_others() {
    require_docker!();
    let (net, _relay, server) = setup();
    for zone in ["lisbon", "porto"] {
        server.admin(&["zones", "create", zone]).unwrap();
    }
    // Every port is open to everyone, so that SSH rules alone decide.
    server
        .set_policy(
            r#"{
                "tagOwners": {"tag:web": []},
                "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
                "ssh": [{"action": "accept", "src": ["zone:lisbon"],
                         "dst": ["zone:lisbon"], "users": ["root"]}],
            }"#,
        )
        .unwrap();
    let join = |user: &str, name: &str, options: &[&str]| {
        let key = server.create_auth_key(user, options).unwrap();
        let node = TailscaleNode::start_with_ssh(&net, name).unwrap();
        server.join(&node, &key);
        node
    };
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    let laptop = join("alice", "laptop", &["--zone", "lisbon"]);
    let desk = join("alice", "desk", &["--zone", "lisbon"]);
    let phone = join("bob", "phone", &["--zone", "lisbon"]);
    let away = join("bob", "away", &["--zone", "porto"]);
    let web = join("alice", "web", &["--zone", "lisbon", "--tag", "tag:web"]);
    let wait = Duration::from_secs(30);
    for node in [&desk, &web] {
        node.enable_ssh()
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    }
    for node in [&laptop, &phone, &away] {
        node.wait_for_peers(4, wait).unwrap();
    }

    let login = |from: &TailscaleNode, to: &TailscaleNode| {
        let context = || format!("Server log:\n{}\n{}", server.logs(), to.container().logs());
        let address = to.ipv4().unwrap();
        eventually(wait, context, || {
            from.ssh("root", &address, "whoami", Duration::from_secs(20))
                .map_err(|e| e.to_string())
        })
    };
    let root = SshLogin::In("root".to_owned());
    for from in [&laptop, &phone] {
        assert_eq!(login(from, &web), root, "{}", from.hostname());
    }
    assert_eq!(login(&laptop, &desk), root);
    for (from, to) in [(&phone, &desk), (&away, &desk), (&away, &web)] {
        let ended = login(from, to);
        assert!(
            matches!(ended, SshLogin::Refused(_)),
            "{} to {}: {ended:?}",
            from.hostname(),
            to.hostname()
        );
    }
}

/// Check rules hold the same logins on each server, and the answer an
/// administrator gives decides them the same way.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn ssh_check_rules_hold_and_let_in_the_same_logins_as_on_headscale() {
    require_docker!();
    // Root is checked for the default period, builder every time, and
    // deploy not at all.
    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
        "ssh": [
            {"action": "check", "src": ["alice@"], "dst": ["tag:web"], "users": ["root"]},
            {"action": "check", "src": ["alice@"], "dst": ["tag:web"], "users": ["builder"],
             "checkPeriod": "always"},
            {"action": "accept", "src": ["alice@"], "dst": ["tag:web"], "users": ["deploy"]},
        ],
    }"#;

    // Each login tried, as (user, what the administrator answers if
    // asked), and what came of it: whether the login was held for an
    // answer, and who it ran as if it went through.
    type Outcomes = Vec<((&'static str, bool), (bool, Option<String>))>;
    let outcomes = |laptop: &TailscaleNode,
                    web: &TailscaleNode,
                    decide: &dyn Fn(&str, bool),
                    context: &dyn Fn() -> String|
     -> Outcomes {
        let wait = Duration::from_secs(30);
        web.add_local_user("deploy").unwrap();
        web.add_local_user("builder").unwrap();
        web.enable_ssh()
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
        laptop
            .wait_for_peer_names(&["web"], wait)
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
        // The login nobody is asked about goes through once the SSH
        // server is up and has its rules.
        eventually(wait, context, || {
            match laptop.ssh("deploy", "web", "whoami", Duration::from_secs(20)) {
                Ok(SshLogin::In(_)) => Ok(()),
                other => Err(format!("{other:?}")),
            }
        });
        let mut seen = Vec::new();
        for (user, approve) in [
            // Held, then let in.
            ("root", true),
            // Within the period: not asked again.
            ("root", true),
            // Asked every time, whatever was answered before.
            ("builder", true),
            ("builder", false),
            ("deploy", true),
        ] {
            let login = laptop
                .ssh_held(user, "web", "whoami", Duration::from_secs(60), &|link| {
                    decide(link, approve)
                })
                .unwrap_or_else(|e| panic!("{e}\n{}", context()));
            let held = login.link.is_some();
            assert!(
                login.success || held,
                "a login that neither ran nor was held: {login:?}\n{}",
                context()
            );
            seen.push((
                (user, approve),
                (held, login.success.then_some(login.stdout)),
            ));
        }
        seen
    };

    let on_rustscale = {
        let (net, _relay, server) = setup();
        server.set_policy(policy).unwrap();
        server.create_user("alice").unwrap();
        let alice = server.create_auth_key("alice", &[]).unwrap();
        let tagged = server
            .create_auth_key("alice", &["--tag", "tag:web"])
            .unwrap();
        let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
        let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
        server.join(&laptop, &alice);
        server.join(&web, &tagged);
        outcomes(
            &laptop,
            &web,
            &|link, approve| {
                let id = link.rsplit('/').next().unwrap();
                let verb = if approve { "approve" } else { "deny" };
                server.admin(&["ssh-checks", verb, id]).unwrap();
            },
            &|| format!("Server log:\n{}", server.logs()),
        )
    };

    let on_headscale = {
        let net = Network::create().unwrap();
        let headscale = Headscale::start_with(
            &net,
            &HeadscaleSetup {
                policy: Some(policy),
                ..Default::default()
            },
        )
        .unwrap();
        let alice = headscale.create_user("alice").unwrap();
        let alice_key = headscale.create_auth_key(alice).unwrap();
        let tagged = headscale
            .create_tagged_auth_key(alice, &["tag:web"])
            .unwrap();
        let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
        let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
        for (node, key) in [(&laptop, &alice_key), (&web, &tagged)] {
            let up = node
                .up(&headscale.login_server(), key, Duration::from_secs(60))
                .unwrap();
            assert!(up.success, "{}\n{}", up.output, headscale.logs());
        }
        outcomes(
            &laptop,
            &web,
            &|link, approve| {
                headscale
                    .decide_auth(link, approve)
                    .unwrap_or_else(|e| panic!("{e}\n{}", headscale.logs()));
            },
            &|| format!("Headscale log:\n{}", headscale.logs()),
        )
    };

    assert_eq!(on_rustscale, on_headscale);
    // And what both did is what the policy says.
    let ran_as = |user: &str| Some(user.to_owned());
    assert_eq!(
        on_rustscale,
        [
            (("root", true), (true, ran_as("root"))),
            (("root", true), (false, ran_as("root"))),
            (("builder", true), (true, ran_as("builder"))),
            (("builder", false), (true, None)),
            (("deploy", true), (false, ran_as("deploy"))),
        ]
    );
}

/// One policy, the same three clients on each server: who gets in as
/// whom must not depend on which server handed out the rules.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn ssh_rules_let_in_the_same_logins_as_on_headscale() {
    require_docker!();
    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "groups": {"group:ops": ["alice@"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
        "ssh": [
            {"action": "accept", "src": ["group:ops"], "dst": ["tag:web"], "users": ["root"]},
            {"action": "accept", "src": ["autogroup:member"], "dst": ["tag:web"],
             "users": ["autogroup:nonroot"]},
            {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self"],
             "users": ["deploy"]},
        ],
    }"#;

    // Every login tried, as (from, to, user), and what came of it.
    type Outcomes = Vec<((&'static str, &'static str, &'static str), Option<String>)>;
    let outcomes = |nodes: &[&TailscaleNode], context: &dyn Fn() -> String| -> Outcomes {
        let wait = Duration::from_secs(30);
        for node in nodes {
            node.add_local_user("deploy").unwrap();
            node.add_local_user("builder").unwrap();
            node.enable_ssh()
                .unwrap_or_else(|e| panic!("{e}\n{}", context()));
            node.wait_for_peers(nodes.len() - 1, wait)
                .unwrap_or_else(|e| panic!("{e}\n{}", context()));
        }
        let by_name = |name: &str| {
            *nodes
                .iter()
                .find(|node| node.hostname() == name)
                .expect("a node of that name")
        };
        // A node learns its peers' SSH host keys a moment after the peers
        // themselves, and until then no session starts. So an attempt is
        // repeated until the other side's SSH server answers it, with a
        // login or with a refusal under the policy; a connection that
        // never happens fails the test instead of counting as a refusal.
        let answer = |from: &str, to: &str, user: &str| {
            eventually(wait, context, || {
                by_name(from)
                    .ssh(user, to, "whoami", Duration::from_secs(20))
                    .map_err(|e| e.to_string())
            })
        };
        // The rules arrive with the netmap, a moment after the peers.
        eventually(wait, context, || match answer("laptop", "web", "root") {
            SshLogin::In(_) => Ok(()),
            SshLogin::Refused(why) => Err(format!("no login yet: {why}")),
        });
        let mut seen = Vec::new();
        for (from, to) in [
            ("laptop", "web"),
            ("phone", "web"),
            ("web", "laptop"),
            ("laptop", "phone"),
            ("laptop", "desktop"),
        ] {
            for user in ["root", "deploy", "builder"] {
                // Only an answer from the SSH server counts, so that two
                // servers never agree by both failing to connect.
                let login = answer(from, to, user);
                seen.push(((from, to, user), login.output().map(str::to_owned)));
            }
        }
        seen
    };

    let on_rustscale = {
        let (net, _relay, server) = setup();
        server.set_policy(policy).unwrap();
        server.create_user("alice").unwrap();
        server.create_user("bob").unwrap();
        let alice = server.create_auth_key("alice", &["--reusable"]).unwrap();
        let bob = server.create_auth_key("bob", &[]).unwrap();
        let tagged = server
            .create_auth_key("alice", &["--tag", "tag:web"])
            .unwrap();
        let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
        let desktop = TailscaleNode::start_with_ssh(&net, "desktop").unwrap();
        let phone = TailscaleNode::start_with_ssh(&net, "phone").unwrap();
        let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
        server.join(&laptop, &alice);
        server.join(&desktop, &alice);
        server.join(&phone, &bob);
        server.join(&web, &tagged);
        outcomes(&[&laptop, &desktop, &phone, &web], &|| {
            format!("Server log:\n{}", server.logs())
        })
    };

    let on_headscale = {
        let net = Network::create().unwrap();
        let headscale = Headscale::start_with(
            &net,
            &HeadscaleSetup {
                policy: Some(policy),
                ..Default::default()
            },
        )
        .unwrap();
        let alice = headscale.create_user("alice").unwrap();
        let bob = headscale.create_user("bob").unwrap();
        let alice_key = headscale.create_auth_key(alice).unwrap();
        let bob_key = headscale.create_auth_key(bob).unwrap();
        let tagged = headscale
            .create_tagged_auth_key(alice, &["tag:web"])
            .unwrap();
        let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
        let desktop = TailscaleNode::start_with_ssh(&net, "desktop").unwrap();
        let phone = TailscaleNode::start_with_ssh(&net, "phone").unwrap();
        let web = TailscaleNode::start_with_ssh(&net, "web").unwrap();
        for (node, key) in [
            (&laptop, &alice_key),
            (&desktop, &alice_key),
            (&phone, &bob_key),
            (&web, &tagged),
        ] {
            let up = node
                .up(&headscale.login_server(), key, Duration::from_secs(60))
                .unwrap();
            assert!(up.success, "{}\n{}", up.output, headscale.logs());
        }
        outcomes(&[&laptop, &desktop, &phone, &web], &|| {
            format!("Headscale log:\n{}", headscale.logs())
        })
    };

    assert_eq!(on_rustscale, on_headscale);
    // And they are the logins the policy describes.
    let let_in: Vec<_> = on_rustscale
        .iter()
        .filter_map(|(login, user)| Some((*login, user.as_deref()?)))
        .collect();
    assert_eq!(
        let_in,
        [
            (("laptop", "web", "root"), "root"),
            (("laptop", "web", "deploy"), "deploy"),
            (("laptop", "web", "builder"), "builder"),
            (("phone", "web", "deploy"), "deploy"),
            (("phone", "web", "builder"), "builder"),
            (("laptop", "desktop", "deploy"), "deploy"),
        ]
    );
}

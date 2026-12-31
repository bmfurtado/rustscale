//! Official Tailscale clients logging in interactively: through Dex, a
//! real OpenID Connect provider, and by an administrator's approval.
//!
//! The test plays the user's browser, so it can also do what a careless
//! or hostile user would: stop before confirming, or sign in as someone
//! who is not allowed.
//!
//! Run with: cargo test -p rustscale-server -- --ignored

// The clients relay through the server's own relay.
#![cfg(feature = "derp-server")]

use std::path::Path;
use std::time::{Duration, Instant};

use rustscale_harness::{
    Browser, Dex, EmbeddedRelay, Headscale, Network, Page, RustscaleProcess, TailscaleNode,
    free_port, require_docker,
};

struct Setup {
    _relay: EmbeddedRelay,
    dex: Dex,
    server: RustscaleProcess,
    // Last, because Docker keeps a network that a container is still on.
    net: Network,
}

/// Dex, and a rustscale server with its own relay that logs users in
/// through Dex.
/// `config` is extra server configuration; `oidc` extends `[oidc]`.
fn setup(config: &str, oidc: &str) -> Setup {
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let port = free_port().unwrap();
    let callback = format!("http://host.docker.internal:{port}/oidc/callback");
    // rustscale runs on this machine, so Dex's issuer is a loopback URL.
    let dex = Dex::start(&net, "127.0.0.1", &callback).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let extra = format!(
        "{config}\n{}\n{}",
        relay.rustscale_config(),
        dex.rustscale_config(oidc)
    );
    let server = RustscaleProcess::start_on(bin, port, &extra).unwrap();
    Setup {
        net,
        _relay: relay,
        dex,
        server,
    }
}

fn browser() -> Browser {
    Browser::new(&["host.docker.internal"]).unwrap()
}

impl Setup {
    fn start_login(&self, node: &TailscaleNode) -> String {
        // By address, so that the client can log in again right away: it
        // redials a server with a name on port 443 only, if it dialled it
        // less than two minutes before, and the test server does not
        // listen there.
        let login_server = node.with_address(&self.server.login_server()).unwrap();
        let url = node
            .start_login(&login_server, Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", self.server.logs()));
        let prefix = format!("{}/register/", self.server.login_server());
        assert!(url.starts_with(&prefix), "{url}");
        url
    }

    /// Sign in at Dex as `email` and stop at the confirmation page.
    fn sign_in(&self, browser: &Browser, url: &str, email: &str) -> Page {
        self.dex.log_in(browser, url, email).unwrap_or_else(|e| {
            panic!(
                "{e:#}\nServer log:\n{}\nDex log:\n{}",
                self.server.logs(),
                self.dex.logs()
            )
        })
    }

    /// The whole login a user does: sign in, then confirm the device.
    fn log_in(&self, node: &TailscaleNode, email: &str) {
        let url = self.start_login(node);
        let browser = browser();
        let page = self.sign_in(&browser, &url, email);
        assert_eq!(page.status, 200, "{}", page.body);
        assert!(page.body.contains(email), "{}", page.body);
        assert!(page.body.contains(node.hostname()), "{}", page.body);
        let done = browser.confirm_device(&page).unwrap();
        assert_eq!(done.status, 200, "{}", done.body);
        node.wait_running(Duration::from_secs(60))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", self.server.logs()));
    }

    fn node<'a>(&self, nodes: &'a [serde_json::Value], hostname: &str) -> &'a serde_json::Value {
        nodes
            .iter()
            .find(|n| n["hostname"] == hostname)
            .unwrap_or_else(|| panic!("no node {hostname} in {nodes:?}"))
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn oidc_login_registers_a_node_that_reaches_its_peers() {
    require_docker!();
    let s = setup("", "");
    s.server.create_user("ops").unwrap();
    let key = s.server.create_auth_key("ops", &[]).unwrap();
    let a = TailscaleNode::start(&s.net, "node-a").unwrap();
    let b = TailscaleNode::start(&s.net, "node-b").unwrap();
    let up = a
        .up(&s.server.login_server(), &key, Duration::from_secs(60))
        .unwrap();
    assert!(up.success, "{}", up.output);

    s.log_in(&b, "alice@example.com");

    // The client shows the account the provider reported.
    let (login_name, display_name) = b.account().unwrap();
    assert_eq!(login_name, "alice@example.com");
    assert_eq!(display_name, "alice");

    // It is an ordinary node: it sees and reaches the key-registered one.
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let out = b
        .ping(&a.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", s.server.logs()));
    assert!(out.contains("pong"), "{out}");
    // The peer sees whose node it is.
    let status = a.status().unwrap();
    let logins: Vec<_> = status["User"]
        .as_object()
        .unwrap()
        .values()
        .map(|u| u["LoginName"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        logins.contains(&"alice@example.com".to_owned()),
        "{logins:?}"
    );

    // The server recorded the identity by issuer and subject, and gave
    // both nodes an expiry.
    let users = s.server.users().unwrap();
    let alice = users
        .iter()
        .find(|u| u["email"] == "alice@example.com")
        .unwrap_or_else(|| panic!("{users:?}"));
    assert_eq!(alice["provider"]["issuer"], s.dex.issuer(), "{alice}");
    assert!(alice["provider"]["subject"].is_string(), "{alice}");
    let nodes = s.server.nodes().unwrap();
    assert!(s.node(&nodes, "node-b")["key_expiry"].is_string());
    assert!(s.node(&nodes, "node-a")["key_expiry"].is_string());
    let self_expiry = b.status().unwrap()["Self"]["KeyExpiry"].clone();
    assert!(self_expiry.is_string(), "{self_expiry}");

    // A second device of the same person joins the same user.
    let c = TailscaleNode::start(&s.net, "node-c").unwrap();
    s.log_in(&c, "alice@example.com");
    let nodes = s.server.nodes().unwrap();
    assert_eq!(nodes.len(), 3);
    assert_eq!(s.server.users().unwrap().len(), 2);
    assert_eq!(c.account().unwrap().0, "alice@example.com");
}

/// Two providers side by side: the person is asked which one, and the
/// same address at both is two users.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn with_two_providers_people_choose_and_each_signs_in_its_own_users() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let port = free_port().unwrap();
    let base = format!("http://host.docker.internal:{port}");
    let staff = Dex::start(&net, "127.0.0.1", &format!("{base}/oidc/callback")).unwrap();
    let callback = format!("{base}/login/partners/callback");
    let partners = Dex::start(&net, "127.0.0.1", &callback).unwrap();
    let config = format!(
        "{}\n{}\n{}",
        relay.rustscale_config(),
        staff.rustscale_config("title = \"Staff\""),
        partners.rustscale_named_config("partners", "title = \"Partner Ltd\""),
    );
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start_on(bin, port, &config).unwrap();
    let partners_issuer = partners.issuer().to_owned();
    let s = Setup {
        _relay: relay,
        dex: staff,
        server,
        net,
    };

    for (hostname, provider, dex) in [
        ("node-a", "oidc", &s.dex),
        ("node-b", "partners", &partners),
    ] {
        let node = TailscaleNode::start(&s.net, hostname).unwrap();
        let url = s.start_login(&node);
        let browser = browser();
        let choice = browser.get(&url).unwrap();
        assert_eq!(choice.status, 200, "{}", choice.body);
        for link in [
            "<a href=\"?provider=oidc\">Sign in with Staff</a>",
            "<a href=\"?provider=partners\">Sign in with Partner Ltd</a>",
        ] {
            assert!(choice.body.contains(link), "{}", choice.body);
        }
        let page = dex
            .log_in(
                &browser,
                &format!("{url}?provider={provider}"),
                "alice@example.com",
            )
            .unwrap_or_else(|e| panic!("{e:#}\nServer log:\n{}", s.server.logs()));
        let done = browser.confirm_device(&page).unwrap();
        assert_eq!(done.status, 200, "{}", done.body);
        node.wait_running(Duration::from_secs(60))
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", s.server.logs()));
    }

    let users = s.server.users().unwrap();
    let mut issuers: Vec<_> = (users.iter())
        .map(|user| user["provider"]["issuer"].as_str().unwrap())
        .collect();
    let mut expected = [s.dex.issuer(), &partners_issuer];
    issuers.sort_unstable();
    expected.sort_unstable();
    assert_eq!(issuers, expected, "{users:?}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn groups_at_the_provider_give_roles_the_policy_follows() {
    require_docker!();
    let oidc = format!(
        "scope = [\"openid\", \"profile\", \"email\", \"groups\"]\n\
         role_groups = {{ admin = [\"{}\"] }}",
        Dex::ALICE_GROUP
    );
    let s = setup("", &oidc);
    s.server.create_user("ops").unwrap();
    s.server
        .set_policy(
            r#"{
                "tagOwners": {"tag:web": []},
                "acls": [
                    {"action": "accept", "src": ["autogroup:admin"], "dst": ["tag:web:8080"]},
                ],
            }"#,
        )
        .unwrap();
    let key = s
        .server
        .create_auth_key("ops", &["--tag", "tag:web"])
        .unwrap();
    let web = TailscaleNode::start(&s.net, "web").unwrap();
    let up = web
        .up(&s.server.login_server(), &key, Duration::from_secs(60))
        .unwrap();
    assert!(up.success, "{}", up.output);
    let web_ip = web.ipv4().unwrap();
    web.serve_greeting(8080, "open").unwrap();
    let wait = Duration::from_secs(30);
    let reach = |from: &TailscaleNode| from.read_greeting(&web_ip, 8080, Duration::from_secs(10));
    let context = || format!("Server log:\n{}", s.server.logs());
    let role_of = |email: &str| {
        let users = s.server.users().unwrap();
        let user = users.iter().find(|u| u["email"] == email);
        user.unwrap_or_else(|| panic!("{users:?}"))["role"].clone()
    };

    // Alice is in the group that makes an admin, bob in none: her
    // laptop reaches what the policy opens to admins, his does not.
    let laptop = TailscaleNode::start(&s.net, "laptop").unwrap();
    let phone = TailscaleNode::start(&s.net, "phone").unwrap();
    s.log_in(&laptop, "alice@example.com");
    s.log_in(&phone, "bob@example.com");
    assert_eq!(role_of("alice@example.com"), "admin", "{}", context());
    assert_eq!(role_of("bob@example.com"), "member", "{}", context());
    laptop
        .wait_for_peer_names(&["web"], wait)
        .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    assert_eq!(
        reach(&laptop).unwrap_or_else(|e| panic!("{e}\n{}", context())),
        "open"
    );
    phone.wait_for_peer_names(&[], wait).unwrap();
    assert!(reach(&phone).is_err());

    // Roles set by hand last until the next login, which sets them
    // from the groups again: bob's promotion and alice's demotion both
    // end when each logs in on another device.
    for (user, role) in [
        ("alice@example.com", "member"),
        ("bob@example.com", "admin"),
    ] {
        s.server
            .admin(&["users", "set-role", user, role])
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    }
    phone
        .wait_for_peer_names(&["web"], wait)
        .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    laptop.wait_for_peer_names(&[], wait).unwrap();
    let tablet = TailscaleNode::start(&s.net, "tablet").unwrap();
    let watch = TailscaleNode::start(&s.net, "watch").unwrap();
    s.log_in(&tablet, "alice@example.com");
    s.log_in(&watch, "bob@example.com");
    assert_eq!(role_of("alice@example.com"), "admin", "{}", context());
    assert_eq!(role_of("bob@example.com"), "member", "{}", context());
    // The devices that were already connected follow, without logging
    // in again themselves. Each also sees its user's new device: a
    // user's own devices are listed to each other whatever the rules.
    laptop
        .wait_for_peer_names(&["tablet", "web"], wait)
        .unwrap_or_else(|e| panic!("{e}\n{}", context()));
    phone.wait_for_peer_names(&["watch"], wait).unwrap();
    assert!(reach(&phone).is_err());
    assert_eq!(
        reach(&tablet).unwrap_or_else(|e| panic!("{e}\n{}", context())),
        "open"
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn signing_in_is_not_enough_without_being_allowed_and_confirming() {
    require_docker!();
    let s = setup("", "allowed_users = [\"alice@example.com\"]");
    let a = TailscaleNode::start(&s.net, "node-a").unwrap();
    let url = s.start_login(&a);

    // Bob authenticates fine at the provider but is not on the list.
    let page = s.sign_in(&browser(), &url, "bob@example.com");
    assert_eq!(page.status, 403, "{}", page.body);
    assert!(page.body.contains("not allowed"), "{}", page.body);

    // Someone who only has the link, and no login, gets no further than
    // the provider's login form, whatever they ask for.
    let stranger = browser();
    let confirm = stranger.get(&format!("{url}/confirm")).unwrap();
    assert_eq!(confirm.status, 404, "{}", confirm.body);
    let forged = stranger
        .post_form(&format!("{url}/confirm"), &[("csrf", "0")])
        .unwrap();
    assert_eq!(forged.status, 404);

    // Alice signs in with the same link but does not confirm.
    let alice = browser();
    let page = s.sign_in(&alice, &url, "alice@example.com");
    assert_eq!(page.status, 200, "{}", page.body);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(a.backend_state().unwrap(), "NeedsLogin");
    assert!(s.server.nodes().unwrap().is_empty());
    assert!(s.server.users().unwrap().is_empty());

    // Another browser cannot press the button for her.
    let other = browser();
    let csrf = page.field("csrf").unwrap();
    let stolen = other.post_form(&page.url, &[("csrf", &csrf)]).unwrap();
    assert_eq!(stolen.status, 404);
    assert!(s.server.nodes().unwrap().is_empty());

    // She confirms, and the waiting client comes up without being asked
    // to do anything else.
    let done = alice.confirm_device(&page).unwrap();
    assert_eq!(done.status, 200, "{}", done.body);
    a.wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", s.server.logs()));
    assert_eq!(a.account().unwrap().0, "alice@example.com");

    // The link is spent.
    let again = browser().get(&url).unwrap();
    assert_eq!(again.status, 404, "{}", again.body);
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn an_expired_node_is_cut_off_until_its_user_logs_in_again() {
    require_docker!();
    // Long enough to log in and to be seen by the other node.
    let s = setup("[node]\nexpiry = \"30s\"", "");
    s.server.create_user("ops").unwrap();
    // The other node is tagged, so that its key does not run out too.
    s.server
        .set_policy(
            r#"{
                "tagOwners": {"tag:server": []},
                "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
            }"#,
        )
        .unwrap();
    let key = s
        .server
        .create_auth_key("ops", &["--tag", "tag:server"])
        .unwrap();
    let a = TailscaleNode::start(&s.net, "node-a").unwrap();
    let b = TailscaleNode::start(&s.net, "node-b").unwrap();
    let up = a
        .up(&s.server.login_server(), &key, Duration::from_secs(60))
        .unwrap();
    assert!(up.success, "{}", up.output);
    s.log_in(&b, "alice@example.com");
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let address = b.ipv4().unwrap();
    let first = s.server.nodes().unwrap();
    let first = s.node(&first, "node-b").clone();

    // The key runs out: the client notices by itself and asks to log in,
    // and its peer lists it as expired and offline. The tagged node
    // stays up.
    b.wait_for_state("NeedsLogin", Duration::from_secs(65))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", s.server.logs()));
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let peer = a.peer("node-b").unwrap().expect("node-b is listed");
        if peer["Expired"] == true && peer["Online"] != true {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "node-a still lists the expired peer as usable: {peer:#}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(a.backend_state().unwrap(), "Running");

    // Logging in again brings back the same node with the same address
    // and a later expiry.
    s.log_in(&b, "alice@example.com");
    assert_eq!(b.ipv4().unwrap(), address);
    let nodes = s.server.nodes().unwrap();
    assert_eq!(nodes.len(), 2, "{nodes:?}");
    let renewed = s.node(&nodes, "node-b");
    assert_eq!(renewed["id"], first["id"]);
    assert_ne!(renewed["key_expiry"], first["key_expiry"]);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let out = a.ping(&address).unwrap();
    assert!(out.contains("pong"), "{out}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn without_a_provider_an_administrator_approves_the_login() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    server.create_user("alice").unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let url = a
        .start_login(&server.login_server(), Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));

    // The page tells the user what the administrator has to run.
    let page = browser().get(&url).unwrap();
    assert_eq!(page.status, 200, "{}", page.body);
    let key = url.rsplit('/').next().unwrap();
    assert!(
        page.body.contains(&format!(
            "rustscale nodes register --user USERNAME --key {key}"
        )),
        "{}",
        page.body
    );
    assert!(page.body.contains("node-a"), "{}", page.body);
    assert_eq!(a.backend_state().unwrap(), "NeedsLogin");

    assert!(server.register_node("nobody", &url).is_err());
    let node = server.register_node("alice", &url).unwrap();
    assert_eq!(node["hostname"], "node-a");
    a.wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert_eq!(a.account().unwrap().0, "alice@local");
    assert_eq!(a.ipv4().unwrap(), "100.64.0.1");
    // The key worked once.
    assert!(server.register_node("alice", &url).is_err());
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_server_started_without_its_oidc_provider_has_an_administrator_approve_logins() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    // Nobody listens at the issuer.
    let oidc = |extra: &str| {
        format!(
            "{}\n[oidc]\nissuer = \"http://127.0.0.1:9\"\nclient_id = \"rustscale\"\n\
             client_secret = \"s\"\n{extra}",
            relay.rustscale_config()
        )
    };
    let refused = RustscaleProcess::start(bin, &oidc("")).unwrap_err();
    assert!(!format!("{refused:#}").contains("listening"), "{refused:#}");

    let server =
        RustscaleProcess::start(bin, &oidc("only_start_if_oidc_is_available = false\n")).unwrap();
    assert!(
        server.logs().contains("OIDC login is not available"),
        "{}",
        server.logs()
    );
    server.create_user("alice").unwrap();

    // A login goes the way it does on a server without `[oidc]`: to a
    // page that waits for the administrator, not to the provider.
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let url = a
        .start_login(&server.login_server(), Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let page = browser().get(&url).unwrap();
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains("rustscale nodes register"),
        "{}",
        page.body
    );
    let node = server.register_node("alice", &url).unwrap();
    assert_eq!(node["hostname"], "node-a");
    a.wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert_eq!(a.account().unwrap().0, "alice@local");
}

/// A login held under a check rule goes through once the owner of the
/// connecting device has signed in at the provider and confirmed it.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn an_ssh_check_is_answered_by_signing_in_again_as_the_devices_owner() {
    require_docker!();
    // Dex does not say when a person signed in.
    let s = setup("", "require_auth_time = false");
    s.server
        .set_policy(
            r#"{
                "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
                "ssh": [{
                    "action": "check", "src": ["autogroup:member"],
                    "dst": ["autogroup:self"], "users": ["root"], "checkPeriod": "always",
                }],
            }"#,
        )
        .unwrap();
    let laptop = TailscaleNode::start_with_ssh(&s.net, "laptop").unwrap();
    let desk = TailscaleNode::start_with_ssh(&s.net, "desk").unwrap();
    s.log_in(&laptop, "alice@example.com");
    s.log_in(&desk, "alice@example.com");
    desk.enable_ssh()
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", s.server.logs()));
    let wait = Duration::from_secs(30);
    laptop.wait_for_peer_names(&["desk"], wait).unwrap();
    let context = || {
        format!(
            "Server log:\n{}\ndesk log:\n{}",
            s.server.logs(),
            desk.container().logs()
        )
    };

    // Log in as root on the desk. `decide` is handed the link the
    // person is shown once the desk holds the connection.
    let login = |decide: &dyn Fn(&str)| {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let out = std::thread::scope(|scope| {
                let login = scope
                    .spawn(|| laptop.ssh_output("root", "desk", "whoami", Duration::from_secs(60)));
                // The desk's SSH server may not be up yet, or not have
                // its rules: then the login ends by itself and is tried
                // again.
                let id = loop {
                    let listed = s.server.admin(&["ssh-checks", "list"]).unwrap();
                    if let Some(check) = listed.as_array().and_then(|checks| checks.first()) {
                        assert_eq!(check["user"], "alice@example.com", "{check}");
                        break Some(check["id"].as_str().unwrap().to_owned());
                    }
                    if login.is_finished() {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                };
                if let Some(id) = &id {
                    decide(&format!("{}/ssh/check/{id}", s.server.login_server()));
                }
                (id, login.join().unwrap().unwrap())
            });
            match out {
                (Some(id), out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
                    assert!(stderr.contains(&id), "{stderr:?} does not show the link");
                    break (
                        out.status.success(),
                        String::from_utf8_lossy(&out.stdout).trim().to_owned(),
                        stderr,
                    );
                }
                (None, out) => {
                    assert!(
                        Instant::now() < deadline,
                        "the desk never asked about the connection: {out:?}\n{}",
                        context()
                    );
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
    };
    let answer = |page: &Page, browser: &Browser, decision: &str| {
        let csrf = page.field("csrf").unwrap();
        let done = browser
            .post_form(&page.url, &[("csrf", &csrf), ("decision", decision)])
            .unwrap();
        assert_eq!(done.status, 200, "{}", done.body);
    };

    // Alice signs in again, is shown the connection, and lets it in.
    let (success, stdout, stderr) = login(&|link| {
        let browser = browser();
        let page = s.sign_in(&browser, link, "alice@example.com");
        assert_eq!(page.status, 200, "{}", page.body);
        assert!(page.url.ends_with("/confirm"), "{}", page.url);
        for shown in ["alice@example.com", "laptop", "desk", "root"] {
            assert!(page.body.contains(shown), "{shown}: {}", page.body);
        }
        answer(&page, &browser, "allow");
    });
    assert!(success, "{stderr}\n{}", context());
    assert_eq!(stdout, "root");

    // Bob signing in for her connection decides nothing: he is told it
    // is not his, and the connection keeps waiting until she refuses it.
    let (success, stdout, stderr) = login(&|link| {
        let page = s.sign_in(&browser(), link, "bob@example.com");
        assert_eq!(page.status, 403, "{}", page.body);
        assert!(!page.body.contains("laptop"), "{}", page.body);
        let waiting = s.server.admin(&["ssh-checks", "list"]).unwrap();
        assert_eq!(waiting.as_array().map(Vec::len), Some(1), "{waiting}");

        let browser = browser();
        let page = s.sign_in(&browser, link, "alice@example.com");
        answer(&page, &browser, "refuse");
    });
    assert!(!success, "logged in as {stdout:?}\n{}", context());
    assert!(
        stderr.contains("The connection was not approved."),
        "{stderr:?}"
    );
}

/// A login held under a check rule is let in once the device's owner has
/// signed in at the provider and confirmed, and turned away once it is
/// refused, on each server. Headscale has no page to refuse on, so
/// there the refusal is its administrator's.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn an_ssh_check_answered_at_the_provider_ends_as_on_headscale() {
    require_docker!();
    let policy = r#"{
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
        "ssh": [{
            "action": "check", "src": ["autogroup:member"],
            "dst": ["autogroup:self"], "users": ["root"], "checkPeriod": "always",
        }],
    }"#;
    // Each login as root on the desk, by whether it is to be let in:
    // whether it was held for an answer, and who it ran as if it went
    // through.
    type Outcomes = Vec<(bool, (bool, Option<String>))>;
    let outcomes = |laptop: &TailscaleNode,
                    desk: &TailscaleNode,
                    decide: &dyn Fn(&str, bool),
                    context: &dyn Fn() -> String|
     -> Outcomes {
        let wait = Duration::from_secs(30);
        desk.enable_ssh()
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
        laptop
            .wait_for_peer_names(&["desk"], wait)
            .unwrap_or_else(|e| panic!("{e}\n{}", context()));
        let mut seen = Vec::new();
        for allow in [true, false] {
            // The desk's SSH server may not be up yet, or not have its
            // rules: then the login ends by itself, neither held nor
            // let in, and is tried again.
            let deadline = Instant::now() + Duration::from_secs(60);
            let login = loop {
                let login = laptop
                    .ssh_held("root", "desk", "whoami", Duration::from_secs(60), &|link| {
                        decide(link, allow)
                    })
                    .unwrap_or_else(|e| panic!("{e}\n{}", context()));
                if login.link.is_some() || login.success {
                    break login;
                }
                assert!(
                    Instant::now() < deadline,
                    "the desk never held the login: {login:?}\n{}",
                    context()
                );
                std::thread::sleep(Duration::from_millis(500));
            };
            seen.push((
                allow,
                (
                    login.link.is_some(),
                    login.success.then(|| login.stdout.trim().to_owned()),
                ),
            ));
        }
        seen
    };

    let on_rustscale = {
        // Dex does not say when a person signed in.
        let s = setup("", "require_auth_time = false");
        s.server.set_policy(policy).unwrap();
        let laptop = TailscaleNode::start_with_ssh(&s.net, "laptop").unwrap();
        let desk = TailscaleNode::start_with_ssh(&s.net, "desk").unwrap();
        s.log_in(&laptop, "alice@example.com");
        s.log_in(&desk, "alice@example.com");
        outcomes(
            &laptop,
            &desk,
            &|link, allow| {
                let browser = browser();
                let page = s.sign_in(&browser, link, "alice@example.com");
                assert_eq!(page.status, 200, "{}", page.body);
                let csrf = page.field("csrf").unwrap();
                let decision = if allow { "allow" } else { "refuse" };
                let done = browser
                    .post_form(&page.url, &[("csrf", &csrf), ("decision", decision)])
                    .unwrap();
                assert_eq!(done.status, 200, "{}", done.body);
            },
            &|| format!("Server log:\n{}", s.server.logs()),
        )
    };

    let on_headscale = {
        let net = Network::create().unwrap();
        let port = Headscale::oidc_port().unwrap();
        let dex = Dex::start(&net, Dex::ALIAS, &Headscale::oidc_callback(port)).unwrap();
        let hs = Headscale::start_with_oidc_and_policy(&net, port, &dex, Some(policy)).unwrap();
        let browser = || Browser::new(&[Headscale::ALIAS, Dex::ALIAS]).unwrap();
        let laptop = TailscaleNode::start_with_ssh(&net, "laptop").unwrap();
        let desk = TailscaleNode::start_with_ssh(&net, "desk").unwrap();
        for node in [&laptop, &desk] {
            let url = node
                .start_login(&hs.login_server(), Duration::from_secs(30))
                .unwrap();
            let browser = browser();
            let page = dex.log_in(&browser, &url, "alice@example.com").unwrap();
            let done = hs.confirm_device(&browser, &page).unwrap();
            assert_eq!(done.status, 200, "{}", done.body);
            node.wait_running(Duration::from_secs(60))
                .unwrap_or_else(|e| panic!("{e}\n{}", hs.logs()));
        }
        outcomes(
            &laptop,
            &desk,
            &|link, allow| {
                if !allow {
                    hs.decide_auth(link, false)
                        .unwrap_or_else(|e| panic!("{e}\n{}", hs.logs()));
                    return;
                }
                let browser = browser();
                let page = dex
                    .log_in(&browser, link, "alice@example.com")
                    .unwrap_or_else(|e| panic!("{e:#}\n{}", hs.logs()));
                // Headscale's release takes the sign-in itself as the
                // answer; later versions ask on a page first.
                let done = if page.url.contains("/register/confirm/") {
                    hs.confirm_device(&browser, &page)
                        .unwrap_or_else(|e| panic!("{e:#}\n{}", hs.logs()))
                } else {
                    page
                };
                assert_eq!(done.status, 200, "{}\n{}", done.body, hs.logs());
            },
            &|| format!("Headscale log:\n{}", hs.logs()),
        )
    };

    assert_eq!(on_rustscale, on_headscale);
    // And what both did is what the policy says.
    assert_eq!(
        on_rustscale,
        [
            (true, (true, Some("root".to_owned()))),
            (false, (true, None)),
        ]
    );
}

/// What a client reports about itself after an OIDC login, in a form
/// that can be compared between control servers.
fn observed(node: &TailscaleNode) -> serde_json::Value {
    let status = node.status().unwrap();
    let (login_name, display_name) = node.account().unwrap();
    serde_json::json!({
        "state": status["BackendState"],
        "login_name": login_name,
        "display_name": display_name,
        "users_known": status["User"].as_object().map(|u| u.len()),
        "key_expires": status["Self"]["KeyExpiry"].is_string(),
        "online": status["Self"]["Online"],
    })
}

/// The subject in Headscale's provider id, which is the issuer, a slash
/// and the subject in one string.
fn headscale_subject<'a>(user: &'a serde_json::Value, issuer: &str) -> &'a str {
    let id = user["provider_id"].as_str().unwrap_or_default();
    id.strip_prefix(issuer)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or_else(|| panic!("{id} does not start with {issuer}/"))
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn oidc_login_looks_the_same_to_a_client_as_on_headscale() {
    require_docker!();
    // The same Dex user logs a client in on each server.
    let s = setup("", "");
    let ours = TailscaleNode::start(&s.net, "node-a").unwrap();
    s.log_in(&ours, "alice@example.com");

    let port = Headscale::oidc_port().unwrap();
    let dex = Dex::start(&s.net, Dex::ALIAS, &Headscale::oidc_callback(port)).unwrap();
    let hs = Headscale::start_with_oidc(&s.net, port, &dex).unwrap();
    let theirs = TailscaleNode::start(&s.net, "node-a").unwrap();
    let url = theirs
        .start_login(&hs.login_server(), Duration::from_secs(30))
        .unwrap();
    let browser = Browser::new(&[Headscale::ALIAS, Dex::ALIAS]).unwrap();
    let page = dex.log_in(&browser, &url, "alice@example.com").unwrap();
    let done = hs.confirm_device(&browser, &page).unwrap();
    assert_eq!(done.status, 200, "{}", done.body);
    theirs
        .wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\n{}", hs.logs()));

    assert_eq!(observed(&ours), observed(&theirs));

    // Both servers file the user under the issuer and the same subject,
    // so the users of a Headscale database can be told who they are here.
    let our_users = s.server.users().unwrap();
    let their_users = hs.users().unwrap();
    assert_eq!((our_users.len(), their_users.len()), (1, 1));
    assert_eq!(our_users[0]["provider"]["issuer"], s.dex.issuer());
    assert_eq!(
        our_users[0]["provider"]["subject"],
        headscale_subject(&their_users[0], dex.issuer()),
    );
    assert_eq!(our_users[0]["email"], their_users[0]["email"]);
    assert_eq!(our_users[0]["name"], their_users[0]["name"]);
    assert_eq!(our_users[0]["display_name"], their_users[0]["display_name"]);
}

/// The admin console's sign-in against a real provider: an administrator
/// by the provider's groups gets a session without owning a device, a
/// member gets none, and the command line ends a session and signs a
/// local user in.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn an_administrator_signs_in_to_the_console_through_the_provider() {
    require_docker!();
    let oidc = format!(
        "scope = [\"openid\", \"profile\", \"email\", \"groups\"]\n\
         role_groups = {{ admin = [\"{}\"] }}",
        Dex::ALICE_GROUP
    );
    let s = setup("", &oidc);
    let base = s.server.login_server();
    let context = || format!("Server log:\n{}", s.server.logs());
    let session = |browser: &Browser| {
        let page = browser.get(&format!("{base}/admin/api/session")).unwrap();
        let body = serde_json::from_str::<serde_json::Value>(&page.body);
        (page.status, body.unwrap_or_default())
    };

    // Nobody is signed in, and nobody is a user yet.
    let alice = browser();
    assert_eq!(session(&alice).0, 401);
    assert!(s.server.users().unwrap().is_empty());

    // Alice is in the group that makes an admin. Signing in takes her
    // to the console and makes her a user, though she owns no device.
    let page = s.sign_in(&alice, &format!("{base}/admin/login"), "alice@example.com");
    assert_eq!(page.status, 200, "{}\n{}", page.body, context());
    assert_eq!(page.url, format!("{base}/admin"));
    let (status, who) = session(&alice);
    assert_eq!(status, 200, "{who}\n{}", context());
    assert_eq!(who["user"]["login"], "alice@example.com");
    assert_eq!(who["user"]["role"], "admin");
    let users = s.server.users().unwrap();
    assert_eq!(users.len(), 1, "{users:?}");
    assert_eq!(users[0]["role"], "admin");
    assert!(s.server.nodes().unwrap().is_empty());

    // Bob is in no such group: no console, and no user either.
    let bob = browser();
    let page = s.sign_in(&bob, &format!("{base}/admin/login"), "bob@example.com");
    assert_eq!(page.status, 403, "{}", page.body);
    assert!(page.body.contains("bob@example.com"), "{}", page.body);
    assert!(page.body.contains("for administrators"), "{}", page.body);
    assert_eq!(session(&bob).0, 401);
    assert_eq!(s.server.users().unwrap().len(), 1);

    // A request that changes something needs the console's token.
    let logout = format!("{base}/admin/logout");
    let refused = alice.post_with_headers(&logout, &[]).unwrap();
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert_eq!(session(&alice).0, 200);

    // The command line shows her session and ends it.
    let sessions = s.server.admin(&["web", "sessions", "list"]).unwrap();
    let sessions = sessions.as_array().unwrap();
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert_eq!(sessions[0]["user"], "alice@example.com");
    let id = sessions[0]["id"].to_string();
    s.server.admin(&["web", "sessions", "revoke", &id]).unwrap();
    assert_eq!(session(&alice).0, 401);

    // A local user has nowhere to sign in. A member among them gets no
    // link; with a role, the link signs a browser in, once.
    s.server.create_user("ops").unwrap();
    let no_link = s.server.admin(&["web", "login", "--user", "ops"]);
    let why = no_link.unwrap_err().to_string();
    assert!(why.contains("is a member"), "{why}");
    s.server
        .admin(&["users", "set-role", "ops", "auditor"])
        .unwrap();
    let link = s.server.admin(&["web", "login", "--user", "ops"]).unwrap();
    let url = link["url"].as_str().unwrap();
    assert!(
        url.starts_with(&format!("{base}/admin/login/link/")),
        "{url}"
    );
    let ops = browser();
    let shown = ops.get(url).unwrap();
    assert_eq!(shown.status, 200, "{}", shown.body);
    assert!(shown.body.contains("ops@local"), "{}", shown.body);
    assert_eq!(session(&ops).0, 401);
    let done = ops.post_form(url, &[]).unwrap();
    assert_eq!(
        (done.status, done.url.as_str()),
        (200, &*format!("{base}/admin"))
    );
    let (status, who) = session(&ops);
    assert_eq!(status, 200, "{who}");
    assert_eq!(
        (&who["user"]["login"], &who["user"]["role"]),
        (&"ops@local".into(), &"auditor".into())
    );
    let spent = browser().post_form(url, &[]).unwrap();
    assert_eq!(spent.status, 404, "{}", spent.body);

    // Signing out with the console's token ends the session.
    let csrf = who["csrf"].as_str().unwrap();
    let out = ops
        .post_with_headers(&logout, &[("x-rustscale-csrf", csrf)])
        .unwrap();
    assert_eq!(out.status, 204, "{}", out.body);
    assert_eq!(session(&ops).0, 401);
}

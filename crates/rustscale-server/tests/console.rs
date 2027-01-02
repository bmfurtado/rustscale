//! The admin console in a real browser: Chromium, driven by the scripts
//! in `web/e2e`, against the `rustscale` binary behind a proxy that serves HTTPS. What is
//! done to a machine there is checked on official Tailscale clients.
//!
//! It needs the console built into the binary (`npm ci && npm run build`
//! in `web/` before `cargo build`), Node, Playwright's Chromium, and
//! Docker.
//! Where one is missing the test is skipped with a message, unless
//! `RUSTSCALE_REQUIRE_CONSOLE` is set, as it is in CI: there a missing
//! piece is a failure.
//!
//! Run with: cargo test -p rustscale-server --test console -- --ignored

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rustscale_harness::{
    Nameserver, Network, RustscaleProcess, TailscaleNode, require_docker, start_relay,
};
use serde_json::json;

fn web_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web")
}

/// Why the browser test cannot run here, if it cannot.
fn missing() -> Option<String> {
    if !cfg!(feature = "web-ui") {
        return Some("rustscale is built without the `web-ui` feature".into());
    }
    // The binary embeds `web/dist` as it is when cargo builds it.
    if !web_dir().join("dist/index.html").is_file() {
        return Some("the console is not built: run `npm ci && npm run build` in web/".into());
    }
    if !web_dir().join("node_modules/playwright").is_dir() {
        return Some("web/node_modules is missing: run `npm ci` in web/".into());
    }
    if Command::new("node").arg("--version").output().is_err() {
        return Some("node is not installed".into());
    }
    None
}

/// Skip, or fail where the console is required.
macro_rules! require {
    ($missing:expr) => {
        if let Some(why) = $missing {
            if std::env::var_os("RUSTSCALE_REQUIRE_CONSOLE").is_some() {
                panic!("the console test cannot run: {why}");
            }
            eprintln!("skipping: {why}");
            return;
        }
    };
}

/// Has the tests of this file take turns. Chromium drops the requests
/// under way when the machine's network changes, as it does when another
/// test starts or removes a container.
fn alone() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    // A test that failed has had its turn as well.
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The machine's network as far as Chromium notices it: its interfaces
/// and their addresses.
fn network() -> (Vec<OsString>, String, String) {
    let entries = std::fs::read_dir("/sys/class/net").into_iter().flatten();
    let mut interfaces: Vec<_> = entries.flatten().map(|entry| entry.file_name()).collect();
    interfaces.sort();
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    (
        interfaces,
        read("/proc/net/fib_trie"),
        read("/proc/net/if_inet6"),
    )
}

/// Waits until the network has stopped changing. Docker is done with a
/// container before the kernel is: interfaces go a moment later, and a
/// new one's IPv6 address is tried out for a second or two before it is
/// in use. Gives up after a while, for a machine whose network is never
/// quiet for reasons of its own.
fn wait_for_a_quiet_network() {
    const QUIET: Duration = Duration::from_secs(1);
    let give_up = Instant::now() + Duration::from_secs(15);
    let mut last = network();
    let mut since = Instant::now();
    while since.elapsed() < QUIET && Instant::now() < give_up {
        std::thread::sleep(Duration::from_millis(100));
        let now = network();
        // The fifth column has the address's flags; 0x40 is tentative.
        let tentative = now.2.lines().any(|line| {
            let flags = line.split_whitespace().nth(4);
            flags
                .and_then(|flags| u32::from_str_radix(flags, 16).ok())
                .is_some_and(|flags| flags & 0x40 != 0)
        });
        if tentative || now != last {
            last = now;
            since = Instant::now();
        }
    }
}

/// A new one-time link that signs `user` in.
fn link(server: &RustscaleProcess, user: &str) -> String {
    let link = server.admin(&["web", "login", "--user", user]).unwrap();
    link["url"].as_str().unwrap().to_owned()
}

/// Run `web/e2e/<script>` in the browser, signing in as `user` with
/// `link`. Returns why it cannot run here, if it cannot, and panics if
/// the browser did not see what it should.
fn drive(
    server: &RustscaleProcess,
    script: &str,
    user: &str,
    link: &str,
    env: &[(&str, &str)],
) -> Option<String> {
    wait_for_a_quiet_network();
    // `CONSOLE_CHROMIUM`, if set, reaches the script as it is.
    let out = Command::new("node")
        .arg(web_dir().join("e2e").join(script))
        .env("CONSOLE_URL", server.login_server())
        .env("CONSOLE_LINK", link)
        .env("CONSOLE_LOGIN", user)
        .envs(env.iter().copied())
        .output()
        .expect("running node");
    outcome(server, &out)
}

/// What a script came to: why it cannot run here, if it cannot. Panics
/// if the browser did not see what it should.
fn outcome(server: &RustscaleProcess, out: &Output) -> Option<String> {
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if said.contains("Executable doesn't exist") {
        return Some(format!("Playwright's Chromium is missing:\n{said}"));
    }
    assert!(
        out.status.success(),
        "the browser did not see what it should:\n{said}\nServer log:\n{}",
        server.logs()
    );
    None
}

#[test]
#[ignore = "needs docker, node and a browser; run in the integration CI job"]
fn a_person_signs_in_to_the_console_and_out_again_in_a_browser() {
    require!(missing());
    let _turn = alone();
    require_docker!();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    // No clients here, so no relays to fetch.
    let server = RustscaleProcess::start_behind_https(bin, "[derp]\nurls = []\n").unwrap();
    let base = server.login_server();
    assert!(base.starts_with("https://"), "{base}");

    server.create_user("erin").unwrap();
    server
        .admin(&["users", "set-role", "erin", "network-admin"])
        .unwrap();
    let first = link(&server, "erin");
    let sessions = || {
        let listed = server.admin(&["web", "sessions", "list"]).unwrap();
        listed.as_array().cloned().unwrap_or_default()
    };
    assert!(sessions().is_empty());

    let role = [("CONSOLE_ROLE", "Network admin")];
    require!(drive(&server, "console.mjs", "erin@local", &first, &role));
    // The browser signed out: the server holds no session of erin's, so
    // the click reached it and was let through.
    assert!(sessions().is_empty(), "{:?}", sessions());
    // And it had signed in: the link is spent.
    assert_ne!(link(&server, "erin"), first);
    let log = server.logs();
    assert!(log.contains("signed in to the console"), "{log}");
    // Signing out is recorded as the person's own doing.
    let signed_out = log.lines().any(|line| {
        line.contains("rustscale::audit")
            && line.contains("by=user:")
            && line.contains("action=\"web-session.delete\"")
    });
    assert!(signed_out, "{log}");
}

/// A provider may have the browser post its answer, from the provider's
/// site and so without the cookie that tells the browser is the one that
/// started the login.
#[test]
#[cfg(feature = "oidc")]
#[ignore = "needs docker, node and a browser; run in the integration CI job"]
fn a_person_signs_in_through_a_provider_that_posts_its_answer() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;

    require!(missing());
    let _turn = alone();
    require_docker!();
    wait_for_a_quiet_network();
    // The provider, which the server asks about itself as it starts, and
    // the browser that uses both.
    let mut script = Command::new("node")
        .arg(web_dir().join("e2e/form-post.mjs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("running node");
    let mut first = String::new();
    BufReader::new(script.stdout.as_mut().unwrap())
        .read_line(&mut first)
        .unwrap();
    let issuer = first.trim().strip_prefix("issuer ").unwrap_or_default();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!(
        "[derp]\nurls = []\n[oidc]\nissuer = {issuer:?}\nclient_id = \"rustscale\"\n\
         client_secret = \"secret\"\nrole_groups = {{ admin = [\"netops\"] }}\n\
         extra_params = {{ response_mode = \"form_post\" }}\n"
    );
    let server = RustscaleProcess::start_behind_https(bin, &config);
    if server.is_err() {
        script.kill().unwrap();
    }
    let server = server.unwrap();
    // The server came with a container, its proxy's.
    wait_for_a_quiet_network();
    let mut stdin = script.stdin.take().unwrap();
    writeln!(stdin, "{}", server.login_server()).unwrap();
    let out = script.wait_with_output().unwrap();
    require!(outcome(&server, &out));
    assert_eq!(server.users().unwrap()[0]["role"], "admin");
}

/// An administrator does everything the console offers to machines in
/// the browser, and the machines' own clients see each of it.
#[test]
#[ignore = "needs docker, node and a browser; run in the integration CI job"]
fn an_administrator_manages_machines_in_a_browser() {
    require!(missing());
    let _turn = alone();
    require_docker!();
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start_behind_https(bin, &relay.rustscale_config()).unwrap();
    for (name, role) in [("alice", "member"), ("erin", "admin"), ("ann", "auditor")] {
        server.create_user(name).unwrap();
        server.admin(&["users", "set-role", name, role]).unwrap();
    }
    server
        .set_policy(
            r#"{"tagOwners": {"tag:edge": []},
                "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#,
        )
        .unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let ca = server.ca_file().unwrap();
    let gateway = TailscaleNode::start_trusting(&net, "gateway", ca).unwrap();
    let joined = gateway.up(&server.login_server(), &key, Duration::from_secs(60));
    let joined = joined.unwrap();
    assert!(joined.success, "{}\n{}", joined.output, server.logs());
    gateway.set(&["--advertise-routes=10.33.0.0/16"]).unwrap();
    let approval = ["settings", "set", "--device-approval", "true"];
    server.admin(&approval).unwrap();
    let newcomer = TailscaleNode::start_trusting(&net, "newcomer", ca).unwrap();
    let up = newcomer.up(&server.login_server(), &key, Duration::from_secs(15));
    let up = up.unwrap();
    assert!(!up.success, "{}", up.output);
    assert_eq!(newcomer.backend_state().unwrap(), "NeedsMachineAuth");

    // Someone who may only look is offered nothing that changes.
    let look = [("CONSOLE_STEP", "look")];
    let ann = link(&server, "ann");
    require!(drive(&server, "machines.mjs", "ann@local", &ann, &look));
    assert_eq!(newcomer.backend_state().unwrap(), "NeedsMachineAuth");

    let manage = [("CONSOLE_STEP", "manage")];
    let erin = link(&server, "erin");
    require!(drive(&server, "machines.mjs", "erin@local", &erin, &manage));
    newcomer
        .wait_running(Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    // The newcomer's client sees its peer by the new name, with the
    // route, and with a key that does not expire.
    let peer = || {
        let status = newcomer.status().unwrap();
        let peers = status["Peer"].as_object().cloned().unwrap_or_default();
        peers.into_values().next().unwrap_or_default()
    };
    server.eventually(Duration::from_secs(30), || {
        let peer = peer();
        let name = peer["DNSName"].as_str().unwrap_or_default();
        (name.starts_with("office-router.")
            && peer["PrimaryRoutes"] == json!(["10.33.0.0/16"])
            && peer["KeyExpiry"].is_null())
        .then_some(())
        .ok_or_else(|| peer.to_string())
    });

    let remove = [("CONSOLE_STEP", "remove")];
    let erin = link(&server, "erin");
    require!(drive(&server, "machines.mjs", "erin@local", &erin, &remove));
    newcomer
        .wait_for_peer_names(&[], Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let nodes = server.nodes().unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    assert_eq!(nodes[0]["hostname"], "newcomer");

    // Asked to update, the client runs Tailscale's own updater, which is
    // kept from fetching anything.
    newcomer.block_host("pkgs.tailscale.com").unwrap();
    newcomer.set(&["--auto-update"]).unwrap();
    let cut_off = [("CONSOLE_STEP", "cut-off")];
    let erin = link(&server, "erin");
    require!(drive(
        &server,
        "machines.mjs",
        "erin@local",
        &erin,
        &cut_off
    ));
    let log = newcomer.container().logs();
    assert!(log.contains("c2n: POST /update"), "{log}");
    newcomer
        .wait_for_state("NeedsMachineAuth", Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert_eq!(server.nodes().unwrap()[0]["tags"], json!(["tag:edge"]));

    let expire = [("CONSOLE_STEP", "expire")];
    let erin = link(&server, "erin");
    require!(drive(&server, "machines.mjs", "erin@local", &erin, &expire));
    newcomer
        .wait_for_state("NeedsLogin", Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
}

/// The policy file written in the browser is the one official clients
/// live by, and a file that is wrong or was changed meanwhile is not
/// saved.
#[test]
#[ignore = "needs docker, node and a browser; run in the integration CI job"]
fn an_administrator_edits_the_policy_in_a_browser() {
    require!(missing());
    let _turn = alone();
    require_docker!();
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start_behind_https(bin, &relay.rustscale_config()).unwrap();
    for (name, role) in [
        ("alice", "member"),
        ("bob", "member"),
        ("nora", "network-admin"),
        ("ivan", "it-admin"),
    ] {
        server.create_user(name).unwrap();
        server.admin(&["users", "set-role", name, role]).unwrap();
    }
    let ca = server.ca_file().unwrap();
    // Of two users: the devices of one are shown to each other whatever
    // the policy says.
    let laptop = TailscaleNode::start_trusting(&net, "laptop", ca).unwrap();
    let desktop = TailscaleNode::start_trusting(&net, "desktop", ca).unwrap();
    for (node, user) in [(&laptop, "alice"), (&desktop, "bob")] {
        let key = server.create_auth_key(user, &[]).unwrap();
        let joined = node.up(&server.login_server(), &key, Duration::from_secs(60));
        let joined = joined.unwrap();
        assert!(joined.success, "{}\n{}", joined.output, server.logs());
    }
    laptop.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    // Nobody has set a file yet, and an IT admin can only read it.
    let read = [("CONSOLE_STEP", "read")];
    let ivan = link(&server, "ivan");
    require!(drive(&server, "policy.mjs", "ivan@local", &ivan, &read));
    assert_eq!(server.policy().unwrap(), None);

    // Under the file saved here no machine reaches another, so the
    // clients are told of no peers.
    let write = [("CONSOLE_STEP", "write")];
    let nora = link(&server, "nora");
    require!(drive(&server, "policy.mjs", "nora@local", &nora, &write));
    let saved = server.policy().unwrap().unwrap();
    assert!(saved.contains("// Written in the console."), "{saved}");
    laptop
        .wait_for_peer_names(&[], Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
}

/// Changes to the policy that are not saved outlive the session: the
/// person signs in again in another tab and saves them. Somebody else who
/// signs in instead does not see them.
#[test]
#[ignore = "needs docker, node and a browser; run in the integration CI job"]
fn unsaved_policy_changes_outlive_the_session_in_a_browser() {
    require!(missing());
    let _turn = alone();
    require_docker!();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    // No clients here, so no relays to fetch.
    let server = RustscaleProcess::start_behind_https(bin, "[derp]\nurls = []\n").unwrap();
    for name in ["nora", "olga"] {
        server.create_user(name).unwrap();
        server
            .admin(&["users", "set-role", name, "network-admin"])
            .unwrap();
    }
    server
        .set_policy("{\"acls\": []} // Written in the console.\n")
        .unwrap();

    let first = link(&server, "nora");
    let links = ["nora", "nora", "olga"].map(|user| link(&server, user));
    let again = [
        ("CONSOLE_STEP", "again"),
        ("CONSOLE_LINKS", &links.join(" ")),
    ];
    require!(drive(&server, "policy.mjs", "nora@local", &first, &again));
    let saved = server.policy().unwrap().unwrap();
    assert!(saved.contains("// Second, written"), "{saved}");
}

/// Keys made in the browser do what they are for: an auth key joins an
/// official client with the tag chosen for it, an access token calls the
/// API, and once revoked neither does.
#[test]
#[ignore = "needs docker, node and a browser; run in the integration CI job"]
fn an_administrator_makes_and_revokes_keys_in_a_browser() {
    require!(missing());
    let _turn = alone();
    require_docker!();
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start_behind_https(bin, &relay.rustscale_config()).unwrap();
    server.create_user("erin").unwrap();
    server
        .admin(&["users", "set-role", "erin", "admin"])
        .unwrap();
    server
        .set_policy(r#"{"tagOwners": {"tag:web": []}, "acls": []}"#)
        .unwrap();
    let out = tempfile::tempdir().unwrap();
    let out_file = out.path().join("made.json");
    let run = |step: &str| {
        let erin = link(&server, "erin");
        let env = [
            ("CONSOLE_STEP", step),
            ("CONSOLE_OUT", out_file.to_str().unwrap()),
        ];
        drive(&server, "keys.mjs", "erin@local", &erin, &env)
    };
    require!(run("make"));
    let made = std::fs::read_to_string(&out_file).unwrap();
    let made: serde_json::Value = serde_json::from_str(&made).unwrap();
    let auth_key = made["auth"].as_str().unwrap();

    let ca = server.ca_file().unwrap();
    let web = TailscaleNode::start_trusting(&net, "web", ca).unwrap();
    let joined = web.up(&server.login_server(), auth_key, Duration::from_secs(60));
    let joined = joined.unwrap();
    assert!(joined.success, "{}\n{}", joined.output, server.logs());
    assert_eq!(server.nodes().unwrap()[0]["tags"], json!(["tag:web"]));

    // The script calls the API with the token before and after.
    require!(run("revoke"));
    let late = TailscaleNode::start_trusting(&net, "late", ca).unwrap();
    let refused = late.up(&server.login_server(), auth_key, Duration::from_secs(15));
    let refused = refused.unwrap();
    assert!(!refused.success, "{}", refused.output);
    assert_eq!(server.nodes().unwrap().len(), 1);
}

/// Roles changed in the browser are the server's, and people are offered
/// only the changes their own role lets them make.
#[test]
#[ignore = "needs docker, node and a browser; run in the integration CI job"]
fn roles_are_changed_in_a_browser_by_those_who_may() {
    require!(missing());
    let _turn = alone();
    require_docker!();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start_behind_https(bin, "[derp]\nurls = []\n").unwrap();
    for (name, role) in [
        ("olga", "owner"),
        ("erin", "admin"),
        ("ann", "auditor"),
        ("ivan", "member"),
    ] {
        server.create_user(name).unwrap();
        server.admin(&["users", "set-role", name, role]).unwrap();
    }
    let role_of = |name: &str| {
        let users = server.admin(&["users", "list"]).unwrap();
        let users = users.as_array().unwrap();
        let user = users.iter().find(|user| user["name"] == name).unwrap();
        user["role"].as_str().unwrap().to_owned()
    };
    let run = |step: &str, name: &str| {
        let link = link(&server, name);
        let step = [("CONSOLE_STEP", step)];
        drive(&server, "users.mjs", &format!("{name}@local"), &link, &step)
    };
    require!(run("look", "ann"));
    require!(run("admin", "erin"));
    assert_eq!(role_of("ivan"), "it-admin");
    require!(run("owner", "olga"));
    assert_eq!(role_of("erin"), "owner");
    assert_eq!(role_of("olga"), "owner");
    assert_eq!(role_of("ann"), "auditor");
}

/// Device approval switched on in the browser holds up the next official
/// client, and switched off lets one in again.
#[test]
#[ignore = "needs docker, node and a browser; run in the integration CI job"]
fn an_administrator_switches_device_approval_in_a_browser() {
    require!(missing());
    let _turn = alone();
    require_docker!();
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start_behind_https(bin, &relay.rustscale_config()).unwrap();
    for (name, role) in [("erin", "it-admin"), ("nora", "network-admin")] {
        server.create_user(name).unwrap();
        server.admin(&["users", "set-role", name, role]).unwrap();
    }
    let run = |step: &str, name: &str| {
        let link = link(&server, name);
        let login = format!("{name}@local");
        let step = [("CONSOLE_STEP", step)];
        drive(&server, "settings.mjs", &login, &link, &step)
    };
    let ca = server.ca_file().unwrap();
    let state_of_new = |name: &str| {
        let node = TailscaleNode::start_trusting(&net, name, ca).unwrap();
        let key = server.create_auth_key("erin", &[]).unwrap();
        let joined = node.up(&server.login_server(), &key, Duration::from_secs(20));
        let joined = joined.unwrap();
        let state = node.backend_state().unwrap();
        eprintln!("{name}: {state}, {}", joined.output);
        state
    };

    require!(run("on", "erin"));
    assert_eq!(state_of_new("held"), "NeedsMachineAuth");
    require!(run("look", "nora"));
    require!(run("off", "erin"));
    assert_eq!(state_of_new("free"), "Running");
}

/// A Network admin gives the tailnet nameservers on the DNS page, and a
/// connected official client asks them, and places it in a DNS zone. What the configuration file has
/// cannot be changed there, and an IT admin only looks.
#[test]
#[ignore = "needs docker, node and a browser; run in the integration CI job"]
fn a_network_admin_changes_dns_settings_in_a_browser() {
    require!(missing());
    let _turn = alone();
    require_docker!();
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
    let names = |corp| {
        let records = [("www.example.test", "10.1.1.1"), ("db.corp.test", corp)];
        Nameserver::start(&net, &records).unwrap()
    };
    let (everything, corp) = (names("10.6.6.6"), names("10.9.8.7"));
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!(
        "[dns]\nsearch_domains = [\"fixed.test\"]\n\
         extra_records = [{{ name = \"wiki.test\", value = \"10.2.2.2\" }}]\n{}",
        relay.rustscale_config()
    );
    let server = RustscaleProcess::start_behind_https(bin, &config).unwrap();
    for (name, role) in [("erin", "it-admin"), ("nora", "network-admin")] {
        server.create_user(name).unwrap();
        server.admin(&["users", "set-role", name, role]).unwrap();
    }
    let ca = server.ca_file().unwrap();
    let laptop = TailscaleNode::start_trusting(&net, "laptop", ca).unwrap();
    let key = server.create_auth_key("nora", &[]).unwrap();
    let joined = laptop
        .up(&server.login_server(), &key, Duration::from_secs(60))
        .unwrap();
    assert!(joined.success, "{}", joined.output);

    let (global, split) = (everything.ip().to_string(), corp.ip().to_string());
    let run = |step: &str, name: &str| {
        let link = link(&server, name);
        let login = format!("{name}@local");
        let env = [
            ("CONSOLE_STEP", step),
            ("GLOBAL", &global),
            ("CORP", &split),
        ];
        drive(&server, "dns.mjs", &login, &link, &env)
    };
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        server.eventually(Duration::from_secs(30), || {
            done()
                .then_some(())
                .ok_or_else(|| format!("not {what}: {:#}", laptop.dns_status().unwrap()))
        });
    };
    let resolves = |name: &str, address: &str| {
        let found = laptop.resolve(name);
        found.is_ok_and(|found| found == [address.to_owned()])
    };

    require!(run("set", "nora"));
    wait("asking each nameserver", &|| {
        resolves("db.corp.test", "10.9.8.7") && resolves("www.example.test", "10.1.1.1")
    });
    require!(run("look", "erin"));

    require!(run("zones", "nora"));
    wait("named in its zone", &|| {
        let name = &laptop.status().unwrap()["Self"]["DNSName"];
        name.as_str()
            .is_some_and(|name| name.starts_with("laptop.lisbon."))
    });
    require!(run("place", "erin"));

    require!(run("clear", "nora"));
    wait("without MagicDNS and split DNS", &|| {
        let status = laptop.dns_status().unwrap();
        status["CurrentTailnet"]["MagicDNSEnabled"] == false && resolves("db.corp.test", "10.6.6.6")
    });
}

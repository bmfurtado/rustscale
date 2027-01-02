//! A rustscale someone built with a plugin of their own, run as they
//! would run it.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use rustscale_harness::{
    AcmeServer, Browser, EmbeddedRelay, Network, RustscaleProcess, TailscaleNode, UpdatableZone,
    require_docker,
};

fn bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_rustscale-example"))
}

/// The server the tests have for plugins that are no example to follow.
fn badges() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_rustscale-badges"))
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

/// A file with one relay, in a directory to keep for as long as it is
/// needed.
fn relay_file() -> (tempfile::TempDir, String) {
    relay_file_with(900, "Home relay")
}

/// The text of a file with the relay `id`, called `name`.
fn relay(id: u16, name: &str) -> String {
    format!(
        r#"{{"regions": [{{"id": {id}, "code": "home", "name": {name:?},
        "nodes": [{{"name": "{id}a", "host_name": "derp.example.com", "derp_port": 443}}]}}]}}"#
    )
}

fn relay_file_with(id: u16, name: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relays.json");
    std::fs::write(&path, relay(id, name)).unwrap();
    let section = format!("[plugins.relay-file]\npath = {path:?}\n");
    (dir, section)
}

#[test]
fn a_build_with_a_plugin_names_it_and_checks_its_settings() {
    let out = run(&["version"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("rustscale version "), "{text}");
    assert!(text.contains("\nplugin relay-file "), "{text}");
    let out = run(&["--output", "json", "version"]);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["plugins"][0]["name"], "relay-file", "{json}");

    let (dir, section) = relay_file();
    let config = dir.path().join("config.toml");
    let configtest = |plugins: &str| {
        let text = format!("server_url = \"https://rs.example.com\"\n{plugins}");
        std::fs::write(&config, text).unwrap();
        let out = run(&["--config", config.to_str().unwrap(), "configtest"]);
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    // The plugin is off without a section, and so asks for no settings.
    assert_eq!(configtest(""), (true, String::new()));
    assert_eq!(configtest(&section), (true, String::new()));
    for (wrong, why) in [
        ("[plugins.relay-file]\n", "missing field `path`"),
        ("[plugins.relay-file]\npath = \"/none\"\n", "/none"),
        (
            "[plugins.relay-flie]\n",
            "no plugin of that name (it has relay-file)",
        ),
    ] {
        let (ok, stderr) = configtest(wrong);
        assert!(!ok && stderr.contains(why), "{stderr}");
        assert!(stderr.contains("[plugins.relay-f"), "{stderr}");
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn official_clients_get_the_relays_of_a_plugin() {
    require_docker!();
    let (dir, section) = relay_file();
    let server = RustscaleProcess::start(bin(), &format!("[derp]\nurls = []\n{section}")).unwrap();
    server.create_user("ops").unwrap();
    let key = server.create_auth_key("ops", &[]).unwrap();
    let net = Network::create().unwrap();
    let node = TailscaleNode::start(&net, "node-a").unwrap();
    let up = node
        .up(&server.login_server(), &key, Duration::from_secs(60))
        .unwrap();
    assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());

    let relays = || {
        let map = node
            .container()
            .exec(&["tailscale", "debug", "derp-map"])
            .unwrap();
        let map: serde_json::Value = serde_json::from_slice(&map.stdout).unwrap();
        map["Regions"].clone()
    };
    let region = &relays()["900"];
    assert_eq!(region["RegionName"], "Home relay", "{region}");
    assert_eq!(region["Nodes"][0]["HostName"], "derp.example.com");

    // The plugin tells the server when its file has changed, and the
    // client, which stays connected, is sent the relays of the new one.
    std::fs::write(dir.path().join("relays.json"), relay(901, "Second relay")).unwrap();
    server.wait_until(
        "the client has the new relays",
        Duration::from_secs(30),
        || relays()["901"]["RegionName"] == "Second relay",
    );
    assert!(relays()["900"].is_null(), "{}", relays());
}

#[test]
fn a_plugin_is_started_by_a_server_that_serves_and_stopped_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let held = dir.path().join("held");
    let config = format!("[derp]\nurls = []\n[plugins.lease]\npath = {held:?}\n");

    // Checking the configuration starts nothing.
    let file = dir.path().join("config.toml");
    std::fs::write(
        &file,
        format!("server_url = \"https://rs.example.com\"\n{config}"),
    )
    .unwrap();
    let mut configtest = Command::new(badges());
    let out = configtest.arg("--config").arg(&file).arg("configtest");
    let out = out.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!held.exists());

    let mut server = RustscaleProcess::start(badges(), &config).unwrap();
    assert!(held.exists(), "{}", server.logs());
    server.stop().unwrap();
    assert!(!held.exists(), "{}", server.logs());

    // A server asked to stop while a plugin is still starting stops at
    // once, and the plugin gives back what it had taken by then.
    let slow = std::fs::read_to_string(server.config_file()).unwrap();
    let lease = "[plugins.lease]\n";
    assert!(slow.contains(lease), "{slow}");
    let slow = slow.replace(lease, &format!("{lease}hang_at_start = true\n"));
    std::fs::write(&file, slow).unwrap();
    let mut starting = Command::new(badges());
    let mut starting = starting.arg("--config").arg(&file).arg("serve");
    let mut starting = starting
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let wait = |what: &str, mut done: Box<dyn FnMut() -> bool>| {
        let limit = std::time::Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(std::time::Instant::now() < limit, "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let taken = held.clone();
    wait("the plugin never started", Box::new(move || taken.exists()));
    let pid = starting.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let stopped = std::time::Instant::now();
    let status = starting.wait().unwrap();
    assert!(status.success(), "{status}");
    assert!(
        stopped.elapsed() < Duration::from_secs(5),
        "{:?}",
        stopped.elapsed()
    );
    assert!(!held.exists());
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn official_clients_join_with_the_credential_of_a_plugin() {
    require_docker!();
    let relay = EmbeddedRelay::new().unwrap();
    let config = format!("{}\n[plugins.badges]\n", relay.rustscale_config());
    let server = RustscaleProcess::start(badges(), &config).unwrap();
    server.create_user("ops").unwrap();
    let net = Network::create().unwrap();
    let up = |node: &TailscaleNode, key: &str| {
        node.up(&server.login_server(), key, Duration::from_secs(30))
            .unwrap()
    };

    // The plugin refuses what it does not know, and does not get to see
    // what was meant to be a key of rustscale's own.
    for (name, key, why) in [
        ("bad", "badge-bad", "no badge starts with badge-"),
        ("mistyped", "rskey-auth-mistyped", "invalid auth key"),
    ] {
        let node = TailscaleNode::start(&net, name).unwrap();
        let refused = up(&node, key);
        assert!(!refused.success, "{key}: {}", refused.output);
        assert!(refused.output.contains(why), "{key}: {}", refused.output);
    }
    assert!(server.nodes().unwrap().is_empty());

    let node = TailscaleNode::start(&net, "node-a").unwrap();
    let joined = up(&node, "badge-good");
    assert!(joined.success, "{}\n{}", joined.output, server.logs());
    assert_eq!(server.nodes().unwrap()[0]["hostname"], "node-a");
    let other = TailscaleNode::start(&net, "node-b").unwrap();
    let key = server.create_auth_key("ops", &[]).unwrap();
    let up = up(&other, &key);
    assert!(up.success, "{}", up.output);
    other.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let pong = other.ping(&node.ipv4().unwrap()).unwrap();
    assert!(pong.contains("pong"), "{pong}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn official_clients_log_in_through_a_plugin() {
    require_docker!();
    let relay = EmbeddedRelay::new().unwrap();
    let config = format!("{}\n[plugins.front-desk]\n", relay.rustscale_config());
    let server = RustscaleProcess::start(badges(), &config).unwrap();
    let net = Network::create().unwrap();
    let node = TailscaleNode::start(&net, "laptop").unwrap();

    // `tailscale up` prints an address; the browser goes from there to
    // the plugin's provider and back, and asks whether to add the device.
    let login_server = node.with_address(&server.login_server()).unwrap();
    let url = node
        .start_login(&login_server, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let browser = Browser::new(&["host.docker.internal"]).unwrap();
    let page = browser.get(&url).unwrap();
    assert!(page.body.contains("alice@example.com"), "{}", page.body);
    assert!(server.nodes().unwrap().is_empty());
    let done = browser.confirm_device(&page).unwrap();
    assert_eq!(done.status, 200, "{}", done.body);
    node.wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let (login_name, _) = node.account().unwrap();
    assert_eq!(login_name, "alice@example.com");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn official_clients_get_certificates_through_the_dns_provider_of_a_plugin() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let zone = UpdatableZone::start(&net, "example.test").unwrap();
    let acme = AcmeServer::start(&net, zone.ip()).unwrap();
    let config = format!(
        "{relay}\n\
         [dns]\n\
         base_domain = \"ts.example.test\"\n\
         [dns.certificates]\n\
         enabled = true\n\
         zone = \"example.test\"\n\
         resolvers = [\"{ip}\"]\n\
         [plugins.nameserver]\n\
         server = \"{ip}\"\n\
         key_name = {key_name:?}\n\
         key_path = {key_path:?}\n",
        relay = relay.rustscale_config(),
        ip = zone.ip(),
        key_name = UpdatableZone::KEY_NAME,
        key_path = zone.key_file(),
    );
    let server = RustscaleProcess::start_behind_https(badges(), &config).unwrap();
    server.create_user("ops").unwrap();
    let key = server.create_auth_key("ops", &[]).unwrap();
    // The client has to trust both the server and the authority.
    let roots = tempfile::NamedTempFile::new().unwrap();
    let both = [server.ca_file().unwrap(), acme.ca_file()].map(|file| std::fs::read(file).unwrap());
    std::fs::write(roots.path(), both.concat()).unwrap();
    std::fs::set_permissions(roots.path(), Permissions::from_mode(0o644)).unwrap();
    let node =
        TailscaleNode::start_with_acme(&net, "laptop", acme.directory_url(), roots.path()).unwrap();
    server.join(&node, &key);

    let name = "laptop.ts.example.test";
    let cert = [
        "tailscale",
        "cert",
        "--cert-file=-",
        "--key-file=/tmp/key",
        name,
    ];
    let out = node.container().exec(&cert).unwrap();
    assert!(
        out.status.success() && out.stdout.starts_with(b"-----BEGIN CERTIFICATE-----"),
        "{}\nServer log:\n{}\nAuthority log:\n{}",
        String::from_utf8_lossy(&out.stderr),
        server.logs(),
        acme.logs()
    );
    let published = zone.txt(&format!("_acme-challenge.{name}")).unwrap();
    assert_eq!(published.len(), 1, "{published:?}");
}

/// A server that keeps everything in the database of a plugin, in the
/// directory to keep for as long as it is needed.
fn with_cellar(config: &str) -> (tempfile::TempDir, RustscaleProcess) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cellar.sqlite");
    let config =
        format!("{config}\n[store]\nbackend = \"plugin\"\n[plugins.cellar]\npath = {path:?}\n");
    let server = RustscaleProcess::start(badges(), &config).unwrap();
    (dir, server)
}

#[test]
fn a_server_keeps_everything_in_the_database_of_a_plugin() {
    let (dir, mut server) = with_cellar("[derp]\nurls = []\n");
    server.create_user("ops").unwrap();
    let config = server.config_file().to_owned();
    let run = |args: &[&str]| {
        let mut command = Command::new(badges());
        let out = command.arg("--config").arg(&config).args(args).output();
        let out = out.unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        match out.status.success() {
            true => Ok(text(&out.stdout)),
            false => Err(text(&out.stderr)),
        }
    };
    let get = ["policy", "get", "--offline"];
    let refused = run(&get).unwrap_err();
    assert!(refused.contains("somebody is in the cellar"), "{refused}");

    server.stop().unwrap();
    let policy = dir.path().join("policy.hujson");
    std::fs::write(&policy, r#"{"acls": []}"#).unwrap();
    let file = policy.to_str().unwrap();
    run(&["policy", "set", "--offline", "--file", file]).unwrap();
    assert_eq!(run(&get).unwrap(), r#"{"acls": []}"#);
    server.restart().unwrap();
    assert_eq!(server.users().unwrap().len(), 1);
    assert_eq!(server.policy().unwrap().unwrap(), r#"{"acls": []}"#);
    assert!(!server.database().exists());

    server.stop().unwrap();
    std::fs::remove_file(dir.path().join("cellar.sqlite")).unwrap();
    let refused = run(&get).unwrap_err();
    assert!(refused.contains("the cellar is empty"), "{refused}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn official_clients_stay_joined_to_a_server_with_the_database_of_a_plugin() {
    require_docker!();
    let relay = EmbeddedRelay::new().unwrap();
    let (_dir, mut server) = with_cellar(&relay.rustscale_config());
    server.create_user("ops").unwrap();
    let key = server.create_auth_key("ops", &["--reusable"]).unwrap();
    let net = Network::create().unwrap();
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    server.join_by_address(&a, &key);
    server.restart().unwrap();

    // The first device is known after a restart, and comes back.
    server.join_by_address(&b, &key);
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    server.wait_until("both nodes are online", Duration::from_secs(60), || {
        let nodes = server.nodes().unwrap();
        nodes.len() == 2 && nodes.iter().all(|node| node["online"] == true)
    });
    let pong = b.ping(&a.ipv4().unwrap()).unwrap();
    assert!(pong.contains("pong"), "{pong}");
}

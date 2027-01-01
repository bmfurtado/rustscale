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
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relays.json");
    let relay = r#"{"regions": [{"id": 900, "code": "home", "name": "Home relay",
        "nodes": [{"name": "900a", "host_name": "derp.example.com", "derp_port": 443}]}]}"#;
    std::fs::write(&path, relay).unwrap();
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
    let (_dir, section) = relay_file();
    let server = RustscaleProcess::start(bin(), &format!("[derp]\nurls = []\n{section}")).unwrap();
    server.create_user("ops").unwrap();
    let key = server.create_auth_key("ops", &[]).unwrap();
    let net = Network::create().unwrap();
    let node = TailscaleNode::start(&net, "node-a").unwrap();
    let up = node
        .up(&server.login_server(), &key, Duration::from_secs(60))
        .unwrap();
    assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());

    let map = node
        .container()
        .exec(&["tailscale", "debug", "derp-map"])
        .unwrap();
    let map: serde_json::Value = serde_json::from_slice(&map.stdout).unwrap();
    let region = &map["Regions"]["900"];
    assert_eq!(region["RegionName"], "Home relay", "{map}");
    assert_eq!(region["Nodes"][0]["HostName"], "derp.example.com", "{map}");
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

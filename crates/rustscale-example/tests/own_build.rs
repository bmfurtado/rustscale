//! A rustscale someone built with a plugin of their own, run as they
//! would run it.

use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use rustscale_harness::{EmbeddedRelay, Network, RustscaleProcess, TailscaleNode, require_docker};

fn bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_rustscale-example"))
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
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale-badges"));
    let relay = EmbeddedRelay::new().unwrap();
    let config = format!("{}\n[plugins.badges]\n", relay.rustscale_config());
    let server = RustscaleProcess::start(bin, &config).unwrap();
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

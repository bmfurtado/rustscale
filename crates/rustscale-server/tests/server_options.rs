//! Config options seen from outside the server process. No Docker needed.

use std::path::Path;

use rustscale_harness::RustscaleProcess;

/// No relays and nothing fetched: these tests run no clients.
const NO_RELAYS: &str = "[derp]\nurls = []\n";

fn bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_rustscale"))
}

#[test]
fn log_format_json_writes_one_json_object_per_line() {
    let server =
        RustscaleProcess::start(bin(), &format!("{NO_RELAYS}[log]\nformat = \"json\"\n")).unwrap();
    let log = server.logs();
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}")))
        .collect();
    let listening = lines
        .iter()
        .find(|line| line["fields"]["message"] == "listening")
        .unwrap_or_else(|| panic!("no listening line in:\n{log}"));
    assert_eq!(listening["level"], "INFO");
    assert!(listening["timestamp"].is_string(), "{listening}");

    // Text, the default, is not JSON.
    let server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    let log = server.logs();
    assert!(log.contains("listening"), "{log}");
    assert!(
        log.lines()
            .all(|line| serde_json::from_str::<serde_json::Value>(line).is_err()),
        "{log}"
    );
}

#[test]
fn the_admin_socket_gets_the_configured_permission() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |server: &RustscaleProcess| {
        let socket = server.admin_socket();
        std::fs::metadata(socket).unwrap().permissions().mode() & 0o777
    };
    let server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    assert_eq!(mode(&server), 0o660);

    // Top-level keys go before the first table.
    let config = format!("admin_socket_permission = \"0600\"\n{NO_RELAYS}");
    let server = RustscaleProcess::start(bin(), &config).unwrap();
    assert_eq!(mode(&server), 0o600);
    // The CLI still gets in: it runs as the socket's owner.
    server.create_user("alice").unwrap();
    assert_eq!(server.users().unwrap().len(), 1);
}

#[test]
fn version_command_prints_the_version_without_a_server_or_config() {
    let run = |args: &[&str]| {
        let out = std::process::Command::new(bin())
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(run(&["version"]), format!("rustscale version {version}\n"));
    let json: serde_json::Value = serde_json::from_str(&run(&["version", "-o", "json"])).unwrap();
    assert_eq!(json, serde_json::json!({ "version": version }));
}

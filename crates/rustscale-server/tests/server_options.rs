//! Config options seen from outside the server process. No Docker needed.

use std::io::{BufRead, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustscale_harness::{RustscaleProcess, free_port};
use rustscale_plugin_api::StoreOps;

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

/// `rustscale audit` tells what was changed at the command line, as a
/// table and as JSON, and still does once the server has restarted.
#[test]
fn the_audit_command_shows_what_was_changed() {
    let mut server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    server.create_user("alice").unwrap();
    server.admin_text(&["zones", "create", "lab"]).unwrap();
    server.restart().unwrap();

    let table = server.admin_text(&["audit"]).unwrap();
    let lines: Vec<&str> = table.lines().collect();
    let columns =
        |line: &str| -> Vec<String> { line.split_whitespace().map(str::to_owned).collect() };
    assert_eq!(
        columns(lines[0]),
        ["TIME", "ACTOR", "EVENT", "TARGET", "DETAILS"]
    );
    let told: Vec<_> = lines[1..]
        .iter()
        .map(|line| columns(line)[1..].to_vec())
        .collect();
    let user = server.users().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        told,
        [
            vec!["admin", "USER.CREATE", &user, "user.create", "name=alice"],
            vec!["admin", "TAILNET.UPDATE.DNS_CONFIG", "lab", "zone.create"],
        ]
    );

    let zones = ["audit", "--event", "TAILNET.UPDATE.DNS_CONFIG"];
    let log = server.admin(&zones).unwrap();
    let logs = log["logs"].as_array().unwrap();
    assert_eq!(logs.len(), 1, "{log}");
    assert_eq!(logs[0]["target"]["id"], "lab");
    let by_nobody = server.admin(&["audit", "--actor", "~alice"]).unwrap();
    assert_eq!(by_nobody["logs"], serde_json::json!([]));

    // A policy file is told whole by its record, before and after,
    // and by its length in the line the server logs: the line stays
    // one line.
    let policy = |port: u16| {
        format!(
            "{{\n  \"acls\": [{{\"action\": \"accept\", \"src\": [\"*\"], \"dst\": [\"*:{port}\"]}}]\n}}"
        )
    };
    server.set_policy(&policy(22)).unwrap();
    server.set_policy(&policy(443)).unwrap();
    let log = server.admin(&["audit", "--event", "TAILNET.UPDATE.ACL"]);
    let log = log.unwrap();
    let last = log["logs"].as_array().unwrap().last().unwrap();
    assert_eq!(last["old"], policy(22), "{last}");
    assert_eq!(last["new"], policy(443), "{last}");
    let said = server.logs();
    let lines: Vec<&str> = (said.lines())
        .filter(|line| line.contains("policy.set"))
        .collect();
    assert_eq!(lines.len(), 2, "{said}");
    let bytes = format!("bytes={}", policy(443).len());
    assert!(lines[1].contains(&bytes), "{}", lines[1]);
    assert!(!said.contains("accept"), "{said}");

    let refused = server.admin_text(&["audit", "--since", "soon"]);
    let refused = refused.unwrap_err().to_string();
    assert!(refused.contains("invalid --since"), "{refused}");
}

/// `rustscale settings` asks the API at the socket, and gives its
/// answer as JSON.
#[test]
fn the_settings_command_shows_and_changes_settings() {
    let server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    let shown = server.admin_text(&["settings", "show"]).unwrap();
    let rows: Vec<Vec<&str>> = (shown.lines())
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(rows, [["SETTING", "VALUE"], ["device-approval", "false"]]);

    let set = ["settings", "set", "--device-approval", "true"];
    let answer = server.admin(&set).unwrap();
    let on = serde_json::json!({"devicesApprovalOn": true, "devicesAutoUpdatesOn": false});
    assert_eq!(answer, on);
    assert_eq!(server.admin(&["settings", "show"]).unwrap(), on);
    // Nothing named changes nothing.
    assert_eq!(server.admin(&["settings", "set"]).unwrap(), on);
    // Who changed it is the administrator.
    let log = server.admin(&["audit", "--actor", "admin"]).unwrap();
    let last = log["logs"].as_array().unwrap().last().unwrap();
    assert_eq!(last["target"]["property"], "MACHINE_APPROVAL_NEEDED");
}

/// `rustscale policy` reads and replaces the API's policy file at the
/// socket: the text as it was written, and none while none is set.
#[test]
fn the_policy_command_reads_and_replaces_the_file() {
    let server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    assert_eq!(server.policy().unwrap(), None);
    assert_eq!(server.admin_text(&["policy", "get"]).unwrap(), "");

    let text = "{\n  // nobody may reach anybody\n  \"acls\": [],\n}\n";
    server.set_policy(text).unwrap();
    assert_eq!(server.policy().unwrap().as_deref(), Some(text));
    assert_eq!(server.admin_text(&["policy", "get"]).unwrap(), text);

    // A file the engine refuses changes nothing and says why; an
    // empty one is not taken for a request to remove the policy.
    let broken = r#"{"acls": [{"action": "accept", "src": ["tag:nope"], "dst": ["*:*"]}]}"#;
    let refused = server.set_policy(broken).unwrap_err().to_string();
    assert!(refused.contains("the policy was not changed"), "{refused}");
    assert!(refused.contains("tag:nope"), "{refused}");
    let refused = server.set_policy(" \n").unwrap_err().to_string();
    assert!(refused.contains("is empty"), "{refused}");
    assert_eq!(server.policy().unwrap().as_deref(), Some(text));
}

/// `rustscale zones` asks the API at the socket.
#[test]
fn the_zones_command_lists_creates_and_deletes_zones() {
    let server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    let made = server.admin_text(&["zones", "create", "lab"]).unwrap();
    assert!(
        made.starts_with("zone lab created for names under lab."),
        "{made}"
    );
    let domain = made.trim().rsplit(' ').next().unwrap().to_owned();
    // One that is there already is no failure.
    let again = server.admin(&["zones", "create", "lab"]).unwrap();
    let details = serde_json::json!([{"name": "lab", "domain": domain, "devices": 0}]);
    assert_eq!(
        again,
        serde_json::json!({"zones": ["lab"], "details": details})
    );

    let listed = server.admin_text(&["zones", "list"]).unwrap();
    let rows: Vec<Vec<&str>> = (listed.lines())
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(
        rows,
        [vec!["NAME", "DOMAIN", "NODES"], vec!["lab", &domain, "0"]]
    );
    assert_eq!(server.admin(&["zones", "list"]).unwrap(), again);

    let refused = server.admin_text(&["zones", "create", "Not One"]);
    assert!(refused.is_err());
    let deleted = server.admin_text(&["zones", "delete", "lab"]).unwrap();
    assert_eq!(deleted, "zone lab deleted\n");
    let gone = server.admin_text(&["zones", "delete", "lab"]).unwrap_err();
    assert!(gone.to_string().contains("not found"), "{gone}");
    assert_eq!(
        server.admin(&["zones", "list"]).unwrap()["zones"],
        serde_json::json!([])
    );
}

/// `rustscale users` asks the API at the socket: rustscale's own for
/// creating, renaming and listing, Tailscale's for roles and removal.
#[test]
fn the_users_command_creates_renames_and_removes_users() {
    let server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    let create = ["users", "create", "alice", "--display-name", "Alice"];
    let alice = serde_json::json!({
        "id": "1",
        "name": "alice",
        "displayName": "Alice",
        "provider": {"issuer": "local", "subject": "1"},
        "loginName": "alice@local",
        "role": "member",
    });
    assert_eq!(server.admin(&create).unwrap(), alice);
    let taken = server.admin_text(&create).unwrap_err();
    assert!(taken.to_string().contains("alice"), "{taken}");
    server.admin_text(&["users", "create", "bob"]).unwrap();

    let listed = server.admin_text(&["users", "list"]).unwrap();
    let rows: Vec<Vec<&str>> = (listed.lines())
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(
        rows,
        [
            vec!["ID", "LOGIN", "ROLE", "NAME", "EMAIL", "ISSUER", "SUBJECT"],
            vec!["1", "alice@local", "member", "alice", "local", "1"],
            vec!["2", "bob@local", "member", "bob", "local", "2"],
        ]
    );
    let only = server.admin(&["users", "list", "--name", "alice"]).unwrap();
    assert_eq!(only, serde_json::json!([alice]));

    // A role is given by login, with or without its `@local`.
    for (login, role) in [("alice", "admin"), ("alice@local", "owner")] {
        let now = server.admin(&["users", "set-role", login, role]).unwrap();
        assert_eq!((&now["id"], &now["role"]), (&alice["id"], &role.into()));
    }
    let nobody = server.admin_text(&["users", "set-role", "carol", "admin"]);
    let nobody = nobody.unwrap_err().to_string();
    assert!(nobody.contains("no user is known as \"carol\""), "{nobody}");
    let wrong = server.admin_text(&["users", "set-role", "bob", "root"]);
    let wrong = wrong.unwrap_err().to_string();
    assert!(wrong.contains("unknown role"), "{wrong}");

    let renamed = ["users", "rename", "--name", "bob", "--new-name", "rob"];
    let renamed = server.admin(&renamed).unwrap();
    assert_eq!(
        (&renamed["id"], &renamed["loginName"]),
        (&"2".into(), &"rob@local".into())
    );
    let gone = ["users", "destroy", "--identifier", "2", "--force"];
    assert_eq!(
        server.admin_text(&gone).unwrap(),
        "user rob (2) destroyed\n"
    );
    let again = server.admin_text(&gone).unwrap_err().to_string();
    assert!(again.contains("no user with id 2"), "{again}");
    let left = server.admin(&["users", "list"]).unwrap();
    assert_eq!(left.as_array().unwrap().len(), 1);

    // All of it is in the log, done by the administrator at the socket.
    let log = server.admin(&["audit", "--target", "user:2"]).unwrap();
    let logs = log["logs"].as_array().unwrap();
    let actions: Vec<_> = (logs.iter())
        .map(|entry| entry["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["CREATE", "UPDATE", "DELETE"], "{log}");
    for entry in logs {
        assert_eq!(entry["actor"]["id"], "admin", "{entry}");
    }
}

/// `rustscale preauthkeys` asks rustscale's own part of the API at the
/// socket, where alone a key is made for another user.
#[test]
fn the_preauthkeys_command_creates_lists_expires_and_deletes_keys() {
    let server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    server.admin_text(&["users", "create", "alice"]).unwrap();
    let create = ["preauthkeys", "create", "--user", "alice", "--reusable"];
    let made = server.admin(&create).unwrap();
    let text = made["key"].as_str().unwrap();
    assert!(text.starts_with("rskey-auth-"), "{made}");
    assert_eq!(
        (&made["id"], &made["user"], &made["expirySeconds"]),
        (&"1".into(), &"alice@local".into(), &3600.into())
    );
    assert_eq!(
        made["capabilities"]["devices"]["create"],
        serde_json::json!({"reusable": true, "ephemeral": false, "preauthorized": false, "tags": []})
    );
    // As text, the key alone, to be piped into `tailscale up`.
    let lasting = ["preauthkeys", "create", "--user", "alice", "-e", "never"];
    let only_key = server.admin_text(&lasting).unwrap();
    assert!(only_key.starts_with("rskey-auth-") && only_key.ends_with('\n'));
    assert_eq!(only_key.lines().count(), 1);
    let nobody = ["preauthkeys", "create", "--user", "carol"];
    let nobody = server.admin_text(&nobody).unwrap_err().to_string();
    assert!(nobody.contains("no local user named \"carol\""), "{nobody}");
    let untagged = server.admin_text(&["preauthkeys", "create"]).unwrap_err();
    assert!(untagged.to_string().contains("--user"), "{untagged}");

    let listed = server.admin_text(&["preauthkeys", "list"]).unwrap();
    let rows: Vec<Vec<&str>> = (listed.lines())
        .map(|line| line.split_whitespace().collect())
        .collect();
    let prefix = made["prefix"].as_str().unwrap();
    assert_eq!(rows[0][..4], ["ID", "PREFIX", "USER", "CREATED"]);
    assert_eq!(rows[1][..3], ["1", prefix, "alice@local"]);
    assert_eq!(
        rows[2][..3],
        ["2", &only_key[11..11 + prefix.len()], "alice@local"]
    );
    assert!(rows[2].contains(&"never"), "{listed}");
    // USED and REVOKED: neither key joined a device or was revoked.
    assert_eq!((rows[0][7], rows[0][8]), ("USED", "REVOKED"), "{listed}");
    assert_eq!(rows[1][6..8], ["no", "no"], "{listed}");
    assert!(!listed.contains(text), "{listed}");

    let expired = server.admin_text(&["preauthkeys", "expire", "--id", "1"]);
    assert_eq!(expired.unwrap(), "key 1 expired\n");
    let deleted = server.admin_text(&["preauthkeys", "delete", "--id", "2"]);
    assert_eq!(deleted.unwrap(), "key 2 deleted\n");
    let gone = server.admin_text(&["preauthkeys", "delete", "--id", "2"]);
    assert!(gone.unwrap_err().to_string().contains("key not found"));
    let left = server.admin(&["preauthkeys", "list"]).unwrap();
    let left = left.as_array().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(
        (&left[0]["id"], &left[0]["invalid"]),
        (&"1".into(), &true.into())
    );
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

/// A client that has sent half a request to `server`.
fn half_a_request(server: &RustscaleProcess) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", server.port())).unwrap();
    // On a new connection: one that has been answered before counts as
    // idle until a request on it is whole.
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n")
        .unwrap();
    // Time to arrive: a connection with nothing on it is closed at once.
    std::thread::sleep(Duration::from_millis(300));
    stream
}

fn wait_for_log(server: &RustscaleProcess, text: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !server.logs().contains(text) {
        assert!(Instant::now() < deadline, "{}", server.logs());
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_stalled_request_does_not_keep_the_server_from_stopping() {
    let mut server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    let _stalled = half_a_request(&server);
    server.ask_to_stop().unwrap();
    // Docker kills a container after ten seconds.
    let status = server.wait_stopped(Duration::from_secs(8)).unwrap();
    assert!(status.success(), "{status}\n{}", server.logs());
    assert!(!server.admin_socket().exists());
    // The request was given its time first.
    let log = server.logs();
    assert!(log.contains("a request still in progress"), "{log}");
}

#[test]
fn a_second_signal_stops_the_server_at_once() {
    let mut server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    let _stalled = half_a_request(&server);
    server.ask_to_stop().unwrap();
    wait_for_log(&server, "stopping");
    server.ask_to_stop().unwrap();
    // Less than the server waits for a request.
    let status = server.wait_stopped(Duration::from_secs(3)).unwrap();
    assert_eq!(status.code(), Some(1), "{}", server.logs());
}

/// Whoever forgets to name their reverse proxy learns its address from
/// the log, once.
#[test]
fn a_proxy_that_is_not_listed_is_named_in_the_log() {
    let pass_on = |server: &RustscaleProcess| {
        let mut stream = TcpStream::connect(("127.0.0.1", server.port())).unwrap();
        let request =
            "GET /health HTTP/1.0\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n";
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.contains("200 OK"), "{answer}");
    };
    let told = |server: &RustscaleProcess| {
        let log = server.logs();
        let lines = log.lines().filter(|line| line.contains("trusted_proxies"));
        lines.map(str::to_owned).collect::<Vec<_>>()
    };
    let server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    pass_on(&server);
    wait_for_log(&server, "trusted_proxies");
    pass_on(&server);
    // Logged after the two requests, so both have been dealt with.
    server.ask_to_stop().unwrap();
    wait_for_log(&server, "stopping");
    let lines = told(&server);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("127.0.0.1"), "{lines:?}");

    let config = format!("trusted_proxies = [\"127.0.0.1\"]\n{NO_RELAYS}");
    let server = RustscaleProcess::start(bin(), &config).unwrap();
    pass_on(&server);
    server.ask_to_stop().unwrap();
    wait_for_log(&server, "stopping");
    assert_eq!(told(&server), Vec::<String>::new());
}

/// `rustscale serve` with a config of its own in `dir` that listens on
/// `port` and `socket` and uses the database `db`.
fn serve_in(dir: &Path, port: u16, socket: &Path, db: &Path) -> Command {
    let config = dir.join("config.toml");
    let key = dir.join("noise.key");
    let text = format!(
        "server_url = \"http://localhost\"\nlisten_addr = \"0.0.0.0:{port}\"\n\
         noise_private_key_path = {key:?}\nadmin_socket = {socket:?}\n{NO_RELAYS}\
         [auto_update]\ncheck_client_versions = false\n\
         [store]\nbackend = \"sqlite\"\npath = {db:?}\n"
    );
    std::fs::write(&config, text).unwrap();
    let mut serve = Command::new(bin());
    serve.arg("--config").arg(&config).arg("serve");
    serve
}

/// What reads the log can go away first, as at the end of a pipe. Every
/// line logged from then on is lost, and nothing else is.
#[test]
fn a_server_whose_log_nobody_reads_any_more_still_stops_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    let (log, output) = std::io::pipe().unwrap();
    let db = dir.path().join("db.sqlite");
    let mut server = serve_in(dir.path(), free_port().unwrap(), &socket, &db)
        .stdout(output.try_clone().unwrap())
        .stderr(output)
        .spawn()
        .unwrap();
    let mut log = std::io::BufReader::new(log).lines();
    assert!(log.any(|line| line.unwrap().contains("listening")));
    drop(log);

    let pid = server.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        if let Some(status) = server.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = server.kill();
            panic!("the server did not stop");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "{status}");
    assert!(!socket.exists());
}

/// Run `rustscale serve` with a config of its own that listens on `port`
/// and `socket`, and return what it said when it failed to start. Its
/// database is `db`, or a new one, which it must not have made.
fn fails_to_start(port: u16, socket: &Path, db: Option<&Path>) -> String {
    let dir = tempfile::tempdir().unwrap();
    let (key, new_db) = (dir.path().join("noise.key"), dir.path().join("db.sqlite"));
    let mut second = serve_in(dir.path(), port, socket, db.unwrap_or(&new_db))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = second.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = second.kill();
            panic!("the second server started");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());
    assert!(!new_db.exists() && !key.exists());
    let mut said = String::new();
    second.stderr.unwrap().read_to_string(&mut said).unwrap();
    said
}

#[test]
fn a_second_server_leaves_the_running_one_alone() {
    let mut server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    server.create_user("alice").unwrap();

    // The same port, then another port with the same admin socket.
    let said = fails_to_start(server.port(), server.admin_socket(), None);
    assert!(said.contains("binding 0.0.0.0"), "{said}");
    assert_eq!(server.users().unwrap().len(), 1);
    let said = fails_to_start(free_port().unwrap(), server.admin_socket(), None);
    assert!(said.contains("already running"), "{said}");
    assert_eq!(server.users().unwrap().len(), 1);
    // Nothing but the database in common, as from another container.
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    let said = fails_to_start(free_port().unwrap(), &socket, Some(&server.database()));
    assert!(
        said.contains("a server is running on the database"),
        "{said}"
    );
    assert_eq!(server.users().unwrap().len(), 1);

    // The socket a killed server left behind is no obstacle.
    server.restart().unwrap();
    assert_eq!(server.users().unwrap().len(), 1);
}

/// Run `policy <command> --offline` with `config`; `set` is given a file
/// in `dir` that holds `text`. Gives what it printed, or how it failed.
fn offline_policy(config: &Path, dir: &Path, command: &str, text: &str) -> Result<String, String> {
    let mut cli = Command::new(bin());
    cli.arg("--config").arg(config);
    cli.args(["policy", command, "--offline"]);
    if command == "set" {
        let file = dir.join("policy.hujson");
        std::fs::write(&file, text).unwrap();
        cli.arg("--file").arg(&file);
    }
    let out = cli.output().unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    match out.status.success() {
        true => Ok(text(&out.stdout)),
        false => Err(text(&out.stderr)),
    }
}

/// A version that refuses the stored policy does not start; the policy is
/// then read and replaced in the database itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_that_keeps_the_server_from_starting_is_replaced_offline() {
    const REFUSED: &str = r#"{"postures": {"posture:linux": ["node:os == 'linux'"]}}"#;
    const MENDED: &str = r#"{"tagOwners": {"tag:web": ["alice@"]}, "acls": []}"#;
    let mut server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    server.create_user("alice").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let policy = |server: &RustscaleProcess, command: &str, text: &str| {
        offline_policy(server.config_file(), dir.path(), command, text)
    };

    // Not beside a running server, which would not notice, also when its
    // admin socket is out of sight, as from another container.
    let elsewhere = dir.path().join("elsewhere.toml");
    let text = std::fs::read_to_string(server.config_file()).unwrap();
    let socket = server.admin_socket().to_str().unwrap();
    assert!(text.contains(socket));
    std::fs::write(&elsewhere, text.replace(socket, "/nowhere/admin.sock")).unwrap();
    for (config, command) in [
        (server.config_file(), "get"),
        (server.config_file(), "set"),
        (&elsewhere, "get"),
        (&elsewhere, "set"),
    ] {
        let refused = offline_policy(config, dir.path(), command, MENDED).unwrap_err();
        assert!(
            refused.contains("for a server that is stopped"),
            "{refused}"
        );
    }
    assert_eq!(server.policy().unwrap(), None);

    server.ask_to_stop().unwrap();
    let stopped = server.wait_stopped(Duration::from_secs(30)).unwrap();
    assert!(stopped.success(), "{stopped}");
    // As an earlier version would have left it.
    let store = rustscale_store_sqlite::SqliteStore::open(&server.database()).unwrap();
    store.set_policy(Some(REFUSED)).await.unwrap();
    drop(store);
    let said = server.restart().unwrap_err().to_string();
    assert!(said.contains("\"postures\" is not supported"), "{said}");
    assert!(said.contains("policy set --offline"), "{said}");

    assert_eq!(policy(&server, "get", "").unwrap(), REFUSED);
    // A policy the server would refuse too is not stored.
    let refused = policy(&server, "set", r#"{"acls": ["#).unwrap_err();
    assert!(refused.contains("the policy was not changed"), "{refused}");
    assert_eq!(policy(&server, "get", "").unwrap(), REFUSED);

    // A restored database comes without the file that is locked.
    let lock = server.database().with_file_name("db.sqlite.lock");
    std::fs::remove_file(&lock).unwrap();
    assert_eq!(policy(&server, "set", MENDED).unwrap(), "policy updated\n");
    assert!(lock.exists());
    server.restart().unwrap();
    assert_eq!(server.policy().unwrap().as_deref(), Some(MENDED));
    assert_eq!(server.users().unwrap().len(), 1);

    // A wrong path is not taken for an empty database.
    server.stop().unwrap();
    std::fs::remove_file(server.database()).unwrap();
    let refused = policy(&server, "get", "").unwrap_err();
    assert!(refused.contains("there is no database at"), "{refused}");
    assert!(!server.database().exists());
}

/// The harness tells a server that is up from one that is not.
#[test]
fn a_test_server_that_cannot_start_is_reported_at_once_with_what_it_said() {
    let began = Instant::now();
    let refused = RustscaleProcess::start(bin(), "no_such_option = true\n[derp]\nurls = []\n");
    let said = refused.unwrap_err().to_string();
    assert!(said.contains("no_such_option"), "{said}");

    // Another server answers on its port, and is not taken for it.
    let running = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    let refused = RustscaleProcess::start_on(bin(), running.port(), NO_RELAYS);
    let said = refused.unwrap_err().to_string();
    assert!(said.contains("binding 0.0.0.0"), "{said}");
    assert!(began.elapsed() < Duration::from_secs(10), "{said}");
}

/// The kernel is told to look after idle connections: `/proc/net/tcp`
/// names the timer that runs for one, and 2 is the keep-alive timer.
#[cfg(target_os = "linux")]
#[test]
fn idle_connections_are_probed_by_the_kernel() {
    let server = RustscaleProcess::start(bin(), NO_RELAYS).unwrap();
    let client = half_a_request(&server);
    let (ours, theirs) = (client.local_addr().unwrap().port(), server.port());
    let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let connection = table
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|fields| {
            fields[1].ends_with(&format!(":{theirs:04X}"))
                && fields[2].ends_with(&format!(":{ours:04X}"))
        })
        .unwrap_or_else(|| panic!("no such connection in\n{table}"));
    assert!(connection[5].starts_with("02:"), "{connection:?}");
}

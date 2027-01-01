//! Client updates and the list of versions.

use super::*;
#[cfg(feature = "client-versions")]
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_client_asked_to_update_starts_updating_itself() {
    require_docker!();
    let (net, _relay, server) = setup();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let plain = TailscaleNode::start(&net, "plain").unwrap();
    let allows = TailscaleNode::start(&net, "allows").unwrap();
    // The update itself is Tailscale's: the client fetches it from
    // Tailscale's package server. The test is about being asked, so the
    // client is kept from reaching that server and its update fails
    // after it started.
    allows.block_host("pkgs.tailscale.com").unwrap();
    server.join(&plain, &key);
    server.join(&allows, &key);
    plain.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let update = |name: &str| {
        let id = node_id(&server, name).to_string();
        server.admin(&["nodes", "update-client", &id])
    };
    let asked = |node: &TailscaleNode| node.container().logs().contains("c2n: POST /update");

    // Both report the version they run; neither is updating.
    for name in ["plain", "allows"] {
        let node = listed(&server, name).unwrap();
        let version = node["client_version"].as_str().unwrap();
        assert!(version.starts_with("1."), "{name} runs {version}");
        assert_eq!(node["client_updating"], false);
    }

    // A device that has not allowed remote updates is not even asked.
    for name in ["plain", "allows"] {
        let refused = update(name).unwrap_err().to_string();
        assert!(
            refused.contains("does not allow remote updates"),
            "{refused}"
        );
    }
    assert!(!asked(&plain) && !asked(&allows));

    // Its owner allows them on the device; the server learns of it from
    // the client and then asks.
    allows.set(&["--auto-update"]).unwrap();
    let started = server.eventually(Duration::from_secs(30), || {
        update("allows").map_err(|e| {
            let refused = e.to_string();
            assert!(refused.contains("does not allow"), "{refused}");
            refused
        })
    });
    assert_eq!(started["hostname"], "allows");
    assert_eq!(started["client_updating"], true);
    // The client ran its own update command, as `tailscale update` does.
    server.wait_until(
        "the client runs its update",
        Duration::from_secs(30),
        || allows.container().logs().contains("tailscale update --yes"),
    );
    assert!(asked(&allows) && !asked(&plain));
    assert_eq!(listed(&server, "allows").unwrap()["client_updating"], true);
    assert_eq!(listed(&server, "plain").unwrap()["client_updating"], false);
    // The table a person reads says the same, each under its heading.
    let table = server.admin_text(&["nodes", "list"]).unwrap();
    let mut lines = table.lines();
    let header = lines.next().unwrap();
    let column = header.find("CLIENT").expect("a CLIENT column");
    assert!(header.ends_with("TAGS"), "{table}");
    let version = started["client_version"].as_str().unwrap();
    for line in lines {
        let (updating, plain) = (format!("{version} (updating)"), line.contains(" plain "));
        assert_eq!(line[column..].starts_with(&updating), !plain, "{table}");
        assert!(line[column..].starts_with(version), "{table}");
    }

    // A device that is not connected cannot be asked.
    allows.down().unwrap();
    server.wait_until("the node is offline", Duration::from_secs(30), || {
        listed(&server, "allows").unwrap()["online"] == false
    });
    let refused = update("allows").unwrap_err().to_string();
    assert!(refused.contains("is not connected"), "{refused}");
}

/// Serve `body` as JSON to every request on a port of this machine, for
/// as long as the test runs, and return the URL.
#[cfg(feature = "client-versions")]
fn serve_json(body: &'static str) -> (String, Arc<AtomicUsize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://{}/stable/?mode=json",
        listener.local_addr().unwrap()
    );
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // The request fits one read: it has no body.
            let _ = stream.read(&mut [0; 4096]);
            let sent = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            if sent.and_then(|()| stream.flush()).is_ok() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    (url, served)
}

#[test]
#[cfg(feature = "client-versions")]
#[ignore = "needs docker; run in the integration CI job"]
fn a_client_older_than_the_newest_listed_is_shown_as_out_of_date() {
    require_docker!();
    let net = Network::create().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    // A server that reads `list` as the list of newest clients, with one
    // client joined to it, and how the server lists that client. Each
    // server has a relay of its own and is gone when the call returns.
    let listed_under = |looks: bool, list: &'static str, out_of_date: bool| {
        let relay = start_relay!(&net).unwrap();
        let (url, served) = serve_json(list);
        let config = format!(
            "{}\n[auto_update]\ncheck_client_versions = {looks}\n\
             client_versions_url = {url:?}\n",
            relay.rustscale_config(),
        );
        let server = RustscaleProcess::start(bin, &config).unwrap();
        // A server that looks has the list before any client joins, so
        // what it says of the client below is said knowing the list.
        if looks {
            server.wait_until("the list is asked for", Duration::from_secs(30), || {
                served.load(Ordering::SeqCst) >= 1
            });
        }
        server.create_user("alice").unwrap();
        let key = server.create_auth_key("alice", &[]).unwrap();
        let node = TailscaleNode::start(&net, "device").unwrap();
        server.join(&node, &key);
        if out_of_date {
            server.wait_until("the list is read", Duration::from_secs(30), || {
                listed(&server, "device").unwrap()["update_available"] == true
            });
        }
        let table = server.admin_text(&["nodes", "list"]).unwrap();
        let node = listed(&server, "device").unwrap();
        assert!(
            !server
                .logs()
                .contains("reading the newest Tailscale clients failed"),
            "{}",
            server.logs()
        );
        // A server told not to look never asks, however long it runs.
        assert_eq!(served.load(Ordering::SeqCst) >= 1, looks);
        (node, table)
    };

    // A list that names a newer client for Linux than any there is: the
    // client in the container, whatever its version, is behind it.
    let all_newer = r#"{"TarballsVersion": "999.0.0", "MSIsVersion": "999.0.0"}"#;
    let (node, table) = listed_under(true, all_newer, true);
    let version = node["client_version"].as_str().unwrap();
    assert!(
        table.contains(&format!("{version} (update available)")),
        "{table}"
    );

    // A list whose newest Linux client is older than the one running,
    // and one that names a newer client for Windows only: nothing to
    // update.
    for list in [
        r#"{"TarballsVersion": "1.0.0"}"#,
        r#"{"MSIsVersion": "999.0.0"}"#,
    ] {
        let (node, table) = listed_under(true, list, false);
        assert_eq!(node["update_available"], false, "{list}");
        assert!(node["client_version"].is_string());
        assert!(!table.contains("update available"), "{table}");
    }

    // Told not to look, the server knows of no newer client.
    let (node, _) = listed_under(false, all_newer, false);
    assert_eq!(node["update_available"], false);
}

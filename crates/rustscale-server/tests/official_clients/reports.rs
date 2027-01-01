//! Client logs and the server's metrics.

use super::*;

/// How many batches of log lines a client that has joined
/// `login_server` uploads to Tailscale's log server, here a stand-in,
/// over half a minute in which it keeps doing things it logs. That half
/// minute begins 10 seconds after it has joined.
fn log_uploads_after_joining(net: &Network, login_server: &str, key: &str) -> usize {
    let sink = LogSink::start().unwrap();
    let node = TailscaleNode::start_with_env(net, "node-a", &[&sink.client_env()]).unwrap();
    let up = node.up(login_server, key, Duration::from_secs(60)).unwrap();
    assert!(up.success, "{}", up.output);
    // What the client logged before its first map may still be on its way.
    std::thread::sleep(Duration::from_secs(10));
    let before = sink.uploads();
    for round in 0..15 {
        node.set_hostname(&format!("node-a-{round}")).unwrap();
        std::thread::sleep(Duration::from_secs(2));
    }
    sink.uploads() - before
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_upload_no_logs_to_tailscale_unless_the_server_leaves_them_on() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let join_rustscale = |config: &str| {
        let config = format!("{config}\n{}", relay.rustscale_config());
        let server = RustscaleProcess::start(bin, &config).unwrap();
        server.create_user("alice").unwrap();
        let key = server.create_auth_key("alice", &[]).unwrap();
        log_uploads_after_joining(&net, &server.login_server(), &key)
    };

    // Left on, the client keeps uploading, which also shows that this
    // test would see uploads if there were any.
    assert!(join_rustscale("[logtail]\nenabled = true") > 0);
    assert_eq!(join_rustscale(""), 0);

    // Headscale's clients are as quiet by default.
    let hs = Headscale::start(&net).unwrap();
    let user = hs.create_user("alice").unwrap();
    let key = hs.create_auth_key(user).unwrap();
    assert_eq!(log_uploads_after_joining(&net, &hs.login_server(), &key), 0);
}

/// The value of one series in a scrape, written as it appears there.
fn sample(scrape: &str, series: &str) -> Option<f64> {
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .map(|value| value.parse().unwrap())
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn metrics_show_what_official_clients_did() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let metrics_port = rustscale_harness::free_port().unwrap();
    let config = format!(
        "metrics_listen_addr = \"127.0.0.1:{metrics_port}\"\n{}",
        relay.rustscale_config()
    );
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &config).unwrap();
    let scrape = || {
        let (status, body) = rustscale_harness::http_get(metrics_port, "/metrics")
            .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
        assert_eq!(status, 200, "{body}");
        body
    };
    let wait_for_connected = |nodes: f64| {
        server.eventually(Duration::from_secs(30), || {
            let body = scrape();
            if sample(&body, "rustscale_nodes_connected") == Some(nodes) {
                return Ok(body);
            }
            Err(format!("never saw {nodes} connected nodes:\n{body}"))
        })
    };

    // The port clients use does not serve the metrics.
    let (status, _) = rustscale_harness::http_get(server.port(), "/metrics").unwrap();
    assert_eq!(status, 404);
    assert_eq!(sample(&scrape(), "rustscale_nodes_connected"), Some(0.0));

    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    let c = TailscaleNode::start(&net, "node-c").unwrap();
    server.join(&a, &key);
    server.join(&b, &key);
    let up = c
        .up(
            &server.login_server(),
            "rskey-auth-000000000000-0000000000000000000000000000000000000000000000000000000000000000",
            Duration::from_secs(15),
        )
        .unwrap();
    assert!(!up.success, "an unknown key was accepted: {}", up.output);
    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();

    let body = wait_for_connected(2.0);
    let count = |series: &str| sample(&body, series).unwrap_or(0.0);
    assert_eq!(
        count("rustscale_registrations_total{outcome=\"authorized\"}"),
        2.0,
        "{body}"
    );
    assert!(
        count("rustscale_registrations_total{outcome=\"denied\"}") >= 1.0,
        "{body}"
    );
    // Each node got its own whole map, and what changed when the other
    // joined.
    assert!(
        count("rustscale_map_responses_sent_total{kind=\"full\"}") >= 2.0,
        "{body}"
    );
    assert!(
        count("rustscale_map_responses_sent_total{kind=\"changes\"}") >= 1.0,
        "{body}"
    );
    // Requests are counted where clients make them: the upgrade on the
    // public listener, the rest inside the Noise session.
    for route in [
        "method=\"POST\",path=\"/ts2021\",code=\"101\"",
        "method=\"POST\",path=\"/machine/register\",code=\"200\"",
        "method=\"POST\",path=\"/machine/map\",code=\"200\"",
    ] {
        assert!(
            count(&format!("rustscale_http_requests_total{{{route}}}")) >= 2.0,
            "{route}:\n{body}"
        );
    }
    // What the store was asked to do was timed: a node created for each
    // client that got in, in a transaction that was committed.
    let timed = |operation: &str| {
        let name = "rustscale_store_operation_duration_seconds_count";
        count(&format!("{name}{{operation=\"{operation}\"}}"))
    };
    assert_eq!(timed("create_node"), 2.0, "{body}");
    assert!(timed("commit") >= 2.0, "{body}");
    assert!(timed("list_nodes") >= 1.0, "{body}");
    // No node's name, address or key is in what is served.
    for secret in ["node-a", "100.64.0.", "nodekey:", "mkey:", "rskey", &key] {
        assert!(!body.contains(secret), "{secret} in:\n{body}");
    }

    // A node that goes offline is no longer counted.
    b.container().exec_ok(&["tailscale", "down"]).unwrap();
    wait_for_connected(1.0);
}

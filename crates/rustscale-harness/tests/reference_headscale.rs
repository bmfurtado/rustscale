//! Validates the harness itself against the reference implementation: if
//! this fails, the harness is broken, not rustscale.
//!
//! Run with: cargo test -p rustscale-harness -- --ignored

use std::time::Duration;

use rustscale_harness::{Browser, Dex, Headscale, Network, TailscaleNode, require_docker};

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn headscale_two_nodes_register_and_ping() {
    require_docker!();
    let net = Network::create().unwrap();
    let hs = Headscale::start(&net).unwrap();
    let user = hs.create_user("alice").unwrap();
    let key = hs.create_auth_key(user).unwrap();

    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let b = TailscaleNode::start(&net, "node-b").unwrap();
    for node in [&a, &b] {
        let up = node
            .up(&hs.login_server(), &key, Duration::from_secs(60))
            .unwrap();
        assert!(
            up.success,
            "{} failed to join: {}\n{}",
            node.hostname(),
            up.output,
            hs.logs()
        );
    }

    a.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    b.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    // The later node goes first: under Headscale, a v1.86 client is not
    // told the address of a node that joined after it, and only finds a
    // direct path once that node has made contact.
    let out = b.ping(&a.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");
    let out = a.ping(&b.ipv4().unwrap()).unwrap();
    assert!(out.contains("pong"), "{out}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn headscale_oidc_login_through_dex() {
    require_docker!();
    let net = Network::create().unwrap();
    let port = Headscale::oidc_port().unwrap();
    let dex = Dex::start(&net, Dex::ALIAS, &Headscale::oidc_callback(port)).unwrap();
    let hs = Headscale::start_with_oidc(&net, port, &dex).unwrap();
    let a = TailscaleNode::start(&net, "node-a").unwrap();
    let url = a
        .start_login(&hs.login_server(), Duration::from_secs(30))
        .unwrap();
    let browser = Browser::new(&[Headscale::ALIAS, Dex::ALIAS]).unwrap();
    let page = dex.log_in(&browser, &url, "alice@example.com").unwrap();
    assert_eq!(page.status, 200, "{}", page.body);
    // Signing in is not enough: Headscale asks to confirm the device.
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(a.backend_state().unwrap(), "NeedsLogin");
    let done = hs.confirm_device(&browser, &page).unwrap();
    assert_eq!(done.status, 200, "{}", done.body);
    a.wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\n{}", hs.logs()));
    assert_eq!(a.account().unwrap().0, "alice@example.com");
    let users = hs.users().unwrap();
    assert_eq!(users.len(), 1, "{users:?}");
}

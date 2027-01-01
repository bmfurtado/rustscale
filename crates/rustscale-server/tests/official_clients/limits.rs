//! Limits on what clients at one address can hold of the server.

use base64::Engine;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use x25519_dalek::StaticSecret;

use super::*;

/// Ask `server` for a login as a new machine, through a proxy on this
/// machine that says the request comes from `address`. Returns the
/// status of the answer.
async fn ask_for_a_login(port: u16, server_key: [u8; 32], machine: u8, address: &str) -> u16 {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn.with_upgrades());
    let secret = StaticSecret::from([machine; 32]);
    let (init, handshake) = rustscale_noise::client_initiate(&secret, &server_key, 130);
    let init = base64::engine::general_purpose::STANDARD.encode(init);
    let req = hyper::Request::post("/ts2021")
        .header("host", "localhost")
        .header("upgrade", rustscale_noise::UPGRADE_PROTOCOL)
        .header("connection", "upgrade")
        .header(rustscale_noise::HANDSHAKE_HEADER, init)
        .header("x-forwarded-for", address)
        .body(Full::<Bytes>::default())
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    assert_eq!(res.status(), 101);
    let mut io = TokioIo::new(hyper::upgrade::on(res).await.unwrap());
    let mut response = [0; 51];
    io.read_exact(&mut response).await.unwrap();
    let (tx, rx) = handshake.finish(&response).unwrap();
    let mut app = rustscale_noise::spawn_transport(io, tx, rx);
    let mut header = [0; 9];
    app.read_exact(&mut header).await.unwrap();
    let len = u32::from_be_bytes(header[5..].try_into().unwrap());
    let mut early = vec![0; len as usize];
    app.read_exact(&mut early).await.unwrap();

    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(app))
        .await
        .unwrap();
    tokio::spawn(conn);
    let node_key = format!("nodekey:{}", format!("{machine:02x}").repeat(32));
    let body = json!({"Version": 130, "NodeKey": node_key, "Hostinfo": {"Hostname": "flood"}});
    let req = hyper::Request::post("http://localhost/machine/register")
        .body(Full::<Bytes>::from(body.to_string()))
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    res.status().as_u16()
}

/// The server's public Noise key, which it gives to anyone.
async fn noise_key(port: u16) -> [u8; 32] {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    let req = hyper::Request::get("/key?v=130")
        .header("host", "localhost")
        .body(Full::<Bytes>::default())
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap();
    let hex = body["publicKey"]
        .as_str()
        .unwrap()
        .strip_prefix("mkey:")
        .unwrap();
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn an_official_client_over_the_limit_on_logins_is_told_to_wait() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!(
        "trusted_proxies = [\"127.0.0.1\"]\n{}",
        relay.rustscale_config()
    );
    let server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let client = TailscaleNode::start(&net, "late").unwrap();
    let elsewhere = TailscaleNode::start(&net, "elsewhere").unwrap();
    let address = client.container().ip_on(&net).unwrap();

    // Others at the client's address have every login there is for it.
    let port = server.port();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let last = runtime.block_on(async {
        let key = noise_key(port).await;
        for machine in 1..=200 {
            assert_eq!(ask_for_a_login(port, key, machine, &address).await, 200);
        }
        ask_for_a_login(port, key, 201, &address).await
    });
    assert_eq!(last, 429);

    // The client dials twice, which it does by name on port 443 only.
    let url = &client.with_address(&server.login_server()).unwrap();
    let refused = client.start_login(url, Duration::from_secs(10));
    let said = refused.unwrap_err().to_string();
    // Clients since 1.98 know the answer for what it is.
    if tailscale_is_at_least(98) {
        let log = client.container().logs();
        assert!(log.contains("rate limited"), "{said}\n{log}");
    }
    // A client at another address gets its login page.
    let page = elsewhere.start_login(url, Duration::from_secs(20)).unwrap();
    assert!(page.contains("/register/"), "{page}");
    // And an auth key lets the first one in.
    let key = server.create_auth_key("alice", &[]).unwrap();
    let up = client.up(url, &key, Duration::from_secs(90)).unwrap();
    assert!(up.success, "{}\n{}", up.output, server.logs());
}

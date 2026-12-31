//! What official clients go through when another device of the tailnet
//! reports something they cannot read. No official client does, so the
//! device is a client made for the test.
//!
//! Run with: cargo test -p rustscale-server --test malformed_reports -- --ignored

// The clients relay through the server's own relay.
#![cfg(feature = "derp-server")]

use std::path::Path;
use std::time::Duration;

use axum::body::Bytes;
use base64::Engine;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustscale_harness::{EmbeddedRelay, Network, RustscaleProcess, TailscaleNode, require_docker};
use rustscale_noise::{HANDSHAKE_HEADER, UPGRADE_PROTOCOL};
use rustscale_types::MachineKey;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use x25519_dalek::StaticSecret;

const NODE_KEY: &str = "nodekey:0909090909090909090909090909090909090909090909090909090909090909";

/// A device that sends what it is told to.
struct Device(http2::SendRequest<Full<Bytes>>);

impl Device {
    /// Open a Noise session with the server on `port` of this machine.
    async fn connect(port: u16) -> Self {
        let connect = async || {
            let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
            tokio::spawn(conn.with_upgrades());
            sender
        };
        let req = hyper::Request::get("/key?v=130")
            .header("host", "localhost")
            .body(Full::<Bytes>::default())
            .unwrap();
        let res = connect().await.send_request(req).await.unwrap();
        let keys: Value =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let server: MachineKey = keys["publicKey"].as_str().unwrap().parse().unwrap();

        let (init, handshake) =
            rustscale_noise::client_initiate(&StaticSecret::from([9; 32]), server.as_ref(), 130);
        let init = base64::engine::general_purpose::STANDARD.encode(&init);
        let req = hyper::Request::post("/ts2021")
            .header("host", "localhost")
            .header("upgrade", UPGRADE_PROTOCOL)
            .header("connection", "upgrade")
            .header(HANDSHAKE_HEADER, init)
            .body(Full::default())
            .unwrap();
        let res = connect().await.send_request(req).await.unwrap();
        assert_eq!(res.status(), 101);
        let mut io = TokioIo::new(hyper::upgrade::on(res).await.unwrap());
        let mut response = [0; 51];
        io.read_exact(&mut response).await.unwrap();
        let (tx, rx) = handshake.finish(&response).unwrap();
        let mut app = rustscale_noise::spawn_transport(io, tx, rx);
        // The early payload: a magic, a length and that many bytes.
        let mut header = [0; 9];
        app.read_exact(&mut header).await.unwrap();
        let length = u32::from_be_bytes(header[5..].try_into().unwrap());
        app.read_exact(&mut vec![0; length as usize]).await.unwrap();
        let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(app))
            .await
            .unwrap();
        tokio::spawn(conn);
        Self(sender)
    }

    /// The status and the text `path` answers `body` with.
    async fn post(&mut self, path: &str, body: Value) -> (u16, String) {
        let req = hyper::Request::post(format!("http://localhost{path}"))
            .body(Full::from(body.to_string()))
            .unwrap();
        let res = self.0.send_request(req).await.unwrap();
        let status = res.status().as_u16();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker; run in the integration CI job"]
async fn a_device_that_reports_nonsense_cuts_no_client_off() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let wait = Duration::from_secs(60);
    let join = |hostname: &str| {
        let node = TailscaleNode::start(&net, hostname).unwrap();
        let up = node.up(&server.login_server(), &key, wait).unwrap();
        assert!(up.success, "{}\n{}", up.output, server.logs());
        node
    };
    let first = join("first");

    let mut device = Device::connect(server.port()).await;
    let register = json!({
        "NodeKey": NODE_KEY,
        "Auth": {"AuthKey": key},
        "Hostinfo": {"Hostname": "odd", "OS": "linux"},
    });
    let (status, answer) = device.post("/machine/register", register).await;
    assert_eq!(status, 200, "{answer}");
    let sees = |node: &TailscaleNode, names: &[&str]| {
        node.wait_for_peer_names(names, wait)
            .unwrap_or_else(|e| panic!("{e}\nClient log:\n{}", node.container().logs()));
    };
    sees(&first, &["odd"]);

    // Under each of the names Go reads the field by.
    for field in ["OS", "os"] {
        let report = json!({
            "NodeKey": NODE_KEY, "OmitPeers": true, "Hostinfo": {"Hostname": "odd", field: 5},
        });
        let (status, answer) = device.post("/machine/map", report).await;
        assert_eq!(status, 400, "{answer}");
    }

    // The client that was connected goes on to learn what changes, and
    // a new one can join.
    let second = join("second");
    sees(&second, &["first", "odd"]);
    sees(&first, &["odd", "second"]);
}

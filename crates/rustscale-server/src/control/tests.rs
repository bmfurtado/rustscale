//! The control protocol end to end over real sockets, with a test client
//! built from the Noise crate's initiator. Interoperability with official
//! clients is covered by `tests/official_clients.rs`.

use std::io::Read;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use axum::body::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustscale_noise::{ControlKey, EARLY_PAYLOAD_MAGIC, HANDSHAKE_HEADER, UPGRADE_PROTOCOL};
use rustscale_types::NodeId;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::StaticSecret;

use crate::config::Config;
use crate::{AppState, build_tailnet, router};

/// Put the clock in the test's hands. It then jumps to the next timer
/// whenever nobody has work to do, without waiting for what is on its way
/// through a socket. Here it moves in small steps, so that a client has
/// answered a ping long before its time is up.
fn pause_clock() {
    tokio::time::pause();
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
}

struct Server {
    addr: std::net::SocketAddr,
    state: AppState,
}

async fn server() -> Server {
    server_with("").await
}

/// A server whose config file starts with `config`. It fetches no DERP
/// maps unless `config` has a `[derp]` table that says so, and gives
/// addresses in the order nodes join.
async fn server_with(config: &str) -> Server {
    let derp = match config.contains("[derp]") {
        true => "",
        false => "[derp]\nurls = []\n",
    };
    let config = Config::from_toml(&format!(
        "server_url = \"http://localhost\"\n{config}\n{derp}[store]\nbackend = \"memory\"\n\
         [prefixes]\nallocation = \"sequential\""
    ))
    .unwrap();
    server_from(config).await
}

async fn server_from(config: Config) -> Server {
    let state = AppState::new(
        build_tailnet(&config).await.unwrap(),
        Arc::new(ControlKey::generate().unwrap()),
        &config.server_url,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state.clone());
    // What is written arrives at once, or a paused clock (`pause_clock`)
    // would run ahead of what the kernel holds back.
    let listener = axum::serve::ListenerExt::tap_io(listener, |stream| {
        stream.set_nodelay(true).unwrap();
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { addr, state }
}

impl Server {
    async fn auth_key(&self, user: &str, opts: rustscale_auth_preauth::KeyOptions) -> String {
        let store = &self.state.tailnet.plugins().store;
        let users = store.list_users().await.unwrap();
        let user = match users.into_iter().find(|u| u.name == user) {
            Some(u) => u,
            None => store.create_user(user).await.unwrap(),
        };
        crate::create_test_key(&**store, Some(user.id), rustscale_types::Actor::Admin, opts)
            .await
            .unwrap()
            .0
    }

    async fn http1(&self, req: hyper::Request<Full<Bytes>>) -> hyper::Response<Incoming> {
        let stream = TcpStream::connect(self.addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
        tokio::spawn(conn.with_upgrades());
        sender.send_request(req).await.unwrap()
    }

    /// Open a Noise session as the machine with private key `[machine; 32]`.
    async fn connect(&self, machine: u8) -> NoiseClient {
        self.connect_as(machine, 130).await
    }

    /// [`connect`](Self::connect) for a client of capability version
    /// `version`.
    async fn connect_as(&self, machine: u8, version: u16) -> NoiseClient {
        self.connect_freezable(machine, version, Arc::default())
            .await
    }

    /// [`connect_as`](Self::connect_as) for a client that reads nothing
    /// more from its connection, and so answers nothing, while `frozen`.
    async fn connect_freezable(
        &self,
        machine: u8,
        version: u16,
        frozen: Arc<AtomicBool>,
    ) -> NoiseClient {
        let secret = StaticSecret::from([machine; 32]);
        let (init, handshake) =
            rustscale_noise::client_initiate(&secret, &self.state.control_key.public(), version);
        let req = hyper::Request::post("/ts2021")
            .header("host", "localhost")
            .header("upgrade", UPGRADE_PROTOCOL)
            .header("connection", "upgrade")
            .header(HANDSHAKE_HEADER, base64_encode(&init))
            .body(Full::default())
            .unwrap();
        let res = self.http1(req).await;
        assert_eq!(res.status(), 101);
        assert_eq!(res.headers()["upgrade"], UPGRADE_PROTOCOL);
        let mut io = TokioIo::new(hyper::upgrade::on(res).await.unwrap());

        let mut response = [0u8; 51];
        io.read_exact(&mut response).await.unwrap();
        let (tx, rx) = handshake.finish(&response).unwrap();
        let io = Freezable { io, frozen };
        let mut app = rustscale_noise::spawn_transport(io, tx, rx);

        let mut header = [0u8; 9];
        app.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..5], EARLY_PAYLOAD_MAGIC);
        let len = u32::from_be_bytes(header[5..].try_into().unwrap()) as usize;
        let mut early = vec![0u8; len];
        app.read_exact(&mut early).await.unwrap();
        let early: Value = serde_json::from_slice(&early).unwrap();
        assert!(
            early["nodeKeyChallenge"]
                .as_str()
                .unwrap()
                .starts_with("chalpub:")
        );

        let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(app))
            .await
            .unwrap();
        tokio::spawn(conn);
        NoiseClient { sender }
    }
}

/// A connection whose reader stops while it is frozen. The socket stays
/// open, as that of a suspended process does.
struct Freezable<S> {
    io: S,
    frozen: Arc<AtomicBool>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Freezable<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.frozen.load(Ordering::Relaxed) {
            return Poll::Pending;
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Freezable<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn node_key(n: u8) -> String {
    format!("nodekey:{}", format!("{n:02x}").repeat(32))
}

struct NoiseClient {
    sender: http2::SendRequest<Full<Bytes>>,
}

impl NoiseClient {
    /// The same client, to ask for something while a request waits.
    fn another(&self) -> Self {
        Self {
            sender: self.sender.clone(),
        }
    }

    /// Return once the server has taken every request sent before this
    /// one as far as it gets without waiting for something. It takes the
    /// requests of a connection in the order they were sent, and the one
    /// thread of a test runs its tasks in turn, so that is so when it
    /// has answered one sent after them.
    async fn taken(&mut self) {
        // A request made by a task the test has just spawned goes first.
        tokio::task::yield_now().await;
        assert_eq!(self.get("/machine/no-such-endpoint").await.0, 404);
    }

    async fn post(&mut self, path: &str, body: Value) -> hyper::Response<Incoming> {
        let req = hyper::Request::post(format!("http://localhost{path}"))
            .body(Full::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        self.sender.send_request(req).await.unwrap()
    }

    /// `GET path`: the status, and the body if it is JSON.
    async fn get(&mut self, path: &str) -> (u16, Value) {
        let req = hyper::Request::get(format!("http://localhost{path}"))
            .body(Full::default())
            .unwrap();
        let res = self.sender.send_request(req).await.unwrap();
        let status = res.status().as_u16();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn register(&mut self, node: u8, hostname: &str, auth_key: Option<&str>) -> Value {
        self.register_with(node, hostname, auth_key, "").await
    }

    /// Register, waiting on the login URL `followup` if it is not empty.
    async fn register_with(
        &mut self,
        node: u8,
        hostname: &str,
        auth_key: Option<&str>,
        followup: &str,
    ) -> Value {
        let mut body = json!({
            "Version": 130,
            "NodeKey": node_key(node),
            "OldNodeKey": node_key(0),
            "Expiry": "0001-01-01T00:00:00Z",
            "Followup": followup,
            "Hostinfo": {"Hostname": hostname, "OS": "linux", "NetInfo": {"PreferredDERP": 7}},
        });
        if let Some(key) = auth_key {
            body["Auth"] = json!({"AuthKey": key});
        }
        let res = self.post("/machine/register", body).await;
        assert_eq!(res.status(), 200, "clients require 200 even for refusals");
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    async fn map_stream(&mut self, node: u8, compress: &str) -> MapStream {
        self.map_stream_as(node, compress, 130).await
    }

    /// A map stream for a client of capability version `version`.
    async fn map_stream_as(&mut self, node: u8, compress: &str, version: u32) -> MapStream {
        let res = self
            .post(
                "/machine/map",
                json!({
                    "Version": version,
                    "Compress": compress,
                    "KeepAlive": true,
                    "NodeKey": node_key(node),
                    "DiscoKey": format!("discokey:{}", format!("{node:02x}").repeat(32)),
                    "Stream": true,
                    "Endpoints": [format!("192.0.2.{node}:41641")],
                }),
            )
            .await;
        assert_eq!(res.status(), 200);
        MapStream {
            body: res.into_body(),
            buf: Vec::new(),
            zstd: compress == "zstd",
            held: json!({}),
        }
    }
}

struct MapStream {
    body: Incoming,
    buf: Vec<u8>,
    zstd: bool,
    /// The map as a client holds it: the first response, with every
    /// change the server sent since.
    held: Value,
}

impl MapStream {
    /// The map a client holds after the next response, or `None` if the
    /// server ended the stream. Like a client, this keeps whatever a
    /// response leaves out and applies the changes it names. What the
    /// response itself said beyond that (`PeersChanged`,
    /// `PeersChangedPatch`, `PeersRemoved`, `Debug`, `KeepAlive`) is
    /// passed through; [`raw`](Self::raw) gives the response alone.
    async fn next(&mut self) -> Option<Value> {
        let response = self.raw().await?;
        let sent = response.as_object().unwrap();
        for field in [
            "Node",
            "DERPMap",
            "DNSConfig",
            "PacketFilter",
            "SSHPolicy",
            "Domain",
        ] {
            if let Some(value) = sent.get(field) {
                self.held[field] = value.clone();
            }
        }
        let id = |node: &Value| node["ID"].as_u64().unwrap();
        // An empty peer list means "unchanged" to clients.
        let mut peers: Vec<Value> = match sent.get("Peers").and_then(Value::as_array) {
            Some(peers) if !peers.is_empty() => peers.clone(),
            _ => self.held["Peers"].as_array().cloned().unwrap_or_default(),
        };
        for changed in sent
            .get("PeersChanged")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            peers.retain(|peer| id(peer) != id(changed));
            peers.push(changed.clone());
        }
        for patch in sent
            .get("PeersChangedPatch")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let peer = peers.iter_mut().find(|peer| id(peer) == patch["NodeID"]);
            let peer = peer.expect("a patch is for a peer the client has");
            for (from, to) in [
                ("Endpoints", "Endpoints"),
                ("Key", "Key"),
                ("DiscoKey", "DiscoKey"),
                ("Online", "Online"),
                ("KeyExpiry", "KeyExpiry"),
                ("Cap", "Cap"),
            ] {
                if let Some(value) = patch.get(from) {
                    peer[to] = value.clone();
                }
            }
        }
        for removed in sent
            .get("PeersRemoved")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            peers.retain(|peer| id(peer) != removed.as_u64().unwrap());
        }
        peers.sort_by_key(id);
        self.held["Peers"] = json!(peers);
        let mut profiles = self.held["UserProfiles"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for profile in sent
            .get("UserProfiles")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            profiles.retain(|held| held["ID"] != profile["ID"]);
            profiles.push(profile.clone());
        }
        self.held["UserProfiles"] = json!(profiles);
        let mut map = self.held.clone();
        for field in [
            "PeersChanged",
            "PeersChangedPatch",
            "PeersRemoved",
            "Debug",
            "KeepAlive",
            "ControlTime",
        ] {
            if let Some(value) = sent.get(field) {
                map[field] = value.clone();
            }
        }
        Some(map)
    }

    /// The next map response as the server sent it, or `None` if the
    /// server ended the stream.
    async fn raw(&mut self) -> Option<Value> {
        loop {
            if self.buf.len() >= 4 {
                let len = u32::from_le_bytes(self.buf[..4].try_into().unwrap()) as usize;
                if self.buf.len() >= 4 + len {
                    let frame: Vec<u8> = self.buf.drain(..4 + len).skip(4).collect();
                    let json = if self.zstd {
                        let mut out = Vec::new();
                        ruzstd::decoding::StreamingDecoder::new(frame.as_slice())
                            .unwrap()
                            .read_to_end(&mut out)
                            .unwrap();
                        out
                    } else {
                        frame
                    };
                    return Some(serde_json::from_slice(&json).unwrap());
                }
            }
            let frame = tokio::time::timeout(Duration::from_secs(10), self.body.frame())
                .await
                .expect("timed out waiting for a map response")?
                .unwrap();
            if let Ok(data) = frame.into_data() {
                self.buf.extend_from_slice(&data);
            }
        }
    }

    /// Skip responses until one satisfies `pred`.
    async fn until(&mut self, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        loop {
            let msg = self
                .next()
                .await
                .unwrap_or_else(|| panic!("stream ended before: {what}"));
            if pred(&msg) {
                return msg;
            }
        }
    }
}

#[tokio::test]
async fn key_endpoint_returns_the_noise_public_key() {
    let server = server().await;
    let req = hyper::Request::get("/key?v=130")
        .header("host", "x")
        .body(Full::default())
        .unwrap();
    let res = server.http1(req).await;
    assert_eq!(res.status(), 200);
    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let public: String = server
        .state
        .control_key
        .public()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(body["publicKey"], format!("mkey:{public}"));
    assert_eq!(body["legacyPublicKey"], format!("mkey:{}", "0".repeat(64)));
}

#[tokio::test]
async fn upgrade_is_refused_without_a_valid_handshake() {
    let server = server().await;
    let upgrade = |handshake: Option<String>| {
        let mut req = hyper::Request::post("/ts2021")
            .header("host", "x")
            .header("upgrade", UPGRADE_PROTOCOL)
            .header("connection", "upgrade");
        if let Some(h) = handshake {
            req = req.header(HANDSHAKE_HEADER, h);
        }
        req.body(Full::default()).unwrap()
    };
    assert_eq!(server.http1(upgrade(None)).await.status(), 400);
    assert_eq!(
        server
            .http1(upgrade(Some("not base64!".into())))
            .await
            .status(),
        400
    );

    // A well-formed initiation made for a different server key.
    let other = ControlKey::generate().unwrap();
    let (init, _) =
        rustscale_noise::client_initiate(&StaticSecret::from([1; 32]), &other.public(), 130);
    assert_eq!(
        server
            .http1(upgrade(Some(base64_encode(&init))))
            .await
            .status(),
        400
    );

    let plain = hyper::Request::post("/ts2021")
        .header("host", "x")
        .body(Full::default())
        .unwrap();
    assert_eq!(server.http1(plain).await.status(), 400);
}

#[tokio::test]
async fn register_over_noise_with_preauth_key() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut client = server.connect(1).await;

    let res = client.register(1, "Laptop One", Some(&key)).await;
    assert_eq!(res["MachineAuthorized"], true, "{res}");
    assert_eq!(res["User"]["DisplayName"], "alice");
    assert_eq!(res["Login"]["LoginName"], "alice@local");
    assert!(res.get("Error").is_none());

    let nodes = server
        .state
        .tailnet
        .plugins()
        .store
        .list_nodes()
        .await
        .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].hostname, "laptop-one");
    // The machine key is the one the Noise handshake authenticated.
    let expected = x25519_dalek::PublicKey::from(&StaticSecret::from([1; 32])).to_bytes();
    assert_eq!(nodes[0].machine_key.as_bytes(), &expected);
}

#[tokio::test]
async fn clients_older_than_the_oldest_supported_change_nothing() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    // What 1.86.0 speaks, and what every 1.84 release does.
    let mut supported = server.connect_as(1, 122).await;
    let mut old = server.connect_as(1, 116).await;

    // Told why, in the words the client shows its user.
    let res = old.register(1, "a", Some(&key)).await;
    let error = res["Error"].as_str().unwrap();
    assert!(error.contains("needs Tailscale 1.86 or newer"), "{res}");
    assert_eq!(res["MachineAuthorized"], false);
    // The single-use key is still there for a supported client.
    let res = supported.register(1, "a", Some(&key)).await;
    assert_eq!(res["MachineAuthorized"], true, "{res}");

    // The same machine on an older client gets no map either, and
    // cannot log the device out.
    let res = old
        .post(
            "/machine/map",
            json!({"Version": 130, "NodeKey": node_key(1), "Stream": true}),
        )
        .await;
    assert_eq!(res.status(), 400);
    let text = res.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&text).contains("needs Tailscale 1.86 or newer"));
    old.post(
        "/machine/register",
        json!({"Version": 130, "NodeKey": node_key(1), "Expiry": "1970-01-01T00:02:03Z"}),
    )
    .await;
    let nodes = server.state.tailnet.plugins().store.list_nodes();
    let nodes = nodes.await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert!(!rustscale_core::key_expired(&nodes[0], SystemTime::now()));
}

#[tokio::test]
async fn register_refusals_are_reported_in_the_error_field() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    let mut b = server.connect(2).await;

    // Without a key the client is sent to log in, which is not an error.
    let res = a.register(1, "a", None).await;
    assert!(res.get("Error").is_none(), "{res}");
    assert!(!res["AuthURL"].as_str().unwrap().is_empty(), "{res}");
    assert_eq!(res["MachineAuthorized"], false);

    // The real key with its last hex digit changed.
    let last = if key.ends_with('0') { '1' } else { '0' };
    let forged = format!("{}{last}", &key[..key.len() - 1]);
    let res = a.register(1, "a", Some(&forged)).await;
    assert!(!res["Error"].as_str().unwrap().is_empty(), "{res}");

    assert_eq!(
        a.register(1, "a", Some(&key)).await["MachineAuthorized"],
        true
    );
    // The key was single-use.
    let res = b.register(2, "b", Some(&key)).await;
    assert!(!res["Error"].as_str().unwrap().is_empty(), "{res}");
    assert_eq!(
        server
            .state
            .tailnet
            .plugins()
            .store
            .list_nodes()
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn map_stream_sends_self_then_peer_updates() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;

    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "zstd").await;

    let first = stream_a.next().await.unwrap();
    assert_eq!(first["Node"]["Name"], "node-a.rustscale.internal.");
    assert_eq!(first["Node"]["Key"], node_key(1));
    assert_eq!(
        first["Node"]["Addresses"],
        json!(["100.64.0.1/32", "fd7a:115c:a1e0::1/128"])
    );
    assert_eq!(first["Node"]["AllowedIPs"], first["Node"]["Addresses"]);
    assert_eq!(first["Node"]["MachineAuthorized"], true);
    assert_eq!(first["Node"]["HomeDERP"], 7);
    assert_eq!(first["Domain"], "rustscale.internal");
    // MagicDNS is on, and bare names are tried under the base domain.
    assert_eq!(first["DNSConfig"]["Proxied"], true);
    // An exit node looks up none of the tailnet's names for others.
    assert_eq!(
        first["DNSConfig"]["ExitNodeFilteredSet"],
        json!([".rustscale.internal"])
    );
    assert_eq!(first["DNSConfig"]["Domains"], json!(["rustscale.internal"]));
    // The client answers lookups of the nodes' addresses itself: their
    // reverse zones are routed to no resolver. Nothing else is set.
    let dns = first["DNSConfig"].as_object().unwrap();
    assert_eq!(dns.len(), 4, "{dns:?}");
    let zones = dns["Routes"].as_object().unwrap();
    assert_eq!(zones.len(), 65, "{zones:?}");
    assert_eq!(zones["64.100.in-addr.arpa"], json!([]));
    assert_eq!(zones["127.100.in-addr.arpa"], json!([]));
    assert_eq!(zones["0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"], json!([]));
    // A map says the node asking for it is connected.
    assert_eq!(first["Node"]["Online"], true);
    assert_eq!(first["UserProfiles"][0]["LoginName"], "alice@local");
    // Without a policy every address may reach every address and port.
    assert_eq!(
        first["PacketFilter"],
        json!([{
            "SrcIPs": ["*"],
            "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}],
        }])
    );
    // The node may run its SSH server, and so far it lets nobody in. The
    // empty policy is spelled out: a client keeps the rules it has when
    // none is sent.
    assert_eq!(
        first["Node"]["CapMap"],
        json!({
            "default-auto-update": [false],
            "https://tailscale.com/cap/file-sharing": [],
            "https://tailscale.com/cap/ssh": [],
            "ssh-env-vars": [],
        })
    );
    // The node's own client version, as it gave it in this request.
    assert_eq!(first["Node"]["Cap"], 130);
    assert_eq!(first["SSHPolicy"], json!({"rules": []}));
    assert!(first["DERPMap"]["Regions"].is_object());

    // A second node joins: the first stream learns about it, online, with
    // the endpoints and disco key it reported.
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let mut stream_b = b.map_stream(2, "").await;
    let update = stream_a
        .until("peer b online with endpoints", |m| {
            m["Peers"][0]["Online"] == true && m["Peers"][0]["Endpoints"].is_array()
        })
        .await;
    let peer = &update["Peers"][0];
    assert_eq!(peer["Key"], node_key(2));
    assert_eq!(peer["Addresses"][0], "100.64.0.2/32");
    assert_eq!(peer["Endpoints"], json!(["192.0.2.2:41641"]));
    assert_eq!(peer["DiscoKey"], format!("discokey:{}", "02".repeat(32)));

    // The uncompressed stream carries the same data.
    let seen_by_b = stream_b
        .until("peer a", |m| m["Peers"][0]["Key"] == node_key(1))
        .await;
    assert_eq!(seen_by_b["Node"]["Key"], node_key(2));

    // An endpoint update on a separate request reaches the peer's stream.
    let res = b
        .post(
            "/machine/map",
            json!({"NodeKey": node_key(2), "OmitPeers": true, "Endpoints": ["198.51.100.9:1"]}),
        )
        .await;
    assert_eq!(res.status(), 200);
    stream_a
        .until("new endpoints", |m| {
            m["Peers"][0]["Endpoints"] == json!(["198.51.100.9:1"])
        })
        .await;

    // Closing b's stream marks it offline for a.
    drop(stream_b);
    drop(b);
    stream_a
        .until("peer b offline", |m| m["Peers"][0]["Online"] == false)
        .await;
}

#[tokio::test]
async fn nodes_with_one_hostname_get_distinct_dns_names_and_follow_renames() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;

    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    let mut b = server.connect(2).await;
    b.register(2, "Laptop", Some(&key)).await;
    let mut stream_b = b.map_stream(2, "").await;

    let first = stream_a.next().await.unwrap();
    assert_eq!(first["Node"]["Name"], "laptop.rustscale.internal.");
    let seen_by_b = stream_b
        .until("peer a", |m| m["Peers"][0]["Key"] == node_key(1))
        .await;
    assert_eq!(seen_by_b["Node"]["Name"], "laptop-1.rustscale.internal.");
    assert_eq!(seen_by_b["Peers"][0]["Name"], "laptop.rustscale.internal.");

    // The device is given another hostname: its next map request says so,
    // and the peer's stream gets the new name.
    let res = b
        .post(
            "/machine/map",
            json!({
                "NodeKey": node_key(2),
                "OmitPeers": true,
                "Hostinfo": {"Hostname": "Build Box", "NetInfo": {"PreferredDERP": 7}},
            }),
        )
        .await;
    assert_eq!(res.status(), 200);
    stream_a
        .until("renamed peer", |m| {
            m["Peers"][0]["Name"] == "build-box.rustscale.internal."
        })
        .await;
    stream_b
        .until("own new name", |m| {
            m["Node"]["Name"] == "build-box.rustscale.internal."
        })
        .await;
}

#[tokio::test]
async fn without_magic_dns_clients_are_sent_empty_dns_settings() {
    let server = server_with("[dns]\nmagic_dns = false\nbase_domain = \"ts.example.com\"").await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let first = a.map_stream(1, "").await.next().await.unwrap();
    // Present but empty: it clears settings an earlier map may have set.
    assert_eq!(first["DNSConfig"], json!({}));
    // Nodes keep their names; clients just do not resolve them.
    assert_eq!(first["Node"]["Name"], "laptop.ts.example.com.");
}

#[tokio::test]
async fn clients_are_sent_nameservers_split_dns_search_domains_and_extra_records() {
    let dns = r#"
        [dns]
        base_domain = "ts.example.com"
        search_domains = ["corp.example.com"]
        extra_records = [
            { name = "grafana.ts.example.com", type = "A", value = "100.64.0.9" },
            { name = "grafana.ts.example.com", value = "fd7a:115c:a1e0::9" },
        ]
        [dns.nameservers]
        global = ["9.9.9.9", "https://dns.example.net/dns-query"]
        [dns.nameservers.split]
        "corp.example.com" = ["10.0.0.53", "fd00::53"]
    "#;
    let server = server_with(dns).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut first = a.map_stream(1, "").await.next().await.unwrap();
    // Apart from the reverse zones of the nodes' addresses, which the
    // client answers itself.
    let routes = first["DNSConfig"]["Routes"].as_object_mut().unwrap();
    let before = routes.len();
    routes.retain(|zone, resolvers| !(zone.ends_with(".arpa") && resolvers == &json!([])));
    assert_eq!(before - routes.len(), 65);
    assert_eq!(
        first["DNSConfig"],
        json!({
            "Proxied": true,
            "ExitNodeFilteredSet": [".ts.example.com"],
            "Domains": ["ts.example.com", "corp.example.com"],
            "Resolvers": [{"Addr": "9.9.9.9"}, {"Addr": "https://dns.example.net/dns-query"}],
            "Routes": {"corp.example.com": [{"Addr": "10.0.0.53"}, {"Addr": "fd00::53"}]},
            "ExtraRecords": [
                {"Name": "grafana.ts.example.com", "Type": "A", "Value": "100.64.0.9"},
                {"Name": "grafana.ts.example.com", "Type": "AAAA", "Value": "fd7a:115c:a1e0::9"},
            ],
        })
    );
}

#[tokio::test]
async fn clients_follow_an_extra_records_file_as_it_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("records.json");
    let record = |addr: &str| json!([{"name": "grafana.example.com", "type": "A", "value": addr}]);
    std::fs::write(&path, record("100.64.0.9").to_string()).unwrap();
    let server = server_with(&format!("[dns]\nextra_records_path = {path:?}")).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream = a.map_stream(1, "").await;
    let sent = |addr: &str| json!([{"Name": "grafana.example.com", "Type": "A", "Value": addr}]);
    let first = stream.next().await.unwrap();
    assert_eq!(first["DNSConfig"]["ExtraRecords"], sent("100.64.0.9"));

    // The file is rewritten: the open stream gets the new record.
    std::fs::write(&path, record("100.64.0.10").to_string()).unwrap();
    stream
        .until("the changed record", |m| {
            m["DNSConfig"]["ExtraRecords"] == sent("100.64.0.10")
        })
        .await;

    // A file that cannot be used, or is gone, takes no record away.
    let records = || server.state.tailnet.extra_records();
    let kept = records();
    for unusable in [Some("[{\"name\": \"grafana.exam"), Some(""), None] {
        match unusable {
            Some(text) => std::fs::write(&path, text).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
        tokio::time::sleep(crate::EXTRA_RECORDS_INTERVAL * 6).await;
        assert_eq!(records(), kept, "{unusable:?}");
    }

    // Once it can be read again its records are used, an empty list too.
    std::fs::write(&path, "[]").unwrap();
    stream
        .until("no records", |m| {
            m["DNSConfig"].get("ExtraRecords").is_none()
        })
        .await;
}

#[tokio::test]
async fn an_open_stream_is_sent_dns_settings_as_they_change() {
    let server = server_with("[dns]\nsearch_domains = [\"corp.example.com\"]").await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream = a.map_stream(1, "").await;
    let first = stream.next().await.unwrap();
    assert!(first["DNSConfig"].get("Resolvers").is_none());
    let tailnet = &server.state.tailnet;
    let choose = async |choices: rustscale_core::DnsChoices| {
        tailnet.change_dns(|_| choices).await.unwrap();
    };
    choose(rustscale_core::DnsChoices {
        nameservers: Some(vec!["9.9.9.9".to_owned().into()]),
        ..Default::default()
    })
    .await;
    stream
        .until("the nameserver", |m| {
            m["DNSConfig"]["Resolvers"] == json!([{"Addr": "9.9.9.9"}])
                && m["DNSConfig"]["Domains"] == json!(["rustscale.internal", "corp.example.com"])
        })
        .await;
    // Everything gone is sent too, and clears what the client had.
    choose(rustscale_core::DnsChoices {
        nameservers: Some(vec![]),
        magic_dns: Some(false),
        ..Default::default()
    })
    .await;
    stream
        .until("only what the file says", |m| {
            m["DNSConfig"] == json!({"Domains": ["corp.example.com"]})
        })
        .await;
}

#[tokio::test]
async fn an_extra_records_file_that_cannot_be_used_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("records.json");
    let start = || async {
        let config = Config::from_toml(&format!(
            "server_url = \"http://localhost\"\n[dns]\nextra_records_path = {path:?}\n\
             [derp]\nurls = []\n[store]\nbackend = \"memory\""
        ))
        .unwrap();
        build_tailnet(&config).await.map(drop)
    };
    let err = start().await.unwrap_err();
    assert!(
        format!("{err:#}").contains("reading dns.extra_records_path"),
        "{err:#}"
    );
    std::fs::write(
        &path,
        r#"[{"name": "a.example.com", "type": "TXT", "value": "100.64.0.9"}]"#,
    )
    .unwrap();
    let err = start().await.unwrap_err();
    assert!(
        format!("{err:#}").contains("only answer A and AAAA"),
        "{err:#}"
    );
    std::fs::write(&path, "[]").unwrap();
    start().await.unwrap();
}

#[tokio::test]
async fn nameservers_that_do_not_override_are_sent_as_fallbacks() {
    let dns = "[dns]\nmagic_dns = false\noverride_local_dns = false\n\
               [dns.nameservers]\nglobal = [\"9.9.9.9\"]";
    let server = server_with(dns).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let first = a.map_stream(1, "").await.next().await.unwrap();
    assert_eq!(
        first["DNSConfig"],
        json!({"FallbackResolvers": [{"Addr": "9.9.9.9"}]})
    );
}

#[tokio::test]
async fn nextdns_is_told_the_device_and_asked_the_profile_the_policy_names() {
    let dns = "[dns]\nmagic_dns = false\n\
               [dns.nameservers]\nglobal = [\"9.9.9.9\", \"https://dns.nextdns.io/abc123\"]\n\
               [dns.nameservers.split]\n\"corp.example.com\" = [\"https://dns.nextdns.io/abc123\"]";
    let server = server_with(dns).await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut a = server.connect(1).await;
    a.register(1, "Ana's laptop", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    let mut b = server.connect(2).await;
    b.register(2, "web", Some(&web_key)).await;
    let mut stream_b = b.map_stream(2, "").await;

    // With no policy, each device is named to NextDNS, and only to it,
    // by the name it has in the tailnet.
    let resolvers = |m: &Value| m["DNSConfig"]["Resolvers"].clone();
    let laptop = "device_id=1&device_ip=100.64.0.1&device_model=linux&device_name=ana-s-laptop";
    let first = stream_a.next().await.unwrap();
    assert_eq!(
        first["DNSConfig"],
        json!({
            "Resolvers": [
                {"Addr": "9.9.9.9"},
                {"Addr": format!("https://dns.nextdns.io/abc123?{laptop}")},
            ],
            "Routes": {"corp.example.com": [
                {"Addr": format!("https://dns.nextdns.io/abc123?{laptop}")},
            ]},
        })
    );
    let first = stream_b.next().await.unwrap();
    assert_eq!(
        resolvers(&first)[1]["Addr"],
        "https://dns.nextdns.io/abc123?device_id=2&device_ip=100.64.0.2&device_model=linux\
         &device_name=web"
    );

    // The policy gives the web server a profile of its own and keeps the
    // laptop's details from NextDNS. Open streams are told.
    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
        "nodeAttrs": [
            {"target": ["tag:web"], "attr": ["nextdns:def456"]},
            {"target": ["alice@"], "attr": ["nextdns:no-device-info"]},
        ],
    }"#;
    server.state.tailnet.set_policy(policy).await.unwrap();
    let on_web = stream_b
        .until("its profile", |m| {
            m["Node"]["CapMap"]["nextdns:def456"].is_array()
        })
        .await;
    let web = "https://dns.nextdns.io/def456?device_id=2&device_ip=100.64.0.2&device_model=linux\
               &device_name=web";
    assert_eq!(
        on_web["DNSConfig"],
        json!({
            "Resolvers": [{"Addr": "9.9.9.9"}, {"Addr": web}],
            "Routes": {"corp.example.com": [{"Addr": web}]},
        })
    );
    let on_laptop = stream_a
        .until("the attribute", |m| {
            m["Node"]["CapMap"]["nextdns:no-device-info"].is_array()
        })
        .await;
    assert_eq!(
        on_laptop["DNSConfig"],
        json!({
            "Resolvers": [{"Addr": "9.9.9.9"}, {"Addr": "https://dns.nextdns.io/abc123"}],
            "Routes": {"corp.example.com": [{"Addr": "https://dns.nextdns.io/abc123"}]},
        })
    );
}

#[tokio::test]
async fn every_map_tells_clients_to_upload_no_logs_unless_configured() {
    for (config, debug) in [
        ("", json!({"DisableLogTail": true})),
        (
            "[logtail]\nenabled = false",
            json!({"DisableLogTail": true}),
        ),
        ("[logtail]\nenabled = true", Value::Null),
    ] {
        let server = server_with(config).await;
        let opts = rustscale_auth_preauth::KeyOptions {
            reusable: true,
            ..Default::default()
        };
        let key = server.auth_key("alice", opts).await;
        let mut a = server.connect(1).await;
        a.register(1, "laptop", Some(&key)).await;
        let mut stream = a.map_stream(1, "").await;
        assert_eq!(stream.next().await.unwrap()["Debug"], debug, "{config}");
        // A later map repeats it: the client may have restarted since.
        let mut b = server.connect(2).await;
        b.register(2, "desktop", Some(&key)).await;
        let _b_stream = b.map_stream(2, "").await;
        let update = stream.until("peer", |m| m["Peers"][0].is_object()).await;
        assert_eq!(update["Debug"], debug, "{config}");
    }
}

#[tokio::test]
async fn a_node_is_given_the_file_sharing_capability_unless_taildrop_is_off() {
    let file_sharing = "https://tailscale.com/cap/file-sharing";
    // Next to what every node may do: run its SSH server.
    let ssh = "https://tailscale.com/cap/ssh";
    let auto_update = "default-auto-update";
    for (config, caps) in [
        (
            "",
            json!({auto_update: [false], file_sharing: [], ssh: [], "ssh-env-vars": []}),
        ),
        (
            "[taildrop]\nenabled = false",
            json!({auto_update: [false], ssh: [], "ssh-env-vars": []}),
        ),
        // What clients do about updating themselves, where their user
        // has not chosen, is the administrator's to set.
        (
            "[auto_update]\nenabled = true",
            json!({auto_update: [true], file_sharing: [], ssh: [], "ssh-env-vars": []}),
        ),
    ] {
        let server = server_with(config).await;
        let opts = rustscale_auth_preauth::KeyOptions {
            reusable: true,
            ..Default::default()
        };
        let key = server.auth_key("alice", opts).await;
        let mut a = server.connect(1).await;
        a.register(1, "laptop", Some(&key)).await;
        let mut b = server.connect(2).await;
        b.register(2, "desktop", Some(&key)).await;
        let map = a
            .map_stream(1, "")
            .await
            .until("peer", |m| m["Peers"][0].is_object())
            .await;
        assert_eq!(map["Node"]["CapMap"], caps, "{config}");
        // A capability is told to the node that has it, not to its peers.
        assert_eq!(map["Peers"][0]["CapMap"], Value::Null);
    }
}

#[tokio::test]
async fn a_tagged_node_is_shown_under_the_tagged_devices_account_and_sends_no_files() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut b = server.connect(2).await;
    let registered = b.register(2, "web", Some(&web_key)).await;
    // Not the user whose key registered it.
    let tagged_devices = 2_147_455_555u64;
    assert_eq!(registered["User"]["ID"], tagged_devices);
    assert_eq!(registered["Login"]["LoginName"], "tagged-devices");

    let on_web = b.map_stream(2, "").await.next().await.unwrap();
    assert_eq!(on_web["Node"]["User"], tagged_devices);
    assert_eq!(
        on_web["Node"]["CapMap"],
        json!({
            "default-auto-update": [false],
            "https://tailscale.com/cap/ssh": [],
            "ssh-env-vars": [],
        })
    );
    let on_laptop = a
        .map_stream(1, "")
        .await
        .until("peer", |m| m["Peers"][0].is_object())
        .await;
    assert_eq!(on_laptop["Peers"][0]["User"], tagged_devices);
    assert_ne!(on_laptop["Node"]["User"], tagged_devices);
    let logins: Vec<_> = on_laptop["UserProfiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["ID"].as_u64().unwrap(), p["LoginName"].as_str().unwrap()))
        .collect();
    assert_eq!(
        logins,
        [
            (on_laptop["Node"]["User"].as_u64().unwrap(), "alice@local"),
            (tagged_devices, "tagged-devices")
        ]
    );
}

/// Clients report changes in requests that overlap with the one that
/// opens their map stream, which may be older and handled later.
#[tokio::test]
async fn opening_a_map_stream_replaces_nothing_the_device_reported() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let store = &server.state.tailnet.plugins().store;
    let stored = async || store.get_node(NodeId(1)).await.unwrap().unwrap();
    let request = |stream: bool, disco: u8, endpoints: Value, version: u32, hostname: &str| {
        json!({
            "Version": version, "NodeKey": node_key(1), "Stream": stream, "OmitPeers": !stream,
            "DiscoKey": format!("discokey:{}", format!("{disco:02x}").repeat(32)),
            "Endpoints": endpoints,
            "Hostinfo": {"Hostname": hostname, "RoutableIPs": [format!("10.{disco}.0.0/16")]},
        })
    };

    // Nothing was reported yet but at registration, so the stream's
    // request fills in the rest.
    let old = request(true, 1, json!(["192.0.2.1:1"]), 130, "old");
    let first = a.post("/machine/map", old.clone()).await;
    assert_eq!(first.status(), 200);
    let node = stored().await;
    assert_eq!(node.endpoints, ["192.0.2.1:1".parse().unwrap()]);
    assert!(node.disco_key.is_some());
    assert_eq!(node.cap_version, Some(130));
    assert_eq!(node.hostname, "node-a");

    // An update, and then a stream request written before it.
    for endpoints in [json!(["192.0.2.2:2"]), json!([])] {
        let new = request(false, 2, endpoints.clone(), 131, "new");
        assert_eq!(a.post("/machine/map", new).await.status(), 200);
        let updated = stored().await;
        assert_eq!(json!(updated.endpoints), endpoints);
        assert_eq!(
            (updated.hostname.as_str(), updated.cap_version),
            ("new", Some(131))
        );
        let late = a.post("/machine/map", old.clone()).await;
        assert_eq!(late.status(), 200);
        assert_eq!(stored().await, updated);
    }
}

/// One `Hostinfo` that clients cannot read costs everyone who is sent it
/// the whole map, so none gets in.
#[tokio::test]
async fn a_malformed_hostinfo_is_refused_and_never_sent_to_peers() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut b = server.connect(2).await;

    let malformed = json!({"Hostname": "node-b", "OS": 5});
    let refusal = async |res: hyper::Response<Incoming>| {
        assert_eq!(res.status(), 400);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, "malformed request: Hostinfo.OS is not a string");
    };
    let register = json!({
        "NodeKey": node_key(2), "Auth": {"AuthKey": key}, "Hostinfo": malformed,
    });
    refusal(b.post("/machine/register", register).await).await;
    let store = &server.state.tailnet.plugins().store;
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);

    // A device that is registered already is held to the same.
    b.register(2, "node-b", Some(&key)).await;
    let registered = store.get_node(NodeId(2)).await.unwrap().unwrap();
    for stream in [false, true] {
        let map = json!({
            "NodeKey": node_key(2), "OmitPeers": true, "Stream": stream, "Hostinfo": malformed,
        });
        refusal(b.post("/machine/map", map).await).await;
    }
    let after = store.get_node(NodeId(2)).await.unwrap().unwrap();
    assert_eq!(after, registered);

    // One stored before there was a check is left out, and the peer is
    // otherwise shown as it is.
    let mut stored = after;
    stored.hostinfo = Some(malformed);
    store.update_node(stored).await.unwrap();
    store.bump_generation().await.unwrap();
    let map = a.map_stream(1, "").await.raw().await.unwrap();
    assert_eq!(map["Peers"][0]["Name"], "node-b.rustscale.internal.");
    assert_eq!(map["Peers"][0].get("Hostinfo"), None, "{map}");

    // Until the device reports again, with what a newer client may add.
    let map = json!({
        "NodeKey": node_key(2), "OmitPeers": true,
        "Hostinfo": {"Hostname": "node-b", "OS": "linux", "Orbit": [1]},
    });
    assert_eq!(b.post("/machine/map", map).await.status(), 200);
    let map = a.map_stream(1, "").await.raw().await.unwrap();
    assert_eq!(
        map["Peers"][0]["Hostinfo"],
        json!({"Hostname": "node-b", "OS": "linux", "Orbit": [1]})
    );
}

#[tokio::test]
async fn map_requests_are_bound_to_the_sessions_machine() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;

    // Another machine that knows a's node key (node keys are public to
    // peers) must not be able to read a's map or change its endpoints.
    let mut mallory = server.connect(9).await;
    let res = mallory
        .post(
            "/machine/map",
            json!({"NodeKey": node_key(1), "OmitPeers": true, "Endpoints": ["203.0.113.1:1"]}),
        )
        .await;
    assert_eq!(res.status(), 404);
    let res = mallory
        .post("/machine/map", json!({"NodeKey": node_key(1)}))
        .await;
    assert_eq!(res.status(), 404);
    let node = server
        .state
        .tailnet
        .plugins()
        .store
        .get_node(NodeId(1))
        .await
        .unwrap()
        .unwrap();
    assert!(node.endpoints.is_empty());

    // Streaming for a node this machine does not own only yields an
    // expired self node, never the real map.
    let mut stream = mallory.map_stream(1, "").await;
    let msg = stream.raw().await.unwrap();
    assert_eq!(msg["Node"]["Expired"], true);
    assert!(
        msg.get("Peers").is_none() && msg["Node"].get("Addresses").is_none_or(|a| a == &json!([]))
    );
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn removed_peers_and_deleted_nodes_are_signalled() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "zstd").await;
    let mut stream_b = b.map_stream(2, "zstd").await;
    stream_a.until("peer b", |m| m["Peers"][0]["ID"] == 2).await;

    // Clients read an empty Peers list as "unchanged", so losing the last
    // peer has to be sent as PeersRemoved.
    assert!(server.state.tailnet.delete_node(NodeId(2)).await.unwrap());
    stream_a
        .until("peer b removed", |m| m["PeersRemoved"] == json!([2]))
        .await;

    // The deleted node's own stream ends with an expired self node, which
    // is what makes a client stop and ask for a new login.
    let last = stream_b
        .until("expired self", |m| m["Node"]["Expired"] == true)
        .await;
    assert_eq!(last["Node"]["Key"], node_key(2));
    assert!(stream_b.next().await.is_none());
}

#[tokio::test]
async fn a_device_that_waits_for_approval_is_told_so_and_joins_once_approved() {
    let server = server().await;
    let tailnet = &server.state.tailnet;
    assert!(tailnet.set_device_approval(true).await.unwrap());
    let key = |preapproved| rustscale_auth_preauth::KeyOptions {
        reusable: true,
        preapproved,
        ..Default::default()
    };
    let approving = server.auth_key("alice", key(true)).await;
    let plain = server.auth_key("alice", key(false)).await;

    let mut a = server.connect(1).await;
    let res = a.register(1, "node-a", Some(&approving)).await;
    assert_eq!(res["MachineAuthorized"], true, "{res}");
    let mut stream_a = a.map_stream(1, "zstd").await;
    let first = stream_a.next().await.unwrap();
    assert_eq!(first["Node"]["MachineAuthorized"], true);

    // The device is registered, and told it is not authorized yet: that
    // is what makes a client say it waits for an administrator.
    let mut b = server.connect(2).await;
    let res = b.register(2, "node-b", Some(&plain)).await;
    assert!(res.get("Error").is_none(), "{res}");
    assert_ne!(res["MachineAuthorized"], true, "{res}");
    assert_eq!(res["User"]["DisplayName"], "alice");
    // It can open its map stream, which says the same and nothing of
    // the tailnet: no peers, no rules, no names or resolvers.
    let mut stream_b = b.map_stream(2, "zstd").await;
    let waiting = stream_b.next().await.unwrap();
    assert_eq!(waiting["Node"]["Key"], node_key(2));
    assert_ne!(waiting["Node"]["MachineAuthorized"], true, "{waiting}");
    assert!(waiting["Node"].get("CapMap").is_none(), "{waiting}");
    assert_eq!(waiting["Peers"], json!([]));
    assert_eq!(waiting["PacketFilter"], json!([]));
    assert_eq!(waiting["SSHPolicy"], json!({"rules": []}));
    assert_eq!(waiting["DNSConfig"], json!({}));
    assert!(waiting["DERPMap"]["Regions"].is_object());

    // Approved, the same stream is told so, and each learns of the
    // other. The device did not register again.
    let approved = server.state.tailnet.set_node_approval(NodeId(2), true);
    assert!(approved.await.unwrap().unwrap().approved);
    let joined = stream_b
        .until("approved with peer a", |m| {
            m["Node"]["MachineAuthorized"] == true && m["Peers"][0]["Key"] == node_key(1)
        })
        .await;
    assert_eq!(joined["DNSConfig"]["Proxied"], true);
    assert_ne!(joined["PacketFilter"], json!([]));
    assert!(joined["Node"]["CapMap"].is_object());
    stream_a
        .until("peer b", |m| m["Peers"][0]["Key"] == node_key(2))
        .await;

    // The approval taken back, it is cut off again, and gone for the
    // other, while its stream stays open.
    let unapproved = server.state.tailnet.set_node_approval(NodeId(2), false);
    unapproved.await.unwrap();
    let cut_off = stream_b
        .until("waiting again", |m| m["Node"]["MachineAuthorized"] != true)
        .await;
    assert_eq!(cut_off["Peers"], json!([]));
    assert_eq!(cut_off["PeersRemoved"], json!([1]));
    assert_eq!(cut_off["PacketFilter"], json!([]));
    assert_eq!(cut_off["DNSConfig"], json!({}));
    stream_a
        .until("peer b removed", |m| m["PeersRemoved"] == json!([2]))
        .await;

    // Registering again with its node key does not let it back in.
    let res = b.register(2, "node-b", None).await;
    assert_ne!(res["MachineAuthorized"], true, "{res}");
}

/// Responses of `stream` as the server sent them, up to and including
/// the first that satisfies `pred`.
async fn raw_until(
    stream: &mut MapStream,
    what: &str,
    pred: impl Fn(&Value) -> bool,
) -> Vec<Value> {
    let mut sent = Vec::new();
    loop {
        let response = stream.raw().await;
        sent.push(response.unwrap_or_else(|| panic!("stream ended before: {what}")));
        if sent.last().is_some_and(&pred) {
            return sent;
        }
    }
}

/// The fields of `response` that tell a client something.
fn fields(response: &Value) -> Vec<&str> {
    let fields = response.as_object().unwrap().keys().map(String::as_str);
    fields
        .filter(|field| !["ControlTime", "Debug"].contains(field))
        .collect()
}

#[tokio::test]
async fn an_open_stream_is_sent_only_what_changed() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "zstd").await;
    // The first response is the whole map.
    let first = stream_a.raw().await.unwrap();
    for field in [
        "Node",
        "DERPMap",
        "DNSConfig",
        "PacketFilter",
        "UserProfiles",
        "Domain",
    ] {
        assert!(first.get(field).is_some(), "{field} missing: {first:#}");
    }

    // A node joins: it is sent whole, and nothing else is.
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let joined = stream_a.raw().await.unwrap();
    assert_eq!(fields(&joined), ["PeersChanged"], "{joined:#}");
    assert_eq!(joined["PeersChanged"].as_array().unwrap().len(), 1);
    assert_eq!(
        joined["PeersChanged"][0]["Name"],
        "node-b.rustscale.internal."
    );
    assert_eq!(joined["PeersChanged"][0]["Online"], false);

    // It connects, reporting where it can be reached: only those
    // fields of it are sent.
    let stream_b = b.map_stream(2, "zstd").await;
    let sent = raw_until(&mut stream_a, "b online", |m| {
        m["PeersChangedPatch"][0]["Online"] == true
    })
    .await;
    let mut patched = std::collections::BTreeSet::new();
    for response in &sent {
        assert_eq!(fields(response), ["PeersChangedPatch"], "{response:#}");
        assert_eq!(response["PeersChangedPatch"].as_array().unwrap().len(), 1);
        let patch = response["PeersChangedPatch"][0].as_object().unwrap();
        assert_eq!(patch["NodeID"], 2);
        patched.extend(patch.keys().cloned());
    }
    let patched: Vec<&str> = patched.iter().map(String::as_str).collect();
    // Its first map request also says which version its client is.
    assert_eq!(
        patched,
        ["Cap", "DiscoKey", "Endpoints", "NodeID", "Online"]
    );
    assert_eq!(sent[0]["PeersChangedPatch"][0]["Cap"], 130);
    assert_eq!(
        sent[0]["PeersChangedPatch"][0]["Endpoints"],
        json!(["192.0.2.2:41641"])
    );

    // It disconnects.
    drop(stream_b);
    drop(b);
    let offline = stream_a.raw().await.unwrap();
    assert_eq!(fields(&offline), ["PeersChangedPatch"], "{offline:#}");
    assert_eq!(
        offline["PeersChangedPatch"],
        json!([{"NodeID": 2, "Online": false}])
    );

    // The policy changes: the filter is sent, and the peers are not.
    let policy = r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:22"]}]}"#;
    server.state.tailnet.set_policy(policy).await.unwrap();
    let filtered = stream_a.raw().await.unwrap();
    assert_eq!(fields(&filtered), ["PacketFilter"], "{filtered:#}");

    // The node is deleted.
    assert!(server.state.tailnet.delete_node(NodeId(2)).await.unwrap());
    let removed = stream_a.raw().await.unwrap();
    assert_eq!(fields(&removed), ["PeersRemoved"], "{removed:#}");
    assert_eq!(removed["PeersRemoved"], json!([2]));
}

#[tokio::test]
async fn a_change_a_patch_cannot_say_sends_the_peer_whole() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    stream_a.until("peer b", |m| m["Peers"][0]["ID"] == 2).await;

    // The device is renamed: a patch has no field for a name.
    let renamed = json!({
        "Version": 130,
        "NodeKey": node_key(2),
        "OmitPeers": true,
        "Hostinfo": {"Hostname": "renamed", "OS": "linux", "NetInfo": {"PreferredDERP": 7}},
    });
    assert_eq!(b.post("/machine/map", renamed).await.status(), 200);
    let sent = stream_a.raw().await.unwrap();
    assert_eq!(fields(&sent), ["PeersChanged"], "{sent:#}");
    assert_eq!(
        sent["PeersChanged"][0]["Name"],
        "renamed.rustscale.internal."
    );
    assert_eq!(sent["PeersChanged"][0]["ID"], 2);

    // The device moves to another home relay: that is part of the
    // Hostinfo a patch does not carry.
    let moved = json!({
        "Version": 130,
        "NodeKey": node_key(2),
        "OmitPeers": true,
        "Hostinfo": {"Hostname": "renamed", "OS": "linux", "NetInfo": {"PreferredDERP": 9}},
    });
    assert_eq!(b.post("/machine/map", moved).await.status(), 200);
    let sent = stream_a.raw().await.unwrap();
    assert_eq!(fields(&sent), ["PeersChanged"], "{sent:#}");
    assert_eq!(sent["PeersChanged"][0]["HomeDERP"], 9);
    assert_eq!(
        sent["PeersChanged"][0]["Hostinfo"]["NetInfo"]["PreferredDERP"],
        9
    );
}

/// Every change in the tailnet wakes every stream. One that leaves a
/// client's map as it is sends it nothing.
#[tokio::test]
async fn a_change_that_leaves_a_clients_map_as_it_is_sends_nothing() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut stream = a.map_stream(1, "").await;
    stream.raw().await.unwrap();
    server.state.tailnet.notify_changed();
    a.taken().await;
    // The next thing the client hears is a change that does concern it.
    let policy = r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:22"]}]}"#;
    server.state.tailnet.set_policy(policy).await.unwrap();
    let next = stream.raw().await.unwrap();
    assert_eq!(fields(&next), ["PacketFilter"], "{next:#}");
}

#[test]
fn peer_changes_name_every_peer_that_differs() {
    let peer = |id: u64, name: &str, online: bool| crate::tailcfg::Node {
        id,
        name: name.into(),
        online: Some(online),
        ..Default::default()
    };
    // Per id: gone, unchanged, renamed, gone online or new. Every id
    // takes every turn, so that each happens first, last and in between.
    for turn in 0..5 {
        let (mut old, mut new) = (Vec::new(), Vec::new());
        let (mut changed, mut patched, mut removed) = (Vec::new(), Vec::new(), Vec::new());
        for id in 1..=9 {
            if (id + turn) % 5 != 4 {
                old.push(peer(id, "a", false));
            }
            match (id + turn) % 5 {
                0 => removed.push(id),
                1 => new.push(peer(id, "a", false)),
                2 => {
                    new.push(peer(id, "b", false));
                    changed.push(id);
                }
                3 => {
                    new.push(peer(id, "a", true));
                    patched.push(id);
                }
                _ => {
                    new.push(peer(id, "a", false));
                    changed.push(id);
                }
            }
        }
        let changes = super::peer_changes(&new, &old);
        let ids = |peers: &[crate::tailcfg::Node]| peers.iter().map(|p| p.id).collect::<Vec<_>>();
        assert_eq!(ids(&changes.changed), changed, "turn {turn}");
        let patches: Vec<u64> = changes.patched.iter().map(|p| p.node_id).collect();
        assert_eq!(patches, patched, "turn {turn}");
        assert_eq!(changes.removed, removed, "turn {turn}");

        assert_eq!(super::peer_changes(&[], &old).removed, ids(&old));
        assert_eq!(ids(&super::peer_changes(&new, &[]).changed), ids(&new));
    }
}

#[tokio::test]
async fn oversized_requests_are_refused() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;

    let huge = json!({
        "NodeKey": node_key(1),
        "OmitPeers": true,
        "Hostinfo": {"Hostname": "x".repeat(super::MAX_REQUEST_BYTES)},
    });
    let res = a.post("/machine/map", huge).await;
    assert_eq!(res.status(), 413);
    let node = server
        .state
        .tailnet
        .plugins()
        .store
        .get_node(NodeId(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(node.hostinfo.unwrap()["Hostname"], "node-a");
}

#[tokio::test]
async fn logout_keeps_the_node_with_its_key_expired() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;

    // What clients send to log out: a time long past.
    let res = a
        .post(
            "/machine/register",
            json!({"NodeKey": node_key(1), "Expiry": "1970-01-01T00:02:03Z"}),
        )
        .await;
    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["NodeKeyExpired"], true);
    let nodes = server
        .state
        .tailnet
        .plugins()
        .store
        .list_nodes()
        .await
        .unwrap();
    assert_eq!(nodes.len(), 1);
    // Expired as of the logout, not as of the time the client named.
    let expiry = nodes[0].key_expiry.unwrap();
    let age = SystemTime::now().duration_since(expiry).unwrap();
    assert!(age < Duration::from_secs(60), "{expiry:?}");

    // The key it had is not let back in; the node is sent to log in.
    let again = a.register(1, "node-a", None).await;
    assert_ne!(again["MachineAuthorized"], true, "{again}");
    assert!(
        again["AuthURL"]
            .as_str()
            .is_some_and(|url| url.contains("/register/")),
        "{again}"
    );
}

#[tokio::test]
async fn a_new_node_key_without_a_credential_is_sent_to_log_in() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;

    // `tailscale up --force-reauth`: a new node key that names the old.
    let res = a
        .post(
            "/machine/register",
            json!({
                "NodeKey": node_key(2),
                "OldNodeKey": node_key(1),
                "Hostinfo": {"Hostname": "node-a"},
            }),
        )
        .await;
    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_ne!(body["MachineAuthorized"], true, "{body}");
    assert!(
        body["AuthURL"]
            .as_str()
            .is_some_and(|url| url.contains("/register/")),
        "{body}"
    );
    // The node still answers to the key it has.
    let back = a.register(1, "node-a", None).await;
    assert_eq!(back["MachineAuthorized"], true, "{back}");
}

fn registration_of(auth_url: &Value) -> rustscale_plugin_api::RegistrationId {
    let url = auth_url.as_str().unwrap();
    let id = url.strip_prefix("http://localhost/register/").unwrap();
    rustscale_plugin_api::RegistrationId::parse(id).unwrap()
}

fn alice() -> rustscale_plugin_api::Identity {
    rustscale_plugin_api::Identity {
        profile: rustscale_types::UserProfile {
            identity: rustscale_types::ProviderIdentity::new("https://idp.example", "alice"),
            name: "alice".into(),
            display_name: Some("Alice Example".into()),
            email: Some("alice@example.com".into()),
            profile_pic_url: Some("https://idp.example/alice.png".into()),
        },
        key_expiry: None,
        role: None,
        email_unknown: false,
    }
}

#[tokio::test]
async fn interactive_registration_holds_the_followup_until_login_completes() {
    let server = server().await;
    let mut a = server.connect(1).await;

    let res = a.register(1, "laptop", None).await;
    assert_eq!(res["MachineAuthorized"], false);
    let url = res["AuthURL"].as_str().unwrap().to_owned();
    let id = registration_of(&res["AuthURL"]);
    let shown = server.state.tailnet.pending_registration(&id).unwrap();
    assert_eq!(
        (shown.hostname.as_str(), shown.os.as_str()),
        ("laptop", "linux")
    );

    // The client asks again with the URL and gets no answer yet.
    let mut same = a.another();
    let waiting = tokio::spawn(async move {
        let res = a.register_with(1, "laptop", None, &url).await;
        (a, res)
    });
    same.taken().await;
    assert!(
        !waiting.is_finished(),
        "the follow-up returned before the login"
    );

    let login = rustscale_core::Approval::Login(alice());
    let tailnet = &server.state.tailnet;
    let (node, user) = tailnet.complete_registration(&id, login).await.unwrap();
    let (mut a, res) = waiting.await.unwrap();
    assert_eq!(res["MachineAuthorized"], true, "{res}");
    assert_eq!(res["AuthURL"], "");
    assert_eq!(res["User"]["ID"], user.id.0);
    assert_eq!(res["User"]["DisplayName"], "Alice Example");
    assert_eq!(res["Login"]["LoginName"], "alice@example.com");
    assert_eq!(res["Login"]["Provider"], "oidc");

    // The node works like any other, and its map shows the key expiry
    // and the user's profile.
    let mut stream = a.map_stream(1, "").await;
    let map = stream.next().await.unwrap();
    assert_eq!(map["Node"]["ID"], node.id.0);
    assert!(map["Node"]["KeyExpiry"].as_str().unwrap().starts_with("20"));
    assert!(map["Node"].get("Expired").is_none());
    let profile = &map["UserProfiles"][0];
    assert_eq!(profile["LoginName"], "alice@example.com");
    assert_eq!(profile["DisplayName"], "Alice Example");
    assert_eq!(profile["ProfilePicURL"], "https://idp.example/alice.png");
}

#[tokio::test]
async fn a_login_whose_address_is_a_local_users_name_is_not_shown_under_it() {
    let server = server().await;
    // A local user named like an address joins with a key.
    let key = server
        .auth_key("alice@example.com", Default::default())
        .await;
    let mut a = server.connect(1).await;
    let res = a.register(1, "a", Some(&key)).await;
    assert_eq!(res["Login"]["LoginName"], "alice@example.com@local");

    // Someone logs in whose provider gives them that address.
    let mut b = server.connect(2).await;
    let res = b.register(2, "b", None).await;
    let url = res["AuthURL"].as_str().unwrap().to_owned();
    let id = registration_of(&res["AuthURL"]);
    let login = rustscale_core::Approval::Login(alice());
    let tailnet = &server.state.tailnet;
    tailnet.complete_registration(&id, login).await.unwrap();
    let res = b.register_with(2, "b", None, &url).await;
    assert_eq!(res["MachineAuthorized"], true, "{res}");
    assert_eq!(res["Login"]["LoginName"], "https://idp.example#alice");

    // Peers are told the two apart as well.
    let mut stream = a.map_stream(1, "").await;
    let map = stream.next().await.unwrap();
    let mut names: Vec<_> = map["UserProfiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["LoginName"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["alice@example.com@local", "https://idp.example#alice"]
    );
}

#[tokio::test]
async fn followups_are_bound_to_the_machine_that_started_the_login() {
    let server = server().await;
    let mut a = server.connect(1).await;
    let mut b = server.connect(2).await;
    let res = a.register(1, "a", None).await;
    let url = res["AuthURL"].as_str().unwrap().to_owned();
    let id = registration_of(&res["AuthURL"]);

    // Another machine that learned the URL gets a login of its own, at
    // once, instead of waiting on the first machine's.
    let res = b.register_with(2, "b", None, &url).await;
    let other = registration_of(&res["AuthURL"]);
    assert_ne!(other, id);
    assert_eq!(res["MachineAuthorized"], false);

    // A follow-up for a login the server does not know, as after a
    // restart, or a URL that is not one of ours, is answered at once
    // with the machine's own login, never with the one it named.
    let unknown = format!("http://localhost/register/{}", "ab".repeat(32));
    for followup in [unknown.as_str(), "https://evil.example/register/x", "junk"] {
        let res = a.register_with(1, "a", None, followup).await;
        assert_eq!(registration_of(&res["AuthURL"]), id, "{followup}");
        assert_eq!(res["MachineAuthorized"], false);
    }

    // Completing the first login registers the first machine only.
    let login = rustscale_core::Approval::Login(alice());
    let tailnet = &server.state.tailnet;
    let (node, _) = tailnet.complete_registration(&id, login).await.unwrap();
    assert_eq!(
        node.machine_key,
        rustscale_types::MachineKey::from_bytes(
            x25519_dalek::PublicKey::from(&StaticSecret::from([1; 32])).to_bytes()
        )
    );
    assert_eq!(tailnet.plugins().store.list_nodes().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_node_whose_key_expires_is_cut_off_while_connected() {
    let server = server().await;
    let key = server.auth_key("bob", Default::default()).await;
    let mut a = server.connect(1).await;
    let mut b = server.connect(2).await;
    assert_eq!(
        b.register(2, "b", Some(&key)).await["MachineAuthorized"],
        true
    );

    let res = a.register(1, "a", None).await;
    let id = registration_of(&res["AuthURL"]);
    let mut short = alice();
    short.key_expiry = Some(std::time::SystemTime::now() + Duration::from_secs(2));
    let login = rustscale_core::Approval::Login(short);
    let tailnet = &server.state.tailnet;
    let (node, _) = tailnet.complete_registration(&id, login).await.unwrap();

    let mut own = a.map_stream(1, "").await;
    let mut peer = b.map_stream(2, "").await;
    let first = own.next().await.unwrap();
    assert!(first["Node"].get("Expired").is_none(), "{first}");
    // Each side sees the other, possibly after an update or two.
    let mut saw_peer = false;
    while !saw_peer {
        let map = peer.next().await.unwrap();
        saw_peer = map["Peers"].as_array().is_some_and(|p| p.len() == 1);
    }

    // Nothing else changes; the expiry alone must produce new maps. The
    // peer goes on being told about the node, as expired and offline
    // though its stream is still open.
    loop {
        let map = peer.next().await.unwrap();
        let listed = &map["Peers"][0];
        assert_eq!(listed["ID"], node.id.0, "{map}");
        if listed["Expired"] == true {
            assert_eq!(listed["Online"], false, "{map}");
            break;
        }
        assert!(listed.get("Expired").is_none(), "{map}");
    }
    loop {
        let map = own.next().await.unwrap();
        if map["Node"]["Expired"] == true {
            assert_eq!(map["PeersRemoved"], json!([1]), "{map}");
            break;
        }
    }

    // Its old key no longer gets it back in: it has to log in again.
    let mut again = server.connect(1).await;
    let res = again.register(1, "a", None).await;
    assert_eq!(res["MachineAuthorized"], false);
    assert!(!res["AuthURL"].as_str().unwrap().is_empty());
}

/// A key that runs out changes nothing stored, and for a node that is
/// not connected nothing else about it changes either. Its peers are
/// still told.
#[tokio::test]
async fn a_node_whose_key_expires_while_it_is_away_is_shown_expired_to_its_peer() {
    let server = server().await;
    let key = server.auth_key("bob", Default::default()).await;
    let mut a = server.connect(1).await;
    let mut b = server.connect(2).await;
    assert_eq!(
        b.register(2, "b", Some(&key)).await["MachineAuthorized"],
        true
    );
    let res = a.register(1, "a", None).await;
    let id = registration_of(&res["AuthURL"]);
    let mut short = alice();
    short.key_expiry = Some(std::time::SystemTime::now() + Duration::from_secs(2));
    let login = rustscale_core::Approval::Login(short);
    let tailnet = &server.state.tailnet;
    let (node, _) = tailnet.complete_registration(&id, login).await.unwrap();

    let mut peer = b.map_stream(2, "").await;
    loop {
        let map = peer.next().await.unwrap();
        let listed = &map["Peers"][0];
        assert_eq!(listed["ID"], node.id.0, "{map}");
        assert_eq!(listed["Online"], false, "{map}");
        if listed["Expired"] == true {
            break;
        }
    }
}

#[test]
fn a_provider_users_chosen_name_is_never_their_login_name() {
    let local = rustscale_types::User::local(rustscale_types::UserId(1), "alice");
    assert_eq!(local.login_name(&[]), "alice@local");

    let mut posing = local.clone();
    posing.provider = rustscale_types::ProviderIdentity::new("https://idp.example", "sub-9");
    assert_eq!(posing.login_name(&[]), "https://idp.example#sub-9");
    assert_eq!(super::display_name(&posing), "alice");

    posing.email = Some("mallory@example.com".into());
    assert_eq!(posing.login_name(&[]), "mallory@example.com");
}

#[tokio::test]
async fn a_policy_that_fails_its_own_tests_is_refused_and_changes_nothing() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut b = server.connect(2).await;
    b.register(2, "web", Some(&web_key)).await;

    let policy = |tests: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": ["alice@"]}},
                "acls": [{{"action": "accept", "src": ["alice@"], "dst": ["tag:web:443"]}}],
                "tests": {tests},
            }}"#
        )
    };
    let tailnet = &server.state.tailnet;
    let holds = policy(r#"[{"src": "alice@", "accept": ["tag:web:443"], "deny": ["tag:web:22"]}]"#);
    tailnet.set_policy(&holds).await.unwrap();

    // The tests are decided against the devices registered above.
    let fails = policy(r#"[{"src": "alice@", "accept": ["tag:web:22"]}]"#);
    for refused in [
        tailnet.check_policy(&fails).await.unwrap_err(),
        tailnet.set_policy(&fails).await.unwrap_err(),
    ] {
        assert_eq!(
            refused.to_string(),
            "invalid input: test(s) failed\nalice@: address \"tag:web:22\" (protocol \"tcp\"): want: Accept, \
             got: Drop"
        );
    }
    assert_eq!(tailnet.policy().await.unwrap(), Some(holds));
}

#[tokio::test]
async fn a_policy_that_fails_its_ssh_tests_is_refused_and_changes_nothing() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut b = server.connect(2).await;
    b.register(2, "web", Some(&web_key)).await;

    let policy = |tests: &str, ssh_tests: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": ["alice@"]}},
                "acls": [{{"action": "accept", "src": ["alice@"], "dst": ["tag:web:22"]}}],
                "ssh": [{{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                          "users": ["autogroup:nonroot"]}}],
                "tests": {tests},
                "sshTests": {ssh_tests},
            }}"#
        )
    };
    let tailnet = &server.state.tailnet;
    let holds = policy(
        "[]",
        r#"[{"src": "alice@", "dst": ["tag:web"], "accept": ["deploy"], "deny": ["root"]}]"#,
    );
    tailnet.set_policy(&holds).await.unwrap();

    // Decided against the devices registered above; what `tests` finds
    // comes first.
    let fails = policy(
        r#"[{"src": "alice@", "accept": ["tag:web:443"]}]"#,
        r#"[{"src": "alice@", "dst": ["tag:web"], "accept": ["root", "deploy"]}]"#,
    );
    for refused in [
        tailnet.check_policy(&fails).await.unwrap_err(),
        tailnet.set_policy(&fails).await.unwrap_err(),
    ] {
        assert_eq!(
            refused.to_string(),
            "invalid input: test(s) failed\n\
             alice@: address \"tag:web:443\" (protocol \"tcp\"): want: Accept, got: Drop\n\
             alice@: src \"alice@\", dst \"tag:web\", ssh user \"root\": want: \"accept\" \
             got: \"deny\""
        );
    }
    assert_eq!(tailnet.policy().await.unwrap(), Some(holds));
}

#[tokio::test]
async fn ssh_rules_reach_the_device_they_open_and_leave_with_the_policy() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    let mut b = server.connect(2).await;
    b.register(2, "web", Some(&web_key)).await;
    let mut stream_b = b.map_stream(2, "").await;

    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web:22"]}],
        "ssh": [{
            "action": "accept",
            "src": ["alice@"],
            "dst": ["tag:web"],
            "users": ["autogroup:nonroot", "deploy"],
            "acceptEnv": ["LANG"],
        }],
    }"#;
    server.state.tailnet.set_policy(policy).await.unwrap();

    // The web server is told to let alice's laptop in, as anyone but
    // root.
    let on_web = stream_b
        .until("an ssh rule", |m| m["SSHPolicy"]["rules"][0].is_object())
        .await;
    assert_eq!(
        on_web["SSHPolicy"],
        json!({"rules": [{
            "principals": [{"nodeIP": "100.64.0.1"}, {"nodeIP": "fd7a:115c:a1e0::1"}],
            "sshUsers": {"*": "=", "0": "", "deploy": "deploy", "root": ""},
            "action": {
                "accept": true,
                "allowAgentForwarding": true,
                "allowLocalPortForwarding": true,
                "allowRemotePortForwarding": true,
            },
            "acceptEnv": ["LANG"],
        }]})
    );
    // The laptop is the source of the rule and opens nothing itself.
    let on_laptop = stream_a
        .until("the filter of the new policy", |m| {
            m["PacketFilter"] == json!([])
        })
        .await;
    assert_eq!(on_laptop["SSHPolicy"], json!({"rules": []}));

    // Taking the rule out of the policy takes it off the device.
    server
        .state
        .tailnet
        .set_policy(r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#)
        .await
        .unwrap();
    stream_b
        .until("no ssh rules", |m| m["SSHPolicy"] == json!({"rules": []}))
        .await;
}

#[test]
fn a_device_is_asked_to_use_the_name_it_already_knows_this_server_by() {
    use super::{query_value, ssh_action_url};
    for (server_url, asked_at) in [
        (
            "https://control.example.com",
            "https://control.example.com/machine/ssh/action",
        ),
        (
            "https://control.example.com:8443/",
            "https://control.example.com:8443/machine/ssh/action",
        ),
        // A device writes `https` for `http` and keeps the port.
        (
            "http://192.0.2.1:8080",
            "https://192.0.2.1:8080/machine/ssh/action",
        ),
    ] {
        assert_eq!(ssh_action_url(server_url), asked_at);
    }
    // Nothing of a login name is left for the device to expand or to
    // read as another parameter.
    assert_eq!(
        query_value("a b&c=$LOCAL_USER/é"),
        "a%20b%26c%3D%24LOCAL_USER%2F%C3%A9"
    );
    assert_eq!(query_value("deploy-1.x_y~"), "deploy-1.x_y~");
}

/// The sign-in a device was told to wait for, and the path it asks under
/// while it waits.
fn sign_in(action: &Value) -> (rustscale_plugin_api::RegistrationId, String) {
    let url = action["holdAndDelegate"]
        .as_str()
        .unwrap_or_else(|| panic!("not a held action: {action}"));
    let path = url
        .strip_prefix("https://localhost")
        .expect("this server by the name its clients use");
    let (_, id) = path.rsplit_once("auth_id=").expect("a sign-in id");
    let id = rustscale_plugin_api::RegistrationId::parse(id).expect("a well-formed id");
    (id, path.to_owned())
}

#[tokio::test]
async fn a_check_rule_holds_a_connection_until_someone_vouches_for_it() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    let mut web = server.connect(2).await;
    web.register(2, "web", Some(&web_key)).await;
    let mut stream = web.map_stream(2, "").await;
    let tailnet = &server.state.tailnet;

    let policy = |period: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": ["alice@"]}},
                "ssh": [
                    {{"action": "check", "src": ["alice@"], "dst": ["tag:web"],
                      "users": ["root"]{period}}},
                    {{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                      "users": ["deploy"]}},
                ],
            }}"#
        )
    };
    tailnet.set_policy(&policy("")).await.unwrap();

    // The device is told to hold a connection as root and ask.
    let map = stream
        .until("the ssh rules", |m| m["SSHPolicy"]["rules"][0].is_object())
        .await;
    assert_eq!(
        map["SSHPolicy"]["rules"][0]["action"],
        json!({
            "holdAndDelegate": "https://localhost/machine/ssh/action/$SRC_NODE_ID/to/$DST_NODE_ID\
                                ?ssh_user=$SSH_USER&local_user=$LOCAL_USER",
        })
    );
    assert_eq!(map["SSHPolicy"]["rules"][1]["action"]["accept"], true);

    // Only the device that holds the connection may ask about it.
    let ask = "/machine/ssh/action/1/to/2?ssh_user=root&local_user=root";
    assert_eq!(laptop.get(ask).await.0, 401);
    assert_eq!(
        web.get("/machine/ssh/action/1/to/9?ssh_user=root&local_user=root")
            .await
            .0,
        401
    );

    // Nobody has vouched for alice yet: the device is to keep holding
    // the connection, show her where to go, and ask again.
    let (status, held) = web.get(ask).await;
    assert_eq!(status, 200);
    let (id, wait) = sign_in(&held);
    assert_eq!(
        wait,
        format!("/machine/ssh/action/1/to/2?ssh_user=root&local_user=root&auth_id={id}")
    );
    assert_eq!(
        held["message"],
        format!(
            "# This connection needs you to confirm that it is you.\n\
             # To continue, open: {}/ssh/check/{id}\n",
            server.state.server_url
        )
    );
    assert_eq!(held.as_object().unwrap().len(), 2, "{held}");
    let pending = tailnet.pending_ssh_check(&id).await.unwrap().unwrap();
    assert_eq!(
        (
            pending.source.given_name.as_str(),
            pending.user.name.as_str(),
            pending.destination.given_name.as_str(),
            pending.local_user.as_str()
        ),
        ("laptop", "alice", "web", "root")
    );

    // The sign-in is for that connection: asked about under another
    // login name, it decides nothing.
    let other =
        format!("/machine/ssh/action/1/to/2?ssh_user=deploy&local_user=deploy&auth_id={id}");
    let (_, action) = web.get(&other).await;
    assert_eq!(action["reject"], true, "{action}");

    // The device waits until an administrator vouches for her.
    let mut waiting = web.another();
    let asked = wait.clone();
    let answer = tokio::spawn(async move { waiting.get(&asked).await });
    web.taken().await;
    assert!(!answer.is_finished());
    assert!(tailnet.decide_ssh_check(&id, true).await.unwrap());
    assert_eq!(
        answer.await.unwrap(),
        (
            200,
            json!({
                "accept": true,
                "allowAgentForwarding": true,
                "allowLocalPortForwarding": true,
                "allowRemotePortForwarding": true,
            })
        )
    );
    // A sign-in lets one connection in: it cannot be decided or used
    // again.
    assert!(!tailnet.decide_ssh_check(&id, true).await.unwrap());
    assert!(tailnet.pending_ssh_check(&id).await.unwrap().is_none());

    // For the rule's period, her laptop is let in to that device
    // without being asked again, also when the device asks under the
    // spent sign-in.
    assert_eq!(web.get(ask).await.1["accept"], true);
    assert_eq!(web.get(&wait).await.1["accept"], true);

    // A rule that asks every time does.
    tailnet
        .set_policy(&policy(r#", "checkPeriod": "always""#))
        .await
        .unwrap();
    let (_, held) = web.get(ask).await;
    let (id, wait) = sign_in(&held);
    // Turned away by the administrator, the connection is refused.
    assert!(tailnet.decide_ssh_check(&id, false).await.unwrap());
    let (status, action) = web.get(&wait).await;
    assert_eq!(status, 200);
    assert_eq!(
        action,
        json!({"reject": true, "message": "# The connection was not approved.\n"})
    );

    // A sign-in that is completed after the policy dropped the rule
    // lets nothing in.
    let (_, held) = web.get(ask).await;
    let (id, wait) = sign_in(&held);
    tailnet
        .set_policy(r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#)
        .await
        .unwrap();
    assert!(tailnet.decide_ssh_check(&id, true).await.unwrap());
    let (_, action) = web.get(&wait).await;
    assert_eq!(action["reject"], true, "{action}");
    assert_eq!(action["accept"], Value::Null);
    // Nor does the device get anything for a rule it should not have.
    let (status, action) = web.get(ask).await;
    assert_eq!((status, &action["reject"]), (200, &json!(true)));
}

/// A server with alice's laptop (node 1, machine 1) and `web` tagged
/// devices (nodes 2.., machines 2..), each of which holds root logins
/// from any member's device for a check, as `period` says.
async fn check_rule_setup(web: u8, period: &str) -> (Server, NoiseClient, Vec<NoiseClient>) {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    let mut devices = Vec::new();
    for n in 2..2 + web {
        let key = server
            .auth_key(
                "alice",
                rustscale_auth_preauth::KeyOptions {
                    tags: ["tag:web".to_owned()].into(),
                    ..Default::default()
                },
            )
            .await;
        let mut device = server.connect(n).await;
        device.register(n, &format!("web{n}"), Some(&key)).await;
        devices.push(device);
    }
    let policy = format!(
        r#"{{
            "tagOwners": {{"tag:web": ["alice@"]}},
            "ssh": [{{"action": "check", "src": ["autogroup:member"], "dst": ["tag:web"],
                      "users": ["root"], "checkPeriod": "{period}"}}],
        }}"#
    );
    server.state.tailnet.set_policy(&policy).await.unwrap();
    (server, laptop, devices)
}

fn root_login(source: u8, destination: u8) -> String {
    format!("/machine/ssh/action/{source}/to/{destination}?ssh_user=root&local_user=root")
}

#[tokio::test]
async fn an_approval_counts_only_for_the_node_as_it_was_when_the_connection_was_held() {
    let (server, mut laptop, mut devices) = check_rule_setup(1, "12h").await;
    let tailnet = &server.state.tailnet;
    let web = &mut devices[0];
    let ask = root_login(1, 2);

    // The administrator is shown a connection from alice's laptop.
    let (id, wait) = sign_in(&web.get(&ask).await.1);
    let shown = tailnet.pending_ssh_check(&id).await.unwrap().unwrap();
    assert_eq!(shown.user.name, "alice");

    // Before they answer, the laptop logs in again, under a new node
    // key. Whoever is behind it now is not who the administrator was
    // asked about: the connection is no longer listed.
    let key = server.auth_key("alice", Default::default()).await;
    laptop.register(9, "laptop", Some(&key)).await;
    let node = tailnet.plugins().store.get_node(NodeId(1)).await.unwrap();
    assert_eq!(
        node.unwrap().node_key.to_string(),
        node_key(9),
        "the node logged in again"
    );
    assert!(tailnet.pending_ssh_check(&id).await.unwrap().is_none());
    assert_eq!(tailnet.pending_ssh_checks().await.unwrap(), []);

    // An approval of the id they were shown is turned down, so that
    // the administrator is not told they let someone in. It lets nothing
    // in and proves nothing: the device is told to hold on for a new
    // check.
    assert!(!tailnet.decide_ssh_check(&id, true).await.unwrap());
    let (_, action) = web.get(&wait).await;
    assert_eq!(action["accept"], Value::Null, "{action}");
    let (again, wait) = sign_in(&action);
    assert_ne!(again, id);
    assert!(tailnet.pending_ssh_check(&again).await.unwrap().is_some());
    assert!(web.get(&ask).await.1["holdAndDelegate"].is_string());

    // The same goes for a node that is given a new expiry. This time the
    // device is already waiting for the answer, as a real one is: it is
    // not left waiting for an answer nobody can give any more.
    let later = SystemTime::now() + Duration::from_secs(3600);
    let mut same = web.another();
    let ((_, action), ()) = tokio::join!(web.get(&wait), async {
        same.taken().await;
        tailnet
            .set_node_expiry(NodeId(1), Some(later))
            .await
            .unwrap();
    });
    assert!(tailnet.pending_ssh_check(&again).await.unwrap().is_none());
    assert!(!tailnet.decide_ssh_check(&again, true).await.unwrap());
    assert_eq!(action["accept"], Value::Null, "{action}");
    assert!(action["holdAndDelegate"].is_string(), "{action}");

    // And for an approval that was given in time, when the node changes
    // before the device hears of it.
    let (third, wait) = sign_in(&action);
    assert!(tailnet.decide_ssh_check(&third, true).await.unwrap());
    let later = SystemTime::now() + Duration::from_secs(7200);
    tailnet
        .set_node_expiry(NodeId(1), Some(later))
        .await
        .unwrap();
    let (_, action) = web.get(&wait).await;
    assert_eq!(action["accept"], Value::Null, "{action}");
    assert!(action["holdAndDelegate"].is_string(), "{action}");
    assert!(web.get(&ask).await.1["holdAndDelegate"].is_string());
}

#[tokio::test]
async fn one_source_cannot_use_up_the_checks_of_a_device_or_of_the_server() {
    let (server, _laptop, mut devices) = check_rule_setup(5, "always").await;
    let tailnet = &server.state.tailnet;
    // A second device of alice's: node 7.
    let key = server.auth_key("alice", Default::default()).await;
    let mut phone = server.connect(7).await;
    phone.register(7, "phone", Some(&key)).await;

    // The laptop opens connection after connection to one device. Only
    // the four newest wait; an older one is dropped for each new one.
    let mut opened = Vec::new();
    for _ in 0..4 {
        opened.push(sign_in(&devices[0].get(&root_login(1, 2)).await.1));
    }
    // The device is waiting on the oldest when that happens. It is told
    // why at once, and is not given a new one, which would push out the
    // next in turn.
    let mut waiting = server.connect(2).await;
    let oldest = opened[0].1.clone();
    let mut same = waiting.another();
    let (dropped, ()) = tokio::join!(waiting.get(&oldest), async {
        same.taken().await;
        for _ in 0..2 {
            opened.push(sign_in(&devices[0].get(&root_login(1, 2)).await.1));
        }
    });
    assert_eq!(
        dropped.1,
        json!({
            "reject": true,
            "message": "# This connection gave way to a newer one from the same device. Try again.\n"
        })
    );
    let waiting = tailnet.pending_ssh_checks().await.unwrap();
    assert_eq!(waiting.len(), 4);
    for (id, _) in &opened[..2] {
        assert!(tailnet.pending_ssh_check(id).await.unwrap().is_none());
        assert!(!tailnet.decide_ssh_check(id, true).await.unwrap());
    }
    // The phone's connection to that device is held like any other.
    assert!(devices[0].get(&root_login(7, 2)).await.1["holdAndDelegate"].is_string());

    // Nor can the laptop take the server's slots by spreading out: it
    // has sixteen in all.
    for (n, device) in devices.iter_mut().enumerate().skip(1).take(3) {
        for _ in 0..4 {
            let (_, action) = device.get(&root_login(1, 2 + n as u8)).await;
            assert!(action["holdAndDelegate"].is_string(), "{action}");
        }
    }
    let from_laptop = async |to: Option<u64>| {
        let waiting = tailnet.pending_ssh_checks().await.unwrap();
        waiting
            .iter()
            .filter(|check| check.source.id == NodeId(1))
            .filter(|check| to.is_none_or(|to| check.destination.id == NodeId(to)))
            .count()
    };
    assert_eq!(from_laptop(None).await, 16);

    // A connection to one more device is still held. It takes the place
    // of the oldest to a device that holds the most of the laptop's.
    let (_, held) = devices[4].get(&root_login(1, 6)).await;
    let (to_sixth, _) = sign_in(&held);
    assert_eq!(from_laptop(None).await, 16);
    assert_eq!(from_laptop(Some(6)).await, 1);
    assert_eq!(from_laptop(Some(2)).await, 3);

    // It is the devices that ask, so four of them could try to use up
    // the laptop's share and shut it out of every other device. However
    // often they ask, each only replaces its own, and the connection to
    // the sixth keeps waiting.
    for _ in 0..3 {
        for (n, device) in devices.iter_mut().enumerate().take(4) {
            let (_, action) = device.get(&root_login(1, 2 + n as u8)).await;
            assert!(action["holdAndDelegate"].is_string(), "{action}");
        }
    }
    assert_eq!(from_laptop(None).await, 16);
    assert!(
        tailnet
            .pending_ssh_check(&to_sixth)
            .await
            .unwrap()
            .is_some()
    );
    // Everyone else is still asked.
    let (_, action) = devices[4].get(&root_login(7, 6)).await;
    assert!(action["holdAndDelegate"].is_string(), "{action}");
}

#[tokio::test]
async fn a_proof_for_an_ssh_check_runs_out_with_the_period_and_with_the_login() {
    pause_clock();
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    let mut desk = server.connect(2).await;
    let desk_key = server.auth_key("alice", Default::default()).await;
    desk.register(2, "desk", Some(&desk_key)).await;
    let mut tower = server.connect(3).await;
    let tower_key = server.auth_key("alice", Default::default()).await;
    tower.register(3, "tower", Some(&tower_key)).await;
    let mut cellar = server.connect(4).await;
    let cellar_key = server.auth_key("alice", Default::default()).await;
    cellar.register(4, "cellar", Some(&cellar_key)).await;
    let mut attic = server.connect(5).await;
    let attic_key = server.auth_key("alice", Default::default()).await;
    attic.register(5, "attic", Some(&attic_key)).await;
    let tailnet = &server.state.tailnet;
    let policy = |period: &str| {
        format!(
            r#"{{"ssh": [{{"action": "check", "src": ["alice@"], "dst": ["autogroup:self"],
                           "users": ["autogroup:nonroot"]{period}}}]}}"#
        )
    };
    let hourly = policy(r#", "checkPeriod": "1h""#);
    tailnet.set_policy(&hourly).await.unwrap();

    let ask = "/machine/ssh/action/1/to/2?ssh_user=alice&local_user=alice";
    let vouch = async |desk: &mut NoiseClient| {
        let (_, held) = desk.get(ask).await;
        let (id, wait) = sign_in(&held);
        assert!(tailnet.decide_ssh_check(&id, true).await.unwrap());
        assert_eq!(desk.get(&wait).await.1["accept"], true);
    };
    vouch(&mut desk).await;
    assert_eq!(desk.get(ask).await.1["accept"], true);
    // Under a rule that names a period the proof is for that device, as
    // on Tailscale, and whoever vouched was told so: it opens no other
    // device, whatever the rule says later.
    let to_tower = "/machine/ssh/action/1/to/3?ssh_user=alice&local_user=alice";
    let (under_period, wait) = sign_in(&tower.get(to_tower).await.1);
    let shown = tailnet.pending_ssh_check(&under_period).await.unwrap();
    assert_eq!(shown.unwrap().period, Some(Duration::from_secs(3600)));
    tailnet.set_policy(&policy("")).await.unwrap();
    assert!(tower.get(to_tower).await.1["holdAndDelegate"].is_string());
    // Nor does an approval asked for while the rule named a period,
    // although the rule names none by the time it is given.
    assert!(tailnet.decide_ssh_check(&under_period, true).await.unwrap());
    assert_eq!(tower.get(&wait).await.1["accept"], true);
    let to_cellar = "/machine/ssh/action/1/to/4?ssh_user=alice&local_user=alice";
    let (id, wait) = sign_in(&cellar.get(to_cellar).await.1);
    // Under a rule that names none, a proof given for one device counts
    // for the others too, and whoever vouches is shown that.
    let shown = tailnet.pending_ssh_check(&id).await.unwrap();
    assert_eq!(shown.unwrap().period, None);
    assert!(tailnet.decide_ssh_check(&id, true).await.unwrap());
    assert_eq!(cellar.get(&wait).await.1["accept"], true);
    let to_attic = "/machine/ssh/action/1/to/5?ssh_user=alice&local_user=alice";
    assert_eq!(attic.get(to_attic).await.1["accept"], true);
    tailnet.set_policy(&hourly).await.unwrap();
    // The proof was for connections from the laptop to the desk, not
    // the other way round, and not as root, which the rule refuses.
    let back = "/machine/ssh/action/2/to/1?ssh_user=alice&local_user=alice";
    assert!(laptop.get(back).await.1["holdAndDelegate"].is_string());
    let root = "/machine/ssh/action/1/to/2?ssh_user=root&local_user=root";
    assert_eq!(desk.get(root).await.1["reject"], true);
    // What the device says the rule made of the login name is checked.
    let forged = "/machine/ssh/action/1/to/2?ssh_user=alice&local_user=root";
    assert_eq!(desk.get(forged).await.1["reject"], true);

    // After the period she is asked again. Proofs are stored with the
    // time of day they were given at, so time passes for them by moving
    // them back.
    let pass = async |time: Duration| {
        let store = &tailnet.plugins().store;
        for mut proof in store.ssh_check_proofs(NodeId(1)).await.unwrap() {
            proof.at -= time;
            proof.for_every_device = proof.for_every_device.map(|at| at - time);
            store.put_ssh_check_proof(proof).await.unwrap();
        }
        tokio::time::advance(time).await;
        // The client answers the ping that was due meanwhile.
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    pass(Duration::from_secs(3601)).await;
    assert!(desk.get(ask).await.1["holdAndDelegate"].is_string());
    // A rule without a period gives a proof twelve hours.
    tailnet.set_policy(&policy("")).await.unwrap();
    assert_eq!(desk.get(ask).await.1["accept"], true);
    pass(Duration::from_secs(11 * 3600)).await;
    assert!(desk.get(ask).await.1["holdAndDelegate"].is_string());
    // A proof that says it is from the future, written by a clock that
    // was wrong, counts for nothing.
    vouch(&mut desk).await;
    pass(Duration::from_secs(1)).await;
    assert_eq!(desk.get(ask).await.1["accept"], true);
    let store = &tailnet.plugins().store;
    let proofs = store.ssh_check_proofs(NodeId(1)).await.unwrap();
    for mut proof in proofs.into_iter().filter(|p| p.destination == NodeId(2)) {
        let ahead = Duration::from_secs(3600);
        proof.at += ahead;
        proof.for_every_device = proof.for_every_device.map(|at| at + ahead);
        store.put_ssh_check_proof(proof).await.unwrap();
    }
    assert!(desk.get(ask).await.1["holdAndDelegate"].is_string());
    tailnet.set_policy(&hourly).await.unwrap();
    vouch(&mut desk).await;

    // A sign-in nobody completes is refused when its time is up.
    let (_, held) = laptop.get(back).await;
    let (_, wait) = sign_in(&held);
    let (status, action) = laptop.get(&wait).await;
    assert_eq!(status, 200);
    assert_eq!(
        action,
        json!({"reject": true, "message": "# Nobody confirmed the connection in time.\n"})
    );

    // Expiring the laptop's key ends what she vouched for, also once
    // the laptop has logged in again.
    assert_eq!(desk.get(ask).await.1["accept"], true);
    tailnet
        .set_node_expiry(NodeId(1), Some(SystemTime::now()))
        .await
        .unwrap();
    assert_eq!(desk.get(ask).await.1["reject"], true);
    let again = server.auth_key("alice", Default::default()).await;
    laptop.register(1, "laptop", Some(&again)).await;
    assert!(desk.get(ask).await.1["holdAndDelegate"].is_string());
}

#[tokio::test]
async fn an_approval_is_not_reused_by_another_rule_for_longer_than_it_was_given_for() {
    let server = server().await;
    for (n, name) in [(1, "laptop"), (2, "desk")] {
        let key = server.auth_key("alice", Default::default()).await;
        server.connect(n).await.register(n, name, Some(&key)).await;
    }
    let mut desk = server.connect(2).await;
    let tailnet = &server.state.tailnet;
    // Two check rules for the same two devices: root is asked about
    // every time, everyone else as the second rule says.
    let policy = |others: &str| {
        format!(
            r#"{{"ssh": [
                {{"action": "check", "src": ["alice@"], "dst": ["autogroup:self"],
                  "users": ["root"], "checkPeriod": "always"}},
                {{"action": "check", "src": ["alice@"], "dst": ["autogroup:self"],
                  "users": ["autogroup:nonroot"]{others}}},
            ]}}"#
        )
    };
    let hourly = policy(r#", "checkPeriod": "1h""#);
    tailnet.set_policy(&hourly).await.unwrap();
    let root = "/machine/ssh/action/1/to/2?ssh_user=root&local_user=root";
    let alice = "/machine/ssh/action/1/to/2?ssh_user=alice&local_user=alice";
    let vouch = async |desk: &mut NoiseClient, ask: &str, covers: Option<Duration>| {
        let (id, wait) = sign_in(&desk.get(ask).await.1);
        let shown = tailnet.pending_ssh_check(&id).await.unwrap().unwrap();
        assert_eq!(shown.period, covers);
        assert!(tailnet.decide_ssh_check(&id, true).await.unwrap());
        assert_eq!(desk.get(&wait).await.1["accept"], true);
    };
    let held = async |desk: &mut NoiseClient, ask: &str| {
        let (_, action) = desk.get(ask).await;
        assert!(action["holdAndDelegate"].is_string(), "{action}");
    };
    let pass = async |time: Duration| {
        let store = &tailnet.plugins().store;
        for mut proof in store.ssh_check_proofs(NodeId(1)).await.unwrap() {
            proof.at -= time;
            proof.for_every_device = proof.for_every_device.map(|at| at - time);
            store.put_ssh_check_proof(proof).await.unwrap();
        }
    };
    let hour = Duration::from_secs(3600);

    // An approval of a root login was shown as covering that connection
    // only. It lets no other login in, under either rule.
    vouch(&mut desk, root, Some(Duration::ZERO)).await;
    held(&mut desk, alice).await;
    held(&mut desk, root).await;
    tailnet.set_policy(&policy("")).await.unwrap();
    held(&mut desk, alice).await;
    tailnet.set_policy(&hourly).await.unwrap();

    // One given for an hour counts for an hour, also once the rule gives
    // twelve.
    vouch(&mut desk, alice, Some(hour)).await;
    assert_eq!(desk.get(alice).await.1["accept"], true);
    held(&mut desk, root).await;
    tailnet.set_policy(&policy("")).await.unwrap();
    assert_eq!(desk.get(alice).await.1["accept"], true);
    pass(hour + Duration::from_secs(1)).await;
    held(&mut desk, alice).await;

    // One given for twelve hours counts for an hour under a rule that
    // gives an hour.
    vouch(&mut desk, alice, None).await;
    tailnet.set_policy(&hourly).await.unwrap();
    assert_eq!(desk.get(alice).await.1["accept"], true);
    // An approval for a shorter time in between does not cut it short.
    vouch(&mut desk, root, Some(Duration::ZERO)).await;
    assert_eq!(desk.get(alice).await.1["accept"], true);
    pass(hour + Duration::from_secs(1)).await;
    held(&mut desk, alice).await;
    tailnet.set_policy(&policy("")).await.unwrap();
    assert_eq!(desk.get(alice).await.1["accept"], true);
    pass(hour * 11).await;
    held(&mut desk, alice).await;
}

#[tokio::test]
async fn a_proof_for_an_ssh_check_outlasts_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rustscale.db");
    let start = || async {
        let config = Config::from_toml(&format!(
            "server_url = \"http://localhost\"\n[derp]\nurls = []\n\
             [store]\nbackend = \"sqlite\"\npath = {path:?}"
        ))
        .unwrap();
        server_from(config).await
    };
    let ask = "/machine/ssh/action/1/to/2?ssh_user=alice&local_user=alice";
    let to_tower = "/machine/ssh/action/1/to/3?ssh_user=alice&local_user=alice";
    {
        let server = start().await;
        for (n, name) in [(1, "laptop"), (2, "desk"), (3, "tower")] {
            let key = server.auth_key("alice", Default::default()).await;
            server.connect(n).await.register(n, name, Some(&key)).await;
        }
        let tailnet = &server.state.tailnet;
        let policy = r#"{"ssh": [{"action": "check", "src": ["alice@"],
            "dst": ["autogroup:self"], "users": ["autogroup:nonroot"]}]}"#;
        tailnet.set_policy(policy).await.unwrap();
        let mut desk = server.connect(2).await;
        let (id, wait) = sign_in(&desk.get(ask).await.1);
        assert!(tailnet.decide_ssh_check(&id, true).await.unwrap());
        assert_eq!(desk.get(&wait).await.1["accept"], true);
    }

    // A server started on the same database still knows that she proved
    // herself, for the device she did it for and, under a rule without
    // a period, for the others.
    let server = start().await;
    let mut desk = server.connect(2).await;
    assert_eq!(desk.get(ask).await.1["accept"], true);
    let mut tower = server.connect(3).await;
    assert_eq!(tower.get(to_tower).await.1["accept"], true);
    // What the proof was tied to is kept with it: once the laptop's key
    // is given another expiry, she is asked again.
    let later = SystemTime::now() + Duration::from_secs(3600);
    let tailnet = &server.state.tailnet;
    tailnet
        .set_node_expiry(NodeId(1), Some(later))
        .await
        .unwrap();
    assert!(desk.get(ask).await.1["holdAndDelegate"].is_string());
}

#[tokio::test]
async fn a_policy_change_reaches_open_map_streams() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;

    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    let mut b = server.connect(2).await;
    b.register(2, "web", Some(&web_key)).await;
    let mut stream_b = b.map_stream(2, "").await;
    stream_a
        .until("the web server as a peer", |m| {
            m["Peers"][0]["Key"] == node_key(2)
        })
        .await;

    // Alice's own devices may reach the web server on 443, and nothing
    // else is allowed.
    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web:443"]}],
    }"#;
    server.state.tailnet.set_policy(policy).await.unwrap();

    // The destination is told whom to accept, on which port.
    let on_web = stream_b
        .until("the filter for port 443", |m| {
            m["PacketFilter"][0]["DstPorts"][0]["Ports"]["First"] == 443
        })
        .await;
    assert_eq!(
        on_web["PacketFilter"],
        json!([{
            "SrcIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"],
            "DstPorts": [
                {"IP": "100.64.0.2", "Ports": {"First": 443, "Last": 443}},
                {"IP": "fd7a:115c:a1e0::2", "Ports": {"First": 443, "Last": 443}},
            ],
        }])
    );
    assert_eq!(on_web["Peers"][0]["Key"], node_key(1));
    // The source accepts nothing itself but still sees where it may go.
    let on_laptop = stream_a
        .until("an empty filter", |m| m["PacketFilter"] == json!([]))
        .await;
    assert_eq!(on_laptop["Peers"][0]["Key"], node_key(2));

    // With the rule gone the two no longer see each other.
    server
        .state
        .tailnet
        .set_policy(r#"{"acls": []}"#)
        .await
        .unwrap();
    for (stream, peer) in [(&mut stream_a, 2), (&mut stream_b, 1)] {
        let update = stream
            .until("the peer removed", |m| m["PeersRemoved"] == json!([peer]))
            .await;
        assert_eq!(update["PacketFilter"], json!([]));
    }
}

#[tokio::test]
async fn relays_set_in_the_policy_reach_open_map_streams() {
    let server = server_with(
        r#"
        [derp]
        urls = []
        [[derp.regions]]
        id = 1
        code = "one"
        name = "Configured one"
        [[derp.regions.nodes]]
        name = "1a"
        host_name = "one.example.com"
        derp_port = 443
        [[derp.regions]]
        id = 2
        code = "two"
        name = "Configured two"
        [[derp.regions.nodes]]
        name = "2a"
        host_name = "two.example.com"
        derp_port = 443
        "#,
    )
    .await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut client = server.connect(1).await;
    client.register(1, "node-a", Some(&key)).await;
    let mut stream = client.map_stream(1, "").await;
    let regions = |map: &serde_json::Value| -> Vec<String> {
        let regions = map["DERPMap"]["Regions"].as_object();
        regions
            .into_iter()
            .flatten()
            .map(|(id, _)| id.clone())
            .collect()
    };
    let first = stream.next().await.unwrap();
    assert_eq!(regions(&first), ["1", "2"]);

    // The policy takes one configured region out and adds one of its
    // own. The node on the open stream is sent the new map.
    let tailnet = &server.state.tailnet;
    tailnet
        .set_policy(
            r#"{"derpMap": {"Regions": {
                "2": null,
                "900": {"RegionID": 900, "RegionCode": "own", "RegionName": "From the policy",
                        "Nodes": [{"Name": "900a", "RegionID": 900,
                                   "HostName": "relay.example.com", "IPv4": "192.0.2.1",
                                   "STUNPort": -1, "DERPPort": 8443}]},
            }}}"#,
        )
        .await
        .unwrap();
    let update = stream
        .until("the policy's relay", |m| {
            m["DERPMap"]["Regions"]["900"].is_object()
        })
        .await;
    assert_eq!(regions(&update), ["1", "900"]);
    assert_eq!(
        update["DERPMap"]["Regions"]["900"],
        json!({
            "RegionID": 900, "RegionCode": "own", "RegionName": "From the policy",
            "Nodes": [{
                "Name": "900a", "RegionID": 900, "HostName": "relay.example.com",
                "IPv4": "192.0.2.1", "STUNPort": -1, "DERPPort": 8443,
            }],
        })
    );

    // A section Tailscale would refuse is refused, in its words, and
    // the relays stay as they were.
    let refused = tailnet
        .set_policy(
            r#"{"derpMap": {"Regions": {"1": {"RegionID": 1, "Nodes": [
                {"Name": "1a", "RegionID": 1, "HostName": "mine.example.com"}]}}}}"#,
        )
        .await
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("invalid region ID 1; must be in range [900,999]"),
        "{refused}"
    );
    assert_eq!(
        regions(&json!({"DERPMap": derp_map_of(&server).await})),
        ["1", "900"]
    );

    // Only the policy's relays: every configured region goes.
    tailnet
        .set_policy(
            r#"{"derpMap": {"OmitDefaultRegions": true, "Regions": {
                "901": {"RegionID": 901, "RegionCode": "only",
                        "Nodes": [{"Name": "901a", "RegionID": 901,
                                   "HostName": "only.example.com"}]},
            }}}"#,
        )
        .await
        .unwrap();
    let update = stream
        .until("only the policy's relay", |m| {
            m["DERPMap"]["Regions"]["901"].is_object()
        })
        .await;
    assert_eq!(regions(&update), ["901"]);

    // Without the section the configured relays are back.
    tailnet.set_policy(r#"{"acls": []}"#).await.unwrap();
    let update = stream
        .until("the configured relays", |m| {
            m["DERPMap"]["Regions"]["2"].is_object()
        })
        .await;
    assert_eq!(regions(&update), ["1", "2"]);
}

/// The relay map the server sends now, as clients read it.
async fn derp_map_of(server: &Server) -> serde_json::Value {
    let map = server.state.tailnet.derp_map().await.unwrap();
    serde_json::to_value(super::derp_map(&map)).unwrap()
}

#[tokio::test]
#[cfg(feature = "derp-url")]
async fn fetched_derp_maps_are_sent_to_clients_and_refreshed_on_open_streams() {
    // A map in the form Tailscale serves, with ports left to their defaults.
    let upstream = |code: &str| {
        json!({"Regions": {
            "1": {"RegionID": 1, "RegionCode": code, "RegionName": "New York City",
                  "Nodes": [{"Name": "1f", "RegionID": 1, "HostName": "derp1f.example.com",
                             "IPv4": "199.38.181.104", "IPv6": "none", "CanPort80": true}]},
            "900": {"RegionID": 900, "RegionCode": "theirs", "RegionName": "Replaced",
                    "Nodes": [{"Name": "900x", "RegionID": 900, "HostName": "x.example.com"}]},
        }})
        .to_string()
    };
    let served = Arc::new(std::sync::Mutex::new(upstream("nyc")));
    let body = Arc::clone(&served);
    let app = axum::Router::new().route(
        "/derpmap/default",
        axum::routing::get(move || async move { body.lock().unwrap().clone() }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/derpmap/default", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut config = Config::from_toml(&format!(
        r#"
        server_url = "http://localhost"
        [store]
        backend = "memory"
        [derp]
        urls = ["{url}"]
        [[derp.regions]]
        id = 900
        code = "own"
        name = "Own relay"
        [[derp.regions.nodes]]
        name = "900a"
        host_name = "derp.internal.example"
        derp_port = 8443
        [[derp.regions.nodes]]
        name = "900b"
        host_name = "relay-only.internal.example"
        derp_port = 443
        stun_port = -1
        "#
    ))
    .unwrap();
    // Shorter than a config file may say, to keep the test quick.
    config.derp.refresh_interval = Duration::from_millis(50);
    let server = server_from(config).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut client = server.connect(1).await;
    client.register(1, "node-a", Some(&key)).await;
    let mut stream = client.map_stream(1, "").await;

    let first = stream.next().await.unwrap();
    assert_eq!(
        first["DERPMap"]["Regions"],
        json!({
            "1": {
                "RegionID": 1, "RegionCode": "nyc", "RegionName": "New York City",
                "Nodes": [{
                    "Name": "1f", "RegionID": 1, "HostName": "derp1f.example.com",
                    "IPv4": "199.38.181.104", "IPv6": "none", "STUNPort": 3478, "DERPPort": 443,
                    "CanPort80": true,
                }],
            },
            // The region written in the config replaces the fetched one.
            // Its first node leaves the STUN port out, which means 3478;
            // the second says it has no STUN server.
            "900": {
                "RegionID": 900, "RegionCode": "own", "RegionName": "Own relay",
                "Nodes": [
                    {
                        "Name": "900a", "RegionID": 900, "HostName": "derp.internal.example",
                        "STUNPort": 3478, "DERPPort": 8443,
                    },
                    {
                        "Name": "900b", "RegionID": 900, "HostName": "relay-only.internal.example",
                        "STUNPort": -1, "DERPPort": 443,
                    },
                ],
            },
        })
    );

    *served.lock().unwrap() = upstream("nyc-renamed");
    let update = stream
        .until("the refreshed map", |m| {
            m["DERPMap"]["Regions"]["1"]["RegionCode"] == "nyc-renamed"
        })
        .await;
    assert_eq!(update["DERPMap"]["Regions"]["900"]["RegionCode"], "own");
}

#[tokio::test]
#[cfg(feature = "derp-url")]
async fn the_server_starts_when_a_derp_map_cannot_be_fetched() {
    // A port nothing listens on.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/derpmap/default", closed.local_addr().unwrap());
    drop(closed);
    let server = server_with(&format!("[derp]\nurls = [\"{url}\"]")).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut client = server.connect(1).await;
    client.register(1, "node-a", Some(&key)).await;
    let first = client.map_stream(1, "").await.next().await.unwrap();
    assert_eq!(first["DERPMap"]["Regions"], json!({}));
}

/// Tell the server, in a map request of its own, which routes `node`
/// offers.
async fn advertise(client: &mut NoiseClient, node: u8, routes: &[&str]) {
    let res = client
        .post(
            "/machine/map",
            json!({
                "NodeKey": node_key(node),
                "OmitPeers": true,
                "Endpoints": [format!("192.0.2.{node}:41641")],
                "Hostinfo": {"Hostname": format!("node-{node}"), "RoutableIPs": routes},
            }),
        )
        .await;
    assert_eq!(res.status(), 200);
}

#[tokio::test]
async fn approved_routes_are_sent_as_allowed_ips_and_primary_routes() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let tailnet = &server.state.tailnet;

    let mut router = server.connect(1).await;
    router.register(1, "node-1", Some(&key)).await;
    let mut router_stream = router.map_stream(1, "").await;
    let mut client = server.connect(2).await;
    client.register(2, "node-2", Some(&key)).await;
    let mut client_stream = client.map_stream(2, "").await;

    // Advertising alone changes what peers see of the Hostinfo, not
    // where they send traffic.
    advertise(&mut router, 1, &["10.1.0.0/16", "0.0.0.0/0", "::/0"]).await;
    let seen = client_stream
        .until("the advertisement", |m| {
            m["Peers"][0]["Hostinfo"]["RoutableIPs"].is_array()
        })
        .await;
    let addresses = json!(["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]);
    assert_eq!(seen["Peers"][0]["AllowedIPs"], addresses);
    assert!(seen["Peers"][0].get("PrimaryRoutes").is_none());

    // The subnet is approved: the peer and the router itself are told.
    let subnet = ["10.1.0.0/16".parse().unwrap()];
    tailnet
        .set_approved_routes(NodeId(1), &subnet)
        .await
        .unwrap();
    let with_subnet = json!(["100.64.0.1/32", "fd7a:115c:a1e0::1/128", "10.1.0.0/16"]);
    let seen = client_stream
        .until("the subnet route", |m| {
            m["Peers"][0]["PrimaryRoutes"] == json!(["10.1.0.0/16"])
        })
        .await;
    assert_eq!(seen["Peers"][0]["AllowedIPs"], with_subnet);
    let with_subnet_seen_caps = seen["Peers"][0]["CapMap"].clone();
    let own = router_stream
        .until("its own subnet route", |m| {
            m["Node"]["PrimaryRoutes"] == json!(["10.1.0.0/16"])
        })
        .await;
    assert_eq!(own["Node"]["AllowedIPs"], with_subnet);
    // Its addresses stay its own two.
    assert_eq!(own["Node"]["Addresses"], addresses);

    // Approved as an exit node too: the exit routes are allowed, and are
    // never primary routes.
    let all = ["10.1.0.0/16".parse().unwrap(), "0.0.0.0/0".parse().unwrap()];
    tailnet.set_approved_routes(NodeId(1), &all).await.unwrap();
    let seen = client_stream
        .until("the exit routes", |m| {
            m["Peers"][0]["AllowedIPs"]
                .as_array()
                .is_some_and(|ips| ips.len() == 5)
        })
        .await;
    assert_eq!(
        seen["Peers"][0]["AllowedIPs"],
        json!([
            "100.64.0.1/32",
            "fd7a:115c:a1e0::1/128",
            "0.0.0.0/0",
            "10.1.0.0/16",
            "::/0"
        ])
    );
    assert_eq!(seen["Peers"][0]["PrimaryRoutes"], json!(["10.1.0.0/16"]));
    // An exit node the client is offered is one it may suggest. Nothing
    // marked the router while it was a subnet router only, and the
    // router is not marked to itself.
    assert_eq!(seen["Peers"][0]["CapMap"], json!({"suggest-exit-node": []}));
    assert_eq!(with_subnet_seen_caps, Value::Null);
    let own = router_stream
        .until("its own exit routes", |m| {
            m["Node"]["AllowedIPs"]
                .as_array()
                .is_some_and(|ips| ips.len() == 5)
        })
        .await;
    assert!(own["Node"]["CapMap"].get("suggest-exit-node").is_none());

    // The router disconnects: nobody serves the subnet, but the exit
    // node is still offered.
    drop(router_stream);
    drop(router);
    let seen = client_stream
        .until("the router offline", |m| m["Peers"][0]["Online"] == false)
        .await;
    assert_eq!(
        seen["Peers"][0]["AllowedIPs"],
        json!([
            "100.64.0.1/32",
            "fd7a:115c:a1e0::1/128",
            "0.0.0.0/0",
            "::/0"
        ])
    );
    assert!(seen["Peers"][0].get("PrimaryRoutes").is_none());
}

#[test]
fn a_rule_granting_capabilities_is_written_as_tailscale_writes_it() {
    let rule = rustscale_types::FilterRule {
        src_ips: vec!["100.64.0.1".into()],
        dst_ports: Vec::new(),
        ip_proto: Vec::new(),
        cap_grant: vec![rustscale_types::CapGrant {
            dsts: vec!["100.64.0.2/32".into()],
            cap_map: rustscale_types::CapMap::from([
                (
                    "example.com/cap/notes".to_owned(),
                    Some(vec![serde_json::json!({"role": "reader"})]),
                ),
                ("tailscale.com/cap/relay-target".to_owned(), None),
            ]),
        }],
    };
    // No DstPorts or IPProto, and a capability without values is null.
    assert_eq!(
        serde_json::to_value(super::filter_rule(&rule)).unwrap(),
        serde_json::json!({
            "SrcIPs": ["100.64.0.1"],
            "CapGrant": [{
                "Dsts": ["100.64.0.2/32"],
                "CapMap": {
                    "example.com/cap/notes": [{"role": "reader"}],
                    "tailscale.com/cap/relay-target": null,
                },
            }],
        })
    );

    // A rule about traffic keeps its shape.
    let rule = rustscale_types::FilterRule::allow_all();
    assert_eq!(
        serde_json::to_value(super::filter_rule(&rule)).unwrap(),
        serde_json::json!({
            "SrcIPs": ["*"],
            "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}],
        })
    );
}

#[tokio::test]
async fn metrics_count_registrations_map_responses_and_connected_nodes() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut a = server.connect(1).await;
    let mut b = server.connect(2).await;
    let scrape = || crate::metrics::scrape(&server.state);
    let sample = |scrape: &str, series: &str| crate::metrics::sample(scrape, series);

    let before = scrape().await;
    assert_eq!(sample(&before, "rustscale_nodes_connected"), Some(0.0));
    assert!(
        !before.contains("rustscale_registrations_total{"),
        "{before}"
    );

    // One of each: sent to log in, refused, admitted, refused again (the
    // key was single-use).
    a.register(1, "a", None).await;
    let res = a.register(1, "a", Some("rskey-auth-0000-0000")).await;
    assert!(!res["Error"].as_str().unwrap().is_empty(), "{res}");
    let res = a.register(1, "a", Some(&key)).await;
    assert_eq!(res["MachineAuthorized"], true, "{res}");
    let res = b.register(2, "b", Some(&key)).await;
    assert!(!res["Error"].as_str().unwrap().is_empty(), "{res}");

    let registered = scrape().await;
    let registrations = |outcome: &str| {
        sample(
            &registered,
            &format!("rustscale_registrations_total{{outcome=\"{outcome}\"}}"),
        )
    };
    assert_eq!(registrations("login_required"), Some(1.0), "{registered}");
    assert_eq!(registrations("denied"), Some(2.0), "{registered}");
    assert_eq!(registrations("authorized"), Some(1.0), "{registered}");
    assert_eq!(registrations("error"), None);
    // Registering opens no map stream.
    assert_eq!(sample(&registered, "rustscale_nodes_connected"), Some(0.0));
    assert!(
        !registered.contains("rustscale_map_responses_sent_total{"),
        "{registered}"
    );
    // Neither keys nor names of anything a client sent are in the output.
    assert!(!registered.contains("rskey"), "{registered}");
    assert!(!registered.contains(&key), "{registered}");

    // A map stream makes the node connected, and its first response is a
    // full map. A second stream of the same node is not a second node.
    let mut stream = a.map_stream(1, "").await;
    stream.next().await.unwrap();
    let mut second = a.map_stream(1, "zstd").await;
    second.next().await.unwrap();
    let streaming = scrape().await;
    assert_eq!(sample(&streaming, "rustscale_nodes_connected"), Some(1.0));
    let full = "rustscale_map_responses_sent_total{kind=\"full\"}";
    assert!(sample(&streaming, full) >= Some(2.0), "{streaming}");

    // Requests inside the Noise session are counted by route like those
    // outside it: the two upgrades, four registrations, two map requests.
    let requests = |labels: &str| {
        sample(
            &streaming,
            &format!("rustscale_http_requests_total{{{labels}}}"),
        )
    };
    assert_eq!(
        requests(r#"method="POST",path="/ts2021",code="101""#),
        Some(2.0),
        "{streaming}"
    );
    assert_eq!(
        requests(r#"method="POST",path="/machine/register",code="200""#),
        Some(4.0)
    );
    assert_eq!(
        requests(r#"method="POST",path="/machine/map",code="200""#),
        Some(2.0)
    );

    // A node the server no longer knows is told so, and with its streams
    // gone it is no longer connected.
    assert!(server.state.tailnet.delete_node(NodeId(1)).await.unwrap());
    stream
        .until("expired self", |m| m["Node"]["Expired"] == true)
        .await;
    second
        .until("expired self", |m| m["Node"]["Expired"] == true)
        .await;
    drop((stream, second));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let after = scrape().await;
        if sample(&after, "rustscale_nodes_connected") == Some(0.0) {
            let gone = "rustscale_map_responses_sent_total{kind=\"node_gone\"}";
            assert_eq!(sample(&after, gone), Some(2.0), "{after}");
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{after}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_client_that_answers_nothing_goes_offline_and_is_disconnected() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut nodes = Vec::new();
    let mut clients = Vec::new();
    let mut streams = Vec::new();
    let frozen = Arc::new(AtomicBool::new(false));
    for (n, freezes) in [(1, Arc::clone(&frozen)), (2, Arc::default())] {
        let mut client = server.connect_freezable(n, 130, freezes).await;
        client.register(n, &format!("node-{n}"), Some(&key)).await;
        let mut stream = client.map_stream(n, "").await;
        nodes.push(stream.next().await.unwrap()["Node"]["ID"].as_u64().unwrap());
        clients.push(client);
        streams.push(stream);
    }
    // A session with no request on it.
    let idle = server.connect_freezable(3, 130, Arc::clone(&frozen)).await;
    let online = |n: usize| server.state.tailnet.is_online(NodeId(nodes[n]));
    assert!(online(0) && online(1));

    frozen.store(true, Ordering::Relaxed);
    // The clock is the test's from here, so the wait takes no time.
    pause_clock();
    let deadline = tokio::time::Instant::now() + super::PING_INTERVAL + super::PING_TIMEOUT;
    while online(0) {
        let late = deadline + Duration::from_secs(5);
        assert!(tokio::time::Instant::now() < late, "still online");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // One that answers stays, however long nothing else is said.
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert!(online(1));
    tokio::time::resume();

    // Both frozen clients find their connection closed when they wake.
    frozen.store(false, Ordering::Relaxed);
    for mut client in [clients.remove(0), idle] {
        let req = hyper::Request::get("http://localhost/machine/none")
            .body(Full::default())
            .unwrap();
        // Writing wakes the connection, which then reads again.
        let answer = client.sender.send_request(req);
        let answer = tokio::time::timeout(Duration::from_secs(5), answer).await;
        assert!(matches!(answer, Ok(Err(_))), "{answer:?}");
    }
}

#[tokio::test]
async fn metrics_count_logouts_failed_registrations_and_keep_alives() {
    let server = server_with("operation_timeout = \"1s\"").await;
    let key = server.auth_key("alice", Default::default()).await;
    let scrape = || crate::metrics::scrape(&server.state);
    let count = |scrape: &str, series: &str| crate::metrics::sample(scrape, series);
    let mut a = server.connect(1).await;
    a.register(1, "a", Some(&key)).await;

    // An idle stream is kept open with keep-alives, counted apart from
    // the full map that opened it. The clock is the test's from here, so
    // the wait for one takes no time.
    let mut stream = a.map_stream(1, "").await;
    stream.next().await.unwrap();
    pause_clock();
    for _ in 0..2 {
        loop {
            let frame = stream.body.frame().await.unwrap().unwrap();
            let Ok(data) = frame.into_data() else {
                continue;
            };
            // A keep-alive is small enough to arrive whole.
            let message = data.get(4..).map(serde_json::from_slice::<Value>);
            if matches!(message, Some(Ok(m)) if m["KeepAlive"] == true) {
                break;
            }
        }
    }
    tokio::time::resume();
    let idle = scrape().await;
    let kept = "rustscale_map_responses_sent_total{kind=\"keepalive\"}";
    assert!(count(&idle, kept) >= Some(2.0), "{idle}");
    drop(stream);

    // What clients send to log out: a time long past.
    let res = a
        .post(
            "/machine/register",
            json!({"NodeKey": node_key(1), "Expiry": "1970-01-01T00:02:03Z"}),
        )
        .await;
    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["NodeKeyExpired"], true, "{body}");

    // A registration the server fails to handle: something else holds
    // the store for longer than an operation may take.
    let held = server.state.tailnet.plugins().store.begin().await.unwrap();
    let mut b = server.connect(2).await;
    let res = b.register(2, "b", None).await;
    assert_eq!(res["Error"], "internal error", "{res}");
    drop(held);

    let after = scrape().await;
    let registrations = |outcome: &str| {
        count(
            &after,
            &format!("rustscale_registrations_total{{outcome=\"{outcome}\"}}"),
        )
    };
    assert_eq!(registrations("authorized"), Some(1.0), "{after}");
    assert_eq!(registrations("logged_out"), Some(1.0), "{after}");
    assert_eq!(registrations("error"), Some(1.0), "{after}");
}

#[tokio::test]
async fn the_policys_node_attributes_reach_the_nodes_they_target() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    let mut b = server.connect(2).await;
    b.register(2, "web", Some(&web_key)).await;
    let mut stream_b = b.map_stream(2, "").await;

    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
        "randomizeClientPort": true,
        "nodeAttrs": [
            {"target": ["tag:web"], "attr": ["drive:share", "disable-ipv4"]},
            {"target": ["alice@"], "attr": ["drive:access"]},
        ],
    }"#;
    server.state.tailnet.set_policy(policy).await.unwrap();

    let file_sharing = "https://tailscale.com/cap/file-sharing";
    let ssh = "https://tailscale.com/cap/ssh";
    let on_web = stream_b
        .until("its attributes", |m| {
            m["Node"]["CapMap"]["drive:share"].is_array()
        })
        .await;
    assert_eq!(
        on_web["Node"]["CapMap"],
        json!({
            "default-auto-update": [false],
            "disable-ipv4": [],
            "drive:share": [],
            "randomize-client-port": [],
            ssh: [],
            "ssh-env-vars": [],
        })
    );
    // Without IPv4, the node is its IPv6 address alone.
    assert_eq!(
        on_web["Node"]["Addresses"],
        json!(["fd7a:115c:a1e0::2/128"])
    );

    let on_laptop = stream_a
        .until("its attributes", |m| {
            m["Node"]["CapMap"]["drive:access"].is_array()
        })
        .await;
    assert_eq!(
        on_laptop["Node"]["CapMap"],
        json!({
            "default-auto-update": [false],
            "drive:access": [],
            file_sharing: [],
            "randomize-client-port": [],
            ssh: [],
            "ssh-env-vars": [],
        })
    );
    assert_eq!(
        on_laptop["Node"]["Addresses"],
        json!(["100.64.0.1/32", "fd7a:115c:a1e0::1/128"])
    );
    // Peers are told the same about the web server's addresses, and
    // nothing about its attributes.
    let web = &on_laptop["Peers"][0];
    assert_eq!(web["Addresses"], json!(["fd7a:115c:a1e0::2/128"]));
    assert_eq!(web["AllowedIPs"], json!(["fd7a:115c:a1e0::2/128"]));
    assert_eq!(web["CapMap"], Value::Null);
    // The web server keeps the address it is not told of, and an
    // administrator's listing can say so.
    let without_ipv4 = server.state.tailnet.nodes_without_ipv4().await.unwrap();
    assert_eq!(without_ipv4, [NodeId(2)].into());

    // Attributes go when the policy that gave them does.
    server
        .state
        .tailnet
        .set_policy(r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#)
        .await
        .unwrap();
    let on_web = stream_b
        .until("its IPv4 address back", |m| {
            m["Node"]["Addresses"]
                .as_array()
                .is_some_and(|a| a.len() == 2)
        })
        .await;
    // What is left is what the server gives every node.
    assert_eq!(
        on_web["Node"]["CapMap"],
        json!({"default-auto-update": [false], ssh: [], "ssh-env-vars": []})
    );
}

/// A DNS zone kept in memory, for a server whose nodes get certificates.
#[derive(Debug, Default)]
struct TestZone {
    records: std::sync::Mutex<Vec<rustscale_plugin_api::TxtRecord>>,
    failing: std::sync::atomic::AtomicBool,
}

#[rustscale_plugin_api::async_trait]
impl rustscale_plugin_api::DnsProvider for TestZone {
    fn name(&self) -> &'static str {
        "test-zone"
    }

    async fn add_txt(
        &self,
        _: &rustscale_plugin_api::Ctx,
        record: &rustscale_plugin_api::TxtRecord,
    ) -> rustscale_plugin_api::PluginResult<()> {
        if self.failing.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(rustscale_plugin_api::PluginError::Invalid(
                "ns1.internal.example refused key tsig-7".into(),
            ));
        }
        self.records.lock().unwrap().push(record.clone());
        Ok(())
    }

    async fn remove_txt(
        &self,
        _: &rustscale_plugin_api::Ctx,
        record: &rustscale_plugin_api::TxtRecord,
    ) -> rustscale_plugin_api::PluginResult<()> {
        self.records.lock().unwrap().retain(|held| held != record);
        Ok(())
    }
}

/// A public DNS in which no node's name is in use.
#[derive(Debug)]
struct EmptyPublicDns;

#[rustscale_plugin_api::async_trait]
impl rustscale_plugin_api::DnsPropagation for EmptyPublicDns {
    async fn wait_for_txt(
        &self,
        _: &rustscale_plugin_api::Ctx,
        _: &str,
        _: &str,
    ) -> rustscale_plugin_api::PluginResult<()> {
        Ok(())
    }

    async fn records_at(
        &self,
        _: &rustscale_plugin_api::Ctx,
        _: &str,
    ) -> rustscale_plugin_api::PluginResult<Vec<rustscale_plugin_api::PublicRecord>> {
        Ok(Vec::new())
    }
}

/// A server that publishes certificate challenges into a [`TestZone`],
/// for nodes named under `ts.example.com`.
async fn server_with_certificates() -> (Server, Arc<TestZone>) {
    let zone = Arc::new(TestZone::default());
    let store = Arc::new(rustscale_store_memory::MemoryStore::new());
    let mut plugins = rustscale_core::Plugins::with_store(store);
    plugins
        .auth
        .push(Arc::new(rustscale_auth_preauth::PreAuthKeys::new()));
    plugins.dns = Some(zone.clone());
    plugins.dns_propagation = Some(Arc::new(EmptyPublicDns));
    let config = rustscale_core::CoreConfig {
        base_domain: "ts.example.com".into(),
        certificates: Some(rustscale_core::CertificateSettings {
            zone: "example.com".into(),
            propagation_timeout: Duration::ZERO,
        }),
        ..Default::default()
    };
    let state = AppState::new(
        rustscale_core::Tailnet::with_config(plugins, config),
        Arc::new(ControlKey::generate().unwrap()),
        "http://localhost",
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (Server { addr, state }, zone)
}

/// A value shaped like an ACME challenge, told apart by its letter.
fn challenge_value(letter: char) -> String {
    std::iter::repeat_n(letter, 43).collect()
}

impl NoiseClient {
    /// `POST /machine/set-dns` as node `node`: the status and the body.
    async fn set_dns(&mut self, node: u8, name: &str, kind: &str, value: &str) -> (u16, String) {
        let body = json!({
            "Version": 130,
            "NodeKey": node_key(node),
            "Name": name,
            "Type": kind,
            "Value": value,
        });
        let res = self.post("/machine/set-dns", body).await;
        let status = res.status().as_u16();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }
}

#[tokio::test]
async fn a_node_is_told_its_certificate_name_and_has_its_challenge_published() {
    let (server, zone) = server_with_certificates().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;

    let map = laptop.map_stream(1, "").await.next().await.unwrap();
    assert_eq!(
        map["DNSConfig"]["CertDomains"],
        json!(["laptop.ts.example.com"])
    );
    assert_eq!(map["Node"]["CapMap"]["https"], json!([]));

    let name = "_acme-challenge.laptop.ts.example.com";
    let (status, body) = laptop.set_dns(1, name, "TXT", &challenge_value('a')).await;
    // The client decodes the answer: an empty body would fail it.
    assert_eq!((status, body.as_str()), (200, "{}"));
    let records = zone.records.lock().unwrap().clone();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].zone, "example.com");
    assert_eq!(records[0].name, name);
    assert_eq!(records[0].value, challenge_value('a'));
}

#[tokio::test]
async fn a_node_is_refused_any_record_but_its_own_challenge() {
    let (server, zone) = server_with_certificates().await;
    let key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                reusable: true,
                ..Default::default()
            },
        )
        .await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    let mut phone = server.connect(2).await;
    phone.register(2, "phone", Some(&key)).await;

    let own = "_acme-challenge.laptop.ts.example.com";
    let value = challenge_value('a');
    // Another node's challenge, the node's own address record, any
    // record of the administrator's zone.
    for name in [
        "_acme-challenge.phone.ts.example.com",
        "laptop.ts.example.com",
        "_acme-challenge.LAPTOP.ts.example.com",
        "_acme-challenge.ts.example.com",
        "www.example.com",
        "example.com",
    ] {
        let (status, body) = laptop.set_dns(1, name, "TXT", &value).await;
        assert_eq!(status, 403, "{name}: {body}");
    }
    for kind in ["A", "CNAME", "MX", ""] {
        let (status, body) = laptop.set_dns(1, own, kind, &value).await;
        assert_eq!(status, 400, "{kind}: {body}");
    }
    for bad in [
        "",
        "v=spf1 -all",
        "short",
        "has space and \"quotes\" 0123456789012345678901",
    ] {
        let (status, body) = laptop.set_dns(1, own, "TXT", bad).await;
        assert_eq!(status, 400, "{bad}: {body}");
    }
    // The laptop's node key from the phone's machine, and a node key
    // nobody has: the machine is the one the Noise session proved.
    let (status, _) = phone.set_dns(1, own, "TXT", &value).await;
    assert_eq!(status, 404);
    let (status, _) = laptop.set_dns(9, own, "TXT", &value).await;
    assert_eq!(status, 404);
    let res = laptop.post("/machine/set-dns", json!({"NodeKey": 7})).await;
    assert_eq!(res.status(), 400);
    assert!(zone.records.lock().unwrap().is_empty());

    // A node whose key expired is refused its own.
    let node = server
        .state
        .tailnet
        .plugins()
        .store
        .list_nodes()
        .await
        .unwrap();
    let laptop_id = node.iter().find(|n| n.given_name == "laptop").unwrap().id;
    let past = SystemTime::now() - Duration::from_secs(60);
    server
        .state
        .tailnet
        .set_node_expiry(laptop_id, Some(past))
        .await
        .unwrap();
    let (status, body) = laptop.set_dns(1, own, "TXT", &value).await;
    assert_eq!(status, 403, "{body}");
    assert!(zone.records.lock().unwrap().is_empty());

    // A fifth value at once is one too many.
    let own = "_acme-challenge.phone.ts.example.com";
    for letter in ['a', 'b', 'c', 'd'] {
        let mut phone = phone.another();
        let value = challenge_value(letter);
        // Not waited for: a second value at a name is held back.
        tokio::spawn(async move { phone.set_dns(2, own, "TXT", &value).await });
    }
    phone.taken().await;
    let (status, body) = phone.set_dns(2, own, "TXT", &challenge_value('e')).await;
    assert_eq!(status, 429, "{body}");
    assert_eq!(zone.records.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn what_the_dns_provider_says_is_not_passed_on_to_the_node() {
    let (server, zone) = server_with_certificates().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    zone.failing
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let name = "_acme-challenge.laptop.ts.example.com";
    let (status, body) = laptop.set_dns(1, name, "TXT", &challenge_value('a')).await;
    assert_eq!(status, 502);
    assert!(
        !body.contains("internal.example") && !body.contains("tsig"),
        "{body}"
    );
}

#[tokio::test]
async fn without_certificates_a_node_is_told_of_none_and_refused_a_record() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    let map = laptop.map_stream(1, "").await.next().await.unwrap();
    assert_eq!(map["DNSConfig"].get("CertDomains"), None);
    assert_eq!(map["Node"]["CapMap"].get("https"), None);
    let name = "_acme-challenge.laptop.rustscale.internal";
    let (status, _) = laptop.set_dns(1, name, "TXT", &challenge_value('a')).await;
    assert_eq!(status, 501);
}

#[tokio::test]
async fn nodes_are_told_each_others_client_versions_and_who_administers() {
    let server = server().await;
    let tailnet = &server.state.tailnet;
    tailnet
        .set_policy(r#"{"tagOwners": {"tag:web": ["alice@"]}, "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#)
        .await
        .unwrap();
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let admin = "https://tailscale.com/cap/is-admin";

    // An old client and a new one of the same user, a Member.
    let mut a = server.connect(1).await;
    a.register(1, "old", Some(&key)).await;
    let mut stream_a = a.map_stream_as(1, "", 95).await;
    let first = stream_a.next().await.unwrap();
    assert_eq!(first["Node"]["Cap"], 95);
    assert!(first["Node"]["CapMap"].get(admin).is_none());

    let mut b = server.connect(2).await;
    b.register(2, "new", Some(&key)).await;
    let mut stream_b = b.map_stream_as(2, "", 130).await;
    // Each is told the other's version, not its own.
    let on_new = stream_b
        .until("the old client", |m| m["Peers"][0]["Cap"] == 95)
        .await;
    assert_eq!(on_new["Node"]["Cap"], 130);
    let on_old = stream_a
        .until("the new client", |m| m["Peers"][0]["Cap"] == 130)
        .await;
    assert_eq!(on_old["Node"]["Cap"], 95);
    // The version is kept with the node.
    let stored = tailnet.plugins().store.get_node(NodeId(2)).await.unwrap();
    assert_eq!(stored.unwrap().cap_version, Some(130));

    // The user becomes an administrator: their devices are told so.
    let alice = tailnet.plugins().store.list_users().await.unwrap()[0].id;
    for (role, administers) in [
        (rustscale_types::Role::Admin, true),
        (rustscale_types::Role::Auditor, false),
        (rustscale_types::Role::Owner, true),
        (rustscale_types::Role::BillingAdmin, false),
        (rustscale_types::Role::ItAdmin, true),
        (rustscale_types::Role::Member, false),
        (rustscale_types::Role::NetworkAdmin, true),
    ] {
        tailnet.set_user_role(alice, role).await.unwrap();
        let seen = stream_a
            .until("the role", |m| {
                m["Node"]["CapMap"].get(admin).is_some() == administers
            })
            .await;
        assert_eq!(
            seen["Node"]["CapMap"].get(admin),
            administers.then_some(&json!([])),
            "{role}"
        );
        // Nothing of it is told to peers.
        assert!(seen["Peers"][0]["CapMap"].get(admin).is_none());
    }

    // A tagged device has nobody behind it, whoever's key brought it.
    let mut c = server.connect(3).await;
    c.register(3, "web", Some(&web_key)).await;
    let on_web = c.map_stream(3, "").await.next().await.unwrap();
    assert!(on_web["Node"]["CapMap"].get(admin).is_none());
}

#[tokio::test]
async fn a_ping_goes_out_at_once_in_a_response_of_its_own() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    let tailnet = &server.state.tailnet;

    let head = rustscale_core::Ping {
        url: "https://localhost/machine/ping-response?id=1".to_owned(),
        url_is_noise: true,
        types: String::new(),
        payload: Vec::new(),
        log: false,
    };
    // Without a stream there is nobody to send it to, and it is not kept.
    assert!(!tailnet.send_ping(NodeId(1), head.clone()));

    let mut stream_a = a.map_stream(1, "zstd").await;
    let mut stream_b = b.map_stream(2, "").await;
    stream_a.until("peer b", |m| m["Peers"][0]["ID"] == 2).await;
    stream_b.until("peer a", |m| m["Peers"][0]["ID"] == 1).await;

    // Nothing in the tailnet changes, and the ping still goes out.
    assert!(tailnet.send_ping(NodeId(1), head));
    let sent = raw_until(&mut stream_a, "ping", |m| m.get("PingRequest").is_some()).await;
    let response = sent.last().unwrap();
    assert_eq!(fields(response), ["PingRequest"]);
    assert_eq!(
        response["PingRequest"],
        json!({"URL": "https://localhost/machine/ping-response?id=1", "URLIsNoise": true}),
    );

    // A request for the client to run comes as Go writes bytes.
    let c2n = rustscale_core::Ping {
        url: "https://localhost/machine/c2n-response?id=2".to_owned(),
        url_is_noise: false,
        types: "c2n".to_owned(),
        payload: b"POST /update HTTP/1.1\r\n\r\n".to_vec(),
        log: true,
    };
    assert!(tailnet.send_ping(NodeId(2), c2n));
    let sent = raw_until(&mut stream_b, "ping", |m| m.get("PingRequest").is_some()).await;
    assert_eq!(
        sent.last().unwrap()["PingRequest"],
        json!({
            "URL": "https://localhost/machine/c2n-response?id=2",
            "Log": true,
            "Types": "c2n",
            "Payload": "UE9TVCAvdXBkYXRlIEhUVFAvMS4xDQoNCg==",
        }),
    );

    // Only the node asked was sent it: the next thing its neighbour is
    // sent is a change to the tailnet.
    drop(stream_b);
    let next = raw_until(&mut stream_a, "b offline", |m| {
        m["PeersChangedPatch"][0]["Online"] == false
    })
    .await;
    assert!(next.iter().all(|m| m.get("PingRequest").is_none()));
}

impl NoiseClient {
    /// `POST path` with `body` as it is; the status.
    async fn post_bytes(&mut self, path: &str, body: Vec<u8>) -> u16 {
        let req = hyper::Request::post(format!("http://localhost{path}"))
            .body(Full::from(body))
            .unwrap();
        self.sender
            .send_request(req)
            .await
            .unwrap()
            .status()
            .as_u16()
    }
}

#[tokio::test]
async fn a_client_answers_a_request_to_update_on_its_own_noise_session() {
    let server = server().await;
    let opts = rustscale_auth_preauth::KeyOptions {
        reusable: true,
        ..Default::default()
    };
    let key = server.auth_key("alice", opts).await;
    let mut a = server.connect(1).await;
    a.register(1, "node-a", Some(&key)).await;
    let mut b = server.connect(2).await;
    b.register(2, "node-b", Some(&key)).await;
    // The device says that its control server may update it.
    let res = a
        .post(
            "/machine/map",
            json!({
                "Version": 130,
                "NodeKey": node_key(1),
                "OmitPeers": true,
                "Hostinfo": {
                    "Hostname": "node-a",
                    "IPNVersion": "1.90.1-t1",
                    "AllowsUpdate": true,
                },
            }),
        )
        .await;
    assert_eq!(res.status(), 200);
    let mut stream_a = a.map_stream(1, "zstd").await;
    let mut stream_b = b.map_stream(2, "zstd").await;
    stream_a.until("peer b", |m| m["Peers"][0]["ID"] == 2).await;
    stream_b.until("peer a", |m| m["Peers"][0]["ID"] == 1).await;

    let tailnet = server.state.tailnet.clone();
    let asking = tokio::spawn(async move { tailnet.update_client(NodeId(1)).await.unwrap() });
    let sent = raw_until(&mut stream_a, "the request", |m| {
        m.get("PingRequest").is_some()
    })
    .await;
    let request = &sent.last().unwrap()["PingRequest"];
    assert_eq!(request["Types"], "c2n");
    assert_eq!(request["URLIsNoise"], true);
    assert_eq!(
        request["Payload"],
        base64_encode(b"POST /update HTTP/1.1\r\nHost: control\r\nContent-Length: 0\r\n\r\n")
    );
    // Where to answer: this server as a client names it, `https` for
    // `http`, so the answer comes on the session the client has.
    let url = request["URL"].as_str().unwrap();
    let path = url.strip_prefix("https://localhost").unwrap();
    assert!(path.starts_with("/machine/c2n-response?id="), "{path}");

    let started = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"Started\":true}\n".to_vec();
    // Another device of the same tailnet that learnt the URL cannot
    // answer for the one asked, nor can anyone without the id.
    assert_eq!(b.post_bytes(path, started.clone()).await, 404);
    assert_eq!(
        a.post_bytes("/machine/c2n-response", started.clone()).await,
        404
    );
    assert_eq!(
        a.post_bytes("/machine/c2n-response?id=00", started.clone())
            .await,
        404
    );
    // An answer longer than any the server asks for is refused unread.
    let too_long = vec![b'x'; rustscale_core::MAX_C2N_ANSWER_BYTES + 1];
    assert_eq!(a.post_bytes(path, too_long).await, 413);
    assert!(!asking.is_finished());

    assert_eq!(a.post_bytes(path, started.clone()).await, 204);
    assert_eq!(
        asking.await.unwrap(),
        Some(rustscale_core::ClientUpdate::Started)
    );
    // Once.
    assert_eq!(a.post_bytes(path, started).await, 404);

    // Outside a Noise session there is no such endpoint.
    let outside = hyper::Request::post(path)
        .header("host", "localhost")
        .body(Full::default())
        .unwrap();
    assert_eq!(server.http1(outside).await.status(), 404);
}

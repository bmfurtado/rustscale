//! The control protocol end to end over real sockets, with a test client
//! built from the Noise crate's initiator. Interoperability with official
//! clients is covered by `tests/official_clients/`.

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

mod certificates;
mod connecting;
mod dns_settings;
mod expiry;
mod limits;
mod map_requests;
mod map_streams;
mod metrics;
mod node_attributes;
mod policy;
mod registration;
mod relays;
mod requests_to_clients;
mod routes;
mod shared_peers;
mod ssh;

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
    )
    .with_trusted_proxies(config.trusted_proxies.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state.clone()).into_make_service_with_connect_info::<std::net::SocketAddr>();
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
        self.connect_from(machine, version, frozen, None).await
    }

    /// [`connect_freezable`](Self::connect_freezable) with a proxy's word
    /// that the client is at `address`.
    async fn connect_from(
        &self,
        machine: u8,
        version: u16,
        frozen: Arc<AtomicBool>,
        address: Option<&str>,
    ) -> NoiseClient {
        let secret = StaticSecret::from([machine; 32]);
        let (init, handshake) =
            rustscale_noise::client_initiate(&secret, &self.state.control_key.public(), version);
        let mut req = hyper::Request::post("/ts2021")
            .header("host", "localhost")
            .header("upgrade", UPGRADE_PROTOCOL)
            .header("connection", "upgrade")
            .header(HANDSHAKE_HEADER, base64_encode(&init));
        if let Some(address) = address {
            req = req.header("x-forwarded-for", address);
        }
        let req = req.body(Full::default()).unwrap();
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
                ("LastSeen", "LastSeen"),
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

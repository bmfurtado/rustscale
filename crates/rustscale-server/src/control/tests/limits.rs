//! What clients the server does not know may hold of it, by address. The
//! test client stands behind a trusted proxy that names an address.

use super::*;
use crate::clients::{self, Limit};
use crate::control::{FIRST_REQUEST_TIMEOUT, LOOKUP_TIMEOUT, MAX_STRANGERS_PER_SOURCE};

const BEHIND_A_PROXY: &str = "trusted_proxies = [\"127.0.0.1\"]";

impl Server {
    /// Ask for a Noise session from `address`, as the proxy says.
    async fn upgrade_from(&self, machine: u8, address: &str) -> hyper::Response<Incoming> {
        self.send_handshake(&self.handshake_of(machine), address)
            .await
    }

    fn handshake_of(&self, machine: u8) -> Vec<u8> {
        let secret = StaticSecret::from([machine; 32]);
        let (init, _) =
            rustscale_noise::client_initiate(&secret, &self.state.control_key.public(), 130);
        init.to_vec()
    }

    async fn send_handshake(&self, init: &[u8], address: &str) -> hyper::Response<Incoming> {
        let req = hyper::Request::post("/ts2021")
            .header("host", "localhost")
            .header("upgrade", UPGRADE_PROTOCOL)
            .header("connection", "upgrade")
            .header("x-forwarded-for", address)
            .header(HANDSHAKE_HEADER, base64_encode(init))
            .body(Full::default())
            .unwrap();
        self.http1(req).await
    }
}

#[tokio::test]
async fn connections_of_strangers_are_limited_by_address_and_devices_get_in() {
    let server = server_with(BEHIND_A_PROXY).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut device = server.connect(1).await;
    device.register(1, "a", Some(&key)).await;

    let strangers = &server.state.strangers;
    let flood = Some("192.0.2.1".parse::<std::net::IpAddr>().unwrap().into());
    let held: Vec<_> = (0..MAX_STRANGERS_PER_SOURCE)
        .map(|_| strangers.take(flood).unwrap())
        .collect();
    let refused = server.upgrade_from(2, "192.0.2.1").await;
    assert_eq!(refused.status(), 429);
    assert!(refused.headers().contains_key("retry-after"));
    // A device of the tailnet at the same address, and a stranger at
    // another one.
    assert_eq!(server.upgrade_from(1, "192.0.2.1").await.status(), 101);
    assert_eq!(server.upgrade_from(2, "192.0.2.2").await.status(), 101);
    drop(held);
    assert_eq!(server.upgrade_from(2, "192.0.2.1").await.status(), 101);
}

/// Anyone can send a handshake again that they saw a device send. Past the
/// limit on strangers, such copies take each other's places, and never
/// that of a device that has asked for something.
#[tokio::test]
async fn a_devices_handshake_sent_again_is_no_way_around_the_limit() {
    let server = server_with(BEHIND_A_PROXY).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut device = server.connect(1).await;
    device.register(1, "a", Some(&key)).await;
    let address = "192.0.2.1";
    let source = Some(address.parse::<std::net::IpAddr>().unwrap().into());
    let strangers: Vec<_> = (0..MAX_STRANGERS_PER_SOURCE)
        .map(|_| server.state.strangers.take(source).unwrap())
        .collect();

    let mut device = server
        .connect_from(1, 130, Arc::default(), Some(address))
        .await;
    device.taken().await;
    let unproven = &server.state.unproven;
    let given_back = async {
        while unproven.taken() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), given_back)
        .await
        .unwrap();

    let seen = server.handshake_of(1);
    let copy = server.send_handshake(&seen, address).await;
    assert_eq!(copy.status(), 101);
    let mut copy = TokioIo::new(hyper::upgrade::on(copy).await.unwrap());
    let others: Vec<_> = (1..MAX_STRANGERS_PER_SOURCE)
        .map(|_| unproven.take(source))
        .collect();
    assert_eq!(unproven.taken(), MAX_STRANGERS_PER_SOURCE);
    let another = server.send_handshake(&seen, address).await;
    assert_eq!(another.status(), 101);
    assert_eq!(unproven.taken(), MAX_STRANGERS_PER_SOURCE);
    let mut rest = Vec::new();
    let closed = tokio::io::AsyncReadExt::read_to_end(&mut copy, &mut rest);
    let closed = tokio::time::timeout(Duration::from_secs(5), closed).await;
    assert!(closed.is_ok(), "the first copy is still open");
    device.taken().await;
    drop((strangers, others));
}

async fn server_with_room_for_one_stranger() -> Server {
    let mut state = server().await.state;
    state.strangers = Limit::new("tests", 1, 1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state.clone()).into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { addr, state }
}

/// A store too busy to say whose a connection is, as when all devices come
/// back at once, does not leave a device counted as a stranger.
#[tokio::test]
async fn a_device_the_store_did_not_know_in_time_stops_counting_with_its_map() {
    let server = server_with_room_for_one_stranger().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut device = server.connect(1).await;
    device.register(1, "a", Some(&key)).await;

    let mut device = server.connect(1).await;
    let busy = server.state.tailnet.plugins().store.begin().await.unwrap();
    device.taken().await;
    pause_clock();
    tokio::time::sleep(LOOKUP_TIMEOUT + Duration::from_secs(1)).await;
    tokio::time::resume();
    drop(busy);
    device.taken().await;
    assert!(server.state.strangers.take(None).is_err());
    let _stream = device.map_stream(1, "").await;
    assert!(server.state.strangers.take(None).is_ok());
}

#[tokio::test]
async fn a_connection_stops_counting_as_a_strangers_when_its_machine_joins() {
    let server = server_with_room_for_one_stranger().await;
    let key = server.auth_key("alice", Default::default()).await;

    let mut client = server.connect(1).await;
    let refused = server.upgrade_from(2, "").await;
    assert_eq!(refused.status(), 503);
    let joined = client.register(1, "a", Some(&key)).await;
    assert_eq!(joined["MachineAuthorized"], true, "{joined}");
    let other = server.connect(2).await;
    assert_eq!(
        server.state.strangers.take(None).unwrap_err(),
        clients::Full::InAll
    );
    // And it is over when the connection is.
    drop(other);
    let given_back = async {
        while server.state.strangers.take(None).is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), given_back)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_session_that_asks_for_nothing_is_closed() {
    let server = server().await;
    let silent = server.connect(1).await;
    let mut asks = server.connect(2).await;
    asks.taken().await;
    pause_clock();
    tokio::time::sleep(FIRST_REQUEST_TIMEOUT + Duration::from_secs(1)).await;
    tokio::time::resume();
    let closed = async {
        while !silent.sender.is_closed() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), closed)
        .await
        .unwrap();
    asks.taken().await;
}

#[tokio::test]
async fn a_client_over_the_limit_on_logins_is_told_when_to_ask_again() {
    let server = server_with(BEHIND_A_PROXY).await;
    let flood = "192.0.2.1".parse::<std::net::IpAddr>().unwrap();
    for n in 0..200u8 {
        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([n; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([n; 32]),
            hostname: String::new(),
            hostinfo: None,
            auth_key: None,
            expiry: None,
            followup: None,
        };
        let net = &server.state.tailnet;
        net.register_from(input, Some(flood.into())).await.unwrap();
    }
    let ask = json!({"Version": 130, "NodeKey": node_key(201), "Hostinfo": {}});
    let mut client = server
        .connect_from(201, 130, Arc::default(), Some("192.0.2.1"))
        .await;
    let res = client.post("/machine/register", ask.clone()).await;
    assert_eq!(res.status(), 429);
    assert_eq!(res.headers()["retry-after"], "60");
    // An auth key needs no login, so it is not held up.
    let key = server.auth_key("alice", Default::default()).await;
    let joined = client.register(201, "a", Some(&key)).await;
    assert_eq!(joined["MachineAuthorized"], true, "{joined}");

    let mut elsewhere = server
        .connect_from(202, 130, Arc::default(), Some("192.0.2.2"))
        .await;
    let res = elsewhere.register(202, "b", None).await;
    assert!(res["AuthURL"].as_str().unwrap().contains("/register/"));
}

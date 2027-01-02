//! The relay map in a map.

use super::*;
#[cfg(feature = "derp-url")]
use rustscale_plugin_api::{Extension, Plugin, PluginError, PluginResult};

/// A server of `config` that has started as the program starts it, with
/// what runs beside it: the URLs of `derp.urls` are read at that start.
#[cfg(feature = "derp-url")]
async fn started(config: Config, plugins: &[Arc<dyn Plugin>]) -> Server {
    let key = Arc::new(ControlKey::generate().unwrap());
    let state = AppState::build(&config, key, plugins).await.unwrap();
    state.start_services().await.unwrap();
    serve(state).await
}

/// Reads the DERP map at a URL as `derp.urls` has it read, but far more
/// often than a configuration file may ask for.
#[cfg(feature = "derp-url")]
#[derive(Debug)]
struct Often(String);

#[cfg(feature = "derp-url")]
impl Plugin for Often {
    fn name(&self) -> &'static str {
        "often"
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn build(&self, _: &rustscale_plugin_api::Settings) -> PluginResult<Vec<Extension>> {
        let source = rustscale_derp_url::UrlDerpSource::new(&[&self.0])
            .map_err(|e| PluginError::Invalid(e.to_string()))?
            .refresh_every(Duration::from_millis(50));
        let source = Arc::new(source);
        Ok(vec![
            Extension::Relays(source.clone()),
            Extension::Service(source),
        ])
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
            Actor::Admin,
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
            Actor::Admin,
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
            Actor::Admin,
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
    tailnet
        .set_policy(Actor::Admin, r#"{"acls": []}"#)
        .await
        .unwrap();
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
    serde_json::to_value(crate::control::derp_map(&map)).unwrap()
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
    // A second map, for the plugin that reads often: what `derp.urls`
    // names is read by the plugin of the server's alone.
    let second = |code: &str| {
        json!({"Regions": {
            "2": {"RegionID": 2, "RegionCode": code, "RegionName": "San Francisco",
                  "Nodes": [{"Name": "2a", "RegionID": 2, "HostName": "derp2a.example.com"}]},
        }})
        .to_string()
    };
    let first_body = upstream("nyc");
    let served = Arc::new(std::sync::Mutex::new(second("sfo")));
    let body = Arc::clone(&served);
    let app = axum::Router::new()
        .route(
            "/derpmap/default",
            axum::routing::get(move || async move { first_body }),
        )
        .route(
            "/often",
            axum::routing::get(move || async move { body.lock().unwrap().clone() }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/derpmap/default", listener.local_addr().unwrap());
    let often = format!("http://{}/often", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let config = Config::from_toml(&format!(
        r#"
        server_url = "http://localhost"
        [store]
        backend = "memory"
        [plugins.often]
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
    let server = started(config, &[Arc::new(Often(often))]).await;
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
            "2": {
                "RegionID": 2, "RegionCode": "sfo", "RegionName": "San Francisco",
                "Nodes": [{
                    "Name": "2a", "RegionID": 2, "HostName": "derp2a.example.com",
                    "STUNPort": 3478, "DERPPort": 443,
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

    // A fetched map that changes reaches the open stream. It is the
    // map of the plugin that reads often: the one of `derp.urls` takes
    // no interval under a minute.
    *served.lock().unwrap() = second("sfo-renamed");
    let update = stream
        .until("the refreshed map", |m| {
            m["DERPMap"]["Regions"]["2"]["RegionCode"] == "sfo-renamed"
        })
        .await;
    assert_eq!(update["DERPMap"]["Regions"]["1"]["RegionCode"], "nyc");
    assert_eq!(update["DERPMap"]["Regions"]["900"]["RegionCode"], "own");
}

#[tokio::test]
#[cfg(feature = "derp-url")]
async fn the_server_starts_when_a_derp_map_cannot_be_fetched() {
    // A port nothing listens on.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/derpmap/default", closed.local_addr().unwrap());
    drop(closed);
    let config = Config::from_toml(&format!(
        "server_url = \"http://localhost\"\n[store]\nbackend = \"memory\"\n\
         [derp]\nurls = [\"{url}\"]"
    ))
    .unwrap();
    // Reading the URL is part of the start, which must not fail for it.
    let server = started(config, &[]).await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut client = server.connect(1).await;
    client.register(1, "node-a", Some(&key)).await;
    let first = client.map_stream(1, "").await.next().await.unwrap();
    assert_eq!(first["DERPMap"]["Regions"], json!({}));
}

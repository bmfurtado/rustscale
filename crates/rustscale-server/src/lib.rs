//! Front ends of the rustscale control server.
//!
//! [`router`] serves what Tailscale clients talk to: `/key`, and `/ts2021`,
//! which upgrades to the Noise channel carrying registration and map
//! streaming. [`admin_router`] is the local admin API the CLI uses, served
//! on a Unix socket.

pub mod admin;
pub mod config;
mod control;
pub mod tailcfg;

use std::sync::Arc;

use anyhow::Context;
use axum::Router;
use axum::http::{StatusCode, Uri};
use axum::routing::get;
use rustscale_auth_preauth::PreAuthKeys;
use rustscale_core::{CoreConfig, Plugins, Tailnet};
use rustscale_noise::ControlKey;
use rustscale_plugin_api::{StaticDerpSource, Store};
use rustscale_policy::AclPolicyEngine;
use rustscale_store_memory::MemoryStore;
use rustscale_store_sqlite::SqliteStore;
use rustscale_types::DerpMap;

use crate::config::{Config, StoreConfig};

/// What every request handler needs.
#[derive(Debug, Clone)]
pub struct AppState {
    pub tailnet: Tailnet,
    pub control_key: Arc<ControlKey>,
}

/// Build the tailnet from config by instantiating the selected plugins,
/// and put the stored policy in force.
pub async fn build_tailnet(config: &Config) -> anyhow::Result<Tailnet> {
    let store: Arc<dyn Store> = match &config.store {
        StoreConfig::Sqlite { path } => Arc::new(
            SqliteStore::open(path)
                .with_context(|| format!("opening database {}", path.display()))?,
        ),
        StoreConfig::Memory {} => {
            tracing::warn!("using the in-memory store: all state is lost on restart");
            Arc::new(MemoryStore::new())
        }
    };
    let mut plugins = Plugins::with_store(store.clone());
    let default = match config.policy.default {
        config::DefaultPolicy::AllowAll => rustscale_policy::DefaultPolicy::AllowAll,
        config::DefaultPolicy::DenyAll => rustscale_policy::DefaultPolicy::DenyAll,
    };
    let policy = Arc::new(AclPolicyEngine::with_default(default));
    // The key provider asks the policy about a key's tags before spending
    // the key; the core refuses the registration either way.
    plugins.auth.push(Arc::new(
        PreAuthKeys::new(store).with_policy(policy.clone()),
    ));
    plugins.policy = Some(policy);
    // Fetched maps first, so a region written in the config replaces a
    // fetched one with the same id.
    #[cfg(feature = "derp-url")]
    let fetched = match config.derp.urls.is_empty() {
        true => None,
        false => {
            use rustscale_plugin_api::DerpSource;
            let source = Arc::new(rustscale_derp_url::UrlDerpSource::new(&config.derp.urls)?);
            // The server starts whether or not the maps can be read: they
            // are someone else's service, and nodes that are already
            // connected should not wait for it.
            let read = source.refresh().await;
            let regions = source.derp_map().await?.regions.len();
            tracing::info!(regions, failed_urls = read.failed, "fetched DERP maps");
            plugins.derp.push(source.clone());
            Some(source)
        }
    };
    if !config.derp.regions.is_empty() {
        let map = DerpMap {
            regions: config.derp.regions.clone(),
        };
        plugins.derp.push(Arc::new(StaticDerpSource(map)));
    }
    let core = CoreConfig {
        ipv4_prefix: config.prefixes.v4,
        ipv6_prefix: config.prefixes.v6,
        base_domain: config.dns.base_domain.clone(),
        magic_dns: config.dns.magic_dns,
    };
    let tailnet = Tailnet::with_config(plugins, core);
    // A stored policy that cannot be enforced stops the server from
    // starting; running without it would open the tailnet to everyone.
    tailnet.load_policy().await.context(
        "loading the stored policy (replace it with `rustscale policy set` \
         using a version of rustscale that accepts it)",
    )?;
    #[cfg(feature = "derp-url")]
    if let Some(source) = fetched {
        let tailnet = tailnet.clone();
        // Open map streams send the new relays to their clients.
        source.spawn_refresh(config.derp.refresh_interval, move || {
            tailnet.notify_changed();
        });
    }
    Ok(tailnet)
}

/// The public router: everything Tailscale clients reach.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .merge(control::routes())
        .fallback(unknown_endpoint)
        .with_state(state)
}

/// The admin API router, to be served on the admin socket only.
pub fn admin_router(state: AppState) -> Router {
    admin::routes().with_state(state)
}

async fn unknown_endpoint(uri: Uri) -> StatusCode {
    tracing::debug!(path = %uri.path(), "unknown endpoint");
    StatusCode::NOT_FOUND
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use rustscale_noise::ControlKey;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;

    /// Start of a test config: tests fetch no DERP maps from the internet.
    const NO_FETCHING: &str = "server_url = \"http://localhost\"\n[derp]\nurls = []\n";

    async fn state() -> AppState {
        let cfg =
            Config::from_toml(&format!("{NO_FETCHING}[store]\nbackend = \"memory\"")).unwrap();
        AppState {
            tailnet: build_tailnet(&cfg).await.unwrap(),
            control_key: Arc::new(ControlKey::generate().unwrap()),
        }
    }

    async fn call(
        app: &Router,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(path);
        let body = match body {
            Some(json) => {
                req = req.header("content-type", "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn health_returns_ok() {
        let (status, _) = call(&router(state().await), "GET", "/health", None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn admin_api_is_not_on_the_public_router() {
        let (status, _) = call(&router(state().await), "GET", "/v1/users", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call(
            &router(state().await),
            "POST",
            "/v1/users",
            Some(json!({"name": "eve"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn admin_users_create_and_list() {
        let app = admin_router(state().await);
        let (status, user) = call(&app, "POST", "/v1/users", Some(json!({"name": "alice"}))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(user, json!({"id": 1, "name": "alice"}));
        let (status, _) = call(&app, "POST", "/v1/users", Some(json!({"name": "alice"}))).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = call(&app, "POST", "/v1/users", Some(json!({"name": "  "}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (_, users) = call(&app, "GET", "/v1/users", None).await;
        assert_eq!(users, json!([{"id": 1, "name": "alice"}]));
    }

    #[tokio::test]
    async fn admin_preauthkeys_create_and_list() {
        let app = admin_router(state().await);
        call(&app, "POST", "/v1/users", Some(json!({"name": "alice"}))).await;

        let req =
            json!({"user": "alice", "reusable": true, "tags": ["tag:ci"], "expires_in_secs": 3600});
        let (status, key) = call(&app, "POST", "/v1/preauthkeys", Some(req)).await;
        assert_eq!(status, StatusCode::OK);
        let text = key["key"].as_str().unwrap();
        assert!(text.starts_with("rskey-auth-"), "{text}");
        assert_eq!(key["user"], "alice");
        assert_eq!(key["tags"], json!(["tag:ci"]));
        assert!(key["expires_at"].is_string());

        // Listing never reveals the secret again.
        let (_, keys) = call(&app, "GET", "/v1/preauthkeys", None).await;
        assert_eq!(keys.as_array().unwrap().len(), 1);
        assert!(keys[0].get("key").is_none());
        assert_eq!(keys[0]["prefix"], key["prefix"]);
        assert!(!keys.to_string().contains(text.rsplit('-').next().unwrap()));

        let (status, _) = call(
            &app,
            "POST",
            "/v1/preauthkeys",
            Some(json!({"user": "nobody"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let bad_tag = json!({"user": "alice", "tags": ["server"]});
        let (status, _) = call(&app, "POST", "/v1/preauthkeys", Some(bad_tag)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn admin_policy_get_and_set() {
        let state = state().await;
        let app = admin_router(state.clone());
        let (status, body) = call(&app, "GET", "/v1/policy", None).await;
        assert_eq!((status, body), (StatusCode::OK, json!({"policy": null})));

        let text = "{\n  // nobody may reach anybody\n  \"acls\": [],\n}\n";
        let (status, _) = call(&app, "PUT", "/v1/policy", Some(json!({"policy": text}))).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        // The file comes back as submitted, comments included.
        let (_, body) = call(&app, "GET", "/v1/policy", None).await;
        assert_eq!(body, json!({"policy": text}));

        // A file with an error is refused with the reason and changes
        // nothing.
        let broken = r#"{"acls": [{"action": "accept", "src": ["tag:nope"], "dst": ["*:*"]}]}"#;
        let (status, body) = call(&app, "PUT", "/v1/policy", Some(json!({"policy": broken}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, json!({"error": "src=tag not found: \"tag:nope\""}));
        let unsupported = r#"{"ssh": [{"action": "accept"}]}"#;
        let (status, body) = call(
            &app,
            "PUT",
            "/v1/policy",
            Some(json!({"policy": unsupported})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("\"ssh\" is not supported")
        );
        let (status, _) = call(&app, "PUT", "/v1/policy", Some(json!({"policy": null}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(state.tailnet.policy().await.unwrap().as_deref(), Some(text));

        // Like the rest of the admin API, it is not reachable by clients.
        let (status, _) = call(&router(state.clone()), "GET", "/v1/policy", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call(
            &router(state),
            "PUT",
            "/v1/policy",
            Some(json!({"policy": "{}"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_stored_policy_is_enforced_from_startup() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::from_toml(&format!(
            "{NO_FETCHING}[store]\nbackend = \"sqlite\"\npath = {:?}",
            dir.path().join("db.sqlite")
        ))
        .unwrap();

        let first = build_tailnet(&config).await.unwrap();
        let store = &first.plugins().store;
        let alice = store.create_user("alice").await.unwrap();
        for byte in [1, 2] {
            let mut node = rustscale_plugin_api::testing::store::new_node(alice.id, byte);
            node.ipv4 = Some([100, 64, 0, byte].into());
            store.create_node(node).await.unwrap();
        }
        let id = rustscale_types::NodeId(1);
        assert_eq!(first.netmap(id).await.unwrap().unwrap().peers.len(), 1);
        first.set_policy(r#"{"acls": []}"#).await.unwrap();
        drop(first);

        // After a restart the policy applies before anything is served.
        let second = build_tailnet(&config).await.unwrap();
        let map = second.netmap(id).await.unwrap().unwrap();
        assert!(map.peers.is_empty());
        assert!(map.filter.is_empty());

        // A stored policy this version cannot enforce stops the start; it
        // does not fall back to allowing everything.
        second
            .plugins()
            .store
            .set_policy(Some(r#"{"ssh": [{"action": "accept"}]}"#))
            .await
            .unwrap();
        drop(second);
        let err = build_tailnet(&config).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("\"ssh\" is not supported"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn the_default_policy_applies_until_a_policy_is_set_and_never_instead_of_one() {
        let dir = tempfile::tempdir().unwrap();
        let config = |default: &str| {
            Config::from_toml(&format!(
                "{NO_FETCHING}[store]\nbackend = \"sqlite\"\npath = {:?}\n\
                 [policy]\ndefault = \"{default}\"",
                dir.path().join("db.sqlite")
            ))
            .unwrap()
        };
        let id = rustscale_types::NodeId(1);
        let peers = async |tailnet: &Tailnet| {
            let map = tailnet.netmap(id).await.unwrap().unwrap();
            (map.peers.len(), map.filter.len())
        };

        let tailnet = build_tailnet(&config("deny-all")).await.unwrap();
        let store = &tailnet.plugins().store;
        let alice = store.create_user("alice").await.unwrap();
        for byte in [1, 2] {
            let mut node = rustscale_plugin_api::testing::store::new_node(alice.id, byte);
            node.ipv4 = Some([100, 64, 0, byte].into());
            store.create_node(node).await.unwrap();
        }
        // No policy yet: the default decides.
        assert_eq!(peers(&tailnet).await, (0, 0));
        drop(tailnet);
        assert_eq!(
            peers(&build_tailnet(&config("allow-all")).await.unwrap()).await,
            (1, 1)
        );

        // With a policy set, the default no longer matters.
        let tailnet = build_tailnet(&config("deny-all")).await.unwrap();
        tailnet
            .set_policy(r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#)
            .await
            .unwrap();
        assert_eq!(peers(&tailnet).await, (1, 1));
        tailnet.set_policy(r#"{"acls": []}"#).await.unwrap();
        drop(tailnet);
        assert_eq!(
            peers(&build_tailnet(&config("allow-all")).await.unwrap()).await,
            (0, 0)
        );

        // Neither default stands in for a stored policy that cannot be
        // loaded: the server does not start.
        let tailnet = build_tailnet(&config("allow-all")).await.unwrap();
        tailnet
            .plugins()
            .store
            .set_policy(Some(r#"{"acls": ["#))
            .await
            .unwrap();
        drop(tailnet);
        for default in ["allow-all", "deny-all"] {
            let err = build_tailnet(&config(default)).await.unwrap_err();
            assert!(format!("{err:#}").contains("stored policy"), "{err:#}");
        }
    }

    #[tokio::test]
    async fn admin_preauthkey_tags_must_be_defined_by_the_policy() {
        let app = admin_router(state().await);
        call(&app, "POST", "/v1/users", Some(json!({"name": "alice"}))).await;
        let key = |tag: &str| {
            call(
                &app,
                "POST",
                "/v1/preauthkeys",
                Some(json!({"user": "alice", "tags": [tag]})),
            )
        };

        // No policy defines tags yet, so any tag is taken.
        assert_eq!(key("tag:db").await.0, StatusCode::OK);

        let policy = r#"{"tagOwners": {"tag:web": []}, "acls": []}"#;
        let (status, _) = call(&app, "PUT", "/v1/policy", Some(json!({"policy": policy}))).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(key("tag:web").await.0, StatusCode::OK);
        let (status, body) = key("tag:db").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"],
            "tag:db is not defined in the policy's tagOwners"
        );
        // The refused key was not created.
        let (_, keys) = call(&app, "GET", "/v1/preauthkeys", None).await;
        assert_eq!(keys.as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_single_use_key_survives_a_refusal_over_its_tag() {
        let state = state().await;
        let tailnet = &state.tailnet;
        let store = &tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let with_tag = r#"{"tagOwners": {"tag:old": []}, "acls": []}"#;
        tailnet.set_policy(with_tag).await.unwrap();
        let opts = rustscale_auth_preauth::KeyOptions {
            tags: ["tag:old".to_owned()].into(),
            ..Default::default()
        };
        let (key, _) = rustscale_auth_preauth::create_key(&**store, user.id, opts)
            .await
            .unwrap();
        let attempt = |machine: u8| rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([machine; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([machine; 32]),
            old_node_key: None,
            hostname: "old".into(),
            hostinfo: None,
            auth_key: Some(key.clone()),
            expiry: None,
        };

        // The policy drops the tag: the key registers nothing...
        tailnet.set_policy(r#"{"acls": []}"#).await.unwrap();
        assert_eq!(
            tailnet.register(attempt(1)).await.unwrap(),
            rustscale_core::RegisterOutcome::Denied {
                reason: "tag:old is not defined in the policy's tagOwners".into()
            }
        );
        assert!(store.list_nodes().await.unwrap().is_empty());

        // ...but is not used up, so it works once the tag is back, once.
        tailnet.set_policy(with_tag).await.unwrap();
        assert!(matches!(
            tailnet.register(attempt(1)).await.unwrap(),
            rustscale_core::RegisterOutcome::Authorized { .. }
        ));
        assert_eq!(
            tailnet.register(attempt(2)).await.unwrap(),
            rustscale_core::RegisterOutcome::Denied {
                reason: "auth key already used".into()
            }
        );
    }

    #[tokio::test]
    async fn admin_nodes_list_and_delete() {
        let state = state().await;
        let app = admin_router(state.clone());
        let store = &state.tailnet.plugins().store;
        let user = store.create_user("alice").await.unwrap();
        let (key, _) = rustscale_auth_preauth::create_key(&**store, user.id, Default::default())
            .await
            .unwrap();
        let input = rustscale_core::RegisterInput {
            machine_key: rustscale_types::MachineKey::from_bytes([1; 32]),
            node_key: rustscale_types::NodeKey::from_bytes([2; 32]),
            old_node_key: None,
            hostname: "laptop".into(),
            hostinfo: None,
            auth_key: Some(key),
            expiry: None,
        };
        state.tailnet.register(input).await.unwrap();

        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes[0]["hostname"], "laptop");
        assert_eq!(nodes[0]["name"], "laptop");
        assert_eq!(nodes[0]["user"], "alice");
        assert_eq!(nodes[0]["ipv4"], "100.64.0.1");
        assert_eq!(nodes[0]["online"], false);

        let (status, _) = call(&app, "DELETE", "/v1/nodes/1", None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = call(&app, "DELETE", "/v1/nodes/1", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (_, nodes) = call(&app, "GET", "/v1/nodes", None).await;
        assert_eq!(nodes, json!([]));
    }

    #[tokio::test]
    async fn admin_client_talks_to_the_socket() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run").join("admin.sock");
        // A stale socket file from a previous run is replaced.
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"stale").unwrap();
        let listener = admin::bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660, "socket must not be world-accessible");
        tokio::spawn(async move {
            axum::serve(listener, admin_router(state().await))
                .await
                .unwrap()
        });

        let client = admin::Client::new(&path);
        let user: admin::User = client
            .post(
                "/v1/users",
                &admin::CreateUser {
                    name: "alice".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(user.name, "alice");
        let users: Vec<admin::User> = client.get("/v1/users").await.unwrap();
        assert_eq!(users, vec![user]);
        let err = client.delete("/v1/nodes/42").await.unwrap_err();
        assert_eq!(err.to_string(), "no node with id 42");
    }
}

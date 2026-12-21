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

/// Build the tailnet from config by instantiating the selected plugins.
pub fn build_tailnet(config: &Config) -> anyhow::Result<Tailnet> {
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
    plugins.auth.push(Arc::new(PreAuthKeys::new(store)));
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
    };
    Ok(Tailnet::with_config(plugins, core))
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

    fn state() -> AppState {
        let cfg =
            Config::from_toml("server_url = \"http://localhost\"\n[store]\nbackend = \"memory\"")
                .unwrap();
        AppState {
            tailnet: build_tailnet(&cfg).unwrap(),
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
        let (status, _) = call(&router(state()), "GET", "/health", None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn admin_api_is_not_on_the_public_router() {
        let (status, _) = call(&router(state()), "GET", "/v1/users", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call(
            &router(state()),
            "POST",
            "/v1/users",
            Some(json!({"name": "eve"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn admin_users_create_and_list() {
        let app = admin_router(state());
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
        let app = admin_router(state());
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
    async fn admin_nodes_list_and_delete() {
        let state = state();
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
        tokio::spawn(async move { axum::serve(listener, admin_router(state())).await.unwrap() });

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

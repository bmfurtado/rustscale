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
use rustscale_policy::{AclEngine, Wildcard};
use rustscale_store_memory::MemoryStore;
use rustscale_store_sqlite::SqliteStore;
use rustscale_types::DerpMap;

use crate::config::{Config, DefaultPolicy, StoreConfig};

/// What every request handler needs.
#[derive(Debug, Clone)]
pub struct AppState {
    pub tailnet: Tailnet,
    pub control_key: Arc<ControlKey>,
}

/// Build the tailnet from config by instantiating the selected plugins,
/// and put the stored policy into effect.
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
    plugins.auth.push(Arc::new(PreAuthKeys::new(store)));
    let default = match config.policy.default {
        DefaultPolicy::AllowAll => rustscale_policy::DefaultPolicy::AllowAll,
        DefaultPolicy::DenyAll => rustscale_policy::DefaultPolicy::DenyAll,
    };
    let wildcard = Wildcard::for_prefixes(config.prefixes.v4, config.prefixes.v6);
    plugins.policy = Some(Arc::new(AclEngine::new(default, wildcard)));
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
    let tailnet = Tailnet::with_config(plugins, core);
    tailnet.load_policy().await.context(
        "loading the stored policy (fix it in the database or restore a backup; \
         the default policy is not used in its place)",
    )?;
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

    async fn state() -> AppState {
        let cfg =
            Config::from_toml("server_url = \"http://localhost\"\n[store]\nbackend = \"memory\"")
                .unwrap();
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
        let app = admin_router(state().await);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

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

    const POLICY: &str = r#"{
        // Only CI machines talk to each other.
        "tagOwners": {"tag:ci": ["alice@"], "tag:infra": ["autogroup:admin"]},
        "acls": [{"action": "accept", "src": ["tag:ci"], "dst": ["tag:ci:*"]}],
    }"#;

    #[tokio::test]
    async fn admin_policy_set_get_and_remove() {
        let app = admin_router(state().await);
        let (status, body) = call(&app, "GET", "/v1/policy", None).await;
        assert_eq!((status, body), (StatusCode::OK, json!({"policy": null})));

        let (status, _) = call(&app, "PUT", "/v1/policy", Some(json!({"policy": POLICY}))).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        // The text comes back as written, comments included.
        let (_, body) = call(&app, "GET", "/v1/policy", None).await;
        assert_eq!(body, json!({"policy": POLICY}));

        let (status, _) = call(&app, "DELETE", "/v1/policy", None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (_, body) = call(&app, "GET", "/v1/policy", None).await;
        assert_eq!(body, json!({"policy": null}));
    }

    #[tokio::test]
    async fn admin_policy_set_refuses_a_bad_policy_and_says_where() {
        let app = admin_router(state().await);
        call(&app, "PUT", "/v1/policy", Some(json!({"policy": POLICY}))).await;

        let bad = "{\n  \"acls\": [{\"action\": \"deny\", \"src\": [\"*\"], \"dst\": [\"*:*\"]}],\n  \"ssh\": []\n}";
        let (status, body) = call(&app, "PUT", "/v1/policy", Some(json!({"policy": bad}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error = body["error"].as_str().unwrap();
        assert!(
            error.contains("line 2") && error.contains(r#"action="deny" is not supported"#),
            "{error}"
        );

        // A section the engine cannot enforce is refused, not ignored.
        let unsupported = r#"{"acls": [], "ssh": []}"#;
        let (status, body) = call(
            &app,
            "PUT",
            "/v1/policy",
            Some(json!({"policy": unsupported})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("ssh"), "{body}");

        let (_, body) = call(&app, "GET", "/v1/policy", None).await;
        assert_eq!(body, json!({"policy": POLICY}));
    }

    #[tokio::test]
    async fn admin_preauthkey_tags_must_be_owned_under_the_policy() {
        let app = admin_router(state().await);
        call(&app, "POST", "/v1/users", Some(json!({"name": "alice"}))).await;
        call(&app, "POST", "/v1/users", Some(json!({"name": "bob"}))).await;
        call(&app, "PUT", "/v1/policy", Some(json!({"policy": POLICY}))).await;
        let key = |user: &str, tag: &str| {
            call(
                &app,
                "POST",
                "/v1/preauthkeys",
                Some(json!({"user": user, "tags": [tag]})),
            )
        };

        assert_eq!(key("alice", "tag:ci").await.0, StatusCode::OK);
        // The admin socket acts as an admin, which autogroup:admin asks for.
        assert_eq!(key("bob", "tag:infra").await.0, StatusCode::OK);

        let (status, body) = key("bob", "tag:ci").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"],
            "bob is not an owner of tag:ci in the policy's tagOwners"
        );
        let (status, body) = key("alice", "tag:ghost").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"],
            "tag:ghost is not defined in the policy's tagOwners"
        );
    }

    #[tokio::test]
    async fn a_broken_stored_policy_stops_startup_whatever_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let config = |default: &str| {
            Config::from_toml(&format!(
                "server_url = \"http://localhost\"\n[store]\nbackend = \"sqlite\"\npath = {:?}\n\
                 [policy]\ndefault = \"{default}\"",
                db.to_str().unwrap()
            ))
            .unwrap()
        };

        // A policy set before a restart is in effect after it.
        let tailnet = build_tailnet(&config("allow-all")).await.unwrap();
        tailnet.set_policy(Some(POLICY)).await.unwrap();
        drop(tailnet);
        let tailnet = build_tailnet(&config("allow-all")).await.unwrap();
        assert_eq!(tailnet.policy().await.unwrap().as_deref(), Some(POLICY));

        // Damage it behind the server's back.
        tailnet
            .plugins()
            .store
            .set_policy(Some(r#"{"acls": [{"action": "accept""#))
            .await
            .unwrap();
        drop(tailnet);
        for default in ["allow-all", "deny-all"] {
            let err = build_tailnet(&config(default)).await.unwrap_err();
            assert!(format!("{err:#}").contains("stored policy"), "{err:#}");
        }
    }
}

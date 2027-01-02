//! The API as a program sees it: requests through the public router.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use rustscale_noise::ControlKey;
use rustscale_plugin_api::StoreOps as _;
use rustscale_store_sqlite::SqliteStore;
use rustscale_types::{Actor, MachineKey, Node, NodeId, NodeKey, Role, User};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

use super::auth;
use crate::config::Config;
use crate::tailcfg::{format_time, parse_time};
use crate::{AppState, build_tailnet, router};

const POLICY: &str = r#"{
    "tagOwners": {
        "tag:k8s-operator": [],
        "tag:k8s": ["tag:k8s-operator"],
        "tag:ci": [],
        "tag:db": []
    },
    "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
}"#;

pub(super) async fn state() -> AppState {
    let cfg = Config::from_toml(
        "server_url = \"http://localhost\"\n[derp]\nurls = []\n[store]\nbackend = \"memory\"\n\
         [dns]\nbase_domain = \"ts.example.com\"",
    )
    .unwrap();
    let tailnet = build_tailnet(&cfg).await.unwrap();
    tailnet.set_policy(Actor::Admin, POLICY).await.unwrap();
    AppState::new(
        tailnet,
        Arc::new(ControlKey::generate().unwrap()),
        &cfg.server_url,
    )
}

/// A client with `scopes` and `tags`: its id and its secret.
pub(super) async fn client(state: &AppState, scopes: &[&str], tags: &[&str]) -> (String, String) {
    let set = |items: &[&str]| items.iter().map(|item| (*item).to_owned()).collect();
    let (secret, made) = auth::create_client(
        &state.tailnet,
        Actor::Admin,
        set(scopes),
        set(tags),
        "test".into(),
    )
    .await
    .unwrap();
    (made.client_id, secret)
}

struct Answer {
    status: StatusCode,
    body: Value,
    cache_control: Option<String>,
}

async fn send(app: &Router, request: Request<Body>) -> Answer {
    let res = app.clone().oneshot(request).await.unwrap();
    let status = res.status();
    let cache_control = res
        .headers()
        .get("cache-control")
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Answer {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        cache_control,
    }
}

/// Ask for a token with the fields of `form`, as OAuth's client
/// credentials grant posts them.
async fn token_request(app: &Router, basic: Option<(&str, &str)>, form: &[(&str, &str)]) -> Answer {
    let body: Vec<String> = form
        .iter()
        .map(|(name, value)| format!("{name}={}", value.replace(' ', "+").replace(':', "%3A")))
        .collect();
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v2/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some((id, secret)) = basic {
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
        request = request.header("authorization", format!("Basic {encoded}"));
    }
    send(app, request.body(Body::from(body.join("&"))).unwrap()).await
}

/// A token of a new client with `scopes` and `tags`.
pub(crate) async fn token(state: &AppState, scopes: &[&str], tags: &[&str]) -> String {
    let (id, secret) = client(state, scopes, tags).await;
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", id.as_str()),
        ("client_secret", secret.as_str()),
    ];
    let answer = token_request(&router(state.clone()), None, &form).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.body["access_token"].as_str().unwrap().to_owned()
}

/// A user called `name` with `role`, and an access token of theirs.
pub(super) async fn person(state: &AppState, name: &str, role: Role) -> (User, String) {
    let store = &state.tailnet.plugins().store;
    let user = store.create_user(name).await.unwrap();
    store.set_user_role(user.id, role).await.unwrap();
    let user = store.get_user(user.id).await.unwrap().unwrap();
    let (net, now) = (&state.tailnet, SystemTime::now());
    let made =
        auth::create_personal_token(net, Actor::Admin, user.id, "laptop".into(), 90, now).await;
    (user, made.unwrap().0)
}

async fn call(
    app: &Router,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let body = match body {
        Some(json) => {
            request = request.header("content-type", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let answer = send(app, request.body(body).unwrap()).await;
    (answer.status, answer.body)
}

pub(super) fn key_request(tags: &[&str]) -> Value {
    json!({"capabilities": {"devices": {"create": {"reusable": true, "tags": tags}}}})
}

/// Join a device with `auth_key`. Returns the outcome's error, if any.
pub(super) async fn join(state: &AppState, seed: u8, auth_key: &str) -> Result<(), String> {
    let input = rustscale_core::RegisterInput {
        machine_key: MachineKey::from_bytes([seed; 32]),
        node_key: NodeKey::from_bytes([seed.wrapping_add(100); 32]),
        hostname: format!("device-{seed}"),
        hostinfo: Some(json!({"OS": "linux", "IPNVersion": "1.90.0"})),
        auth_key: Some(auth_key.to_owned()),
        expiry: None,
        followup: None,
    };
    match state.tailnet.register(input).await {
        Ok(rustscale_core::RegisterOutcome::Authorized { .. }) => Ok(()),
        Ok(other) => Err(format!("{other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

/// A request to one endpoint.
struct Call {
    method: &'static str,
    path: String,
    body: Option<Value>,
    /// The scopes that each allow it, apart from `all`.
    scopes: &'static [&'static str],
}

/// A request to every endpoint of the API but the token endpoint, with a
/// body that would be accepted.
fn calls() -> Vec<Call> {
    let calls: Vec<(&str, &str, Value, &[&str])> = vec![
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/keys",
            Value::Null,
            &[
                "all:read",
                "auth_keys:read",
                "auth_keys",
                "api_access_tokens",
                "api_access_tokens:read",
            ],
        ),
        (
            "POST",
            "/api/v2/tailnet/{tailnet}/keys",
            key_request(&["tag:ci"]),
            &["auth_keys"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/keys/{id}",
            Value::Null,
            &["all:read", "auth_keys:read", "auth_keys"],
        ),
        (
            "DELETE",
            "/api/v2/tailnet/{tailnet}/keys/{id}",
            Value::Null,
            &["auth_keys"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/devices",
            Value::Null,
            &["all:read", "devices:core:read", "devices:core"],
        ),
        (
            "GET",
            "/api/v2/device/{id}",
            Value::Null,
            &["all:read", "devices:core:read", "devices:core"],
        ),
        (
            "DELETE",
            "/api/v2/device/{id}",
            Value::Null,
            &["devices:core"],
        ),
        (
            "POST",
            "/api/v2/device/{id}/tags",
            json!({"tags": ["tag:ci"]}),
            &["devices:core"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/acl",
            Value::Null,
            &["all:read", "policy_file:read", "policy_file"],
        ),
        (
            "POST",
            "/api/v2/tailnet/{tailnet}/acl",
            serde_json::from_str(POLICY).unwrap(),
            &["policy_file"],
        ),
        (
            "POST",
            "/api/v2/tailnet/{tailnet}/acl/validate",
            serde_json::from_str(POLICY).unwrap(),
            &["all:read", "policy_file:read", "policy_file"],
        ),
        (
            "POST",
            "/api/v2/device/{id}/authorized",
            json!({"authorized": true}),
            &["devices:core"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/settings",
            Value::Null,
            &["all:read", "feature_settings", "feature_settings:read"],
        ),
        (
            "PATCH",
            "/api/v2/tailnet/{tailnet}/settings",
            json!({"devicesApprovalOn": false}),
            &["feature_settings"],
        ),
        (
            "POST",
            "/api/v2/device/{id}/name",
            json!({"name": "renamed"}),
            &["devices:core"],
        ),
        (
            "GET",
            "/api/v2/device/{id}/routes",
            Value::Null,
            &["all:read", "devices:routes", "devices:routes:read"],
        ),
        (
            "POST",
            "/api/v2/device/{id}/routes",
            json!({"routes": ["10.0.0.0/24"]}),
            &["devices:routes"],
        ),
        (
            "POST",
            "/api/v2/device/{id}/key",
            json!({"keyExpiryDisabled": true}),
            &["devices:core"],
        ),
        (
            "POST",
            "/api/v2/device/{id}/expire",
            Value::Null,
            &["devices:core"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/logging/configuration",
            Value::Null,
            &["all:read", "logs:configuration:read"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/users",
            Value::Null,
            &["all:read", "users", "users:read"],
        ),
        (
            "GET",
            "/api/v2/users/{id}",
            Value::Null,
            &["all:read", "users", "users:read"],
        ),
        (
            "POST",
            "/api/v2/users/{id}/role",
            json!({"role": "auditor"}),
            &["users"],
        ),
        (
            "GET",
            "/api/rustscale/v1/keys",
            Value::Null,
            &["all:read", "auth_keys:read", "auth_keys"],
        ),
        // Only the administrator at the socket: no scope opens it.
        (
            "POST",
            "/api/rustscale/v1/keys",
            key_request(&["tag:ci"]),
            &[],
        ),
        (
            "POST",
            "/api/rustscale/v1/keys/{id}/expire",
            Value::Null,
            &["auth_keys"],
        ),
        ("DELETE", "/api/rustscale/v1/keys/{id}", Value::Null, &[]),
        ("POST", "/api/v2/users/{id}/delete", Value::Null, &["users"]),
        (
            "GET",
            "/api/rustscale/v1/users",
            Value::Null,
            &["all:read", "users", "users:read"],
        ),
        (
            "POST",
            "/api/rustscale/v1/users",
            json!({"name": "erin"}),
            &["users"],
        ),
        (
            "POST",
            "/api/rustscale/v1/users/{id}/name",
            json!({"name": "alicia"}),
            &["users"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/dns/nameservers",
            Value::Null,
            &["all:read", "dns", "dns:read"],
        ),
        (
            "POST",
            "/api/v2/tailnet/{tailnet}/dns/nameservers",
            json!({"dns": ["9.9.9.9"]}),
            &["dns"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/dns/preferences",
            Value::Null,
            &["all:read", "dns", "dns:read"],
        ),
        (
            "POST",
            "/api/v2/tailnet/{tailnet}/dns/preferences",
            json!({"magicDNS": true}),
            &["dns"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/dns/searchpaths",
            Value::Null,
            &["all:read", "dns", "dns:read"],
        ),
        (
            "POST",
            "/api/v2/tailnet/{tailnet}/dns/searchpaths",
            json!({"searchPaths": ["corp.example.com"]}),
            &["dns"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/dns/split-dns",
            Value::Null,
            &["all:read", "dns", "dns:read"],
        ),
        (
            "PATCH",
            "/api/v2/tailnet/{tailnet}/dns/split-dns",
            json!({"corp.example.com": ["10.0.0.53"]}),
            &["dns"],
        ),
        (
            "PUT",
            "/api/v2/tailnet/{tailnet}/dns/split-dns",
            json!({"corp.example.com": ["10.0.0.53"]}),
            &["dns"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/dns/configuration",
            Value::Null,
            &["all:read", "dns", "dns:read"],
        ),
        (
            "POST",
            "/api/v2/tailnet/{tailnet}/dns/configuration",
            json!({"preferences": {"magicDNS": true}}),
            &["dns"],
        ),
        (
            "GET",
            "/api/v2/tailnet/{tailnet}/dns/zones",
            Value::Null,
            &["all:read", "dns", "dns:read"],
        ),
        (
            "POST",
            "/api/v2/tailnet/{tailnet}/dns/zones",
            json!({"name": "lisbon"}),
            &["dns"],
        ),
        (
            "DELETE",
            "/api/v2/tailnet/{tailnet}/dns/zones/{name}",
            Value::Null,
            &["dns"],
        ),
        (
            "POST",
            "/api/v2/device/{id}/zone",
            json!({"zone": null}),
            &["devices:zones"],
        ),
    ];
    let mut listed: Vec<_> = calls
        .iter()
        .map(|(method, path, ..)| format!("{method} {path}"))
        .collect();
    let mut served: Vec<_> = super::endpoints()
        .iter()
        .map(|e| format!("{} {}", e.method, e.path))
        .collect();
    listed.sort();
    served.sort();
    assert_eq!(listed, served, "a new endpoint needs an entry here");
    calls
        .into_iter()
        .map(|(method, path, body, scopes)| Call {
            method,
            path: match path.ends_with("/logging/configuration") {
                // The log is read for a time.
                true => format!("{path}?start=2020-01-01T00:00:00Z&end=2100-01-01T00:00:00Z"),
                false => path.to_owned(),
            }
            .replace("{tailnet}", "-")
            .replace("{id}", "1"),
            body: (!body.is_null()).then_some(body),
            scopes,
        })
        .collect()
}

#[tokio::test]
async fn a_client_gets_a_token_for_its_secret_and_nothing_else() {
    let state = state().await;
    let app = router(state.clone());
    let (id, secret) = client(&state, &["auth_keys", "devices:core"], &["tag:ci"]).await;
    let (other_id, other_secret) = client(&state, &["all:read"], &[]).await;
    let grant = ("grant_type", "client_credentials");

    // In the body, and with basic authentication: Go's OAuth library
    // tries one and then the other.
    let form = [grant, ("client_id", &id), ("client_secret", &secret)];
    let in_body = token_request(&app, None, &form).await;
    let with_basic = token_request(&app, Some((&id, &secret)), &[grant]).await;
    for answer in [&in_body, &with_basic] {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(answer.body["token_type"], "Bearer");
        assert_eq!(answer.body["expires_in"], 3600);
        assert_eq!(answer.body["scope"], "auth_keys devices:core");
        assert_eq!(answer.cache_control.as_deref(), Some("no-store"));
        let token = answer.body["access_token"].as_str().unwrap();
        assert!(token.starts_with("tskey-api-"), "{token}");
        let (status, _) = call(&app, Some(token), "GET", "/api/v2/tailnet/-/keys", None).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_ne!(
        in_body.body["access_token"],
        with_basic.body["access_token"]
    );

    // The secret names its client, whatever id comes with it: the token
    // is for the client the secret is of, never the one the id is of.
    for id in ["some-client-id", other_id.as_str()] {
        let form = [grant, ("client_id", id), ("client_secret", &secret)];
        let in_body = token_request(&app, None, &form).await;
        let with_basic = token_request(&app, Some((id, &secret)), &[grant]).await;
        for answer in [in_body, with_basic] {
            assert_eq!(answer.status, StatusCode::OK, "{id}: {}", answer.body);
            assert_eq!(answer.body["scope"], "auth_keys devices:core", "{id}");
        }
    }
    let form = [grant, ("client_id", &id), ("client_secret", &other_secret)];
    let other = token_request(&app, None, &form).await;
    assert_eq!(other.body["scope"], "all:read", "{}", other.body);

    let secret_part = secret.rsplit('-').next().unwrap();
    type Pair<'a> = (&'a str, &'a str);
    let refused: [(Option<Pair>, Vec<Pair>); 5] = [
        (None, vec![grant]),
        (None, vec![grant, ("client_id", &id)]),
        (None, vec![grant, ("client_id", &id), ("client_secret", "")]),
        (
            None,
            vec![grant, ("client_id", &id), ("client_secret", secret_part)],
        ),
        // What the header says is not overruled by the body.
        (
            Some((&id, "wrong")),
            vec![grant, ("client_id", &id), ("client_secret", &secret)],
        ),
    ];
    for (basic, form) in refused {
        let answer = token_request(&app, basic, &form).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{form:?}");
        assert_eq!(answer.body["error"], "invalid_client", "{form:?}");
        assert!(answer.body.get("access_token").is_none());
    }

    for grant in [
        vec![],
        vec![("grant_type", "password")],
        vec![("grant_type", "authorization_code")],
    ] {
        let mut form = grant.clone();
        form.extend([("client_id", id.as_str()), ("client_secret", &secret)]);
        let answer = token_request(&app, None, &form).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{grant:?}");
        assert_eq!(answer.body["error"], "unsupported_grant_type");
    }
    // Only the tokens of the seven accepted requests were made.
    let store = &state.tailnet.plugins().store;
    let far = SystemTime::now() + Duration::from_secs(7200);
    assert_eq!(store.delete_api_tokens_expired_by(far).await.unwrap(), 7);
}

#[tokio::test]
async fn a_token_can_carry_less_than_its_client_holds_and_never_more() {
    let state = state().await;
    let app = router(state.clone());
    let (id, secret) = client(
        &state,
        &["auth_keys", "devices:core:read"],
        &["tag:ci", "tag:db"],
    )
    .await;
    let ask = async |scope: &str, tags: &str| {
        let mut form = vec![
            ("grant_type", "client_credentials"),
            ("client_id", id.as_str()),
            ("client_secret", secret.as_str()),
        ];
        if !scope.is_empty() {
            form.push(("scope", scope));
        }
        if !tags.is_empty() {
            form.push(("tags", tags));
        }
        token_request(&app, None, &form).await
    };

    for (scope, error) in [
        ("devices:core", "invalid_scope"),
        ("all", "invalid_scope"),
        ("all:read", "invalid_scope"),
        ("auth_keys devices:core", "invalid_scope"),
        ("logs", "invalid_scope"),
    ] {
        let answer = ask(scope, "").await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{scope}");
        assert_eq!(answer.body["error"], error, "{scope}");
    }
    for tags in ["tag:k8s", "tag:ci tag:k8s", "tag:other"] {
        let answer = ask("", tags).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{tags}");
        assert_eq!(answer.body["error"], "invalid_request", "{tags}");
    }

    let narrow = ask("auth_keys:read devices:core:read", "tag:ci").await;
    assert_eq!(narrow.status, StatusCode::OK, "{}", narrow.body);
    assert_eq!(narrow.body["scope"], "auth_keys:read devices:core:read");
    let narrow = narrow.body["access_token"].as_str().unwrap().to_owned();
    let keys = "/api/v2/tailnet/-/keys";
    let (status, _) = call(&app, Some(&narrow), "GET", keys, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        Some(&narrow),
        "POST",
        keys,
        Some(key_request(&["tag:ci"])),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // With the scope to create keys but only one of the client's tags,
    // the token gives that tag only.
    let one_tag = ask("auth_keys", "tag:ci").await;
    let one_tag = one_tag.body["access_token"].as_str().unwrap().to_owned();
    let (status, body) = call(
        &app,
        Some(&one_tag),
        "POST",
        keys,
        Some(key_request(&["tag:db"])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = call(
        &app,
        Some(&one_tag),
        "POST",
        keys,
        Some(key_request(&["tag:ci"])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn nothing_is_served_without_a_valid_token() {
    let state = state().await;
    let app = router(state.clone());
    let good = token(&state, &["all"], &["tag:ci"]).await;
    let (_, secret) = client(&state, &["all"], &["tag:ci"]).await;
    let (prefix, _) = good["tskey-api-".len()..].split_once('-').unwrap();
    let presented = [
        None,
        Some(String::new()),
        Some("nonsense".to_owned()),
        // A client's secret is for the token endpoint only.
        Some(secret),
        Some(format!("tskey-api-{prefix}-{}", "0".repeat(64))),
        Some(format!("{good}0")),
        Some(good.to_uppercase()),
    ];
    for Call {
        method, path, body, ..
    } in calls()
    {
        for token in &presented {
            let (status, answer) = call(&app, token.as_deref(), method, &path, body.clone()).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{method} {path} {token:?}"
            );
            assert!(answer["message"].is_string(), "{answer}");
        }
    }
    // Nothing was created or changed on the way.
    let store = &state.tailnet.plugins().store;
    assert_eq!(store.list_auth_keys().await.unwrap(), []);

    // Tailscale's tools send a token as the user name of basic
    // authentication too.
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{good}:"));
    let request = Request::builder()
        .uri("/api/v2/tailnet/-/devices")
        .header("authorization", format!("Basic {encoded}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, request).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_token_stops_working_after_an_hour_and_when_its_client_is_deleted() {
    let state = state().await;
    let app = router(state.clone());
    let store = state.tailnet.plugins().store.clone();
    let devices = "/api/v2/tailnet/-/devices";

    let made = auth::create_client(
        &state.tailnet,
        Actor::Admin,
        ["all".to_owned()].into(),
        ["tag:ci".to_owned()].into(),
        String::new(),
    )
    .await
    .unwrap()
    .1;
    let scopes = || ["all".to_owned()].into();
    let tags = || ["tag:ci".to_owned()].into();
    let now = SystemTime::now();
    let almost = now - auth::TOKEN_LIFETIME + Duration::from_secs(60);
    let over = now - auth::TOKEN_LIFETIME - Duration::from_secs(1);
    let fresh = auth::issue_token(&state.tailnet, almost, made.id, scopes(), tags()).await;
    let fresh = fresh.unwrap();
    let (status, _) = call(&app, Some(&fresh), "GET", devices, None).await;
    assert_eq!(status, StatusCode::OK);
    // Issued an hour and a second ago. (Issuing clears tokens expired
    // by then, which this one was not yet.)
    let old = auth::issue_token(&state.tailnet, over, made.id, scopes(), tags()).await;
    let (status, _) = call(&app, Some(&old.unwrap()), "GET", devices, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The client's key goes with it, and so does its token.
    let keys = "/api/v2/tailnet/-/keys";
    let (status, key) = call(
        &app,
        Some(&fresh),
        "POST",
        keys,
        Some(key_request(&["tag:ci"])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{key}");
    assert!(
        state
            .tailnet
            .delete_oauth_client(Actor::Admin, made.id)
            .await
            .unwrap()
    );
    let (status, _) = call(&app, Some(&fresh), "GET", devices, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let refused = join(&state, 1, key["key"].as_str().unwrap()).await;
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(store.list_nodes().await.unwrap(), []);
}

#[tokio::test]
async fn a_persons_token_does_what_their_role_allows_at_the_time() {
    let state = state().await;
    let app = router(state.clone());
    let (alice, token) = person(&state, "alice", Role::Owner).await;
    let status = async |method, path, body| {
        let (status, _) = call(&app, Some(&token), method, path, body).await;
        status.as_u16()
    };
    let store = &state.tailnet.plugins().store;
    let keys = "/api/v2/tailnet/-/keys";
    let policy: Value = serde_json::from_str(POLICY).unwrap();

    // Create a key; replace the policy file; list devices. The token
    // outlasts a role that could not be given one.
    for (role, expected) in [
        (Role::Owner, [200, 200, 200]),
        (Role::Admin, [200, 200, 200]),
        (Role::NetworkAdmin, [200, 200, 200]),
        (Role::ItAdmin, [200, 403, 200]),
        (Role::BillingAdmin, [403, 403, 200]),
        (Role::Auditor, [403, 403, 200]),
        (Role::Member, [404, 403, 403]),
        (Role::Owner, [200, 200, 200]),
    ] {
        store.set_user_role(alice.id, role).await.unwrap();
        let request = key_request(&[]);
        let found = [
            status("POST", keys, Some(request)).await,
            status("POST", "/api/v2/tailnet/-/acl", Some(policy.clone())).await,
            status("GET", "/api/v2/tailnet/-/devices", None).await,
        ];
        assert_eq!(found, expected, "{role}");
    }

    // As Tailscale's service answers a token of someone made a member who
    // reads a key that is there (recorded by Headscale,
    // tag-member.hujson). Listing and deleting are taken to be the same.
    let (_, key) = call(&app, Some(&token), "POST", keys, Some(key_request(&[]))).await;
    let key = format!("{keys}/{}", key["id"].as_str().unwrap());
    store.set_user_role(alice.id, Role::Member).await.unwrap();
    for (method, path) in [
        ("GET", keys),
        ("GET", &key),
        ("GET", &format!("{keys}/999")),
        ("DELETE", &key),
    ] {
        let (status, body) = call(&app, Some(&token), method, path, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(body["message"], "not found", "{method} {path}");
    }
    store.set_user_role(alice.id, Role::Admin).await.unwrap();
    assert_eq!(status("GET", &key, None).await, 200);
}

#[tokio::test]
async fn a_persons_token_ends_with_its_days_and_with_its_user() {
    let state = state().await;
    let app = router(state.clone());
    let store = state.tailnet.plugins().store.clone();
    let keys = "/api/v2/tailnet/-/keys";
    let (alice, token) = person(&state, "alice", Role::Admin).await;
    let now = SystemTime::now();
    let day = Duration::from_secs(24 * 3600);
    let make = |user, description, days, at| {
        auth::create_personal_token(&state.tailnet, Actor::Admin, user, description, days, at)
    };
    let made = |at, days| make(alice.id, String::new(), days, at);

    let fresh = made(now - day + Duration::from_secs(60), 1)
        .await
        .unwrap()
        .0;
    let over = made(now - day - Duration::from_secs(1), 1).await.unwrap().0;
    // The right token's id with another one's secret.
    let mixed = format!(
        "{}-{}",
        token.rsplit_once('-').unwrap().0,
        fresh.rsplit_once('-').unwrap().1
    );
    for (token, expected) in [(&token, 200), (&fresh, 200), (&over, 401), (&mixed, 401)] {
        let (status, _) = call(&app, Some(token), "GET", keys, None).await;
        assert_eq!(status.as_u16(), expected);
    }
    // One that is over is listed only to who asks for those too, as over.
    let (_, listed) = call(&app, Some(&token), "GET", keys, None).await;
    assert_eq!(listed["keys"].as_array().unwrap().len(), 2, "{listed}");
    let path = format!("{keys}?invalid=true");
    let (_, listed) = call(&app, Some(&token), "GET", &path, None).await;
    let invalid = |key: &Value| key["invalid"].as_bool().unwrap();
    let listed: Vec<bool> = listed["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(invalid)
        .collect();
    assert_eq!(listed.iter().filter(|over| **over).count(), 1, "{listed:?}");
    assert_eq!(listed.len(), 3);

    for days in [0, 91, u64::MAX] {
        assert!(made(now, days).await.is_err(), "{days} days");
    }
    let long = "x".repeat(51);
    assert!(make(alice.id, long, 1, now).await.is_err());
    let bob = store.create_user("bob").await.unwrap().id;
    for role in [Role::Member, Role::Auditor, Role::BillingAdmin] {
        store.set_user_role(bob, role).await.unwrap();
        let refused = make(bob, String::new(), 1, now).await;
        assert!(refused.is_err(), "{role}");
    }

    assert!(store.delete_user(alice.id).await.unwrap());
    let (status, _) = call(&app, Some(&token), "GET", keys, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_person_lists_their_own_keys_or_all_and_revokes_tokens() {
    let state = state().await;
    let app = router(state.clone());
    let (alice, alices) = person(&state, "alice", Role::Owner).await;
    let (bob, bobs) = person(&state, "bob", Role::ItAdmin).await;
    let keys = "/api/v2/tailnet/-/keys";
    let id = |token: &str| token.split('-').nth(2).unwrap().to_owned();
    let mut created = Vec::new();
    for token in [&alices, &bobs] {
        // As Tailscale's Go library asks for a key without tags.
        let mut request = key_request(&[]);
        request["capabilities"]["devices"]["create"]["tags"] = Value::Null;
        let (status, key) = call(&app, Some(token), "POST", keys, Some(request)).await;
        assert_eq!(status, StatusCode::OK, "{key}");
        created.push(key["id"].as_str().unwrap().to_owned());
    }
    let list = async |token: &str, query: &str| -> Vec<String> {
        let path = format!("{keys}{query}");
        let (status, body) = call(&app, Some(token), "GET", &path, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let keys = body["keys"].as_array().unwrap();
        keys.iter()
            .map(|key| key["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let every = [
        created[0].clone(),
        created[1].clone(),
        id(&alices),
        id(&bobs),
    ];
    assert_eq!(list(&alices, "").await, [created[0].clone(), id(&alices)]);
    assert_eq!(
        list(&bobs, "?all=false").await,
        [created[1].clone(), id(&bobs)]
    );
    assert_eq!(list(&bobs, "?all=true").await, every);

    // An OAuth client sees the kinds its scopes name.
    let auth_keys = token(&state, &["auth_keys"], &["tag:ci"]).await;
    let tokens = token(&state, &["api_access_tokens:read"], &[]).await;
    assert_eq!(list(&auth_keys, "").await, created);
    assert_eq!(list(&tokens, "").await, [id(&alices), id(&bobs)]);

    let bobs_token = format!("{keys}/{}", id(&bobs));
    let (status, shown) = call(&app, Some(&tokens), "GET", &bobs_token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shown["keyType"], "api");
    assert_eq!(shown["userId"], bob.id.0.to_string());
    assert_eq!(shown["description"], "laptop");
    assert_eq!(shown["expirySeconds"], 90 * 24 * 3600);
    assert_eq!(shown["invalid"], false);
    let secret = bobs.rsplit('-').next().unwrap();
    assert!(!shown.to_string().contains(secret));
    assert!(shown.get("capabilities").is_none(), "{shown}");

    // Neither the scope of the other kind nor a read-only one revokes,
    // and the first is not even told that the token exists.
    let (status, _) = call(&app, Some(&auth_keys), "GET", &bobs_token, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&app, Some(&auth_keys), "DELETE", &bobs_token, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&app, Some(&tokens), "DELETE", &bobs_token, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Nor does the scope for tokens delete an auth key.
    let writer = token(&state, &["api_access_tokens"], &[]).await;
    let alices_key = format!("{keys}/{}", created[0]);
    let (status, _) = call(&app, Some(&writer), "DELETE", &alices_key, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(list(&alices, "?all=true").await, every);

    let (status, _) = call(&app, Some(&alices), "DELETE", &bobs_token, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&app, Some(&bobs), "GET", keys, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&app, Some(&alices), "DELETE", &bobs_token, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let alices_token = format!("{keys}/{}", id(&alices));
    let (status, _) = call(&app, Some(&writer), "DELETE", &alices_token, None).await;
    assert_eq!(status, StatusCode::OK);
    let store = &state.tailnet.plugins().store;
    assert_eq!(store.list_personal_tokens().await.unwrap(), []);
    assert!(store.get_user(alice.id).await.unwrap().is_some());
}

/// As Headscale recorded of Tailscale's service: what joins no more
/// devices is left out of the list and can be read by its id, and a key
/// for one device is revoked by joining it (reauth-wake.hujson,
/// ephemeral-lifecycle.hujson).
#[tokio::test]
async fn a_key_that_ended_is_read_by_its_id_and_not_listed() {
    let state = state().await;
    let app = router(state.clone());
    let store = &state.tailnet.plugins().store;
    let (_, token) = person(&state, "alice", Role::Admin).await;
    let keys = "/api/v2/tailnet/-/keys";
    let create = async |reusable: bool| {
        let mut request = key_request(&[]);
        request["capabilities"]["devices"]["create"]["reusable"] = json!(reusable);
        let (status, key) = call(&app, Some(&token), "POST", keys, Some(request)).await;
        assert_eq!(status, StatusCode::OK, "{key}");
        assert_eq!(key["invalid"], false);
        assert!(key.get("revoked").is_none(), "{key}");
        let text = |name: &str| key[name].as_str().unwrap().to_owned();
        (text("id"), text("key"))
    };
    let (good, good_key) = create(true).await;
    let (spent, spent_key) = create(false).await;
    let (revoked, revoked_key) = create(true).await;
    let (expired, _) = create(true).await;

    join(&state, 1, &good_key).await.unwrap();
    join(&state, 2, &spent_key).await.unwrap();
    join(&state, 3, &revoked_key).await.unwrap();
    let path = format!("{keys}/{revoked}");
    let read = async |id: &str| {
        let (status, key) = call(&app, Some(&token), "GET", &format!("{keys}/{id}"), None).await;
        assert_eq!(status, StatusCode::OK, "{key}");
        key
    };
    let mut first = Value::Null;
    for _ in 0..2 {
        // Again is no failure, and changes nothing.
        let (status, _) = call(&app, Some(&token), "DELETE", &path, None).await;
        assert_eq!(status, StatusCode::OK);
        let key = read(&revoked).await;
        assert!(first.is_null() || first == key, "{first} {key}");
        first = key;
    }
    let id = rustscale_types::AuthKeyId(expired.parse().unwrap());
    let past = SystemTime::now() - Duration::from_secs(1);
    assert!(store.set_auth_key_expiry(id, past).await.unwrap());

    for (id, invalid, has_time) in [
        (&good, false, false),
        (&spent, true, true),
        (&revoked, true, true),
        (&expired, true, false),
    ] {
        let key = read(id).await;
        assert_eq!(key["invalid"], invalid, "{key}");
        assert_eq!(key["revoked"].is_string(), has_time, "{key}");
    }
    let listed = async |query: &str| -> Vec<String> {
        let path = format!("{keys}{query}");
        let (_, body) = call(&app, Some(&token), "GET", &path, None).await;
        let keys = body["keys"].as_array().unwrap().iter();
        let keys = keys.filter(|key| key["keyType"] == "auth");
        keys.map(|key| key["id"].as_str().unwrap().to_owned())
            .collect()
    };
    for query in ["", "?all=true"] {
        assert_eq!(listed(query).await, std::slice::from_ref(&good));
    }
    assert_eq!(
        listed("?all=true&invalid=true").await,
        [good, spent, revoked, expired]
    );
    // The device it joined stays, and no other joins.
    let refused = join(&state, 4, &revoked_key).await;
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(store.list_nodes().await.unwrap().len(), 3);
}

#[tokio::test]
async fn users_are_listed_and_read() {
    let state = state().await;
    let app = router(state.clone());
    let store = &state.tailnet.plugins().store;
    let (alice, alices) = person(&state, "alice", Role::NetworkAdmin).await;
    let profile = rustscale_types::UserProfile {
        identity: rustscale_types::ProviderIdentity {
            issuer: "https://idp.example".into(),
            subject: "s1".into(),
        },
        name: "bob".into(),
        display_name: Some("Bob Example".into()),
        email: Some("bob@example.com".into()),
        profile_pic_url: Some("https://idp.example/bob.png".into()),
    };
    let bob = store.upsert_provider_user(profile).await.unwrap();
    let keys = "/api/v2/tailnet/-/keys";
    let (_, key) = call(&app, Some(&alices), "POST", keys, Some(key_request(&[]))).await;
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();

    let list = async |query: &str| {
        let path = format!("/api/v2/tailnet/ts.example.com/users{query}");
        call(&app, Some(&alices), "GET", &path, None).await
    };
    let (status, body) = list("").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let expected = json!([
        {
            "id": alice.id.0.to_string(),
            "displayName": "alice",
            "loginName": "alice@local",
            "profilePicUrl": "",
            "tailnetId": "ts.example.com",
            "created": crate::tailcfg::format_time(alice.created_at.unwrap()),
            "type": "member",
            "role": "network-admin",
            "deviceCount": 1,
            "currentlyConnected": false,
        },
        {
            "id": bob.id.0.to_string(),
            "displayName": "Bob Example",
            "loginName": "bob@example.com",
            "profilePicUrl": "https://idp.example/bob.png",
            "tailnetId": "ts.example.com",
            "created": crate::tailcfg::format_time(bob.created_at.unwrap()),
            "type": "member",
            "role": "member",
            "deviceCount": 0,
            "currentlyConnected": false,
        },
    ]);
    assert_eq!(body["users"], expected);
    let one = format!("/api/v2/users/{}", bob.id.0);
    let (status, body) = call(&app, Some(&alices), "GET", &one, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, expected[1]);
    for nobody in ["99", "bob", "-1"] {
        let path = format!("/api/v2/users/{nobody}");
        let (status, _) = call(&app, Some(&alices), "GET", &path, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{nobody}");
    }

    for (query, found) in [
        ("?type=member&role=all", 2),
        ("?type=all", 2),
        ("?type=shared", 0),
        ("?role=member", 1),
        ("?role=owner", 0),
    ] {
        let (status, body) = list(query).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["users"].as_array().unwrap().len(), found, "{query}");
    }
    for wrong in ["?type=robot", "?role=root"] {
        assert_eq!(list(wrong).await.0, StatusCode::BAD_REQUEST, "{wrong}");
    }

    // Whoever was here within 28 days is active.
    for (days, status) in [(29, "idle"), (27, "active")] {
        let at = SystemTime::now() - Duration::from_secs(days * 24 * 3600);
        store.mark_seen(&[], &[bob.id], at).await.unwrap();
        let (_, body) = call(&app, Some(&alices), "GET", &one, None).await;
        assert_eq!(body["status"], status, "{days} days ago");
        assert_eq!(body["lastSeen"], crate::tailcfg::format_time(at));
    }
    // So is whoever has a device that is connected, or was.
    let hers = format!("/api/v2/users/{}", alice.id.0);
    let mut online = Some(state.tailnet.connect(NodeId(1)));
    for connected in [true, false] {
        if !connected {
            online.take();
        }
        let before = SystemTime::now() - Duration::from_secs(60);
        let (_, body) = call(&app, Some(&alices), "GET", &hers, None).await;
        assert_eq!(body["currentlyConnected"], connected);
        assert_eq!(body["status"], "active");
        let seen = crate::tailcfg::parse_time(body["lastSeen"].as_str().unwrap());
        assert!(seen.unwrap() > before, "{body}");
    }
    // A tagged device is nobody's, whoever made its key.
    let tags = ["tag:k8s".to_owned()].into();
    let node = store.get_node(NodeId(1)).await.unwrap().unwrap();
    let tagged = Node { tags, ..node };
    store.update_node(tagged).await.unwrap();
    let (_, body) = call(&app, Some(&alices), "GET", &hers, None).await;
    assert_eq!(body["deviceCount"], 0);
}

#[tokio::test]
async fn roles_are_given_as_tailscale_lets_them_be() {
    let state = state().await;
    let app = router(state.clone());
    let store = &state.tailnet.plugins().store;
    let (owner, owners) = person(&state, "olga", Role::Owner).await;
    let (admin, admins) = person(&state, "adam", Role::Admin).await;
    let (it, its) = person(&state, "ivan", Role::ItAdmin).await;
    let (_, networks) = person(&state, "nora", Role::NetworkAdmin).await;
    let bob = store.create_user("bob").await.unwrap();
    let client = token(&state, &["users"], &[]).await;
    let set = async |token: &str, user: &User, role: &str| {
        let path = format!("/api/v2/users/{}/role", user.id.0);
        let body = Some(json!({"role": role}));
        call(&app, Some(token), "POST", &path, body)
            .await
            .0
            .as_u16()
    };
    let role = async |user: &User| store.get_user(user.id).await.unwrap().unwrap().role;

    // An IT admin gives any role but Owner, also one above their own.
    for (token, given) in [
        (&owners, "auditor"),
        (&admins, "network-admin"),
        (&its, "admin"),
        (&client, "it-admin"),
    ] {
        assert_eq!(set(token, &bob, given).await, 200, "{given}");
        assert_eq!(role(&bob).await.to_string(), given);
    }
    assert_eq!(set(&networks, &bob, "member").await, 403);
    // Nobody changes their own, not even to give rights up.
    for (token, user) in [(&owners, &owner), (&admins, &admin), (&its, &it)] {
        assert_eq!(set(token, user, "member").await, 403);
        assert_eq!(role(user).await, user.role);
    }
    // Only an Owner makes an Owner, or touches one.
    for token in [&admins, &its, &client] {
        assert_eq!(set(token, &bob, "owner").await, 403);
        assert_eq!(set(token, &owner, "member").await, 403);
    }
    assert_eq!(role(&bob).await, Role::ItAdmin);
    assert_eq!(role(&owner).await, Role::Owner);
    assert_eq!(set(&owners, &bob, "owner").await, 200);
    assert_eq!(role(&bob).await, Role::Owner);
    assert_eq!(set(&owners, &bob, "member").await, 200);
    assert_eq!(role(&bob).await, Role::Member);

    for wrong in ["root", "", "Admin"] {
        assert_eq!(set(&owners, &bob, wrong).await, 400, "{wrong}");
    }
    let nobody = User::local(rustscale_types::UserId(99), "nobody");
    assert_eq!(set(&owners, &nobody, "admin").await, 404);
}

/// Users are removed through Tailscale's endpoint, by those who manage
/// users. Someone may remove themselves, but not the last Owner.
#[tokio::test]
async fn users_are_removed_by_those_who_manage_them() {
    let state = state().await;
    let app = router(state.clone());
    let store = &state.tailnet.plugins().store;
    let (owner, owners) = person(&state, "olga", Role::Owner).await;
    let (admin, admins) = person(&state, "adam", Role::Admin).await;
    let (nora, networks) = person(&state, "nora", Role::NetworkAdmin).await;
    let bob = store.create_user("bob").await.unwrap();
    let carl = store.create_user("carl").await.unwrap();
    let client = token(&state, &["users"], &[]).await;
    let delete = async |token: &str, user: &User| {
        let path = format!("/api/v2/users/{}/delete", user.id.0);
        let (status, body) = call(&app, Some(token), "POST", &path, None).await;
        (status.as_u16(), body["message"].as_str().map(str::to_owned))
    };
    let there = async |user: &User| store.get_user(user.id).await.unwrap().is_some();

    // Not with a role that does not manage users, not even themselves.
    assert_eq!(delete(&networks, &bob).await.0, 403);
    assert_eq!(delete(&networks, &nora).await.0, 403);
    // The last Owner does not remove themselves.
    let (status, message) = delete(&owners, &owner).await;
    assert_eq!(status, 403);
    assert!(message.unwrap().starts_with("the last Owner cannot remove"));
    // Only an Owner removes an Owner.
    for token in [&admins, &client] {
        assert_eq!(delete(token, &owner).await.0, 403);
    }
    assert!(there(&owner).await && there(&bob).await && there(&nora).await);

    assert_eq!(delete(&admins, &bob).await, (200, None));
    assert!(!there(&bob).await);
    assert_eq!(delete(&admins, &bob).await.0, 404);
    assert_eq!(delete(&client, &carl).await.0, 200);
    // An administrator removes themselves, and their token then opens
    // nothing.
    assert_eq!(delete(&admins, &admin).await.0, 200);
    assert!(!there(&admin).await);
    assert_eq!(delete(&admins, &nora).await.0, 401);
    // With a second Owner the first may leave; the second is then the
    // last.
    let (other, others) = person(&state, "otto", Role::Owner).await;
    assert_eq!(delete(&owners, &owner).await.0, 200);
    assert_eq!(delete(&others, &other).await.0, 403);
    assert!(there(&other).await);
    let nobody = format!("/api/v2/users/{}/delete", "x");
    let (status, _) = call(&app, Some(&others), "POST", &nobody, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The log names who removed whom.
    let far = SystemTime::now() + Duration::from_secs(60);
    let log = state.tailnet.audit_log(SystemTime::UNIX_EPOCH, far).await;
    let removed: Vec<_> = (log.unwrap().into_iter())
        .filter(|record| record.action == "user.delete")
        .map(|record| record.actor)
        .collect();
    let by_client = removed[1];
    assert!(matches!(by_client, Actor::OAuthClient(_)), "{removed:?}");
    assert_eq!(
        removed,
        [
            Actor::User(admin.id),
            by_client,
            Actor::User(admin.id),
            Actor::User(owner.id)
        ]
    );
}

/// What Tailscale's API has no place for is under rustscale's own
/// prefix, for the same callers with the same rights: users created
/// here, and all the server knows of each user.
#[tokio::test]
async fn local_users_are_created_renamed_and_listed_under_the_own_prefix() {
    let state = state().await;
    let app = router(state.clone());
    let store = &state.tailnet.plugins().store;
    let (owner, owners) = person(&state, "olga", Role::Owner).await;
    let (admin, admins) = person(&state, "adam", Role::Admin).await;
    let (_, auditors) = person(&state, "nora", Role::NetworkAdmin).await;
    let members = token(&state, &["dns"], &[]).await;
    let users = "/api/rustscale/v1/users";

    // A role that reads users lists them; only one that manages them
    // creates and renames.
    let (status, _) = call(&app, Some(&members), "GET", users, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let bob = json!({"name": " bob ", "displayName": "Bob", "email": "bob@example.com"});
    for token in [
        &auditors,
        &members,
        &token(&state, &["users:read"], &[]).await,
    ] {
        let (status, _) = call(&app, Some(token), "POST", users, Some(bob.clone())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, made) = call(&app, Some(&admins), "POST", users, Some(bob.clone())).await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let expected = json!({
        "id": "4",
        "name": "bob",
        "displayName": "Bob",
        "email": "bob@example.com",
        "provider": {"issuer": "local", "subject": "4"},
        "loginName": "bob@local",
        "role": "member",
    });
    assert_eq!(made, expected);
    let (status, listed) = call(&app, Some(&auditors), "GET", users, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().unwrap().len(), 4);
    assert_eq!(listed[3], expected);

    // Refusals are the API's: a status and a message.
    let (status, body) = call(&app, Some(&admins), "POST", users, Some(bob)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body["message"].is_string(), "{body}");
    for bad in [
        json!({"name": "  "}),
        json!({"name": "eve", "email": ""}),
        json!({"name": "eve", "profilePicUrl": "javascript:alert(1)"}),
        json!({}),
    ] {
        let (status, body) = call(&app, Some(&admins), "POST", users, Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert!(body["message"].is_string(), "{bad}: {body}");
    }

    // Those that fit every field asked for.
    for (query, found) in [
        ("?id=4", vec![4]),
        ("?name=bob", vec![4]),
        ("?name=bob%40local", vec![4]),
        ("?email=bob%40example.com", vec![4]),
        ("?login=bob", vec![4]),
        ("?login=bob%40local", vec![4]),
        ("?login=bob%40example.com", vec![]),
        ("?login=olga&id=4", vec![]),
        ("?login=olga", vec![1]),
    ] {
        let path = format!("{users}{query}");
        let (_, listed) = call(&app, Some(&auditors), "GET", &path, None).await;
        let ids: Vec<_> = (listed.as_array().unwrap().iter())
            .map(|user| user["id"].as_str().unwrap().parse::<u64>().unwrap())
            .collect();
        assert_eq!(ids, found, "{query}");
    }

    let rename = async |token: &str, id: u64, name: &str| {
        let path = format!("{users}/{id}/name");
        call(
            &app,
            Some(token),
            "POST",
            &path,
            Some(json!({"name": name})),
        )
        .await
    };
    assert_eq!(rename(&auditors, 4, "rob").await.0, StatusCode::FORBIDDEN);
    let (status, renamed) = rename(&admins, 4, " rob ").await;
    assert_eq!(status, StatusCode::OK, "{renamed}");
    assert_eq!(
        (&renamed["name"], &renamed["loginName"]),
        (&json!("rob"), &json!("rob@local"))
    );
    assert_eq!(rename(&admins, 4, "adam").await.0, StatusCode::CONFLICT);
    assert_eq!(rename(&admins, 4, " ").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(rename(&admins, 99, "x").await.0, StatusCode::NOT_FOUND);
    assert_eq!(rename(&admins, 4, "x y").await.0, StatusCode::BAD_REQUEST);
    // Only an Owner renames an Owner.
    assert_eq!(
        rename(&admins, owner.id.0, "oleg").await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(rename(&owners, owner.id.0, "oleg").await.0, StatusCode::OK);
    // A login provider names its own users.
    let profile = rustscale_types::UserProfile {
        identity: rustscale_types::ProviderIdentity::new("https://idp.example", "sub-1"),
        name: "carol".into(),
        display_name: None,
        email: Some("carol@example.com".into()),
        profile_pic_url: None,
    };
    let carol = store.upsert_provider_user(profile).await.unwrap();
    let (status, body) = rename(&admins, carol.id.0, "caro").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let path = format!("{users}?login=carol%40example.com");
    let (_, listed) = call(&app, Some(&auditors), "GET", &path, None).await;
    assert_eq!(
        listed[0]["provider"],
        json!({"issuer": "https://idp.example", "subject": "sub-1"})
    );

    // The log names who did it.
    let far = SystemTime::now() + Duration::from_secs(60);
    let log = state.tailnet.audit_log(SystemTime::UNIX_EPOCH, far).await;
    let by: Vec<_> = (log.unwrap().into_iter())
        .filter(|record| ["user.create", "user.rename"].contains(&record.action.as_str()))
        .map(|record| (record.action, record.actor))
        .collect();
    assert_eq!(
        by,
        [
            ("user.create".to_owned(), Actor::User(admin.id)),
            ("user.rename".to_owned(), Actor::User(admin.id)),
            ("user.rename".to_owned(), Actor::User(owner.id)),
        ]
    );
}

/// Under the own prefix keys are listed with what they begin with, who
/// made them and whether they were used, and expired by those who manage
/// keys. Nobody but the administrator at the server's socket creates one
/// for another user or removes one for good.
#[tokio::test]
async fn keys_for_others_are_made_at_the_socket_and_listed_under_the_own_prefix() {
    let state = state().await;
    let app = router(state.clone());
    let socket = crate::admin_router(state.clone());
    let store = &state.tailnet.plugins().store;
    let (owner, owners) = person(&state, "olga", Role::Owner).await;
    let bob = store.create_user("bob").await.unwrap();
    let client = token(&state, &["auth_keys"], &["tag:ci"]).await;
    let readers = token(&state, &["auth_keys:read"], &[]).await;
    let others = token(&state, &["users"], &[]).await;
    let keys = "/api/rustscale/v1/keys";

    // A key for someone else joins devices as them: over the network
    // nobody makes one, whatever their role or scope, not even for
    // themselves or for tags alone.
    let for_bob = json!({"user": "bob"});
    let on_behalf = json!({"createdBy": "bob@local", "capabilities":
        {"devices": {"create": {"tags": ["tag:ci"]}}}});
    for token in [&owners, &client, &readers] {
        for request in [&for_bob, &on_behalf, &key_request(&["tag:ci"]), &json!({})] {
            let body = Some(request.clone());
            let (status, answer) = call(&app, Some(token), "POST", keys, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{request}: {answer}");
        }
    }
    assert_eq!(store.list_auth_keys().await.unwrap(), []);

    // At the socket: for a user created here, without an end, and on a
    // user's behalf.
    let (status, bobs) = call(&socket, None, "POST", keys, Some(for_bob)).await;
    assert_eq!(status, StatusCode::OK, "{bobs}");
    assert_eq!(
        (&bobs["user"], &bobs["userId"], &bobs["keyType"]),
        (
            &json!("bob@local"),
            &json!(bob.id.0.to_string()),
            &json!("auth")
        )
    );
    assert!(bobs.get("expires").is_none() && bobs.get("createdBy").is_none());
    assert_eq!(bobs["used"], false);
    let text = bobs["key"].as_str().unwrap();
    assert!(text.contains(bobs["prefix"].as_str().unwrap()), "{bobs}");
    let lasting = json!({"user": "bob", "expirySeconds": 365 * 24 * 3600, "description": "lab",
        "createdBy": "olga", "capabilities": {"devices": {"create": {"reusable": true}}}});
    let (status, long) = call(&socket, None, "POST", keys, Some(lasting)).await;
    assert_eq!(status, StatusCode::OK, "{long}");
    assert_eq!(
        (
            &long["createdBy"],
            &long["expirySeconds"],
            &long["description"]
        ),
        (&json!("olga@local"), &json!(365 * 24 * 3600), &json!("lab"))
    );
    for (bad, status) in [
        (json!({}), StatusCode::BAD_REQUEST),
        (json!({"user": "nobody"}), StatusCode::NOT_FOUND),
        (
            json!({"user": "bob", "createdBy": "nobody"}),
            StatusCode::NOT_FOUND,
        ),
        (
            json!({"user": "bob", "expirySeconds": u64::MAX}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"user": "bob", "description": "x".repeat(51)}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (answered, body) = call(&socket, None, "POST", keys, Some(bad.clone())).await;
        assert_eq!(answered, status, "{bad}: {body}");
        assert!(body["message"].is_string(), "{bad}: {body}");
    }
    join(&state, 1, text).await.unwrap();

    // Whoever reads keys reads the list, with what Tailscale's has no
    // place for and never the key itself.
    let (status, _) = call(&app, Some(&others), "GET", keys, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for token in [&owners, &client, &readers] {
        let (status, listed) = call(&app, Some(token), "GET", keys, None).await;
        assert_eq!(status, StatusCode::OK);
        let listed = listed.as_array().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(
            (
                &listed[0]["prefix"],
                &listed[0]["used"],
                &listed[0]["invalid"]
            ),
            (&bobs["prefix"], &json!(true), &json!(true))
        );
        assert_eq!(listed[1]["createdBy"], "olga@local");
        assert!(listed.iter().all(|key| key.get("key").is_none()));
        // A key for one device that joined it is over, as Tailscale
        // tells it, but nobody withdrew it.
        assert!(listed[0]["revoked"].is_string(), "{listed:?}");
        assert_eq!(listed[0]["withdrawn"], false);
    }

    // Whoever manages keys ends one; who only reads them does not.
    // Nobody on the network removes one for good: revoking keeps it to
    // be read, and what others made is not erased.
    let (first, second) = (bobs["id"].as_str().unwrap(), long["id"].as_str().unwrap());
    let expire = format!("{keys}/{second}/expire");
    let remove = format!("{keys}/{first}");
    for token in [&readers, &others] {
        let (status, _) = call(&app, Some(token), "POST", &expire, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    for token in [&owners, &client, &readers, &others] {
        let (status, _) = call(&app, Some(token), "DELETE", &remove, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(store.list_auth_keys().await.unwrap().len(), 2);
    let (status, _) = call(&app, Some(&client), "POST", &expire, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&socket, None, "DELETE", &remove, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&socket, None, "DELETE", &remove, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, listed) = call(&app, Some(&owners), "GET", keys, None).await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(
        (&listed[0]["invalid"], &listed[0]["withdrawn"]),
        (&json!(true), &json!(false))
    );
    let revoke = format!("/api/v2/tailnet/-/keys/{second}");
    let (status, _) = call(&app, Some(&owners), "DELETE", &revoke, None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, listed) = call(&app, Some(&owners), "GET", keys, None).await;
    assert_eq!(listed[0]["withdrawn"], true);
    let (status, _) = call(&socket, None, "DELETE", &format!("{keys}/x"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let gone = format!("{keys}/99/expire");
    let (status, _) = call(&app, Some(&owners), "POST", &gone, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The log names who did what.
    let far = SystemTime::now() + Duration::from_secs(60);
    let log = state.tailnet.audit_log(SystemTime::UNIX_EPOCH, far).await;
    let by: Vec<_> = (log.unwrap().into_iter())
        .filter(|record| record.action.starts_with("auth-key."))
        .map(|record| (record.action, record.actor))
        .collect();
    let by_client = by[2].1;
    assert!(matches!(by_client, Actor::OAuthClient(_)), "{by:?}");
    let actions: Vec<_> = by
        .iter()
        .map(|(action, by)| (action.as_str(), *by))
        .collect();
    assert_eq!(
        actions,
        [
            ("auth-key.create", Actor::Admin),
            ("auth-key.create", Actor::Admin),
            ("auth-key.expire", by_client),
            ("auth-key.delete", Actor::Admin),
            ("auth-key.revoke", Actor::User(owner.id)),
        ]
    );
}

#[tokio::test]
async fn each_scope_opens_its_part_of_the_api_and_no_other() {
    let state = state().await;
    let app = router(state.clone());
    // Something to read, delete and tag: key 1, device 1 and user 1.
    let all = token(&state, &["all"], &["tag:ci"]).await;
    let keys = "/api/v2/tailnet/-/keys";
    let (_, key) = call(
        &app,
        Some(&all),
        "POST",
        keys,
        Some(key_request(&["tag:ci"])),
    )
    .await;
    state
        .tailnet
        .plugins()
        .store
        .create_user("alice")
        .await
        .unwrap();
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();

    let granted: [&[&str]; 18] = [
        &["all:read"],
        &["auth_keys:read"],
        &["devices:core:read"],
        &["auth_keys"],
        &["devices:core"],
        &["auth_keys:read", "devices:core:read"],
        &["policy_file:read"],
        &["policy_file"],
        &["feature_settings"],
        &["feature_settings:read"],
        &["devices:routes"],
        &["devices:routes:read"],
        &["api_access_tokens"],
        &["api_access_tokens:read"],
        &["users"],
        &["users:read"],
        &["dns"],
        &["dns:read"],
    ];
    for scopes in granted {
        let token = token(&state, scopes, &["tag:ci"]).await;
        for Call {
            method,
            path,
            body,
            scopes: allowing,
        } in calls()
        {
            let allowed = allowing.iter().any(|scope| scopes.contains(scope));
            // Deleting is tried last, below, so that key 1, device 1 and
            // user 1 stay for the others.
            if (method == "DELETE" || path.ends_with("/delete")) && allowed {
                continue;
            }
            let (status, answer) = call(&app, Some(&token), method, &path, body).await;
            match allowed {
                true => assert_eq!(
                    status,
                    StatusCode::OK,
                    "{scopes:?} {method} {path} {answer}"
                ),
                false => {
                    assert_eq!(status, StatusCode::FORBIDDEN, "{scopes:?} {method} {path}");
                    assert!(answer["message"].as_str().unwrap().contains("permissions"));
                }
            }
        }
    }
    let store = &state.tailnet.plugins().store;
    for read_only in [
        &["all:read"][..],
        &["auth_keys:read", "devices:core:read"],
        &["devices:core"],
    ] {
        let token = token(&state, read_only, &[]).await;
        let (status, _) = call(
            &app,
            Some(&token),
            "DELETE",
            "/api/v2/tailnet/-/keys/1",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{read_only:?}");
    }
    for no_devices in [&["all:read"][..], &["devices:core:read"], &["auth_keys"]] {
        let token = token(&state, no_devices, &["tag:ci"]).await;
        let (status, _) = call(&app, Some(&token), "DELETE", "/api/v2/device/1", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{no_devices:?}");
    }
    assert!(
        store
            .list_auth_keys()
            .await
            .unwrap()
            .iter()
            .any(|key| key.id.0 == 1)
    );
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);

    let keys_token = token(&state, &["auth_keys"], &["tag:ci"]).await;
    let (status, _) = call(
        &app,
        Some(&keys_token),
        "DELETE",
        "/api/v2/tailnet/-/keys/1",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let devices_token = token(&state, &["devices:core"], &[]).await;
    let (status, _) = call(
        &app,
        Some(&devices_token),
        "DELETE",
        "/api/v2/device/1",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(store.list_nodes().await.unwrap(), []);
    assert_eq!(store.list_users().await.unwrap().len(), 2);
    let users_token = token(&state, &["users"], &[]).await;
    let delete = "/api/v2/users/1/delete";
    let (status, _) = call(&app, Some(&users_token), "POST", delete, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(store.list_users().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_client_creates_keys_for_its_tags_and_those_they_own() {
    let state = state().await;
    let app = router(state.clone());
    let store = state.tailnet.plugins().store.clone();
    let token = token(
        &state,
        &["auth_keys", "devices:core"],
        &["tag:k8s-operator"],
    )
    .await;
    let keys = "/api/v2/tailnet/-/keys";

    for (tags, why) in [
        (&[][..], "a client's key must give tags"),
        (&["tag:ci"], "not the client's tag"),
        (&["tag:k8s", "tag:ci"], "one of them not the client's"),
        (&["tag:undefined"], "not in the policy"),
        (&["k8s"], "not a tag"),
    ] {
        let (status, body) = call(&app, Some(&token), "POST", keys, Some(key_request(tags))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{why}: {body}");
        assert!(body["message"].is_string(), "{why}: {body}");
    }
    let too_long = json!({"expirySeconds": 90 * 24 * 3600 + 1, "capabilities": key_request(&["tag:k8s"])["capabilities"]});
    let negative =
        json!({"expirySeconds": -1, "capabilities": key_request(&["tag:k8s"])["capabilities"]});
    let wordy = json!({"description": "x".repeat(51), "capabilities": key_request(&["tag:k8s"])["capabilities"]});
    let client_key = json!({"keyType": "client", "scopes": ["all"]});
    for request in [too_long, negative, wordy, client_key] {
        let (status, body) = call(&app, Some(&token), "POST", keys, Some(request.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{request}: {body}");
    }
    assert_eq!(store.list_auth_keys().await.unwrap(), []);

    // What the operator asks for: a key for the tag its own tag owns.
    let request = json!({
        "capabilities": {"devices": {"create": {
            "reusable": false, "ephemeral": true, "preauthorized": true, "tags": ["tag:k8s"],
        }}},
        "expirySeconds": 600,
        "description": "proxy",
    });
    let before = SystemTime::now();
    let (status, key) = call(&app, Some(&token), "POST", keys, Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{key}");
    let text = key["key"].as_str().unwrap();
    assert_eq!(key["keyType"], "auth");
    assert_eq!(key["description"], "proxy");
    assert_eq!(key["invalid"], false);
    assert_eq!(
        key["capabilities"]["devices"]["create"],
        json!({"reusable": false, "ephemeral": true, "preauthorized": true, "tags": ["tag:k8s"]})
    );
    let stored = store.list_auth_keys().await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].user, None);
    assert!(matches!(
        stored[0].created_by,
        rustscale_types::Actor::OAuthClient(_)
    ));
    let expires = stored[0].expires_at.unwrap();
    assert!(expires >= before + Duration::from_secs(600));
    assert!(expires <= SystemTime::now() + Duration::from_secs(600));
    assert_eq!(key["expires"], crate::tailcfg::format_time(expires));
    // Exactly as long after its creation as was asked for.
    assert_eq!(stored[0].created_at + Duration::from_secs(600), expires);

    // Without a time the key lasts 90 days.
    let (_, default) = call(
        &app,
        Some(&token),
        "POST",
        keys,
        Some(key_request(&["tag:k8s-operator"])),
    )
    .await;
    let stored = store.list_auth_keys().await.unwrap();
    let lasting = stored[1]
        .expires_at
        .unwrap()
        .duration_since(before)
        .unwrap();
    assert!(
        lasting >= Duration::from_secs(90 * 24 * 3600),
        "{lasting:?}"
    );
    assert!(
        lasting < Duration::from_secs(90 * 24 * 3600 + 60),
        "{lasting:?}"
    );

    // Reading never shows a key again.
    let id = key["id"].as_str().unwrap();
    let (status, listed) = call(&app, Some(&token), "GET", keys, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["keys"].as_array().unwrap().len(), 2);
    assert_eq!(listed["keys"][0]["id"], id);
    let (status, one) = call(&app, Some(&token), "GET", &format!("{keys}/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(one["description"], "proxy");
    let secret = text.rsplit('-').next().unwrap();
    assert!(!listed.to_string().contains(secret) && !one.to_string().contains(secret));
    assert!(one.get("key").is_none());

    // The key joins a device that belongs to its tags and no user, and
    // being for one device it is then spent.
    join(&state, 1, text).await.unwrap();
    let nodes = store.list_nodes().await.unwrap();
    assert_eq!(nodes[0].user, None);
    assert_eq!(nodes[0].tags, ["tag:k8s".to_owned()].into());
    assert!(nodes[0].ephemeral);
    let (_, one) = call(&app, Some(&token), "GET", &format!("{keys}/{id}"), None).await;
    assert_eq!(one["invalid"], true);
    assert!(join(&state, 2, text).await.is_err());

    // Deleted, a key joins nothing more.
    let default_id = default["id"].as_str().unwrap();
    let path = format!("{keys}/{default_id}");
    let (status, _) = call(&app, Some(&token), "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        join(&state, 3, default["key"].as_str().unwrap())
            .await
            .is_err()
    );
    for method in ["GET", "DELETE"] {
        for path in ["/api/v2/tailnet/-/keys/999", "/api/v2/tailnet/-/keys/kABC"] {
            let (status, _) = call(&app, Some(&token), method, path, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
}

/// The client's right to a key's tags is asked again when the key is
/// used, by the policy then in force.
#[tokio::test]
async fn a_clients_key_joins_nothing_once_the_policy_takes_its_tag_away() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["auth_keys"], &["tag:k8s-operator"]).await;
    let keys = "/api/v2/tailnet/-/keys";
    let (status, key) = call(
        &app,
        Some(&token),
        "POST",
        keys,
        Some(key_request(&["tag:k8s"])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{key}");
    let text = key["key"].as_str().unwrap();
    join(&state, 1, text).await.unwrap();

    let without_owner = POLICY.replace(r#"["tag:k8s-operator"]"#, "[]");
    assert_ne!(without_owner, POLICY);
    state
        .tailnet
        .set_policy(Actor::Admin, &without_owner)
        .await
        .unwrap();
    let refused = join(&state, 2, text).await;
    assert!(refused.is_err(), "{refused:?}");
    let (status, _) = call(
        &app,
        Some(&token),
        "POST",
        keys,
        Some(key_request(&["tag:k8s"])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_tailnet_is_named_by_a_dash_or_the_base_domain() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["all"], &["tag:ci"]).await;
    for tailnet in ["-", "ts.example.com", "TS.Example.com"] {
        for what in ["keys", "devices"] {
            let path = format!("/api/v2/tailnet/{tailnet}/{what}");
            let (status, _) = call(&app, Some(&token), "GET", &path, None).await;
            assert_eq!(status, StatusCode::OK, "{path}");
        }
    }
    for tailnet in ["example.com", "other.ts.example.com", "1"] {
        for (method, what, body) in [
            ("GET", "keys", None),
            ("POST", "keys", Some(key_request(&["tag:ci"]))),
            ("GET", "keys/1", None),
            ("DELETE", "keys/1", None),
            ("GET", "devices", None),
        ] {
            let path = format!("/api/v2/tailnet/{tailnet}/{what}");
            let (status, _) = call(&app, Some(&token), method, &path, body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
    let store = &state.tailnet.plugins().store;
    assert_eq!(store.list_auth_keys().await.unwrap(), []);
}

#[tokio::test]
async fn devices_are_listed_tagged_and_deleted() {
    let state = state().await;
    let app = router(state.clone());
    let store = state.tailnet.plugins().store.clone();
    let token = token(&state, &["all"], &["tag:k8s-operator", "tag:ci"]).await;
    let keys = "/api/v2/tailnet/-/keys";
    let (_, key) = call(
        &app,
        Some(&token),
        "POST",
        keys,
        Some(key_request(&["tag:k8s"])),
    )
    .await;
    let text = key["key"].as_str().unwrap();
    join(&state, 1, text).await.unwrap();
    join(&state, 2, text).await.unwrap();
    let nodes = store.list_nodes().await.unwrap();

    let (status, listed) = call(&app, Some(&token), "GET", "/api/v2/tailnet/-/devices", None).await;
    assert_eq!(status, StatusCode::OK);
    let devices = listed["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 2);
    let first = &devices[0];
    let id = nodes[0].id.0.to_string();
    assert_eq!(first["id"], id);
    assert_eq!(first["nodeId"], id);
    assert_eq!(first["name"], "device-1.ts.example.com");
    assert_eq!(first["hostname"], "device-1");
    assert_eq!(first["user"], "tagged-devices");
    assert_eq!(first["tags"], json!(["tag:k8s"]));
    assert_eq!(first["authorized"], true);
    assert_eq!(first["os"], "linux");
    assert_eq!(first["clientVersion"], "1.90.0");
    assert_eq!(first["connectedToControl"], false);
    assert!(first.get("lastSeen").is_none(), "never connected: {first}");
    assert_eq!(first["nodeKey"], nodes[0].node_key.to_string());
    assert_eq!(first["machineKey"], nodes[0].machine_key.to_string());
    assert_eq!(first["addresses"][0], nodes[0].ipv4.unwrap().to_string());
    assert!(first.get("enabledRoutes").is_none());

    let path = format!("/api/v2/device/{id}");
    let (status, one) = call(&app, Some(&token), "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&one, first);
    // A connected device was last seen now, one that left when it did.
    let online = state.tailnet.connect(nodes[0].id);
    let seen = async |connected: bool| {
        let (_, one) = call(&app, Some(&token), "GET", &path, None).await;
        assert_eq!(one["connectedToControl"], connected);
        crate::tailcfg::parse_time(one["lastSeen"].as_str().unwrap()).unwrap()
    };
    let (first_look, second_look) = (seen(true).await, seen(true).await);
    assert!(first_look < second_look && second_look <= SystemTime::now());
    drop(online);
    let left = seen(false).await;
    assert!(left >= second_look);
    assert_eq!(seen(false).await, left);
    let (_, all) = call(
        &app,
        Some(&token),
        "GET",
        &format!("{path}?fields=all"),
        None,
    )
    .await;
    assert_eq!(all["enabledRoutes"], json!([]));
    assert_eq!(all["advertisedRoutes"], json!([]));

    // Tags: the token's own, and those they own; nothing else.
    let tags = format!("{path}/tags");
    for refused in [
        json!(["tag:db"]),
        json!(["tag:ci", "tag:db"]),
        json!(["tag:nope"]),
        json!([]),
        json!(["ci"]),
    ] {
        let body = json!({"tags": refused});
        let (status, answer) = call(&app, Some(&token), "POST", &tags, Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
    }
    assert_eq!(
        store.list_nodes().await.unwrap()[0].tags,
        ["tag:k8s".to_owned()].into()
    );
    let body = json!({"tags": ["tag:ci", "tag:k8s"]});
    let (status, answer) = call(&app, Some(&token), "POST", &tags, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (_, one) = call(&app, Some(&token), "GET", &path, None).await;
    assert_eq!(one["tags"], json!(["tag:ci", "tag:k8s"]));
    // A token that carries one of the client's tags gives no other.
    let narrow = {
        let (client_id, secret) = client(&state, &["devices:core"], &["tag:ci", "tag:db"]).await;
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", client_id.as_str()),
            ("client_secret", secret.as_str()),
            ("tags", "tag:ci"),
        ];
        let answer = token_request(&app, None, &form).await;
        answer.body["access_token"].as_str().unwrap().to_owned()
    };
    let (status, _) = call(
        &app,
        Some(&narrow),
        "POST",
        &tags,
        Some(json!({"tags": ["tag:db"]})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &app,
        Some(&narrow),
        "POST",
        &tags,
        Some(json!({"tags": ["tag:ci"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = call(&app, Some(&token), "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    let left = store.list_nodes().await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, nodes[1].id);
    for (method, path, body) in [
        ("GET", path.as_str(), None),
        ("DELETE", path.as_str(), None),
        ("POST", tags.as_str(), Some(json!({"tags": ["tag:ci"]}))),
        ("GET", "/api/v2/device/nABC123CNTRL", None),
        ("DELETE", "/api/v2/device/-1", None),
    ] {
        let (status, _) = call(&app, Some(&token), method, path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_key_and_a_device_say_whether_the_device_is_approved() {
    let state = state().await;
    state
        .tailnet
        .set_device_approval(Actor::Admin, true)
        .await
        .unwrap();
    let app = router(state.clone());
    let token = token(&state, &["all"], &["tag:k8s-operator"]).await;
    let keys = "/api/v2/tailnet/-/keys";
    let key = |preauthorized: Option<bool>| {
        let mut request = key_request(&["tag:k8s"]);
        if let Some(preauthorized) = preauthorized {
            request["capabilities"]["devices"]["create"]["preauthorized"] = json!(preauthorized);
        }
        request
    };
    let preauthorized =
        |key: &Value| key["capabilities"]["devices"]["create"]["preauthorized"].clone();

    // A key approves the devices that join with it only if asked to.
    let (_, plain) = call(&app, Some(&token), "POST", keys, Some(key(None))).await;
    assert_eq!(preauthorized(&plain), false);
    let (_, approving) = call(&app, Some(&token), "POST", keys, Some(key(Some(true)))).await;
    assert_eq!(preauthorized(&approving), true);
    let path = format!("{keys}/{}", approving["id"].as_str().unwrap());
    let (_, read) = call(&app, Some(&token), "GET", &path, None).await;
    assert_eq!(preauthorized(&read), true);

    join(&state, 1, plain["key"].as_str().unwrap())
        .await
        .unwrap();
    join(&state, 2, approving["key"].as_str().unwrap())
        .await
        .unwrap();
    let (_, listed) = call(&app, Some(&token), "GET", "/api/v2/tailnet/-/devices", None).await;
    let authorized: Vec<_> = listed["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|device| (device["hostname"].clone(), device["authorized"].clone()))
        .collect();
    assert_eq!(
        authorized,
        [
            (json!("device-1"), json!(false)),
            (json!("device-2"), json!(true))
        ]
    );
}

/// Device approval is switched and given through the API: a new device
/// waits once the setting is on, is approved, and loses the approval
/// again. The setting changes only new devices.
#[tokio::test]
async fn device_approval_is_switched_and_given() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(
        &state,
        &["auth_keys", "devices:core", "feature_settings"],
        &["tag:ci"],
    )
    .await;
    let token = Some(token.as_str());
    let settings = "/api/v2/tailnet/-/settings";
    let authorized = "/api/v2/device/1/authorized";

    let (status, shown) = call(&app, token, "GET", settings, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        shown,
        json!({"devicesApprovalOn": false, "devicesAutoUpdatesOn": false})
    );
    let on = Some(json!({"devicesApprovalOn": true}));
    let (status, shown) = call(&app, token, "PATCH", settings, on).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shown["devicesApprovalOn"], true);
    assert!(state.tailnet.device_approval().await.unwrap());

    let request = Some(key_request(&["tag:ci"]));
    let (_, key) = call(&app, token, "POST", "/api/v2/tailnet/-/keys", request).await;
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();
    let is_authorized = async || {
        let (_, device) = call(&app, token, "GET", "/api/v2/device/1", None).await;
        device["authorized"].clone()
    };
    assert_eq!(is_authorized().await, false);
    for wanted in [true, true, false, true] {
        let body = Some(json!({"authorized": wanted}));
        let (status, answer) = call(&app, token, "POST", authorized, body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(is_authorized().await, wanted);
    }

    // Refused, and nothing changes: no device, and no answer to whether.
    let body = Some(json!({"authorized": false}));
    let (status, _) = call(&app, token, "POST", "/api/v2/device/9/authorized", body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for wrong in [json!({}), json!({"authorized": "no"})] {
        let (status, _) = call(&app, token, "POST", authorized, Some(wrong)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(is_authorized().await, true);
}

/// A change of settings that cannot be made in full is not made at all.
/// One that this server does not have can be asked for as off, which
/// it is, and not as anything else.
#[tokio::test]
async fn a_setting_that_cannot_be_set_is_refused() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["feature_settings"], &[]).await;
    let change = async |body: Value| {
        let path = "/api/v2/tailnet/-/settings";
        call(&app, Some(&token), "PATCH", path, Some(body)).await
    };
    for refused in [
        json!({"devicesApprovalOn": true, "usersApprovalOn": true}),
        json!({"devicesApprovalOn": true, "devicesKeyDurationDays": 90}),
        json!({"devicesApprovalOn": true, "nonsense": false}),
        json!({"devicesApprovalOn": "yes"}),
        json!([true]),
    ] {
        let (status, answer) = change(refused.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert!(answer["message"].is_string(), "{answer}");
        assert!(!state.tailnet.device_approval().await.unwrap(), "{refused}");
    }
    let (status, shown) =
        change(json!({"devicesApprovalOn": true, "usersApprovalOn": false})).await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    // Nothing named, or named as null, is left as it is.
    for nothing in [json!({}), json!({"devicesApprovalOn": null})] {
        let (status, shown) = change(nothing).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(shown["devicesApprovalOn"], true);
    }
}

/// A device is named through the API by its base name or its full one,
/// and an empty name, or none, hands the name back to its hostname. A
/// name that cannot be given is refused and changes nothing.
#[tokio::test]
async fn a_device_is_renamed_and_its_name_reset() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["auth_keys", "devices:core"], &["tag:ci"]).await;
    let token = Some(token.as_str());
    let mut request = key_request(&["tag:ci"]);
    request["capabilities"]["devices"]["create"]["reusable"] = json!(true);
    let (_, key) = call(&app, token, "POST", "/api/v2/tailnet/-/keys", Some(request)).await;
    for device in [1, 2] {
        join(&state, device, key["key"].as_str().unwrap())
            .await
            .unwrap();
    }
    let rename =
        async |body: Value| call(&app, token, "POST", "/api/v2/device/1/name", Some(body)).await;
    let name = async || {
        let (_, device) = call(&app, token, "GET", "/api/v2/device/1", None).await;
        device["name"].as_str().unwrap().to_owned()
    };
    assert_eq!(name().await, "device-1.ts.example.com");

    for (body, expected) in [
        (json!({"name": "db"}), "db.ts.example.com"),
        (json!({"name": ""}), "device-1.ts.example.com"),
        (json!({"name": "web.ts.example.com"}), "web.ts.example.com"),
        (json!({}), "device-1.ts.example.com"),
        (json!({"name": "db"}), "db.ts.example.com"),
    ] {
        let (status, answer) = rename(body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body}: {answer}");
        assert_eq!(name().await, expected, "{body}");
    }
    for (wrong, expected) in [
        ("device-2", StatusCode::CONFLICT),
        ("not a name", StatusCode::BAD_REQUEST),
        ("db.other.example.com", StatusCode::BAD_REQUEST),
        ("dbts.example.com", StatusCode::BAD_REQUEST),
        (".ts.example.com", StatusCode::BAD_REQUEST),
        ("ts.example.com", StatusCode::BAD_REQUEST),
    ] {
        let (status, answer) = rename(json!({"name": wrong})).await;
        assert_eq!(status, expected, "{wrong}");
        assert!(answer["message"].is_string(), "{answer}");
        assert_eq!(name().await, "db.ts.example.com", "{wrong}");
    }
    let body = Some(json!({"name": "db"}));
    let (status, _) = call(&app, token, "POST", "/api/v2/device/9/name", body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The name a device in a DNS zone is listed with can be sent back.
#[tokio::test]
async fn a_device_in_a_dns_zone_is_renamed_by_its_full_name() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["auth_keys", "devices:core"], &["tag:ci"]).await;
    let token = Some(token.as_str());
    let request = Some(key_request(&["tag:ci"]));
    let (_, key) = call(&app, token, "POST", "/api/v2/tailnet/-/keys", request).await;
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();
    state
        .tailnet
        .create_zone(Actor::Admin, "lisbon")
        .await
        .unwrap();
    let placed = state
        .tailnet
        .set_node_zone(Actor::Admin, NodeId(1), Some("lisbon"))
        .await;
    assert!(placed.unwrap().is_some());

    let device = async || call(&app, token, "GET", "/api/v2/device/1", None).await.1;
    let domain = format!("lisbon.{}", state.tailnet.config().base_domain);
    let listed = device().await["name"].clone();
    assert_eq!(listed, format!("device-1.{domain}"));
    let nas = json!(format!("nas.{domain}"));
    for (sent, now) in [(listed.clone(), &listed), (nas.clone(), &nas)] {
        let body = Some(json!({"name": sent}));
        let (status, answer) = call(&app, token, "POST", "/api/v2/device/1/name", body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(device().await["name"], *now);
    }
}

/// A device's key is expired at once, and its expiry switched off and on
/// again, each time as the device then says it.
#[tokio::test]
async fn a_devices_key_is_expired_and_its_expiry_switched() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["auth_keys", "devices:core"], &["tag:ci"]).await;
    let token = Some(token.as_str());
    let keys = "/api/v2/tailnet/-/keys";
    let (_, key) = call(&app, token, "POST", keys, Some(key_request(&["tag:ci"]))).await;
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();
    let ends = UNIX_EPOCH + Duration::from_secs(4_102_444_800);
    let set = state
        .tailnet
        .set_node_expiry(Actor::Admin, NodeId(1), Some(ends))
        .await;
    set.unwrap().unwrap();

    let expiry = async || {
        let (_, device) = call(&app, token, "GET", "/api/v2/device/1", None).await;
        (
            device["keyExpiryDisabled"].clone(),
            device["expires"].clone(),
        )
    };
    let switch = async |off: bool| {
        let body = Some(json!({"keyExpiryDisabled": off}));
        let (status, answer) = call(&app, token, "POST", "/api/v2/device/1/key", body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    };
    let original = (json!(false), json!("2100-01-01T00:00:00Z"));
    assert_eq!(expiry().await, original);
    switch(true).await;
    assert_eq!(expiry().await.0, json!(true));
    switch(false).await;
    assert_eq!(expiry().await, original);

    let (status, _) = call(&app, token, "POST", "/api/v2/device/1/expire", None).await;
    assert_eq!(status, StatusCode::OK);
    let store = &state.tailnet.plugins().store;
    let node = store.get_node(NodeId(1)).await.unwrap().unwrap();
    assert!(node.key_expiry.unwrap() <= SystemTime::now());

    let path = "/api/v2/device/1/key";
    for wrong in [json!({}), json!({"keyExpiryDisabled": "yes"})] {
        let (status, answer) = call(&app, token, "POST", path, Some(wrong.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{wrong}");
        assert!(answer["message"].is_string(), "{answer}");
    }
    let unchanged = store.get_node(NodeId(1)).await.unwrap().unwrap();
    assert_eq!(unchanged, node);
    for (path, body) in [
        (
            "/api/v2/device/9/key",
            Some(json!({"keyExpiryDisabled": true})),
        ),
        (
            "/api/v2/device/9/key",
            Some(json!({"keyExpiryDisabled": false})),
        ),
        ("/api/v2/device/9/expire", None),
    ] {
        let (status, answer) = call(&app, token, "POST", path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(answer["message"], "device not found");
    }
}

/// A single address of another device is stored when approved and
/// never served. The API shows the device as clients are told of it.
#[tokio::test]
async fn a_route_that_is_never_served_is_not_shown_as_enabled() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["all"], &["tag:ci"]).await;
    let token = Some(token.as_str());
    let keys = "/api/v2/tailnet/-/keys";
    let (_, key) = call(&app, token, "POST", keys, Some(key_request(&["tag:ci"]))).await;
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();
    let store = &state.tailnet.plugins().store;
    let own = store.get_node(NodeId(1)).await.unwrap().unwrap();
    let taken = format!("{}/32", own.ipv4.unwrap());

    let path = "/api/v2/device/1/routes";
    let body = Some(json!({"routes": [taken, "10.0.1.0/24"]}));
    let (status, answer) = call(&app, token, "POST", path, body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let stored = store.get_node(NodeId(1)).await.unwrap().unwrap();
    assert_eq!(stored.approved_routes.len(), 2, "{stored:?}");
    let enabled = json!(["10.0.1.0/24"]);
    assert_eq!(answer["enabledRoutes"], enabled);
    let (_, read) = call(&app, token, "GET", path, None).await;
    assert_eq!(read["enabledRoutes"], enabled);
    let (_, one) = call(&app, token, "GET", "/api/v2/device/1?fields=all", None).await;
    assert_eq!(one["enabledRoutes"], enabled);
    let all = "/api/v2/tailnet/-/devices?fields=all";
    let (_, listed) = call(&app, token, "GET", all, None).await;
    assert_eq!(listed["devices"][0]["enabledRoutes"], enabled);

    // The command line is shown the same.
    let admin = crate::admin_router(state.clone());
    let (_, nodes) = call(&admin, None, "GET", "/v1/nodes", None).await;
    assert_eq!(nodes[0]["approved_routes"], enabled, "{nodes}");
}

/// The routes enabled for a device are replaced as a whole, whether or
/// not it advertises them. A request that names no list, or something
/// that is no route, is refused and changes nothing.
#[tokio::test]
async fn the_routes_enabled_for_a_device_are_read_and_replaced() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["all"], &["tag:ci"]).await;
    let token = Some(token.as_str());
    let keys = "/api/v2/tailnet/-/keys";
    let (_, key) = call(&app, token, "POST", keys, Some(key_request(&["tag:ci"]))).await;
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();
    let store = &state.tailnet.plugins().store;
    let mut node = store.get_node(NodeId(1)).await.unwrap().unwrap();
    let mut hostinfo = node.hostinfo.take().unwrap_or_else(|| json!({}));
    hostinfo["RoutableIPs"] = json!(["192.168.1.0/24", "10.0.1.0/24"]);
    node.hostinfo = Some(hostinfo);
    store.update_node(node).await.unwrap();

    let path = "/api/v2/device/1/routes";
    let read = async || call(&app, token, "GET", path, None).await.1;
    let advertised = json!(["10.0.1.0/24", "192.168.1.0/24"]);
    assert_eq!(
        read().await,
        json!({"advertisedRoutes": advertised, "enabledRoutes": []})
    );
    for (asked, enabled) in [
        (json!(["10.0.1.0/24"]), json!(["10.0.1.0/24"])),
        // One the device does not advertise yet.
        (
            json!(["10.0.1.0/24", "2.0.0.0/24"]),
            json!(["2.0.0.0/24", "10.0.1.0/24"]),
        ),
        // A client uses an exit node only if it has both.
        (json!(["0.0.0.0/0"]), json!(["0.0.0.0/0", "::/0"])),
        (json!([]), json!([])),
        (json!(["10.0.1.0/24"]), json!(["10.0.1.0/24"])),
        (json!(null), json!([])),
        (json!(["2.0.0.0/24"]), json!(["2.0.0.0/24"])),
    ] {
        let expected = json!({"advertisedRoutes": advertised, "enabledRoutes": enabled});
        let body = Some(json!({"routes": asked}));
        let (status, answer) = call(&app, token, "POST", path, body).await;
        assert_eq!(status, StatusCode::OK, "{asked}: {answer}");
        assert_eq!(answer, expected, "{asked}");
        assert_eq!(read().await, expected, "{asked}");
    }
    let one = "/api/v2/device/1?fields=all";
    let (_, device) = call(&app, token, "GET", one, None).await;
    assert_eq!(device["enabledRoutes"], json!(["2.0.0.0/24"]));
    assert_eq!(device["advertisedRoutes"], advertised);

    for wrong in [
        json!({}),
        json!({"route": ["10.0.1.0/24"]}),
        json!({"routes": ["10.0.1.0/24", "nonsense"]}),
        json!({"routes": ["10.0.1.0/33"]}),
        json!({"routes": "10.0.1.0/24"}),
    ] {
        let (status, answer) = call(&app, token, "POST", path, Some(wrong.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{wrong}");
        assert!(answer["message"].is_string(), "{answer}");
        assert_eq!(read().await["enabledRoutes"], json!(["2.0.0.0/24"]));
    }
    let missing = "/api/v2/device/9/routes";
    let body = Some(json!({"routes": []}));
    for (method, body) in [("GET", None), ("POST", body)] {
        let (status, answer) = call(&app, token, method, missing, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(answer["message"], "device not found");
    }
}

/// Automatic updates are switched in the configuration file. The API
/// shows how, and refuses to say that it changed them, either way.
#[tokio::test]
async fn automatic_updates_are_shown_and_not_changed() {
    for enabled in [true, false] {
        let cfg = Config::from_toml(&format!(
            "server_url = \"http://localhost\"\n[derp]\nurls = []\n[store]\n\
             backend = \"memory\"\n[dns]\nbase_domain = \"ts.example.com\"\n\
             [auto_update]\nenabled = {enabled}"
        ))
        .unwrap();
        let state = AppState::new(
            build_tailnet(&cfg).await.unwrap(),
            Arc::new(ControlKey::generate().unwrap()),
            &cfg.server_url,
        );
        let app = router(state.clone());
        let token = token(&state, &["feature_settings"], &[]).await;
        for (asked, expected) in [
            (enabled, StatusCode::OK),
            (!enabled, StatusCode::BAD_REQUEST),
        ] {
            let path = "/api/v2/tailnet/-/settings";
            let change = Some(json!({"devicesAutoUpdatesOn": asked}));
            let (status, answer) = call(&app, Some(&token), "PATCH", path, change).await;
            assert_eq!(status, expected, "{enabled} {asked}: {answer}");
            let (_, shown) = call(&app, Some(&token), "GET", path, None).await;
            assert_eq!(shown["devicesAutoUpdatesOn"], enabled);
        }
    }
}

/// As on Tailscale, the right to create keys is enough to create
/// pre-approved ones: a client that may do nothing with devices lets
/// devices in with the keys it makes.
#[tokio::test]
async fn a_client_that_only_creates_keys_can_create_preapproved_ones() {
    let state = state().await;
    state
        .tailnet
        .set_device_approval(Actor::Admin, true)
        .await
        .unwrap();
    let app = router(state.clone());
    let token = token(&state, &["auth_keys"], &["tag:ci"]).await;
    let devices = "/api/v2/tailnet/-/devices";
    let (status, _) = call(&app, Some(&token), "GET", devices, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut request = key_request(&["tag:ci"]);
    request["capabilities"]["devices"]["create"]["preauthorized"] = json!(true);
    let (status, key) = call(
        &app,
        Some(&token),
        "POST",
        "/api/v2/tailnet/-/keys",
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{key}");
    assert_eq!(
        key["capabilities"]["devices"]["create"]["preauthorized"],
        true
    );
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();
    let nodes = state.tailnet.plugins().store.list_nodes().await.unwrap();
    assert!(nodes[0].approved);
}

#[tokio::test]
async fn a_device_says_whether_a_newer_client_exists_for_it() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["all"], &["tag:k8s-operator"]).await;
    let (_, key) = call(
        &app,
        Some(&token),
        "POST",
        "/api/v2/tailnet/-/keys",
        Some(key_request(&["tag:k8s"])),
    )
    .await;
    // The device runs 1.90.0.
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();
    let id = state.tailnet.plugins().store.list_nodes().await.unwrap()[0].id;
    // What the list of devices and the device itself say.
    let update_available = async || {
        let (_, listed) = call(&app, Some(&token), "GET", "/api/v2/tailnet/-/devices", None).await;
        let path = format!("/api/v2/device/{}", id.0);
        let (_, one) = call(&app, Some(&token), "GET", &path, None).await;
        [
            listed["devices"][0]["updateAvailable"].clone(),
            one["updateAvailable"].clone(),
        ]
    };
    let newest = |tarballs: &str| {
        state
            .tailnet
            .set_newest_clients(rustscale_core::NewestClients {
                tarballs: tarballs.to_owned(),
                ..Default::default()
            });
    };
    // Nothing is known before the list of newest clients is read.
    assert_eq!(update_available().await, [json!(false), json!(false)]);
    newest("1.90.0");
    assert_eq!(update_available().await, [json!(false), json!(false)]);
    newest("1.92.3");
    assert_eq!(update_available().await, [json!(true), json!(true)]);
}

#[tokio::test]
async fn the_api_can_be_turned_off() {
    let mut state = state().await;
    let token = token(&state, &["all"], &["tag:ci"]).await;
    state.api_enabled = false;
    let app = router(state.clone());
    for Call {
        method, path, body, ..
    } in calls()
    {
        let (status, _) = call(&app, Some(&token), method, &path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    let form = [("grant_type", "client_credentials")];
    let answer = token_request(&app, None, &form).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    // The control protocol is still there.
    let (status, _) = call(&app, None, "GET", "/health", None).await;
    assert_eq!(status, StatusCode::OK);
}

/// The server's own socket serves the API to its administrator: with
/// no token, turned off for the network or not, nothing is refused for
/// who asks, and what is changed there is the administrator's. The
/// same requests over the network are refused.
#[tokio::test]
async fn the_socket_serves_the_api_to_its_administrator() {
    let mut state = state().await;
    state.api_enabled = false;
    let socket = crate::admin_router(state.clone());
    let network = router(state.clone());
    for Call {
        method, path, body, ..
    } in calls()
    {
        let (status, answer) = call(&socket, None, method, &path, body.clone()).await;
        let refused = [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&status);
        assert!(!refused, "{method} {path}: {status} {answer}");
        assert_ne!(
            answer["message"], "the API is turned off",
            "{method} {path}"
        );
        // A token does not make the caller any less the administrator.
        let (with_token, _) =
            call(&socket, Some("tskey-api-x-y"), method, &path, body.clone()).await;
        assert!(with_token != StatusCode::UNAUTHORIZED, "{method} {path}");
        let (status, _) = call(&network, None, method, &path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
    }

    let settings = "/api/v2/tailnet/-/settings";
    let on = Some(json!({"devicesApprovalOn": true}));
    let (status, _) = call(&socket, None, "PATCH", settings, on).await;
    assert_eq!(status, StatusCode::OK);
    let far = SystemTime::now() + Duration::from_secs(60);
    let log = state.tailnet.audit_log(SystemTime::UNIX_EPOCH, far).await;
    let last = log.unwrap().pop().unwrap();
    assert_eq!(
        (last.actor, last.action.as_str()),
        (Actor::Admin, "tailnet.device-approval.set")
    );
}

/// A body is JSON whatever the request calls it, and one that is not
/// the JSON asked for is refused with a message, as every refusal is.
#[tokio::test]
async fn a_body_is_read_as_json_and_a_wrong_one_is_refused_with_a_message() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["auth_keys"], &["tag:ci"]).await;
    let post = |content_type: Option<&str>, body: &str| {
        let mut request = Request::builder()
            .method("POST")
            .uri("/api/v2/tailnet/-/keys")
            .header("authorization", format!("Bearer {token}"));
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        send(&app, request.body(Body::from(body.to_owned())).unwrap())
    };

    // What `curl --data-binary` sends, and no content type at all.
    let key = key_request(&["tag:ci"]).to_string();
    for content_type in [Some("application/x-www-form-urlencoded"), None] {
        let answer = post(content_type, &key).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }

    for wrong in [r#"{"capabilities": "all"}"#, "{", "", "tags=tag:ci"] {
        let answer = post(Some("application/json"), wrong).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{wrong}");
        let message = answer.body["message"].as_str().unwrap();
        assert!(message.starts_with("invalid request body"), "{message}");
    }
    let keys = call(&app, Some(&token), "GET", "/api/v2/tailnet/-/keys", None).await;
    assert_eq!(keys.1["keys"].as_array().unwrap().len(), 2);
}

/// A request about the policy file, with headers and a body as text.
async fn policy_call(
    app: &Router,
    token: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, Option<String>, String) {
    let mut request = Request::builder()
        .method(method)
        .uri(format!("/api/v2/tailnet/-/{path}"))
        .header("authorization", format!("Bearer {token}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let res = app
        .clone()
        .oneshot(request.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let etag = res
        .headers()
        .get("etag")
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, etag, String::from_utf8(bytes.to_vec()).unwrap())
}

/// A server on which no policy file was ever set.
async fn state_without_a_policy() -> AppState {
    let cfg = Config::from_toml(
        "server_url = \"http://localhost\"\n[derp]\nurls = []\n[store]\nbackend = \"memory\"\n\
         [dns]\nbase_domain = \"ts.example.com\"",
    )
    .unwrap();
    let tailnet = build_tailnet(&cfg).await.unwrap();
    AppState::new(
        tailnet,
        Arc::new(ControlKey::generate().unwrap()),
        &cfg.server_url,
    )
}

const COMMENTED: &str = r#"{
    // Who may give which tag.
    "tagOwners": {"tag:ci": [], "tag:web": [],},
    "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
}"#;

/// The policy file is read as it was written or as plain JSON, and is
/// replaced whole. `If-Match` lets a caller replace only the version it
/// read. A file the engine refuses changes nothing.
#[tokio::test]
async fn the_policy_file_is_read_and_replaced_by_version() {
    let state = state_without_a_policy().await;
    let app = router(state.clone());
    let token = token(&state, &["policy_file"], &[]).await;
    let hujson = [("accept", "application/hujson")];

    // Never set: a file that allows what the default allows, under the
    // version Tailscale gives a tailnet's untouched default.
    let (status, etag, body) = policy_call(&app, &token, "GET", "acl", &[], "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(etag.as_deref(), Some("\"ts-default\""));
    let default: Value = serde_json::from_str(&body).unwrap();
    let allow_all = json!({"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]});
    assert_eq!(default, allow_all);
    let mut closed = state.clone();
    closed.default_policy = crate::config::DefaultPolicy::DenyAll;
    let (_, _, body) = policy_call(&router(closed), &token, "GET", "acl", &[], "").await;
    let default: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(default, json!({"acls": []}));

    // Replaced only by a caller that read that version.
    let stale = [("if-match", "\"0123\"")];
    let (status, _, body) = policy_call(&app, &token, "POST", "acl", &stale, COMMENTED).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let refused: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(refused["message"], "precondition failed, invalid old hash");
    assert_eq!(state.tailnet.policy().await.unwrap(), None);
    let fresh = [("if-match", "\"ts-default\""), hujson[0]];
    let (status, first, body) = policy_call(&app, &token, "POST", "acl", &fresh, COMMENTED).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, COMMENTED);
    assert_eq!(
        state.tailnet.policy().await.unwrap().as_deref(),
        Some(COMMENTED)
    );
    let first = first.unwrap();
    assert_ne!(first, "\"ts-default\"");

    // Read as written, and as JSON without the comment and the commas.
    let (_, etag, body) = policy_call(&app, &token, "GET", "acl", &hujson, "").await;
    assert_eq!((etag.as_deref(), body.as_str()), (Some(&*first), COMMENTED));
    let (_, etag, body) = policy_call(&app, &token, "GET", "acl", &[], "").await;
    assert_eq!(etag.as_deref(), Some(&*first));
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["tagOwners"], json!({"tag:ci": [], "tag:web": []}));

    // The default's version no longer matches; the file's own does,
    // quoted or not. Without the header the file is replaced whatever
    // its version.
    let next = r#"{"tagOwners": {"tag:ci": []}}"#;
    let (status, _, _) = policy_call(&app, &token, "POST", "acl", &fresh, next).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let unquoted = [("if-match", first.trim_matches('"'))];
    let (status, second, _) = policy_call(&app, &token, "POST", "acl", &unquoted, next).await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(second.as_deref(), Some(&*first));
    let (status, third, _) = policy_call(&app, &token, "POST", "acl", &[], COMMENTED).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        third.as_deref(),
        Some(&*first),
        "the same text, the same version"
    );

    // Refused files: not HuJSON, an unknown section, a failing test.
    for wrong in [
        "{",
        r#"{"acl": []}"#,
        r#"{"acls": [], "tests": [{"src": "tag:ci", "accept": ["tag:web:80"]}], "tagOwners": {"tag:ci": [], "tag:web": []}}"#,
    ] {
        let (status, _, body) = policy_call(&app, &token, "POST", "acl", &[], wrong).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{wrong}: {body}");
        let refused: Value = serde_json::from_str(&body).unwrap();
        assert!(!refused["message"].as_str().unwrap().is_empty());
    }
    assert_eq!(
        state.tailnet.policy().await.unwrap().as_deref(),
        Some(COMMENTED)
    );

    // An empty file takes it away, under the same rule about versions.
    let (status, _, _) = policy_call(&app, &token, "POST", "acl", &stale, "").await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert!(state.tailnet.policy().await.unwrap().is_some());
    let (status, etag, _) = policy_call(&app, &token, "POST", "acl", &[], "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(etag.as_deref(), Some("\"ts-default\""));
    assert_eq!(state.tailnet.policy().await.unwrap(), None);
}

/// What the API stores is the policy in force: a tag it defines can be
/// given at once, and one it drops no longer.
#[tokio::test]
async fn a_policy_file_set_through_the_api_is_in_force() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["policy_file", "auth_keys"], &["tag:ci"]).await;
    let create = |tag: &'static str| {
        let request = Some(key_request(&[tag]));
        call(
            &app,
            Some(&token),
            "POST",
            "/api/v2/tailnet/-/keys",
            request,
        )
    };
    assert_eq!(create("tag:web").await.0, StatusCode::BAD_REQUEST);

    let owned = r#"{"tagOwners": {"tag:ci": [], "tag:web": ["tag:ci"]}}"#;
    let (status, _, body) = policy_call(&app, &token, "POST", "acl", &[], owned).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(create("tag:web").await.0, StatusCode::OK);

    let dropped = r#"{"tagOwners": {"tag:ci": []}}"#;
    let (status, _, _) = policy_call(&app, &token, "POST", "acl", &[], dropped).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(create("tag:web").await.0, StatusCode::BAD_REQUEST);
}

/// Saving the file shown while none is set puts a policy without tag
/// owners in force, which the file warns of: tags given freely until then
/// no longer can be.
#[tokio::test]
async fn saving_the_default_file_ends_giving_tags_freely_as_it_says() {
    let state = state_without_a_policy().await;
    let app = router(state.clone());
    let token = token(&state, &["policy_file"], &[]).await;
    let give = || async {
        let tags = std::collections::BTreeSet::from(["tag:ci".to_owned()]);
        state
            .tailnet
            .check_tags(rustscale_types::Actor::Admin, &tags)
            .await
    };

    assert!(give().await.is_ok());
    let hujson = [("accept", "application/hujson")];
    let (_, _, body) = policy_call(&app, &token, "GET", "acl", &hujson, "").await;
    assert!(body.contains("only tags listed in \"tagOwners\""), "{body}");
    let (status, _, _) = policy_call(&app, &token, "POST", "acl", &[], &body).await;
    assert_eq!(status, StatusCode::OK);
    assert!(give().await.is_err());
}

/// Validation answers 200, with a message only when a file or a list of
/// tests does not pass, as on Tailscale, and changes nothing.
#[tokio::test]
async fn a_policy_file_or_its_tests_are_validated_without_being_stored() {
    let state = state_without_a_policy().await;
    let app = router(state.clone());
    let keys_token = token(&state, &["auth_keys"], &["tag:ci"]).await;
    let token = token(&state, &["policy_file:read"], &[]).await;
    let validate = |body: &'static str| {
        let app = &app;
        let token = &token;
        async move {
            let (status, _, body) =
                policy_call(app, token, "POST", "acl/validate", &[], body).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };
    let message = |body: String| {
        let answer: Value = serde_json::from_str(&body).unwrap();
        answer["message"].as_str().unwrap().to_owned()
    };

    // Older Tailscale clients read the answer about a file as JSON.
    assert_eq!(validate(COMMENTED).await, "{}");
    assert!(!message(validate("{").await).is_empty());
    assert!(!message(validate(r#"{"acl": []}"#).await).is_empty());
    assert_eq!(
        message(validate(r#"{"acls": [], "acls": []}"#).await),
        r#"the policy gives "acls" more than once"#
    );
    assert!(!message(validate("3").await).is_empty());
    assert_eq!(state.tailnet.policy().await.unwrap(), None);

    // Tests alone are run against the file in force.
    // `tag:ci` is defined only by that file.
    let open = r#"[{"src": "tag:ci", "accept": ["100.64.0.9:80"]}]"#;
    assert!(!message(validate(open).await).is_empty());
    state
        .tailnet
        .set_policy(Actor::Admin, COMMENTED)
        .await
        .unwrap();
    let request = Some(key_request(&["tag:ci"]));
    let keys = "/api/v2/tailnet/-/keys";
    let (_, key) = call(&app, Some(&keys_token), "POST", keys, request).await;
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();
    assert_eq!(validate(open).await, "");
    let closed = r#"[{"src": "tag:ci", "deny": ["100.64.0.9:80"]}]"#;
    assert!(message(validate(closed).await).contains("100.64.0.9:80"));
    // An expectation that would be dropped is not said to hold.
    let twice = r#"[{"src": "tag:ci", "accept": ["100.64.0.9:443"], "accept": ["100.64.0.9:80"]}]"#;
    assert_eq!(
        message(validate(twice).await),
        r#"tests[0] gives "accept" more than once"#
    );
    // They take the place of the file's own, however it spells the name.
    const OWN_TESTS: &str = r#"{"TagOwners": {"tag:ci": []},
        "Tests": [{"src": "tag:ci", "accept": ["100.64.0.9:443"]}]}"#;
    state
        .tailnet
        .set_policy(Actor::Admin, OWN_TESTS)
        .await
        .unwrap();
    assert_eq!(validate(open).await, "");
    state
        .tailnet
        .set_policy(Actor::Admin, COMMENTED)
        .await
        .unwrap();
    assert_eq!(
        state.tailnet.policy().await.unwrap().as_deref(),
        Some(COMMENTED)
    );
}

/// A file stored by an earlier version may have a form that is refused
/// in a new one. Tests sent alone are judged by what is in force, and
/// where that cannot be done they are not blamed for it.
#[tokio::test]
async fn tests_sent_alone_are_not_blamed_for_the_file_in_force() {
    // The answer to tests sent alone while `file` is in force.
    async fn answer(file: &str, tests: &'static str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        // Written past the server, which would refuse it today.
        let store = SqliteStore::open(&path).unwrap();
        store.set_policy(Some(file)).await.unwrap();
        drop(store);
        let cfg = Config::from_toml(&format!(
            "server_url = \"http://localhost\"\n[derp]\nurls = []\n\
             [store]\nbackend = \"sqlite\"\npath = {path:?}\n\
             [dns]\nbase_domain = \"ts.example.com\""
        ))
        .unwrap();
        let state = AppState::new(
            build_tailnet(&cfg).await.unwrap(),
            Arc::new(ControlKey::generate().unwrap()),
            &cfg.server_url,
        );
        let token = token(&state, &["policy_file:read"], &[]).await;
        let app = router(state);
        let (status, _, body) = policy_call(&app, &token, "POST", "acl/validate", &[], tests).await;
        assert_eq!(status, StatusCode::OK);
        body
    }

    let denied = r#"[{"src": "100.64.0.1", "deny": ["100.64.0.9:80"]}]"#;
    let routes = r#"{"acls": [], "autoApprovers": {"routes": {"fd00:0::/8": [], "fd00::/8": []}}}"#;
    let refused: Value = serde_json::from_str(&answer(routes, denied).await).unwrap();
    assert_eq!(
        refused["message"],
        "the tests were not run, because the policy file in force has to be corrected first: \
         autoApprovers.routes gives the same route twice, as \"fd00:0::/8\" and \"fd00::/8\""
    );

    // Of a section given twice the last one is in force, and the tests
    // are judged by it.
    let all = r#"[{"action": "accept", "src": ["*"], "dst": ["*:*"]}]"#;
    let closed_last = format!(r#"{{"acls": {all}, "acls": []}}"#);
    assert_eq!(answer(&closed_last, denied).await, "");
    let open_last = format!(r#"{{"acls": [], "acls": {all}}}"#);
    let failed = answer(&open_last, denied).await;
    assert!(failed.contains("want: Drop, got: Accept"), "{failed}");
}

const DNS: &str = "/api/v2/tailnet/-/dns/configuration";

/// A server whose configuration file has `dns` in its `[dns]` table.
async fn state_with_dns(dns: &str) -> AppState {
    let cfg = Config::from_toml(&format!(
        "server_url = \"http://localhost\"\n[derp]\nurls = []\n[store]\nbackend = \"memory\"\n\
         [dns]\nbase_domain = \"ts.example.com\"\n{dns}"
    ))
    .unwrap();
    AppState::new(
        build_tailnet(&cfg).await.unwrap(),
        Arc::new(ControlKey::generate().unwrap()),
        &cfg.server_url,
    )
}

/// Each DNS setting is read and replaced at its own address, and all of
/// them at one, which leaves out empty lists.
#[tokio::test]
async fn dns_settings_are_read_and_changed() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["dns"], &[]).await;
    let dns = async |method: &str, what: &str, body: Option<Value>| {
        let path = format!("/api/v2/tailnet/-/dns/{what}");
        let (status, answer) = call(&app, Some(&token), method, &path, body).await;
        assert_eq!(status, StatusCode::OK, "{method} {what}: {answer}");
        answer
    };
    assert_eq!(
        dns("GET", "configuration", None).await,
        json!({
            "preferences": {"overrideLocalDNS": true, "magicDNS": true},
        })
    );

    let set = Some(json!({"dns": ["9.9.9.9", "https://dns.example.net/dns-query"]}));
    let list = json!(["9.9.9.9", "https://dns.example.net/dns-query"]);
    assert_eq!(
        dns("POST", "nameservers", set).await,
        json!({"dns": list, "magicDNS": true})
    );
    assert_eq!(dns("GET", "nameservers", None).await, json!({"dns": list}));

    let paths = json!({"searchPaths": ["corp.example.com", "lab.example.com"]});
    assert_eq!(dns("POST", "searchpaths", Some(paths.clone())).await, paths);
    assert_eq!(dns("GET", "searchpaths", None).await, paths);

    let off = json!({"magicDNS": false});
    assert_eq!(dns("POST", "preferences", Some(off.clone())).await, off);
    assert_eq!(dns("GET", "preferences", None).await, off);

    // One domain after the other, then one taken away, then another set.
    let corp = json!({"corp.example.com": ["10.0.0.53"]});
    let both = json!({"corp.example.com": ["10.0.0.53"], "lab.example.com": ["fd00::53"]});
    assert_eq!(dns("PATCH", "split-dns", Some(corp.clone())).await, corp);
    let lab = Some(json!({"lab.example.com": ["fd00::53"]}));
    assert_eq!(dns("PATCH", "split-dns", lab).await, both);
    for none in [json!(null), json!([])] {
        dns("PUT", "split-dns", Some(both.clone())).await;
        let gone = Some(json!({"lab.example.com": none}));
        assert_eq!(dns("PATCH", "split-dns", gone).await, corp);
    }
    assert_eq!(dns("GET", "split-dns", None).await, corp);

    // The sum of it.
    let all = json!({
        "nameservers": [
            {"address": "9.9.9.9", "useWithExitNode": false},
            {"address": "https://dns.example.net/dns-query", "useWithExitNode": false},
        ],
        "splitDNS": {"corp.example.com": [{"address": "10.0.0.53", "useWithExitNode": false}]},
        "searchPaths": ["corp.example.com", "lab.example.com"],
        "preferences": {"overrideLocalDNS": true, "magicDNS": false},
    });
    assert_eq!(dns("GET", "configuration", None).await, all);

    // No list is sent as null by Go.
    dns("POST", "nameservers", Some(json!({"dns": null}))).await;
    dns("POST", "searchpaths", Some(json!({"searchPaths": null}))).await;
    assert_eq!(dns("PUT", "split-dns", Some(json!({}))).await, json!({}));
    let left = dns("GET", "configuration", None).await;
    let preferences = json!({"overrideLocalDNS": true, "magicDNS": false});
    assert_eq!(left, json!({"preferences": preferences}));

    // All at once; what is left out is empty or off.
    assert_eq!(dns("POST", "configuration", Some(all.clone())).await, all);
    assert_eq!(
        dns("POST", "configuration", Some(json!({}))).await,
        json!({
            "preferences": {"overrideLocalDNS": false, "magicDNS": false},
        })
    );
}

/// A nameserver can be marked for use with an exit node. The endpoints
/// that list addresses alone cannot say so, and leave the mark of those
/// that stay as it is.
#[tokio::test]
async fn nameservers_are_marked_for_use_with_an_exit_node() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["dns"], &[]).await;
    let dns = async |method: &str, what: &str, body: Option<Value>| {
        let path = format!("/api/v2/tailnet/-/dns/{what}");
        let (status, answer) = call(&app, Some(&token), method, &path, body).await;
        assert_eq!(status, StatusCode::OK, "{method} {what}: {answer}");
        answer
    };
    let of = |address: &str, marked: bool| json!({"address": address, "useWithExitNode": marked});
    let all = json!({
        "nameservers": [of("9.9.9.9", true), of("1.1.1.1", false)],
        "splitDNS": {"corp.example.com": [of("10.0.0.53", true)]},
        "preferences": {"overrideLocalDNS": true, "magicDNS": true},
    });
    assert_eq!(dns("POST", "configuration", Some(all.clone())).await, all);
    assert_eq!(dns("GET", "configuration", None).await, all);
    assert_eq!(
        dns("GET", "nameservers", None).await,
        json!({"dns": ["9.9.9.9", "1.1.1.1"]})
    );

    let list = json!({"dns": ["2620:fe::fe", "9.9.9.9"]});
    dns("POST", "nameservers", Some(list)).await;
    let split = json!({"corp.example.com": ["10.0.0.53", "10.0.0.54"]});
    dns("PATCH", "split-dns", Some(split)).await;
    let now = dns("GET", "configuration", None).await;
    assert_eq!(
        now["nameservers"],
        json!([of("2620:fe::fe", false), of("9.9.9.9", true)])
    );
    let corp = json!([of("10.0.0.53", true), of("10.0.0.54", false)]);
    assert_eq!(now["splitDNS"]["corp.example.com"], corp);
    // The mark belongs to the domain's nameserver, not to the address.
    let split = json!({"corp.example.com": ["10.0.0.53"], "lab.example.com": ["10.0.0.53"]});
    dns("PUT", "split-dns", Some(split)).await;
    assert_eq!(
        dns("GET", "configuration", None).await["splitDNS"],
        json!({
            "corp.example.com": [of("10.0.0.53", true)],
            "lab.example.com": [of("10.0.0.53", false)],
        })
    );
}

/// What clients could not use, or this server cannot do, is refused, and
/// nothing of the request is done.
#[tokio::test]
async fn dns_settings_that_cannot_be_are_refused() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["dns"], &[]).await;
    let before = state.tailnet.dns_settings().await.unwrap();
    for (method, what, body) in [
        ("POST", "nameservers", json!({})),
        ("POST", "nameservers", json!({"dns": ["dns.example.com"]})),
        (
            "POST",
            "nameservers",
            json!({"dns": [{"address": "9.9.9.9"}]}),
        ),
        (
            "PATCH",
            "split-dns",
            json!({"a.example.com": [{"address": "9.9.9.9"}]}),
        ),
        (
            "POST",
            "nameservers",
            json!({"dns": ["http://dns.example.com/"]}),
        ),
        ("POST", "preferences", json!({"magicDns": false})),
        ("POST", "searchpaths", json!({"searchpaths": []})),
        (
            "POST",
            "searchpaths",
            json!({"searchPaths": ["Corp.example.com."]}),
        ),
        ("PATCH", "split-dns", json!({"corp example": ["10.0.0.53"]})),
        ("PUT", "split-dns", json!({"corp.example.com": ["here"]})),
        // Clients answer for it themselves.
        ("PUT", "split-dns", json!({"ts.example.com": ["10.0.0.53"]})),
        (
            "POST",
            "configuration",
            json!({"searchPaths": ["lab.example.com"], "splitDNS": {"a..b": [{"address": "10.0.0.53"}]}}),
        ),
        ("POST", "configuration", json!({"magicDNS": true})),
    ] {
        let path = format!("/api/v2/tailnet/-/dns/{what}");
        let (status, answer) = call(&app, Some(&token), method, &path, Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what} {body}: {answer}");
        assert!(answer["message"].is_string(), "{answer}");
        assert_eq!(
            state.tailnet.dns_settings().await.unwrap(),
            before,
            "{body}"
        );
    }
}

/// A setting the configuration file has is shown and keeps its value;
/// the others can be changed.
#[tokio::test]
async fn dns_settings_of_the_configuration_file_are_not_changed() {
    let state = state_with_dns(
        "magic_dns = true\nsearch_domains = []\n[dns.nameservers]\nglobal = [\"9.9.9.9\"]",
    )
    .await;
    let app = router(state.clone());
    let token = token(&state, &["dns"], &[]).await;
    let post = async |what: &str, body: Value| {
        let path = format!("/api/v2/tailnet/-/dns/{what}");
        call(&app, Some(&token), "POST", &path, Some(body)).await
    };
    for (what, body, setting) in [
        ("preferences", json!({"magicDNS": false}), "dns.magic_dns"),
        ("nameservers", json!({"dns": []}), "dns.nameservers.global"),
        (
            "searchpaths",
            json!({"searchPaths": ["corp.example.com"]}),
            "dns.search_domains",
        ),
        // Left out is off, which is not what the file says.
        (
            "configuration",
            json!({"nameservers": [{"address": "9.9.9.9"}]}),
            "dns.magic_dns",
        ),
    ] {
        let (status, answer) = post(what, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        let why = answer["message"].as_str().unwrap();
        assert!(why.starts_with(setting), "{why}");
        assert!(why.contains("configuration file"), "{why}");
    }
    // Said again, it is no change, and does not stand in the way of one.
    let (status, answer) = post("preferences", json!({"magicDNS": true})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (_, mut all) = call(&app, Some(&token), "GET", DNS, None).await;
    all["preferences"]["overrideLocalDNS"] = json!(false);
    all["splitDNS"] =
        json!({"corp.example.com": [{"address": "10.0.0.53", "useWithExitNode": false}]});
    let (status, answer) = post("configuration", all.clone()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer, all);
}

/// Records what happens today, which note 0019 proposes to keep: a
/// change of role leaves the pre-approved keys someone made as they are.
#[tokio::test]
async fn a_former_administrators_key_still_approves_devices() {
    let state = state().await;
    let app = router(state.clone());
    state
        .tailnet
        .set_device_approval(Actor::Admin, true)
        .await
        .unwrap();
    let (alice, token) = person(&state, "alice", Role::NetworkAdmin).await;
    let mut request = key_request(&[]);
    request["capabilities"]["devices"]["create"]["preauthorized"] = json!(true);
    let path = "/api/v2/tailnet/-/keys";
    let (status, key) = call(&app, Some(&token), "POST", path, Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{key}");
    let key = key["key"].as_str().unwrap();

    join(&state, 1, key).await.unwrap();
    let set_role = |role| state.tailnet.set_user_role(Actor::Admin, alice.id, role);
    set_role(Role::Member).await.unwrap();
    join(&state, 2, key).await.unwrap();
    let nodes = state.tailnet.plugins().store.list_nodes().await.unwrap();
    let approved: Vec<bool> = nodes.iter().map(|node| node.approved).collect();
    assert_eq!(approved, [true, true]);
}

/// DNS zones are defined by whoever may change DNS settings, and given to
/// keys and devices by the same people and by clients with a scope for it.
#[tokio::test]
async fn devices_are_placed_in_dns_zones() {
    let state = state().await;
    let app = router(state.clone());
    let (_, nora) = person(&state, "nora", Role::NetworkAdmin).await;
    let (_, erin) = person(&state, "erin", Role::ItAdmin).await;
    // The policy can give a zone access, so changing DNS settings is not
    // enough for a client.
    let scopes = ["auth_keys", "devices:core", "dns"];
    let client = token(&state, &scopes, &["tag:ci"]).await;
    let placer = token(&state, &["auth_keys", "devices:zones"], &["tag:ci"]).await;
    const ZONES: &str = "/api/v2/tailnet/-/dns/zones";
    const KEYS: &str = "/api/v2/tailnet/-/keys";
    let ask = async |who: &str, method: &str, path: &str, body: Value| {
        let body = (!body.is_null()).then_some(body);
        call(&app, Some(who), method, path, body).await
    };

    // Each zone by name, and again with its domain and how many
    // devices are in it.
    let lisbon = json!({
        "zones": ["lisbon"],
        "details": [{"name": "lisbon", "domain": "lisbon.ts.example.com", "devices": 0}],
    });
    for _ in 0..2 {
        let made = ask(&nora, "POST", ZONES, json!({"name": "lisbon"})).await;
        assert_eq!(made, (StatusCode::OK, lisbon.clone()));
    }
    let listed = ask(&erin, "GET", ZONES, Value::Null).await;
    assert_eq!(listed, (StatusCode::OK, lisbon));
    // A client that may not read devices is not told how many there
    // are.
    let dns_only = token(&state, &["dns:read"], &[]).await;
    let (status, listed) = ask(&dns_only, "GET", ZONES, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let counted = json!({
        "zones": ["lisbon"],
        "details": [{"name": "lisbon", "domain": "lisbon.ts.example.com"}],
    });
    assert_eq!(listed, counted);
    for (who, name, expected) in [
        (&nora, "not.one", StatusCode::BAD_REQUEST),
        (&erin, "porto", StatusCode::FORBIDDEN),
        (&placer, "porto", StatusCode::FORBIDDEN),
    ] {
        let (status, body) = ask(who, "POST", ZONES, json!({"name": name})).await;
        assert_eq!(status, expected, "{body}");
    }

    // A key places devices, if its creator may.
    let mut request = key_request(&["tag:ci"]);
    request["capabilities"]["devices"]["create"]["zone"] = json!("lisbon");
    for who in [&erin, &client] {
        let (status, body) = ask(who, "POST", KEYS, request.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    let (status, other) = ask(&placer, "POST", KEYS, request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{other}");
    let revoke = format!("{KEYS}/{}", other["id"].as_str().unwrap());
    let (status, _) = ask(&nora, "DELETE", &revoke, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let (status, key) = ask(&nora, "POST", KEYS, request).await;
    assert_eq!(status, StatusCode::OK, "{key}");
    assert_eq!(key["capabilities"]["devices"]["create"]["zone"], "lisbon");
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();
    let device = async || {
        let (_, device) = ask(&nora, "GET", "/api/v2/device/1", Value::Null).await;
        (device["name"].clone(), device["zone"].clone())
    };
    let base = &state.tailnet.config().base_domain;
    let named = |name: &str| json!(format!("{name}.{base}"));
    assert_eq!(device().await, (named("device-1.lisbon"), json!("lisbon")));

    // The full name is taken apart where the device is.
    let name = json!({"name": format!("nas.lisbon.{base}")});
    let (status, body) = ask(&erin, "POST", "/api/v2/device/1/name", name).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(device().await, (named("nas.lisbon"), json!("lisbon")));

    let place = "/api/v2/device/1/zone";
    for (who, path, body, expected) in [
        (&erin, place, json!({"zone": null}), StatusCode::FORBIDDEN),
        (&client, place, json!({"zone": null}), StatusCode::FORBIDDEN),
        (&nora, place, json!({}), StatusCode::BAD_REQUEST),
        (
            &nora,
            place,
            json!({"zone": "porto"}),
            StatusCode::NOT_FOUND,
        ),
        (
            &nora,
            "/api/v2/device/99/zone",
            json!({"zone": null}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, answer) = ask(who, "POST", path, body).await;
        assert_eq!(status, expected, "{answer}");
    }
    let one = format!("{ZONES}/lisbon");
    let (status, body) = ask(&nora, "DELETE", &one, Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = ask(&placer, "POST", place, json!({"zone": null})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(device().await, (named("nas"), Value::Null));

    // The key still names the zone, until it is revoked.
    let (status, body) = ask(&nora, "DELETE", &one, Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let revoke = format!("{KEYS}/{}", key["id"].as_str().unwrap());
    assert_eq!(
        ask(&nora, "DELETE", &revoke, Value::Null).await.0,
        StatusCode::OK
    );
    for expected in [StatusCode::OK, StatusCode::NOT_FOUND] {
        let (status, body) = ask(&nora, "DELETE", &one, Value::Null).await;
        assert_eq!(status, expected, "{body}");
    }
}

/// The audit log is read through the API in the shape of Tailscale's
/// configuration audit log: who changed what and when, whichever way
/// the change came, and nothing for a request that was refused.
#[tokio::test]
async fn the_audit_log_tells_who_changed_what() {
    let state = state().await;
    let app = router(state.clone());
    let before = SystemTime::now() - Duration::from_secs(1);
    let (adam, adams) = person(&state, "adam", Role::Admin).await;
    let (_, networks) = person(&state, "nora", Role::NetworkAdmin).await;
    let bob = state.tailnet.plugins().store.create_user("bob").await;
    let bob = bob.unwrap();
    let client = token(&state, &["users"], &[]).await;
    let reader = token(&state, &["logs:configuration:read"], &[]).await;

    // A person, an OAuth client and the administrator at the socket
    // each change something; a Network admin is refused.
    let role = format!("/api/v2/users/{}/role", bob.id.0);
    let set = async |token: &str, role_name: &str| {
        let body = Some(json!({"role": role_name}));
        call(&app, Some(token), "POST", &role, body).await.0
    };
    assert_eq!(set(&adams, "auditor").await, StatusCode::OK);
    assert_eq!(set(&networks, "admin").await, StatusCode::FORBIDDEN);
    assert_eq!(set(&client, "it-admin").await, StatusCode::OK);
    assert!(
        state
            .tailnet
            .create_zone(Actor::Admin, "lab")
            .await
            .unwrap()
    );

    let window = |start: SystemTime, end: SystemTime| {
        let (start, end) = (format_time(start), format_time(end));
        format!("/api/v2/tailnet/-/logging/configuration?start={start}&end={end}")
    };
    let all = window(before, SystemTime::now() + Duration::from_secs(1));
    let read = async |path: &str| {
        let (status, body) = call(&app, Some(&reader), "GET", path, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["version"], "1.1");
        assert_eq!(body["tailnet"], "ts.example.com");
        body["logs"].as_array().unwrap().clone()
    };

    // What the three changed, oldest first, among what setting the
    // test up left. The refused request left nothing.
    let logs = read(&all).await;
    let changes: Vec<&Value> = (logs.iter())
        .filter(|log| log["target"]["type"] != "API_KEY")
        .filter(|log| log["target"]["property"] != "ACL")
        .collect();
    assert_eq!(changes.len(), 3, "{logs:?}");
    let [by_person, by_client, by_admin] = changes[..] else {
        unreachable!()
    };
    assert_eq!(
        by_person["actor"],
        json!({
            "id": adam.id.0.to_string(),
            "type": "USER",
            "loginName": "adam@local",
            "displayName": "adam@local",
        })
    );
    assert_eq!(by_person["origin"], "ADMIN_CONSOLE");
    assert_eq!(
        by_person["target"],
        json!({"id": bob.id.0.to_string(), "type": "USER", "property": "USER_ROLE"})
    );
    assert_eq!(by_person["action"], "UPDATE");
    assert_eq!(by_person["type"], "CONFIG");
    assert_eq!(by_person["old"], "member");
    assert_eq!(by_person["new"], "auditor");
    assert_eq!(by_person["actionDetails"], "user.role.set");
    assert!(parse_time(by_person["eventTime"].as_str().unwrap()).is_some());

    assert_eq!(by_client["actor"]["type"], "OAUTH_CLIENT");
    assert_eq!(by_client["origin"], "CONFIG_API");
    assert_eq!(
        (&by_client["old"], &by_client["new"]),
        (&json!("auditor"), &json!("it-admin"))
    );

    assert_eq!(by_admin["actor"]["id"], "admin");
    assert_eq!(by_admin["origin"], "CONTROL");
    assert_eq!(
        by_admin["target"],
        json!({"id": "lab", "type": "TAILNET", "property": "DNS_CONFIG"})
    );
    assert_eq!(by_admin["actionDetails"], "zone.create");
    // Each has an id of its own, rising.
    let ids: Vec<u64> = (changes.iter())
        .map(|log| log["eventGroupID"].as_str().unwrap().parse().unwrap())
        .collect();
    assert!(ids.is_sorted() && ids[0] < ids[2], "{ids:?}");

    // Filtered by who, by a part of their name, by what and by event.
    let only = async |filter: &str| read(&format!("{all}&{filter}")).await;
    let by_adam = only(&format!("actor={}", adam.id.0)).await;
    assert_eq!(by_adam.len(), 1);
    assert_eq!(by_adam[0], *by_person);
    assert_eq!(only("actor=~ADA").await, by_adam);
    let roles = only("event=USER.UPDATE.USER_ROLE").await;
    assert_eq!(roles.len(), 2);
    let either = only("event=TAILNET.UPDATE.DNS_CONFIG&event=USER.UPDATE.USER_ROLE").await;
    assert_eq!(either.len(), 3);
    let labs = only("target=lab").await;
    assert_eq!(labs.len(), 1, "{labs:?}");
    assert_eq!(only("actor=~nobody").await, Vec::<Value>::new());

    // A target is found by any part of its id, as on Tailscale. Ids
    // here are numbers that things of two kinds can share, so one
    // thing is asked for by its kind too.
    let zone = format!("z{}", bob.id.0);
    assert!(
        state
            .tailnet
            .create_zone(Actor::Admin, &zone)
            .await
            .unwrap()
    );
    let all = window(before, SystemTime::now() + Duration::from_secs(1));
    let only = async |filter: &str| read(&format!("{all}&{filter}")).await;
    let part = only(&format!("target={}", bob.id.0)).await;
    assert!(
        part.iter().any(|log| log["target"]["id"] == zone),
        "{part:?}"
    );
    let bobs = only(&format!("target=user:{}", bob.id.0)).await;
    assert_eq!(bobs, roles);
    assert_eq!(only(&format!("target=zone:{zone}")).await.len(), 1);
    assert_eq!(only("target=user:").await, Vec::<Value>::new());

    // A client is the same as a target as it is as an actor: the
    // record of its creation is found by the id its changes carry.
    let actor = by_client["actor"]["id"].as_str().unwrap();
    let made = only(&format!("target={actor}")).await;
    assert_eq!(made.len(), 1, "{made:?}");
    assert_eq!(made[0]["target"], json!({"id": actor, "type": "API_KEY"}));
    assert_eq!(made[0]["action"], "CREATE");
    assert!(
        made[0]["actionDetails"]
            .as_str()
            .unwrap()
            .starts_with("oauth-client.create")
    );

    // Only the time asked for.
    let earlier = window(before - Duration::from_secs(60), before);
    assert_eq!(read(&earlier).await, Vec::<Value>::new());

    // Both ends are needed, as times.
    let base = "/api/v2/tailnet/-/logging/configuration";
    for query in [
        "",
        "?start=2027-01-01T00:00:00Z",
        "?end=2027-01-01T00:00:00Z",
        "?start=yesterday&end=2027-01-01T00:00:00Z",
    ] {
        let path = format!("{base}{query}");
        let (status, body) = call(&app, Some(&reader), "GET", &path, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }
    // Not for a client without the scope; for a person whose role reads.
    assert_eq!(
        call(&app, Some(&client), "GET", &all, None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, Some(&networks), "GET", &all, None).await.0,
        StatusCode::OK
    );
}

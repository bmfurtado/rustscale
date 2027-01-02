//! What the API takes and gives, held against the OpenAPI schema
//! Tailscale publishes for its own API.
//!
//! The schema is downloaded when the tests run, so they are ignored by
//! default and run with the other tests that need the network. A copy
//! on disk is used instead when `RUSTSCALE_OPENAPI_SCHEMA` names one.
//!
//! Tailscale's schema says which fields there are and of what type, and
//! lets any other field through. Here it is read strictly: a field the
//! schema does not name is a failure, since a client written against
//! Tailscale would never read it and a misspelt name would otherwise
//! pass.

use std::process::Command;
use std::sync::OnceLock;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use rustscale_types::Role;
use serde_json::{Map, Value, json};
use tower::ServiceExt;

use super::tests::{join, key_request, state, token};
use crate::router;

/// An answer's body: `None` for an empty one, which is not the same as
/// a body saying `null`.
struct Answered(Option<Value>);

impl std::ops::Deref for Answered {
    type Target = Value;

    fn deref(&self) -> &Value {
        self.0.as_ref().unwrap_or(&Value::Null)
    }
}

impl std::fmt::Display for Answered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(body) => body.fmt(f),
            None => f.write_str("no body"),
        }
    }
}

/// Send a request and give the answer's status and body. A body that
/// is there has to be JSON.
async fn call(
    app: &Router,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Answered) {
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
    let res = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    if bytes.is_empty() {
        return (status, Answered(None));
    }
    let text = String::from_utf8_lossy(&bytes);
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("{method} {path} answered {status} with {text:?}: {e}"));
    (status, Answered(Some(json)))
}

const SCHEMA_URL: &str = "https://api.tailscale.com/api/v2?outputOpenapiSchema=true";

/// Tailscale's schema, with every object that lists its properties
/// closed to others.
fn schema() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let text = match std::env::var("RUSTSCALE_OPENAPI_SCHEMA") {
            Ok(path) => std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")),
            Err(_) => {
                let out = Command::new("curl")
                    .args(["--silent", "--show-error", "--fail", "--max-time", "60"])
                    .arg(SCHEMA_URL)
                    .output()
                    .expect("running curl");
                assert!(
                    out.status.success(),
                    "downloading {SCHEMA_URL}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                String::from_utf8(out.stdout).expect("the schema is UTF-8")
            }
        };
        let mut schema: Value = serde_norway::from_str(&text).expect("the schema is YAML");
        close(&mut schema);
        schema
    })
}

/// Give every schema object with `properties` and no word on other
/// properties `additionalProperties: false`.
fn close(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let lists_properties = map.get("properties").is_some_and(Value::is_object)
                && map.get("type").is_none_or(|kind| kind == "object");
            if lists_properties && !map.contains_key("additionalProperties") {
                map.insert("additionalProperties".into(), Value::Bool(false));
            }
            // An example is data, not a schema.
            for (name, inner) in map.iter_mut() {
                if name != "example" && name != "examples" {
                    close(inner);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(close),
        _ => {}
    }
}

/// What the schema says about `method` on `path`, a path as the schema
/// writes it: `/tailnet/{tailnet}/keys`.
fn operation(path: &str, method: &str) -> &'static Map<String, Value> {
    schema()["paths"][path][method.to_lowercase()]
        .as_object()
        .unwrap_or_else(|| panic!("Tailscale's schema has no {method} {path}"))
}

/// Problems `instance` has under the schema found at `pointer`, a JSON
/// pointer into Tailscale's document.
fn problems(pointer: &str, instance: &Value) -> Vec<String> {
    let root = schema();
    let Some(Value::Object(found)) = root.pointer(pointer) else {
        panic!("Tailscale's schema has no schema at {pointer}");
    };
    // The schema as a document of its own, with the components its
    // references point into carried along.
    let mut document = found.clone();
    document.insert(
        "$schema".into(),
        "https://json-schema.org/draft/2020-12/schema".into(),
    );
    document.insert("components".into(), root["components"].clone());
    let document = Value::Object(document);
    let validator = jsonschema::options()
        .should_validate_formats(true)
        .build(&document)
        .expect("Tailscale's schema is a valid schema");
    validator
        .iter_errors(instance)
        .map(|error| format!("{}: {error}", error.instance_path()))
        .collect()
}

/// `~` and `/` as a JSON pointer writes them inside a name.
fn escaped(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// Hold a request's body against what the schema lets `method` on
/// `path` take.
fn check_request(path: &str, method: &str, body: &Value) {
    operation(path, method);
    let pointer = format!(
        "/paths/{}/{}/requestBody/content/application~1json/schema",
        escaped(path),
        method.to_lowercase()
    );
    let found = problems(&pointer, body);
    assert!(found.is_empty(), "{method} {path} takes {body}: {found:#?}");
}

/// Refusals this server gives that Tailscale's schema does not declare
/// for the operation: the schema declares 401 nowhere, and for creating
/// a key neither a 400 for a body that cannot be used nor a 403 for a
/// caller that may not, and for naming a device nothing for a name that
/// cannot be given or is taken, nor for something that is no route. They are held to the schema's error object,
/// which is all the schema says about them.
const UNDECLARED: [(&str, &str, StatusCode); 6] = [
    ("GET", KEYS, StatusCode::UNAUTHORIZED),
    ("POST", KEYS, StatusCode::BAD_REQUEST),
    ("POST", KEYS, StatusCode::FORBIDDEN),
    ("POST", DEVICE_NAME, StatusCode::BAD_REQUEST),
    ("POST", DEVICE_NAME, StatusCode::CONFLICT),
    ("POST", DEVICE_ROUTES, StatusCode::BAD_REQUEST),
];

/// Hold an answer against the schema. Its status must be one the
/// operation declares, or a refusal listed in [`UNDECLARED`]. Its body
/// must have the declared shape, or be absent where none is declared;
/// an undeclared refusal must be Tailscale's error object.
fn check_answer(path: &str, method: &str, status: StatusCode, answered: &Answered) {
    let declared = &operation(path, method)["responses"][status.as_str()];
    let pointer = if let Some(shared) = declared["$ref"].as_str() {
        // One of the answers the schema writes once for all operations.
        let shared = shared
            .strip_prefix('#')
            .expect("a reference into the schema");
        format!("{shared}/content/application~1json/schema")
    } else if declared.is_object() {
        if declared["content"]["application/json"]["schema"].is_null() {
            assert!(
                answered.0.is_none(),
                "{method} {path} answers {status} with no body on Tailscale, here with {answered}"
            );
            return;
        }
        format!(
            "/paths/{}/{}/responses/{}/content/application~1json/schema",
            escaped(path),
            method.to_lowercase(),
            status.as_str()
        )
    } else {
        assert!(
            UNDECLARED.contains(&(method, path, status)),
            "Tailscale's schema has no {status} for {method} {path}"
        );
        "/components/schemas/Error".to_owned()
    };
    let body = answered
        .0
        .as_ref()
        .unwrap_or_else(|| panic!("{method} {path} answered {status} with no body"));
    let found = problems(&pointer, body);
    assert!(
        found.is_empty(),
        "{method} {path} answered {status} with {body}: {found:#?}"
    );
}

const KEYS: &str = "/tailnet/{tailnet}/keys";
const KEY: &str = "/tailnet/{tailnet}/keys/{keyId}";
const POLICY_FILE: &str = "/tailnet/{tailnet}/acl";
const POLICY_VALIDATE: &str = "/tailnet/{tailnet}/acl/validate";
const DEVICES: &str = "/tailnet/{tailnet}/devices";
const DEVICE: &str = "/device/{deviceId}";
const DEVICE_TAGS: &str = "/device/{deviceId}/tags";
const DEVICE_NAME: &str = "/device/{deviceId}/name";
const DEVICE_ROUTES: &str = "/device/{deviceId}/routes";
const DEVICE_KEY: &str = "/device/{deviceId}/key";
const DEVICE_EXPIRE: &str = "/device/{deviceId}/expire";
const DEVICE_AUTHORIZED: &str = "/device/{deviceId}/authorized";
const AUDIT_LOG: &str = "/tailnet/{tailnet}/logging/configuration";
const USERS: &str = "/tailnet/{tailnet}/users";
const USER: &str = "/users/{userId}";
const USER_ROLE: &str = "/users/{userId}/role";
const USER_DELETE: &str = "/users/{userId}/delete";
const SETTINGS: &str = "/tailnet/{tailnet}/settings";
const DNS_NAMESERVERS: &str = "/tailnet/{tailnet}/dns/nameservers";
const DNS_PREFERENCES: &str = "/tailnet/{tailnet}/dns/preferences";
const DNS_SEARCH_PATHS: &str = "/tailnet/{tailnet}/dns/searchpaths";
const DNS_SPLIT: &str = "/tailnet/{tailnet}/dns/split-dns";
const DNS_CONFIGURATION: &str = "/tailnet/{tailnet}/dns/configuration";

/// The reading of the schema is strict enough to catch what it is for:
/// a field Tailscale does not have, a field of the wrong type, and a
/// value outside those Tailscale lists.
#[test]
#[ignore = "needs the network: downloads Tailscale's OpenAPI schema"]
fn the_schema_is_read_strictly() {
    let key = json!({"id": "1", "keyType": "auth", "created": "2026-01-02T03:04:05Z"});
    assert_eq!(problems("/components/schemas/Key", &key), [""; 0]);
    for wrong in [
        json!({"id": "1", "keytype": "auth"}),
        json!({"id": 1}),
        json!({"keyType": "password"}),
        json!({"created": "yesterday"}),
        json!({"capabilities": {"devices": {"create": {"reuseable": true}}}}),
    ] {
        assert!(
            !problems("/components/schemas/Key", &wrong).is_empty(),
            "{wrong} passed"
        );
    }
    assert!(!problems("/components/schemas/Error", &json!({})).is_empty());
}

/// Keys: what a client sends to create one, and every answer about
/// keys, are as Tailscale's schema has them.
#[tokio::test]
#[ignore = "needs the network: downloads Tailscale's OpenAPI schema"]
async fn keys_are_taken_and_given_as_tailscales_schema_has_them() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["auth_keys"], &["tag:ci"]).await;
    let token = Some(token.as_str());

    let mut request = key_request(&["tag:ci"]);
    request["expirySeconds"] = json!(3600);
    request["description"] = json!("ci runners");
    request["capabilities"]["devices"]["create"]["ephemeral"] = json!(true);
    request["capabilities"]["devices"]["create"]["preauthorized"] = json!(true);
    check_request(KEYS, "POST", &request);
    let (status, created) =
        call(&app, token, "POST", "/api/v2/tailnet/-/keys", Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    check_answer(KEYS, "POST", status, &created);
    let id = created["id"].as_str().unwrap();

    let (status, list) = call(&app, token, "GET", "/api/v2/tailnet/-/keys", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["keys"].as_array().unwrap().len(), 1, "{list}");
    check_answer(KEYS, "GET", status, &list);

    let one = format!("/api/v2/tailnet/-/keys/{id}");
    let (status, key) = call(&app, token, "GET", &one, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(KEY, "GET", status, &key);

    let (status, body) = call(&app, token, "DELETE", &one, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(KEY, "DELETE", status, &body);

    // A person's access token is one of the keys.
    let (_, persons) = super::tests::person(&state, "alice", Role::Admin).await;
    let (status, list) = call(&app, Some(&persons), "GET", "/api/v2/tailnet/-/keys", None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(KEYS, "GET", status, &list);
    let own = &list["keys"].as_array().unwrap()[0];
    assert_eq!(own["keyType"], "api", "{list}");
    let one = format!("/api/v2/tailnet/-/keys/{}", own["id"].as_str().unwrap());
    let (status, own) = call(&app, Some(&persons), "GET", &one, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(KEY, "GET", status, &own);
    let (status, body) = call(&app, Some(&persons), "DELETE", &one, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(KEY, "DELETE", status, &body);

    // Refusals: no such key, a body that is not a key request, and a
    // token that may not write keys.
    let (status, body) = call(&app, token, "GET", "/api/v2/tailnet/-/keys/999", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    check_answer(KEY, "GET", status, &body);
    let bad = Some(json!({"capabilities": "all"}));
    let (status, body) = call(&app, token, "POST", "/api/v2/tailnet/-/keys", bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    check_answer(KEYS, "POST", status, &body);
    let reader = super::tests::token(&state, &["auth_keys:read"], &["tag:ci"]).await;
    let request = Some(key_request(&["tag:ci"]));
    let (status, body) = call(
        &app,
        Some(&reader),
        "POST",
        "/api/v2/tailnet/-/keys",
        request,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    check_answer(KEYS, "POST", status, &body);
    let (status, body) = call(&app, None, "GET", "/api/v2/tailnet/-/keys", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    check_answer(KEYS, "GET", status, &body);
}

/// Devices: the list, one device, its tags and its deletion are as
/// Tailscale's schema has them.
#[tokio::test]
#[ignore = "needs the network: downloads Tailscale's OpenAPI schema"]
async fn devices_are_given_as_tailscales_schema_has_them() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(
        &state,
        &["auth_keys", "devices:core", "devices:routes"],
        &["tag:k8s-operator"],
    )
    .await;
    let token = Some(token.as_str());
    let request = Some(key_request(&["tag:k8s"]));
    let (_, key) = call(&app, token, "POST", "/api/v2/tailnet/-/keys", request).await;
    join(&state, 1, key["key"].as_str().unwrap()).await.unwrap();

    let (status, list) = call(&app, token, "GET", "/api/v2/tailnet/-/devices", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["devices"].as_array().unwrap().len(), 1, "{list}");
    check_answer(DEVICES, "GET", status, &list);
    let id = list["devices"][0]["id"].as_str().unwrap();

    let one = format!("/api/v2/device/{id}");
    let (status, device) = call(&app, token, "GET", &one, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(DEVICE, "GET", status, &device);

    let tags = json!({"tags": ["tag:k8s"]});
    check_request(DEVICE_TAGS, "POST", &tags);
    let (status, body) = call(&app, token, "POST", &format!("{one}/tags"), Some(tags)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    check_answer(DEVICE_TAGS, "POST", status, &body);

    let authorized = format!("{one}/authorized");
    let approval = json!({"authorized": true});
    check_request(DEVICE_AUTHORIZED, "POST", &approval);
    let (status, body) = call(&app, token, "POST", &authorized, Some(approval)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    check_answer(DEVICE_AUTHORIZED, "POST", status, &body);
    let (status, body) = call(&app, token, "POST", &authorized, Some(json!({}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    check_answer(DEVICE_AUTHORIZED, "POST", status, &body);

    let path = format!("{one}/name");
    for (name, expected) in [
        ("renamed", StatusCode::OK),
        ("not a name", StatusCode::BAD_REQUEST),
    ] {
        let name = json!({"name": name});
        check_request(DEVICE_NAME, "POST", &name);
        let (status, body) = call(&app, token, "POST", &path, Some(name)).await;
        assert_eq!(status, expected, "{body}");
        check_answer(DEVICE_NAME, "POST", status, &body);
    }

    let path = format!("{one}/routes");
    for (routes, expected) in [
        (json!(["10.0.0.0/24", "0.0.0.0/0"]), StatusCode::OK),
        (json!(["nonsense"]), StatusCode::BAD_REQUEST),
    ] {
        let routes = json!({"routes": routes});
        check_request(DEVICE_ROUTES, "POST", &routes);
        let (status, body) = call(&app, token, "POST", &path, Some(routes)).await;
        assert_eq!(status, expected, "{body}");
        check_answer(DEVICE_ROUTES, "POST", status, &body);
    }
    let (status, body) = call(&app, token, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(DEVICE_ROUTES, "GET", status, &body);

    let path = format!("{one}/key");
    for off in [true, false] {
        let key = json!({"keyExpiryDisabled": off});
        check_request(DEVICE_KEY, "POST", &key);
        let (status, body) = call(&app, token, "POST", &path, Some(key)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        check_answer(DEVICE_KEY, "POST", status, &body);
    }
    let path = format!("{one}/expire");
    let (status, body) = call(&app, token, "POST", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    check_answer(DEVICE_EXPIRE, "POST", status, &body);

    // Refusals: a tag the client may not give, and no such device.
    let tags = Some(json!({"tags": ["tag:db"]}));
    let (status, body) = call(&app, token, "POST", &format!("{one}/tags"), tags).await;
    assert!(status.is_client_error(), "{status} {body}");
    check_answer(DEVICE_TAGS, "POST", status, &body);
    let (status, body) = call(&app, token, "GET", "/api/v2/device/999", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    check_answer(DEVICE, "GET", status, &body);

    let (status, body) = call(&app, token, "DELETE", &one, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(DEVICE, "DELETE", status, &body);
}

/// The tailnet's settings, read and changed, are as Tailscale's schema
/// has them, and so is the refusal of one that this server lacks.
#[tokio::test]
#[ignore = "needs the network: downloads Tailscale's OpenAPI schema"]
async fn settings_are_taken_and_given_as_tailscales_schema_has_them() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["feature_settings"], &[]).await;
    let token = Some(token.as_str());
    let path = "/api/v2/tailnet/-/settings";

    let (status, body) = call(&app, token, "GET", path, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(SETTINGS, "GET", status, &body);
    for (change, expected) in [
        (json!({"devicesApprovalOn": true}), StatusCode::OK),
        (json!({"usersApprovalOn": true}), StatusCode::BAD_REQUEST),
    ] {
        check_request(SETTINGS, "PATCH", &change);
        let (status, body) = call(&app, token, "PATCH", path, Some(change)).await;
        assert_eq!(status, expected, "{body}");
        check_answer(SETTINGS, "PATCH", status, &body);
    }
}

/// DNS settings: every request that changes them, and what they are read
/// as afterwards.
#[tokio::test]
#[ignore = "needs the network: downloads Tailscale's OpenAPI schema"]
async fn dns_settings_are_taken_and_given_as_tailscales_schema_has_them() {
    let state = state().await;
    let app = router(state.clone());
    let token = token(&state, &["dns"], &[]).await;
    let token = Some(token.as_str());
    for (declared, method, change) in [
        (
            DNS_NAMESERVERS,
            "POST",
            json!({"dns": ["9.9.9.9", "2620:fe::fe"]}),
        ),
        (DNS_PREFERENCES, "POST", json!({"magicDNS": true})),
        (
            DNS_SEARCH_PATHS,
            "POST",
            json!({"searchPaths": ["corp.example.com"]}),
        ),
        (
            DNS_SPLIT,
            "PATCH",
            json!({"corp.example.com": ["10.0.0.53"], "lab.example.com": null}),
        ),
        (DNS_SPLIT, "PUT", json!({"lab.example.com": ["10.0.0.54"]})),
        (
            DNS_CONFIGURATION,
            "POST",
            json!({
                "nameservers": [{"address": "9.9.9.9", "useWithExitNode": true}],
                "splitDNS": {"corp.example.com": [{"address": "10.0.0.53"}]},
                "searchPaths": ["corp.example.com"],
                "preferences": {"overrideLocalDNS": true, "magicDNS": true},
            }),
        ),
    ] {
        let path = format!("/api/v2{}", declared.replace("{tailnet}", "-"));
        check_request(declared, method, &change);
        let (status, body) = call(&app, token, method, &path, Some(change)).await;
        assert_eq!(status, StatusCode::OK, "{method} {path}: {body}");
        check_answer(declared, method, status, &body);
        let (status, body) = call(&app, token, "GET", &path, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        check_answer(declared, "GET", status, &body);
    }
}

/// The policy file: reading, replacing and validating it answer as
/// Tailscale's schema has them. The file itself is an object of no
/// declared shape there.
#[tokio::test]
#[ignore = "needs the network: downloads Tailscale's OpenAPI schema"]
async fn the_policy_file_is_served_as_tailscales_schema_has_it() {
    let state = state().await;
    let app = router(state.clone());
    let reader = token(&state, &["policy_file:read"], &[]).await;
    let token = token(&state, &["policy_file"], &[]).await;
    let token = Some(token.as_str());
    let acl = "/api/v2/tailnet/-/acl";
    let validate = "/api/v2/tailnet/-/acl/validate";

    let (status, file) = call(&app, token, "GET", acl, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(POLICY_FILE, "GET", status, &file);

    let new = json!({"tagOwners": {"tag:ci": []}, "acls": []});
    check_request(POLICY_FILE, "POST", &new);
    let (status, body) = call(&app, token, "POST", acl, Some(new.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(*body, new);
    check_answer(POLICY_FILE, "POST", status, &body);

    let wrong = json!({"acl": []});
    let (status, body) = call(&app, token, "POST", acl, Some(wrong.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    check_answer(POLICY_FILE, "POST", status, &body);
    let (status, body) = call(&app, Some(&reader), "POST", acl, Some(new.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    check_answer(POLICY_FILE, "POST", status, &body);

    // A file that fails is a 200 with a message, and one that passes a
    // 200 without.
    let (status, body) = call(&app, token, "POST", validate, Some(wrong)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["message"].is_string(), "{body}");
    check_answer(POLICY_VALIDATE, "POST", status, &body);
    let (status, body) = call(&app, token, "POST", validate, Some(new)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.get("message").is_none(), "{body}");
    check_answer(POLICY_VALIDATE, "POST", status, &body);
}

/// Users: every answer about them, the request for a role, and their
/// removal.
#[tokio::test]
#[ignore = "needs the network: downloads Tailscale's OpenAPI schema"]
async fn users_are_given_as_tailscales_schema_has_them() {
    let state = state().await;
    let app = router(state.clone());
    let (_, admins) = super::tests::person(&state, "alice", Role::Admin).await;
    let (bob, _) = super::tests::person(&state, "bob", Role::ItAdmin).await;
    let admins = Some(admins.as_str());

    let list = "/api/v2/tailnet/-/users";
    let (status, body) = call(&app, admins, "GET", list, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(USERS, "GET", status, &body);
    let one = format!("/api/v2/users/{}", bob.id.0);
    let (status, body) = call(&app, admins, "GET", &one, None).await;
    assert_eq!(status, StatusCode::OK);
    check_answer(USER, "GET", status, &body);

    let path = format!("{one}/role");
    for (role, expected) in [
        ("auditor", StatusCode::OK),
        ("owner", StatusCode::FORBIDDEN),
    ] {
        let request = json!({"role": role});
        check_request(USER_ROLE, "POST", &request);
        let (status, body) = call(&app, admins, "POST", &path, Some(request)).await;
        assert_eq!(status, expected, "{body}");
        check_answer(USER_ROLE, "POST", status, &body);
    }
    let bad = Some(json!({"role": "root"}));
    let (status, body) = call(&app, admins, "POST", &path, bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    check_answer(USER_ROLE, "POST", status, &body);
    let (status, body) = call(&app, admins, "GET", "/api/v2/users/99", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    check_answer(USER, "GET", status, &body);

    // Refused to one who does not manage users, then done, then
    // nobody to remove.
    let (_, networks) = super::tests::person(&state, "nora", Role::NetworkAdmin).await;
    for (token, expected) in [
        (Some(networks.as_str()), StatusCode::FORBIDDEN),
        (admins, StatusCode::OK),
        (admins, StatusCode::NOT_FOUND),
    ] {
        let path = format!("/api/v2/users/{}/delete", bob.id.0);
        let (status, body) = call(&app, token, "POST", &path, None).await;
        assert_eq!(status, expected, "{body}");
        check_answer(USER_DELETE, "POST", status, &body);
    }
}

/// The audit log: its entries, for changes of several kinds made by a
/// person, a client and the administrator, and its refusals.
#[tokio::test]
#[ignore = "needs the network: downloads Tailscale's OpenAPI schema"]
async fn the_audit_log_is_given_as_tailscales_schema_has_it() {
    let state = state().await;
    let app = router(state.clone());
    let (_, admins) = super::tests::person(&state, "alice", Role::Admin).await;
    let (bob, _) = super::tests::person(&state, "bob", Role::ItAdmin).await;
    let client = token(&state, &["users", "dns"], &[]).await;
    let admins = Some(admins.as_str());

    // Something of each kind of target, by each kind of actor.
    let role = format!("/api/v2/users/{}/role", bob.id.0);
    let auditor = Some(json!({"role": "auditor"}));
    let (status, _) = call(&app, admins, "POST", &role, auditor).await;
    assert_eq!(status, StatusCode::OK);
    let member = Some(json!({"role": "member"}));
    let (status, _) = call(&app, Some(&client), "POST", &role, member).await;
    assert_eq!(status, StatusCode::OK);
    join(&state, 1, &key_request(&["tag:k8s"]).to_string())
        .await
        .ok();
    let by = rustscale_types::Actor::Admin;
    assert!(state.tailnet.create_zone(by, "lab").await.unwrap());
    state.tailnet.set_device_approval(by, true).await.unwrap();

    let list = "/api/v2/tailnet/-/logging/configuration";
    let all = format!("{list}?start=2020-01-01T00:00:00Z&end=2100-01-01T00:00:00Z");
    let (status, body) = call(&app, admins, "GET", &all, None).await;
    assert_eq!(status, StatusCode::OK);
    let logs = body["logs"].as_array().unwrap();
    // The policy the tailnet starts with, two tokens, a client, two
    // roles, a zone and a setting at the least.
    assert!(logs.len() >= 8, "{body}");
    check_answer(AUDIT_LOG, "GET", status, &body);

    let (status, body) = call(&app, admins, "GET", list, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    check_answer(AUDIT_LOG, "GET", status, &body);
    let (status, body) = call(&app, Some(&client), "GET", &all, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    check_answer(AUDIT_LOG, "GET", status, &body);
}

/// Every event the audit log can tell is one Tailscale names, so that
/// its `event` filter finds it, but for the short list of changes
/// Tailscale has nothing like.
#[test]
#[ignore = "needs the network: downloads Tailscale's OpenAPI schema"]
fn the_audit_logs_events_are_tailscales() {
    let named = &schema()["components"]["parameters"]["event"]["schema"]["items"]["enum"];
    let named: Vec<&str> = (named.as_array().unwrap().iter())
        .map(|name| name.as_str().unwrap())
        .collect();
    assert!(named.contains(&"NODE.UPDATE.ACL_TAGS"), "{named:?}");
    let own = super::logs::tests::OWN_EVENTS;
    for event in super::logs::tests::events() {
        let known = named.contains(&event.as_str()) || own.contains(&event.as_str());
        assert!(known, "{event} is not an event of Tailscale's");
    }
    for event in own {
        assert!(!named.contains(&event), "{event} is Tailscale's now");
    }
}

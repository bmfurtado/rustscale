//! The policy file: `/api/v2/tailnet/{tailnet}/acl`.
//!
//! The file is read and replaced whole, as text: HuJSON as its author
//! wrote it. A caller that asks for JSON gets the same file without its
//! comments and trailing commas.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{ACCEPT, CONTENT_TYPE, ETAG, IF_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use rustscale_core::CoreError;
use rustscale_plugin_api::PluginError;
use rustscale_policy::hujson;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::auth::{Action, Caller};
use super::{ApiError, ApiResult, allow, check_tailnet};
use crate::AppState;
use crate::config::DefaultPolicy;

const HUJSON: &str = "application/hujson";

/// The ETag of a tailnet whose policy file was never set, as on
/// Tailscale.
const UNSET_ETAG: &str = "ts-default";

/// The file as it reads while none is set: one that allows what the
/// server's `[policy] default` allows, so that saving it unchanged
/// keeps devices reaching what they reached. Saving it does change who
/// may give tags: while no file is set the administrator and users may
/// give any, and under a file only those in its `tagOwners`. The file
/// says so to whoever reads it.
fn default_file(state: &AppState) -> &'static str {
    match state.default_policy {
        DefaultPolicy::AllowAll => {
            r#"{
	// No policy file is set. By default every device reaches every other.
	// Once a file is set, only tags listed in "tagOwners" can be given to
	// devices and keys, and auth keys with other tags stop working.
	"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
}
"#
        }
        DefaultPolicy::DenyAll => {
            r#"{
	// No policy file is set. By default no device reaches another.
	// Once a file is set, only tags listed in "tagOwners" can be given to
	// devices and keys, and auth keys with other tags stop working.
	"acls": [],
}
"#
        }
    }
}

/// The file's version: a hash of its text.
fn etag(policy: Option<&str>) -> String {
    match policy {
        Some(text) => Sha256::digest(text.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        None => UNSET_ETAG.to_owned(),
    }
}

/// The policy file as an answer: HuJSON as written for a caller that
/// accepts it, standard JSON otherwise, and its version in `ETag`.
fn file(state: &AppState, headers: &HeaderMap, policy: Option<&str>) -> ApiResult<Response> {
    let text = policy.unwrap_or(default_file(state));
    let wants_hujson = headers
        .get(ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains(HUJSON));
    let (content_type, body) = match wants_hujson {
        true => (HUJSON, text.to_owned()),
        false => {
            // A stored file has passed the engine, so it converts.
            let json = hujson::to_json(text).map_err(|e| {
                tracing::error!(error = %e, "the stored policy file is not HuJSON");
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
            })?;
            ("application/json", json)
        }
    };
    let version =
        HeaderValue::from_str(&format!("\"{}\"", etag(policy))).expect("a hash is a header value");
    let headers = [
        (CONTENT_TYPE, HeaderValue::from_static(content_type)),
        (ETAG, version),
    ];
    Ok((headers, body).into_response())
}

/// A body as the text of a policy file.
fn text(body: &Bytes) -> ApiResult<&str> {
    std::str::from_utf8(body).map_err(|_| ApiError::bad_request("the policy file is not UTF-8"))
}

/// What the engine says is wrong with a file it refuses.
fn refusal(e: CoreError) -> Result<String, ApiError> {
    match e {
        CoreError::Plugin(PluginError::Invalid(why)) => Ok(why),
        e => Err(e.into()),
    }
}

/// `GET /api/v2/tailnet/{tailnet}/acl`: the policy file.
pub(super) async fn get(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::ReadPolicy)?;
    let policy = state.tailnet.policy().await?;
    file(&state, &headers, policy.as_deref())
}

/// `POST /api/v2/tailnet/{tailnet}/acl`: replace the policy file with
/// the body, HuJSON or JSON. With `If-Match`, only if the file is still
/// the version named: the `ETag` it was read with, or `ts-default` for
/// a file that was never set. A file the policy engine refuses, which
/// includes one whose tests fail, changes nothing. An empty body takes
/// the file away, as on Tailscale, and the server's default applies.
pub(super) async fn set(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::WritePolicy)?;
    let new = Some(text(&body)?).filter(|text| !text.trim().is_empty());
    let expected = headers
        .get(IF_MATCH)
        .map(|value| value.to_str().unwrap_or_default().trim().trim_matches('"'));
    let replaced = state
        .tailnet
        .replace_policy(new, |current| {
            expected.is_none_or(|version| version == etag(current))
        })
        .await;
    match replaced {
        Ok(true) => {}
        Ok(false) => {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "precondition failed, invalid old hash",
            ));
        }
        Err(e) => return Err(ApiError::bad_request(refusal(e)?)),
    }
    tracing::info!(by = ?caller.actor(), "policy file replaced through the API");
    file(&state, &headers, new)
}

/// `POST /api/v2/tailnet/{tailnet}/acl/validate`: say whether a policy
/// file would be accepted, or whether tests pass, and change nothing.
///
/// A body that is an object is a whole policy file. A body that is an
/// array is a list of tests, run against the policy file in force.
/// As on Tailscale the answer is 200 either way, with a message when
/// something is wrong. Without one, tests that pass get the empty body
/// Tailscale documents. A file that passes gets `{}`: Tailscale's Go
/// client, which Terraform uses, read the answer as JSON whatever it was
/// before it could send tests, and newer ones take either.
pub(super) async fn validate(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    body: Bytes,
) -> ApiResult<Response> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::ReadPolicy)?;
    let given = text(&body)?;
    let failed = |message: String| axum::Json(json!({ "message": message })).into_response();
    let passed;
    // The file in force, when it is judged with other tests than its own.
    let mut in_force = None;
    let parsed = match hujson::parse(given) {
        Err(why) => return Ok(failed(format!("the body is not HuJSON: {why}"))),
        Ok(parsed) => parsed,
    };
    let candidate = match parsed.value {
        Value::Array(tests) => {
            // The engine is given the tests without the repeats it would
            // refuse in a file.
            if let Some(repeated) = parsed.repeated.first() {
                return Ok(failed(format!("tests{repeated}")));
            }
            // The file in force, with these tests in place of its own.
            let current = state.tailnet.policy().await?;
            let json = hujson::to_json(current.as_deref().unwrap_or(default_file(&state)))
                .map_err(|e| {
                    tracing::error!(error = %e, "the stored policy file is not HuJSON");
                    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
                })?;
            let mut file: Value = serde_json::from_str(&json).map_err(|e| {
                tracing::error!(error = %e, "the stored policy file is not JSON");
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
            })?;
            // Of a key the file has twice this kept the last value, which
            // is the one in force.
            // Field names count in any letter case.
            if let Some(fields) = file.as_object_mut() {
                fields.retain(|name, _| !name.eq_ignore_ascii_case("tests"));
            }
            file["tests"] = Value::Array(Vec::new());
            in_force = Some(file.to_string());
            file["tests"] = Value::Array(tests);
            passed = StatusCode::OK.into_response();
            file.to_string()
        }
        Value::Object(_) => {
            passed = axum::Json(json!({})).into_response();
            given.to_owned()
        }
        _ => {
            return Ok(failed(
                "the body is neither a policy file nor a list of tests".into(),
            ));
        }
    };
    let Err(e) = state.tailnet.check_policy(&candidate).await else {
        return Ok(passed);
    };
    let why = refusal(e)?;
    // A file set long ago may have a form that is refused in a new one.
    // The tests are not at fault then, and the answer must not read so.
    if let Some(file) = in_force
        && let Err(e) = state.tailnet.check_policy(&file).await
    {
        let why = refusal(e)?;
        return Ok(failed(format!(
            "the tests were not run, because the policy file in force has to be corrected \
             first: {why}"
        )));
    }
    Ok(failed(why))
}

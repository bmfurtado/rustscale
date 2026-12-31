//! Pre-auth keys through the API: `/api/v2/tailnet/{tailnet}/keys`.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use axum::Json;
use axum::extract::{Path, State};
use rustscale_auth_preauth::KeyOptions;
use rustscale_types::{AuthKey, AuthKeyId};
use serde::{Deserialize, Serialize};

use super::auth::{Action, Caller};
use super::{ApiError, ApiJson, ApiResult, allow, check_tailnet};
use crate::AppState;
use crate::tailcfg::format_time;

/// How long a key lasts unless the request says, and the longest it can
/// say: 90 days, as on Tailscale.
const MAX_EXPIRY: Duration = Duration::from_secs(90 * 24 * 3600);
/// Tailscale's limit on a key's description.
const MAX_DESCRIPTION: usize = 50;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Create {
    reusable: bool,
    ephemeral: bool,
    preauthorized: bool,
    tags: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Devices {
    create: Create,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Capabilities {
    devices: Devices,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CreateKey {
    #[serde(default)]
    key_type: Option<String>,
    #[serde(default)]
    capabilities: Capabilities,
    #[serde(default)]
    expiry_seconds: i64,
    #[serde(default)]
    description: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Key {
    id: String,
    key_type: &'static str,
    /// The key itself: only in the answer that creates it.
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    description: String,
    created: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires: Option<String>,
    /// Whether the key can no longer join a device: it expired, or it
    /// was for one device and has joined it.
    invalid: bool,
    capabilities: Capabilities,
    /// The user the key's devices belong to, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct Keys {
    keys: Vec<Key>,
}

fn view(key: AuthKey, text: Option<String>, now: SystemTime) -> Key {
    Key {
        id: key.id.0.to_string(),
        key_type: "auth",
        key: text,
        description: key.description,
        created: format_time(key.created_at),
        expires: key.expires_at.map(format_time),
        invalid: key.expires_at.is_some_and(|at| at <= now) || (key.used && !key.reusable),
        capabilities: Capabilities {
            devices: Devices {
                create: Create {
                    reusable: key.reusable,
                    ephemeral: key.ephemeral,
                    preauthorized: key.preapproved,
                    tags: key.tags.into_iter().collect(),
                },
            },
        },
        user_id: key.user.map(|user| user.0.to_string()),
    }
}

/// `POST /api/v2/tailnet/{tailnet}/keys`: create a pre-auth key.
///
/// A key made by an OAuth client belongs to no user, so it has to give
/// tags, and only tags the caller's token holds or that these own in
/// the policy. The same is asked of the client again whenever the key
/// joins a device.
pub(super) async fn create(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    ApiJson(request): ApiJson<CreateKey>,
) -> ApiResult<Json<Key>> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::WriteKeys)?;
    if request
        .key_type
        .as_deref()
        .is_some_and(|t| !t.is_empty() && t != "auth")
    {
        return Err(ApiError::bad_request(
            "only keys of keyType \"auth\" can be created through the API; create an OAuth \
             client with `rustscale oauth-clients create`",
        ));
    }
    if request.description.chars().count() > MAX_DESCRIPTION {
        return Err(ApiError::bad_request(format!(
            "description must be at most {MAX_DESCRIPTION} characters"
        )));
    }
    let lifetime = match u64::try_from(request.expiry_seconds) {
        Ok(0) => MAX_EXPIRY,
        Ok(seconds) if seconds <= MAX_EXPIRY.as_secs() => Duration::from_secs(seconds),
        _ => {
            return Err(ApiError::bad_request(format!(
                "expirySeconds must be between 0 and {} (90 days)",
                MAX_EXPIRY.as_secs()
            )));
        }
    };
    let create = request.capabilities.devices.create;
    let mut tags = BTreeSet::new();
    for tag in create.tags {
        if !rustscale_core::is_tag(&tag) {
            return Err(ApiError::bad_request(format!(
                "tag {tag:?} must look like tag:name"
            )));
        }
        tags.insert(tag);
    }
    let user = match &caller {
        Caller::OAuthClient { tags: held, .. } => {
            if tags.is_empty() {
                return Err(ApiError::bad_request(
                    "a key created by an OAuth client must give tags: set \
                     capabilities.devices.create.tags",
                ));
            }
            // By what this token carries, which may be less than its
            // client holds.
            state.tailnet.check_tags_held(held, &tags).await?;
            None
        }
        Caller::User { id, .. } => Some(*id),
    };
    // And by the caller itself, as it will be asked when the key is
    // used: a key that could never join a device is refused here.
    state.tailnet.check_tags(caller.actor(), &tags).await?;
    let now = SystemTime::now();
    let opts = KeyOptions {
        reusable: create.reusable,
        ephemeral: create.ephemeral,
        tags,
        expires_at: Some(now + lifetime),
        // Whoever may create keys may create pre-approved ones, as on
        // Tailscale: no right over devices is asked for (decision 0019).
        preapproved: create.preauthorized,
    };
    let store = &state.tailnet.plugins().store;
    let (text, key) = rustscale_auth_preauth::create_described_key(
        &**store,
        user,
        caller.actor(),
        opts,
        request.description,
        now,
    )
    .await?;
    tracing::info!(key = key.id.0, by = ?caller.actor(), "pre-auth key created through the API");
    Ok(Json(view(key, Some(text), now)))
}

/// `GET /api/v2/tailnet/{tailnet}/keys`: every pre-auth key, without
/// the keys themselves.
pub(super) async fn list(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
) -> ApiResult<Json<Keys>> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::ReadKeys)?;
    let now = SystemTime::now();
    let keys = state.tailnet.plugins().store.list_auth_keys().await?;
    Ok(Json(Keys {
        keys: keys.into_iter().map(|key| view(key, None, now)).collect(),
    }))
}

fn key_id(text: &str) -> ApiResult<AuthKeyId> {
    // An id that is not a number is the id of no key.
    let id = text.parse().map_err(|_| ApiError::not_found("key"))?;
    Ok(AuthKeyId(id))
}

/// `GET /api/v2/tailnet/{tailnet}/keys/{id}`
pub(super) async fn get(
    State(state): State<AppState>,
    caller: Caller,
    Path((tailnet, id)): Path<(String, String)>,
) -> ApiResult<Json<Key>> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::ReadKeys)?;
    let id = key_id(&id)?;
    let keys = state.tailnet.plugins().store.list_auth_keys().await?;
    let key = keys.into_iter().find(|key| key.id == id);
    let key = key.ok_or_else(|| ApiError::not_found("key"))?;
    Ok(Json(view(key, None, SystemTime::now())))
}

/// `DELETE /api/v2/tailnet/{tailnet}/keys/{id}`: the key joins no more
/// devices. Those it joined stay.
pub(super) async fn delete(
    State(state): State<AppState>,
    caller: Caller,
    Path((tailnet, id)): Path<(String, String)>,
) -> ApiResult<()> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::WriteKeys)?;
    match state.tailnet.delete_auth_key(key_id(&id)?).await? {
        true => Ok(()),
        false => Err(ApiError::not_found("key")),
    }
}

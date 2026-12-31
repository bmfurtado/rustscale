//! Keys through the API: `/api/v2/tailnet/{tailnet}/keys`. They are the
//! pre-auth keys and people's personal access tokens. A pre-auth key is
//! named by its number and a token by its prefix, which is longer than
//! any such number.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use axum::Json;
use axum::extract::{Path, Query, State};
use rustscale_auth_preauth::KeyOptions;
use rustscale_types::{Actor, AuthKey, AuthKeyId, PersonalToken};
use serde::{Deserialize, Serialize};

use super::auth::{Action, Caller, MAX_DESCRIPTION};
use super::{ApiError, ApiJson, ApiResult, allow, check_tailnet};
use crate::AppState;
use crate::tailcfg::format_time;

/// How long a key lasts unless the request says, and the longest it can
/// say: 90 days, as on Tailscale.
const MAX_EXPIRY: Duration = Duration::from_secs(90 * 24 * 3600);

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Create {
    reusable: bool,
    ephemeral: bool,
    preauthorized: bool,
    /// `null` is how Tailscale's Go library sends no tags.
    #[serde(deserialize_with = "list_or_null")]
    tags: Vec<String>,
}

fn list_or_null<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Vec<String>, D::Error> {
    Ok(Option::deserialize(from)?.unwrap_or_default())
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
    /// How long the key lasts from its creation, if it expires.
    #[serde(skip_serializing_if = "Option::is_none")]
    expiry_seconds: Option<u64>,
    created: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires: Option<String>,
    /// Whether the key can no longer join a device: it expired, or it
    /// was for one device and has joined it.
    invalid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    capabilities: Option<Capabilities>,
    /// The user the key's devices belong to, if any, or whose token it
    /// is.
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
        expiry_seconds: key.expires_at.map(|at| lifetime(key.created_at, at)),
        created: format_time(key.created_at),
        expires: key.expires_at.map(format_time),
        invalid: key.expires_at.is_some_and(|at| at <= now) || (key.used && !key.reusable),
        capabilities: Some(Capabilities {
            devices: Devices {
                create: Create {
                    reusable: key.reusable,
                    ephemeral: key.ephemeral,
                    preauthorized: key.preapproved,
                    tags: key.tags.into_iter().collect(),
                },
            },
        }),
        user_id: key.user.map(|user| user.0.to_string()),
    }
}

fn lifetime(created: SystemTime, expires: SystemTime) -> u64 {
    let lasts = expires.duration_since(created).unwrap_or_default();
    lasts.as_secs()
}

fn token_view(token: PersonalToken, now: SystemTime) -> Key {
    Key {
        id: token.prefix,
        key_type: "api",
        key: None,
        description: token.description,
        expiry_seconds: Some(lifetime(token.created_at, token.expires_at)),
        created: format_time(token.created_at),
        expires: Some(format_time(token.expires_at)),
        invalid: token.expires_at <= now,
        capabilities: None,
        user_id: Some(token.user.0.to_string()),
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
             client with `rustscale oauth-clients create` and an API access token with \
             `rustscale api-tokens create`",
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

#[derive(Debug, Deserialize)]
pub(super) struct Which {
    #[serde(default)]
    all: bool,
}

/// `GET /api/v2/tailnet/{tailnet}/keys`: the pre-auth keys and personal
/// access tokens, each kind if the caller may see it, without the keys
/// themselves. A person is shown their own unless they ask for all.
pub(super) async fn list(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    Query(which): Query<Which>,
) -> ApiResult<Json<Keys>> {
    check_tailnet(&state, &tailnet)?;
    if !caller.may(Action::ReadTokens) {
        allow(&caller, Action::ReadKeys)?;
    }
    let only = match &caller {
        Caller::User { id, .. } if !which.all => Some(*id),
        _ => None,
    };
    let now = SystemTime::now();
    let store = &state.tailnet.plugins().store;
    let mut keys = Vec::new();
    if caller.may(Action::ReadKeys) {
        let mut auth_keys = store.list_auth_keys().await?;
        if let Some(id) = only {
            auth_keys.retain(|key| key.user == Some(id) || key.created_by == Actor::User(id));
        }
        keys.extend(auth_keys.into_iter().map(|key| view(key, None, now)));
    }
    if caller.may(Action::ReadTokens) {
        let mut tokens = store.list_personal_tokens().await?;
        if let Some(id) = only {
            tokens.retain(|token| token.user == id);
        }
        keys.extend(tokens.into_iter().map(|token| token_view(token, now)));
    }
    Ok(Json(Keys { keys }))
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
    // Asked for first: a caller that may see neither kind learns nothing
    // about which ids exist.
    if caller.may(Action::ReadTokens)
        && let store = &state.tailnet.plugins().store
        && let Some(token) = store.personal_token_by_prefix(&id).await?
    {
        return Ok(Json(token_view(token, SystemTime::now())));
    }
    allow(&caller, Action::ReadKeys)?;
    let id = key_id(&id)?;
    let keys = state.tailnet.plugins().store.list_auth_keys().await?;
    let key = keys.into_iter().find(|key| key.id == id);
    let key = key.ok_or_else(|| ApiError::not_found("key"))?;
    Ok(Json(view(key, None, SystemTime::now())))
}

/// `DELETE /api/v2/tailnet/{tailnet}/keys/{id}`: the key joins no more
/// devices, and those it joined stay; a token calls the API no more.
pub(super) async fn delete(
    State(state): State<AppState>,
    caller: Caller,
    Path((tailnet, id)): Path<(String, String)>,
) -> ApiResult<()> {
    check_tailnet(&state, &tailnet)?;
    if caller.may(Action::WriteTokens) {
        let store = &state.tailnet.plugins().store;
        if store.delete_personal_token(&id).await? {
            tracing::info!(token = %id, by = ?caller.actor(), "API access token revoked through the API");
            return Ok(());
        }
    }
    allow(&caller, Action::WriteKeys)?;
    match state.tailnet.delete_auth_key(key_id(&id)?).await? {
        true => Ok(()),
        false => Err(ApiError::not_found("key")),
    }
}

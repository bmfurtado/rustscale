//! Keys through the API: `/api/v2/tailnet/{tailnet}/keys`. They are the
//! pre-auth keys and people's personal access tokens. A pre-auth key is
//! named by its number and a token by its prefix, which is longer than
//! any such number.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use axum::Json;
use axum::extract::{Path, Query, State};
use rustscale_auth_preauth::KeyOptions;
use rustscale_types::{Actor, AuthKey, AuthKeyId, PersonalToken, Role};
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
    /// Ours, not Tailscale's: the DNS zone the key's devices are placed
    /// in.
    #[serde(skip_serializing_if = "Option::is_none")]
    zone: Option<String>,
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
    /// When the key was revoked. As on Tailscale a key for one device is
    /// revoked by joining it.
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked: Option<String>,
    /// Whether the key can no longer join a device: it expired or was
    /// revoked.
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

fn is_dead(key: &AuthKey, now: SystemTime) -> bool {
    key.dead_since().is_some_and(|at| at <= now)
}

fn view(key: AuthKey, text: Option<String>, now: SystemTime) -> Key {
    let invalid = is_dead(&key, now);
    let revoked = key.ended_at().map(format_time);
    Key {
        id: key.id.0.to_string(),
        key_type: "auth",
        key: text,
        description: key.description,
        expiry_seconds: key.expires_at.map(|at| lifetime(key.created_at, at)),
        created: format_time(key.created_at),
        expires: key.expires_at.map(format_time),
        revoked,
        invalid,
        capabilities: Some(Capabilities {
            devices: Devices {
                create: Create {
                    reusable: key.reusable,
                    ephemeral: key.ephemeral,
                    preauthorized: key.preapproved,
                    tags: key.tags.into_iter().collect(),
                    zone: key.zone,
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
        revoked: None,
        invalid: token.expires_at <= now,
        capabilities: None,
        user_id: Some(token.user.0.to_string()),
    }
}

/// As [`allow`], but a Member, whose token is from when they had another
/// role, is told that there is nothing here. Tailscale's service answers
/// them so when they read or create a key.
fn allow_keys(caller: &Caller, action: Action) -> ApiResult<()> {
    allow(caller, action).map_err(|refused| match caller {
        Caller::User {
            role: Role::Member, ..
        } => ApiError::new(axum::http::StatusCode::NOT_FOUND, "not found"),
        _ => refused,
    })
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
    allow_keys(&caller, Action::WriteKeys)?;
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
    // To place a device takes the same right whether it is there already
    // or joins with the key.
    if create.zone.is_some() {
        allow(&caller, Action::PlaceDevices)?;
    }
    let tags: BTreeSet<String> = create.tags.into_iter().collect();
    let (user, held) = match &caller {
        Caller::OAuthClient { tags: held, .. } => {
            if tags.is_empty() {
                return Err(ApiError::bad_request(
                    "a key created by an OAuth client must give tags: set \
                     capabilities.devices.create.tags",
                ));
            }
            // By what this token carries, which may be less than its
            // client holds.
            (None, Some(held))
        }
        Caller::User { id, .. } => (Some(*id), None),
        // The administrator is no user, so a key of theirs is for
        // tagged devices too; any tag may be given.
        Caller::Admin => {
            if tags.is_empty() {
                return Err(ApiError::bad_request(
                    "a key created at the admin socket through the API must give tags: \
                     set capabilities.devices.create.tags",
                ));
            }
            (None, None)
        }
    };
    let now = SystemTime::now();
    let opts = KeyOptions {
        reusable: create.reusable,
        ephemeral: create.ephemeral,
        tags,
        expires_at: Some(now + lifetime),
        // Whoever may create keys may create pre-approved ones, as on
        // Tailscale: no right over devices is asked for (decision 0019).
        preapproved: create.preauthorized,
        zone: create.zone,
    };
    let by = caller.actor();
    let (text, key) = rustscale_auth_preauth::make_key(user, by, opts, request.description, now)?;
    let key = state.tailnet.create_auth_key(by, held, key).await?;
    Ok(Json(view(key, Some(text), now)))
}

#[derive(Debug, Deserialize)]
pub(super) struct Which {
    #[serde(default)]
    all: bool,
    /// Ours, not Tailscale's: list those that are no longer valid too.
    #[serde(default)]
    invalid: bool,
}

/// `GET /api/v2/tailnet/{tailnet}/keys`: the pre-auth keys and personal
/// access tokens, each kind if the caller may see it, without the keys
/// themselves. A person is shown their own unless they ask for all.
///
/// As on Tailscale the list leaves out what is no longer valid, which
/// can still be read by its id. The console asks for those too.
pub(super) async fn list(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    Query(which): Query<Which>,
) -> ApiResult<Json<Keys>> {
    check_tailnet(&state, &tailnet)?;
    if !caller.may(Action::ReadTokens) {
        allow_keys(&caller, Action::ReadKeys)?;
    }
    let only = match &caller {
        Caller::User { id, .. } if !which.all => Some(*id),
        _ => None,
    };
    let now = SystemTime::now();
    let listed = state.tailnet.credentials().await?;
    let mut keys = Vec::new();
    if caller.may(Action::ReadKeys) {
        let mut auth_keys = listed.auth_keys;
        if let Some(id) = only {
            auth_keys.retain(|key| key.user == Some(id) || key.created_by == Actor::User(id));
        }
        auth_keys.retain(|key| which.invalid || !is_dead(key, now));
        keys.extend(auth_keys.into_iter().map(|key| view(key, None, now)));
    }
    if caller.may(Action::ReadTokens) {
        let mut tokens = listed.personal_tokens;
        if let Some(id) = only {
            tokens.retain(|token| token.user == id);
        }
        tokens.retain(|token| which.invalid || token.expires_at > now);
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
        && let Some(token) = state.tailnet.personal_token(&id).await?
    {
        return Ok(Json(token_view(token, SystemTime::now())));
    }
    allow_keys(&caller, Action::ReadKeys)?;
    let id = key_id(&id)?;
    let key = state.tailnet.auth_key(id).await?;
    let key = key.ok_or_else(|| ApiError::not_found("key"))?;
    Ok(Json(view(key, None, SystemTime::now())))
}

/// `DELETE /api/v2/tailnet/{tailnet}/keys/{id}`: the key joins no more
/// devices, and those it joined stay; a token calls the API no more.
/// As on Tailscale the key can still be read, as one that was revoked.
pub(super) async fn delete(
    State(state): State<AppState>,
    caller: Caller,
    Path((tailnet, id)): Path<(String, String)>,
) -> ApiResult<()> {
    check_tailnet(&state, &tailnet)?;
    let by = caller.actor();
    if caller.may(Action::WriteTokens) && state.tailnet.delete_personal_token(by, &id).await? {
        return Ok(());
    }
    allow_keys(&caller, Action::WriteKeys)?;
    match state.tailnet.revoke_auth_key(by, key_id(&id)?).await? {
        true => Ok(()),
        false => Err(ApiError::not_found("key")),
    }
}

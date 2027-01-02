//! Keys through the API: `/api/v2/tailnet/{tailnet}/keys`. They are the
//! pre-auth keys and people's personal access tokens. A pre-auth key is
//! named by its number and a token by its prefix, which is longer than
//! any such number.
//!
//! Under `/api/rustscale/v1/keys` is what Tailscale's keys have no place
//! for: a key for a user created here or on a user's behalf, one that
//! does not expire, a list that tells what each key begins with and
//! whether it was used, and removing a key for good.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use axum::Json;
use axum::extract::{Path, Query, State};
use rustscale_auth_preauth::KeyOptions;
use rustscale_types::{Actor, AuthKey, AuthKeyId, OAuthClient, PersonalToken, Role, User};
use serde::{Deserialize, Serialize};

use super::auth::{Action, Caller, MAX_DESCRIPTION};
use super::{ApiError, ApiJson, ApiResult, allow, check_tailnet};
use crate::AppState;
use crate::admin;
use crate::tailcfg::format_time;

/// How long a key lasts unless the request says, and the longest it can
/// say: 90 days, as on Tailscale.
const MAX_EXPIRY: Duration = Duration::from_secs(90 * 24 * 3600);

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Create {
    pub(crate) reusable: bool,
    pub(crate) ephemeral: bool,
    pub(crate) preauthorized: bool,
    /// `null` is how Tailscale's Go library sends no tags.
    #[serde(deserialize_with = "list_or_null")]
    pub(crate) tags: Vec<String>,
    /// Ours, not Tailscale's: the DNS zone the key's devices are placed
    /// in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) zone: Option<String>,
}

fn list_or_null<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Vec<String>, D::Error> {
    Ok(Option::deserialize(from)?.unwrap_or_default())
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Devices {
    pub(crate) create: Create,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Capabilities {
    pub(crate) devices: Devices,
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Key {
    pub(crate) id: String,
    key_type: String,
    /// The key itself: only in the answer that creates it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) key: Option<String>,
    #[serde(default)]
    pub(crate) description: String,
    /// How long the key lasts from its creation, if it expires.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expiry_seconds: Option<u64>,
    pub(crate) created: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expires: Option<String>,
    /// When the key was revoked. As on Tailscale a key for one device is
    /// revoked by joining it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) revoked: Option<String>,
    /// Whether the key can no longer join a device: it expired or was
    /// revoked.
    pub(crate) invalid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) capabilities: Option<Capabilities>,
    /// The user the key's devices belong to, if any, or whose token it
    /// is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) user_id: Option<String>,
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
        key_type: "auth".into(),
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
        key_type: "api".into(),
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

/// A pre-auth key as rustscale's own list tells it: Tailscale's key, and
/// what that has no place for.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OwnKey {
    #[serde(flatten)]
    pub(crate) key: Key,
    /// What the key begins with, to tell keys apart by.
    pub(crate) prefix: String,
    /// The login name of the user the key's devices belong to. Left out
    /// for a key whose devices belong to their tags alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) user: Option<String>,
    /// The login name of the user the key was made by or on behalf of,
    /// or `oauth-client:<client id>`; left out for the administrator's
    /// own key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) created_by: Option<String>,
    /// Whether a device joined with it.
    pub(crate) used: bool,
    /// Whether someone revoked it. Tailscale's `revoked` is also set
    /// when a key for one device has joined it.
    pub(crate) withdrawn: bool,
}

fn own_view(
    key: AuthKey,
    users: &[User],
    clients: &[OAuthClient],
    text: Option<String>,
    now: SystemTime,
) -> OwnKey {
    let login = |id| match users.iter().find(|user: &&User| user.id == id) {
        Some(user) => user.login_name(users).into_owned(),
        None => format!("#{}", id.0),
    };
    OwnKey {
        prefix: key.prefix.clone(),
        user: key.user.map(login),
        created_by: match key.created_by {
            Actor::Admin => None,
            Actor::User(creator) => Some(login(creator)),
            Actor::OAuthClient(creator) => {
                Some(match clients.iter().find(|client| client.id == creator) {
                    Some(client) => format!("oauth-client:{}", client.client_id),
                    None => format!("oauth-client:#{}", creator.0),
                })
            }
        },
        used: key.used_at.is_some(),
        withdrawn: key.revoked_at.is_some(),
        key: view(key, text, now),
    }
}

/// `GET /api/rustscale/v1/keys`: every pre-auth key, those that are no
/// longer valid too, without the keys themselves.
pub(super) async fn list_own(
    State(state): State<AppState>,
    caller: Caller,
) -> ApiResult<Json<Vec<OwnKey>>> {
    allow_keys(&caller, Action::ReadKeys)?;
    let now = SystemTime::now();
    let listed = state.tailnet.credentials().await?;
    let (users, clients) = (&listed.users, &listed.oauth_clients);
    let keys = listed.auth_keys.into_iter();
    Ok(Json(
        keys.map(|key| own_view(key, users, clients, None, now))
            .collect(),
    ))
}

/// A key as the administrator at the server's socket creates one.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct CreateOwnKey {
    /// The name of the user, one created here, the key's devices belong
    /// to. A key that gives tags may name none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) user: Option<String>,
    /// The login name of the user the key is made on behalf of: it may
    /// only carry tags that user may apply, now and whenever it is used.
    /// Left out, the key is the administrator's own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) created_by: Option<String>,
    pub(crate) capabilities: Capabilities,
    /// Left out, the key does not expire.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expiry_seconds: Option<u64>,
    pub(crate) description: String,
}

/// The one user among `found`, whom `name` names; none if it fits
/// several. A local user from before names were limited can be called
/// what another one is known by, and a name that fits two names neither:
/// a key is not handed to whoever happens to be listed first.
fn the_one<'a>(
    mut found: impl Iterator<Item = &'a User>,
    name: &str,
) -> ApiResult<Option<&'a User>> {
    match (found.next(), found.next()) {
        (Some(_), Some(_)) => Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            format!(
                "several users are known as {name:?}; rename the local one with `users rename`"
            ),
        )),
        (user, _) => Ok(user),
    }
}

/// Refuses everyone but the administrator at the server's socket, for
/// what the network's callers could not do before it was served here
/// (decision 0051).
fn at_the_socket(caller: &Caller, what: &str) -> ApiResult<()> {
    match caller {
        Caller::Admin => Ok(()),
        _ => Err(ApiError::new(
            axum::http::StatusCode::FORBIDDEN,
            format!(
                "calling actor does not have enough permissions to perform this function: \
                 {what} at the server's admin socket"
            ),
        )),
    }
}

/// `POST /api/rustscale/v1/keys`: create a key for a user created here,
/// on a user's behalf, or one that does not expire.
///
/// Only for the administrator at the server's socket: a key for someone
/// else joins devices as them, which Tailscale's API lets nobody do
/// (decision 0051). Everyone else creates their own keys through
/// Tailscale's endpoint.
pub(super) async fn create_own(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(request): ApiJson<CreateOwnKey>,
) -> ApiResult<Json<OwnKey>> {
    at_the_socket(&caller, "a key for another user is created")?;
    if request.description.chars().count() > MAX_DESCRIPTION {
        return Err(ApiError::bad_request(format!(
            "description must be at most {MAX_DESCRIPTION} characters"
        )));
    }
    let create = request.capabilities.devices.create;
    let users = state.tailnet.users().await?;
    // Only users created here count: a name that came from a login
    // provider was chosen by its user, and must not decide who is handed
    // a key.
    let user = match &request.user {
        Some(name) => {
            let named = users.iter().filter(|user| user.is_local_user_named(name));
            let user = the_one(named, name)?.ok_or_else(|| {
                let none = format!("no local user named {name:?}; create one with `users create`");
                ApiError::new(axum::http::StatusCode::NOT_FOUND, none)
            })?;
            Some(user.id)
        }
        None => None,
    };
    if user.is_none() && create.tags.is_empty() {
        return Err(ApiError::bad_request(
            "a key without tags needs a user: name one with --user",
        ));
    }
    let by = match &request.created_by {
        Some(login) => {
            let known = (users.iter()).filter(|user| admin::is_known_by(user, &users, login));
            let user = the_one(known, login)?.ok_or_else(|| {
                let none =
                    format!("no user is known as {login:?}; see the LOGIN column of `users list`");
                ApiError::new(axum::http::StatusCode::NOT_FOUND, none)
            })?;
            Actor::User(user.id)
        }
        None => Actor::Admin,
    };
    let now = SystemTime::now();
    let expires_at = match request.expiry_seconds {
        Some(seconds) => Some(
            now.checked_add(Duration::from_secs(seconds))
                .ok_or_else(|| ApiError::bad_request("expiration too far in the future"))?,
        ),
        None => None,
    };
    let opts = KeyOptions {
        reusable: create.reusable,
        ephemeral: create.ephemeral,
        tags: create.tags.into_iter().collect(),
        expires_at,
        preapproved: create.preauthorized,
        zone: create.zone,
    };
    let (text, key) = rustscale_auth_preauth::make_key(user, by, opts, request.description, now)?;
    let key = state.tailnet.create_auth_key(caller.actor(), None, key);
    let key = key.await?;
    let listed = state.tailnet.credentials().await?;
    let (users, clients) = (&listed.users, &listed.oauth_clients);
    Ok(Json(own_view(key, users, clients, Some(text), now)))
}

/// `POST /api/rustscale/v1/keys/{id}/expire`: the key joins no more
/// devices from now on. It stays listed, and the devices it joined
/// stay.
pub(super) async fn expire(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<()> {
    allow_keys(&caller, Action::WriteKeys)?;
    match state
        .tailnet
        .expire_auth_key(caller.actor(), key_id(&id)?)
        .await?
    {
        true => Ok(()),
        false => Err(ApiError::not_found("key")),
    }
}

/// `DELETE /api/rustscale/v1/keys/{id}`: remove the key at once, so
/// that nothing is left to see of it. The devices it joined stay.
///
/// Only for the administrator at the server's socket. Over the network
/// a key is revoked through Tailscale's `DELETE`, which keeps it to be
/// read: whoever manages keys does not erase what others made.
pub(super) async fn remove(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<()> {
    at_the_socket(&caller, "a key is removed for good")?;
    match state
        .tailnet
        .delete_auth_key(caller.actor(), key_id(&id)?)
        .await?
    {
        true => Ok(()),
        false => Err(ApiError::not_found("key")),
    }
}

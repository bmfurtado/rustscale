//! The local admin API, served on a Unix socket, and its client.
//!
//! Whoever can open the socket administers the server, so access is
//! controlled by the socket's file permissions. The `rustscale` CLI
//! subcommands are thin clients of this API.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

use anyhow::Context;
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustscale_auth_preauth::KeyOptions;
use rustscale_core::{Approval, ClientUpdate, CoreError, Members};
use rustscale_plugin_api::{LocalProfile, PluginError, RegistrationId};
use rustscale_types::{Actor, AuthKeyId, IpNet, NodeId, Role};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::config::SocketMode;
use crate::tailcfg::{format_time, parse_time};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture_url: Option<String>,
    /// The provider's issuer and its subject for the user. For a user
    /// created here they are `local` and the user's id.
    pub provider: rustscale_types::ProviderIdentity,
    /// What the user is known by to peers, in the policy and in the
    /// commands that name a user.
    pub login: String,
    pub role: Role,
}

impl User {
    /// `u` as shown among `everyone`, the users of the tailnet.
    fn view(u: rustscale_types::User, everyone: &[rustscale_types::User]) -> Self {
        Self {
            id: u.id.0,
            login: u.login_name(everyone).into_owned(),
            name: u.name,
            display_name: u.display_name,
            email: u.email,
            picture_url: u.profile_pic_url,
            provider: u.provider,
            role: u.role,
        }
    }
}

/// Give the user known by the login name `user` the role `role`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetRole {
    pub user: String,
    pub role: String,
}

/// Approve the pending registration `key` and give its node to `user`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterNode {
    pub user: String,
    pub key: String,
}

/// When a node's key is to expire, for `/v1/nodes/{id}/expire`. With
/// neither field set the key expires now.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExpireNode {
    /// The time the key expires, in RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry: Option<String>,
    /// The key never expires.
    #[serde(default)]
    pub disable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUser {
    pub name: String,
    /// How the user is shown to people, in place of the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// For people to read. It does not name the user in a policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Where clients fetch the user's picture; an `http(s)` URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenameUser {
    pub new_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: u64,
    pub hostname: String,
    /// The node's name in MagicDNS, under its zone or, in none, under the
    /// base domain.
    pub name: String,
    /// The DNS zone the node is in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// Whether an administrator chose the name. If not, it is made from
    /// the hostname and follows it.
    #[serde(default)]
    pub name_chosen: bool,
    /// Login name of the user the node belongs to. `None` for a tagged
    /// node that belongs to no user: no name stands for that, since any
    /// name could be a user's.
    pub user: Option<String>,
    pub ipv4: Option<String>,
    /// Whether the policy's `disable-ipv4` attribute switches the IPv4
    /// address off: it stays the node's, but nobody is told of it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv4_disabled: bool,
    pub ipv6: Option<String>,
    pub tags: Vec<String>,
    pub ephemeral: bool,
    pub online: bool,
    /// When a node that is not online last was; absent if it never was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    pub created_at: String,
    /// When the node has to log in again; absent if never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_expiry: Option<String>,
    /// Whether that time has passed: the node is cut off until someone
    /// logs in on it again.
    #[serde(default)]
    pub expired: bool,
    /// Routes the device offers to serve.
    #[serde(default)]
    pub advertised_routes: Vec<String>,
    /// Routes the node is approved to serve, advertised or not.
    #[serde(default)]
    pub approved_routes: Vec<String>,
    /// Routes peers are sending to this node now: approved, advertised,
    /// and, for a subnet several nodes share, with this node chosen.
    #[serde(default)]
    pub serving_routes: Vec<String>,
    /// The version of the Tailscale client the device last reported,
    /// such as `1.90.4`; absent if it reported none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    /// Whether the client is updating itself: it started an update it
    /// was asked for and has not yet reported another version.
    #[serde(default)]
    pub client_updating: bool,
    /// Whether a newer Tailscale client exists for the device than the
    /// one it reports. False also when the server does not know: it has
    /// not read the list of newest clients, or the list has none for
    /// this kind of device.
    #[serde(default)]
    pub update_available: bool,
    /// The node shares a subnet with another router and did not answer
    /// the server's last probe: it serves no subnet until it answers.
    #[serde(default)]
    pub unresponsive: bool,
    /// Whether the device is part of the tailnet. One that is not waits
    /// for `nodes approve`.
    #[serde(default = "yes")]
    pub approved: bool,
}

fn yes() -> bool {
    true
}

/// Whether the device a node runs on is to be approved, for
/// `/v1/nodes/{id}/approval`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveNode {
    pub approved: bool,
}

/// The tailnet's settings, as `/v1/settings` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Whether a new device waits for an administrator's approval.
    pub device_approval: bool,
}

/// The settings to change, for `/v1/settings`. One left out stays as it
/// is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_approval: Option<bool>,
}

/// The routes a node is to be approved for, replacing the ones it has.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveRoutes {
    pub routes: Vec<String>,
}

/// The name a node is to have. With no name, the node's name is made
/// from the device's hostname again and follows it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameNode {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_name: Option<String>,
}

/// The DNS zone a node is to be in, for `/v1/nodes/{id}/zone`. `null`
/// takes it out of its zone.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaceNode {
    // Without this, a request that leaves the field out would be one to
    // take the node out of its zone.
    #[serde(deserialize_with = "Option::deserialize")]
    pub zone: Option<String>,
}

impl Node {
    /// The node's name under the base domain, with its zone.
    pub fn short_name(&self) -> String {
        match &self.zone {
            Some(zone) => format!("{}.{zone}", self.name),
            None => self.name.clone(),
        }
    }
}

/// A DNS zone: a subdomain of the base domain that nodes are placed in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    pub name: String,
    /// The domain its nodes are named under.
    pub domain: String,
    /// How many nodes are in it.
    pub nodes: usize,
}

/// The DNS zone to create.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateZone {
    pub name: String,
}

/// The tags a node is to carry from now on, in place of those it has.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TagNode {
    pub tags: Vec<String>,
}

/// What `nodes backfillips` did: one line per address given to a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backfill {
    pub changes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreatePreAuthKey {
    /// The local user the key's nodes belong to. A key with tags may
    /// name none: its nodes then belong to their tags alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default)]
    pub reusable: bool,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Seconds until the key expires; `None` means it never does.
    pub expires_in_secs: Option<u64>,
    /// Login name of the user the key is made on behalf of: it may only
    /// carry tags that user may apply, now and whenever it is used.
    /// `None` makes it the administrator's own key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// A device that joins with the key does not wait for approval.
    #[serde(default)]
    pub preapproved: bool,
    /// The DNS zone a device that joins with the key is placed in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreAuthKey {
    pub id: u64,
    /// The full key. Only present in the response to its creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub prefix: String,
    /// The user the key's nodes belong to. `None` for a key whose
    /// nodes belong to their tags alone.
    pub user: Option<String>,
    /// Login name of the user the key was made on behalf of, or
    /// `oauth-client:<client id>` for a key an OAuth client of the API
    /// created; absent when the administrator made it as their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub reusable: bool,
    pub ephemeral: bool,
    pub used: bool,
    /// Someone revoked it, in the console or through the API.
    #[serde(default)]
    pub revoked: bool,
    pub tags: Vec<String>,
    pub created_at: String,
    pub expires_at: Option<String>,
    /// A device that joins with the key does not wait for approval.
    #[serde(default)]
    pub preapproved: bool,
    /// The DNS zone a device that joins with the key is placed in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateOAuthClient {
    /// What the client may ask of the API, by Tailscale's scope names.
    pub scopes: Vec<String>,
    /// The tags the client holds: it gives these, and the tags the
    /// policy lets one of them own, to the keys it creates and the
    /// devices it tags.
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub description: String,
}

/// An OAuth client of the API, as `/v1/oauth-clients` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClient {
    pub id: u64,
    pub client_id: String,
    /// The client's secret. Only present in the response to its
    /// creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    pub scopes: Vec<String>,
    pub tags: Vec<String>,
    pub description: String,
    pub created_at: String,
}

/// A personal access token of the API, as `/v1/api-tokens` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalToken {
    pub id: String,
    /// The token itself. Only present in the response to its creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The login of the user it speaks for.
    pub user: String,
    pub description: String,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePersonalToken {
    /// The login of the user it is to speak for.
    pub user: String,
    pub days: u64,
    #[serde(default)]
    pub description: String,
}

/// An SSH connection a device holds until someone confirms who is behind
/// it, as `/v1/ssh/checks` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshCheck {
    /// What `ssh-checks approve` takes, and what the link shown to the
    /// person connecting ends in.
    pub id: String,
    /// Login name of the user the connecting node belongs to.
    pub user: String,
    /// Name of the node connecting.
    pub source: String,
    /// Name of the node holding the connection.
    pub destination: String,
    /// The login name asked for.
    pub ssh_user: String,
    /// The local user the connection would log in as.
    pub local_user: String,
    /// What an approval lets in besides this connection, in words: it
    /// depends on the period the check rule names.
    pub approval_covers: String,
}

/// What approving a held connection lets in, for whoever is asked to.
pub(crate) fn approval_covers(check: &rustscale_core::PendingSshCheck) -> String {
    let span = |period: std::time::Duration| match period.as_secs() {
        secs if secs % 3600 == 0 => format!("{}h", secs / 3600),
        secs if secs % 60 == 0 => format!("{}m", secs / 60),
        secs => format!("{secs}s"),
    };
    match check.period {
        Some(period) if period.is_zero() => "this connection only".into(),
        Some(period) => format!("this device to that device for {}", span(period)),
        None => format!(
            "this device to every device under a check rule without a period, for {}",
            span(rustscale_core::DEFAULT_CHECK_PERIOD)
        ),
    }
}

/// Make a link that signs `user` in to the admin console.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebLogin {
    /// The user's login name, as `users list` shows it.
    pub user: String,
}

/// A link that signs someone in to the admin console, once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebLoginLink {
    pub url: String,
    /// How long the link can be used, in seconds.
    pub valid_secs: u64,
}

/// A browser signed in to the admin console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSession {
    pub id: u64,
    /// The login name of the user the browser acts as.
    pub user: String,
    pub role: Role,
    /// When they signed in, in RFC 3339.
    pub created: String,
    /// When the session was last used, to the minute.
    pub last_seen: String,
    /// When the session ends if nothing ends it sooner.
    pub expires: String,
}

/// The policy file, in requests and responses of `/v1/policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// The HuJSON text as submitted. `None` when no policy is set, in
    /// which case the server's `[policy] default` applies.
    pub policy: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(ErrorBody { error: self.1 })).into_response()
    }
}

impl From<PluginError> for ApiError {
    fn from(e: PluginError) -> Self {
        let status = match e {
            PluginError::NotFound(_) => StatusCode::NOT_FOUND,
            PluginError::Conflict(_) => StatusCode::CONFLICT,
            PluginError::Invalid(_) => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.to_string())
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/users", get(list_users).post(create_user))
        .route("/v1/users/role", post(set_role))
        .route("/v1/users/{id}", delete(delete_user))
        .route("/v1/users/{id}/rename", post(rename_user))
        .route("/v1/preauthkeys", get(list_keys).post(create_key))
        .route("/v1/preauthkeys/{id}", delete(delete_key))
        .route("/v1/preauthkeys/{id}/expire", post(expire_key))
        .route(
            "/v1/oauth-clients",
            get(list_oauth_clients).post(create_oauth_client),
        )
        .route("/v1/oauth-clients/{id}", delete(delete_oauth_client))
        .route(
            "/v1/api-tokens",
            get(list_personal_tokens).post(create_personal_token),
        )
        .route("/v1/api-tokens/{id}", delete(delete_personal_token))
        .route("/v1/nodes", get(list_nodes))
        .route("/v1/nodes/register", post(register_node))
        .route("/v1/nodes/backfillips", post(backfill_ips))
        .route("/v1/nodes/{id}/rename", post(rename_node))
        .route("/v1/nodes/{id}/tags", post(tag_node))
        .route("/v1/nodes/{id}/zone", put(place_node))
        .route("/v1/audit", get(audit_log))
        .route("/v1/zones", get(list_zones).post(create_zone))
        .route("/v1/zones/{name}", delete(delete_zone))
        .route("/v1/nodes/{id}", delete(delete_node))
        .route("/v1/nodes/{id}/routes", put(approve_routes))
        .route("/v1/nodes/{id}/expire", post(expire_node))
        .route("/v1/nodes/{id}/approval", put(approve_node))
        .route("/v1/settings", get(settings).put(change_settings))
        .route("/v1/nodes/{id}/update-client", post(update_client))
        .route("/v1/ssh/checks", get(list_ssh_checks))
        .route("/v1/ssh/checks/{id}/approve", post(approve_ssh_check))
        .route("/v1/ssh/checks/{id}/deny", post(deny_ssh_check))
        .route("/v1/policy", get(get_policy).put(set_policy))
        .route("/v1/web/logins", post(create_web_login))
        .route("/v1/web/sessions", get(list_web_sessions))
        .route("/v1/web/sessions/{id}", delete(delete_web_session))
}

/// Make a sign-in link for the console. Whoever opens it acts as the
/// user it names, so it is made only here, where the caller already
/// administers the server.
async fn create_web_login(
    State(state): State<AppState>,
    Json(req): Json<WebLogin>,
) -> ApiResult<WebLoginLink> {
    if !state.web {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "the admin console is turned off: `enabled = false` under [web] in the config".into(),
        ));
    }
    let user = user_by_login(&state, &req.user).await?;
    if !user.role.opens_console() {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!(
                "{} is a member, and the console is for administrators; give them a role \
                 with `rustscale users set-role` first",
                req.user
            ),
        ));
    }
    let token = state.console.add_link(user.id).ok_or_else(|| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "no random token could be made".into(),
        )
    })?;
    tracing::info!(user = user.id.0, "console sign-in link made");
    Ok(Json(WebLoginLink {
        url: crate::web::link_url(&state.server_url, &token),
        valid_secs: crate::web::LINK_LIFETIME.as_secs(),
    }))
}

async fn list_web_sessions(State(state): State<AppState>) -> ApiResult<Vec<WebSession>> {
    let sessions = state.tailnet.web_sessions().await.map_err(core_error)?;
    let name_of = user_names(&state).await?;
    let sessions = sessions.into_iter().map(|(session, user)| WebSession {
        id: session.id.0,
        // A session always has a user, so there always is a name.
        user: name_of(Some(user.id)).unwrap_or_default(),
        role: user.role,
        created: format_time(session.created_at),
        last_seen: format_time(session.last_seen),
        expires: format_time(session.expires_at),
    });
    Ok(Json(sessions.collect()))
}

/// End a console session: the browser that held it is signed out at
/// its next request.
async fn delete_web_session(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
) -> Result<StatusCode, ApiError> {
    let id = rustscale_plugin_api::WebSessionId(id);
    match state.tailnet.close_web_session(Actor::Admin, id).await {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no console session {}", id.0),
        )),
        Err(e) => Err(core_error(e)),
    }
}

impl From<CoreError> for ApiError {
    fn from(e: CoreError) -> Self {
        core_error(e)
    }
}

fn core_error(e: CoreError) -> ApiError {
    match e {
        CoreError::Plugin(e) => e.into(),
        CoreError::TimedOut => ApiError(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        e => ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_policy(State(state): State<AppState>) -> ApiResult<Policy> {
    let policy = state.tailnet.policy().await.map_err(core_error)?;
    Ok(Json(Policy { policy }))
}

async fn set_policy(
    State(state): State<AppState>,
    Json(req): Json<Policy>,
) -> Result<StatusCode, ApiError> {
    let Some(text) = req.policy else {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "\"policy\" must be the policy file's text".into(),
        ));
    };
    match state.tailnet.set_policy(Actor::Admin, &text).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        // The engine's explanation of what is wrong with the file.
        Err(CoreError::Plugin(PluginError::Invalid(why))) => {
            Err(ApiError(StatusCode::BAD_REQUEST, why))
        }
        Err(e) => Err(core_error(e)),
    }
}

async fn create_user(
    State(state): State<AppState>,
    Json(req): Json<CreateUser>,
) -> ApiResult<User> {
    let name = user_name(&req.name)?;
    // A field given must say something; left out, it is simply absent.
    let given = |what: &str, value: Option<String>| match value {
        Some(value) if value.trim().is_empty() => Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("{what} must not be empty"),
        )),
        value => Ok(value.map(|value| value.trim().to_owned())),
    };
    let profile = LocalProfile {
        display_name: given("display name", req.display_name)?,
        email: given("email", req.email)?,
        profile_pic_url: given("picture URL", req.picture_url)?,
    };
    // Clients fetch the picture: nothing but a web address is passed on.
    if let Some(url) = &profile.profile_pic_url
        && !(url.starts_with("https://") || url.starts_with("http://"))
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "picture URL must start with https:// or http://".into(),
        ));
    }
    let user = state
        .tailnet
        .create_user(Actor::Admin, name, profile)
        .await
        .map_err(core_error)?;
    shown(&state, user).await
}

/// `user` as listings show them, among the users there are now.
async fn shown(state: &AppState, user: rustscale_types::User) -> ApiResult<User> {
    let everyone = state.tailnet.users().await?;
    Ok(Json(User::view(user, &everyone)))
}

/// A user name as an administrator typed it, without the space around it.
fn user_name(typed: &str) -> Result<&str, ApiError> {
    let name = typed.trim();
    if name.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "user name must not be empty".into(),
        ));
    }
    Ok(name)
}

/// Rename a local user. A user from an identity provider is named by the
/// provider, and is refused.
async fn rename_user(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
    Json(req): Json<RenameUser>,
) -> ApiResult<User> {
    let name = user_name(&req.new_name)?;
    let user = state
        .tailnet
        .rename_user(Actor::Admin, rustscale_types::UserId(id), name)
        .await
        .map_err(core_error)?;
    shown(&state, user).await
}

/// Remove a user with their devices, their pre-auth keys and the keys
/// they created for other users. Tagged nodes stay.
async fn delete_user(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
) -> Result<StatusCode, ApiError> {
    match state
        .tailnet
        .delete_user(Actor::Admin, rustscale_types::UserId(id))
        .await
    {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no user with id {id}"),
        )),
        Err(e) => Err(core_error(e)),
    }
}

/// Which users a listing is to show: those that fit every field given.
#[derive(Debug, Default, Deserialize)]
struct UserFilter {
    id: Option<u64>,
    name: Option<String>,
    email: Option<String>,
}

async fn list_users(
    State(state): State<AppState>,
    Query(filter): Query<UserFilter>,
) -> ApiResult<Vec<User>> {
    let users = state.tailnet.users().await?;
    let wanted = |u: &rustscale_types::User| {
        filter.id.is_none_or(|id| u.id.0 == id)
            && filter
                .name
                .as_ref()
                .is_none_or(|name| &u.name == name || u.is_local_user_named(name))
            && filter
                .email
                .as_ref()
                .is_none_or(|email| u.email.as_ref() == Some(email))
    };
    let views = users
        .iter()
        .filter(|u| wanted(u))
        .cloned()
        .map(|u| User::view(u, &users));
    Ok(Json(views.collect()))
}

/// Whether `user`, one of `everyone`, is listed under `login`, which for
/// a local user may be given without its `@local`.
fn is_known_by(
    user: &rustscale_types::User,
    everyone: &[rustscale_types::User],
    login: &str,
) -> bool {
    user.login_name(everyone) == login || user.is_local_user_named(login)
}

/// The user known by `login`: what they are listed under, which for a
/// local user may be given without its `@local`. Never the name a user
/// from an identity provider chose there, which must not decide who is
/// given a role or whose rights a key carries.
async fn user_by_login(state: &AppState, login: &str) -> Result<rustscale_types::User, ApiError> {
    let users = state.tailnet.users().await?;
    only_user(
        users.iter().filter(|user| is_known_by(user, &users, login)),
        login,
    )?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("no user is known as {login:?}; see the LOGIN column of `users list`"),
        )
    })
}

/// The one user in `known`, those `login` fits, if there is any.
fn only_user<'a>(
    mut known: impl Iterator<Item = &'a rustscale_types::User>,
    login: &str,
) -> Result<Option<rustscale_types::User>, ApiError> {
    match (known.next(), known.next()) {
        // A local user from before names were limited can be called
        // what another one is known by. A login that fits two users names
        // neither, as in the policy: authority is not handed to whoever
        // happens to be listed first.
        (Some(_), Some(_)) => Err(ApiError(
            StatusCode::CONFLICT,
            format!(
                "several users are known as {login:?}; rename the local one with `users rename`"
            ),
        )),
        (user, _) => Ok(user.cloned()),
    }
}

async fn set_role(State(state): State<AppState>, Json(req): Json<SetRole>) -> ApiResult<User> {
    let role: Role = req
        .role
        .parse()
        .map_err(|e: rustscale_types::UnknownRole| {
            ApiError(StatusCode::BAD_REQUEST, e.to_string())
        })?;
    let user = user_by_login(&state, &req.user).await?;
    state
        .tailnet
        .set_user_role(Actor::Admin, user.id, role)
        .await
        .map_err(core_error)?;
    let everyone = state.tailnet.users().await?;
    let user = everyone.iter().find(|u| u.id == user.id).cloned();
    let user = user.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "the user is gone".into()))?;
    Ok(Json(User::view(user, &everyone)))
}

/// Owners as listings show them: the same account label peers see, so a
/// provider user who chose a local user's name is not listed under it.
/// What belongs to no user, a tagged node or the key for one, has no
/// name here: a label in its place could be some user's name, and a
/// listing must not mix the two.
async fn user_names(
    state: &AppState,
) -> Result<impl Fn(Option<rustscale_types::UserId>) -> Option<String>, ApiError> {
    Ok(names_among(state.tailnet.users().await?))
}

/// [`user_names`], among `users`.
fn names_among(
    users: Vec<rustscale_types::User>,
) -> impl Fn(Option<rustscale_types::UserId>) -> Option<String> {
    move |id: Option<rustscale_types::UserId>| {
        let id = id?;
        Some(users.iter().find(|u| u.id == id).map_or_else(
            || format!("#{}", id.0),
            |u| u.login_name(&users).into_owned(),
        ))
    }
}

fn key_view(
    key: rustscale_types::AuthKey,
    name_of: impl Fn(Option<rustscale_types::UserId>) -> Option<String>,
    clients: &[rustscale_types::OAuthClient],
    text: Option<String>,
) -> PreAuthKey {
    PreAuthKey {
        id: key.id.0,
        key: text,
        prefix: key.prefix,
        user: name_of(key.user),
        created_by: match key.created_by {
            Actor::Admin => None,
            Actor::User(creator) => name_of(Some(creator)),
            Actor::OAuthClient(creator) => Some(
                clients
                    .iter()
                    .find(|client| client.id == creator)
                    .map_or_else(
                        || format!("oauth-client:#{}", creator.0),
                        |client| format!("oauth-client:{}", client.client_id),
                    ),
            ),
        },
        reusable: key.reusable,
        ephemeral: key.ephemeral,
        used: key.used_at.is_some(),
        revoked: key.revoked_at.is_some(),
        tags: key.tags.into_iter().collect(),
        created_at: format_time(key.created_at),
        expires_at: key.expires_at.map(format_time),
        preapproved: key.preapproved,
        zone: key.zone,
    }
}

/// The user an administrator names with `--user`. Only users created
/// here count: a name that came from an identity provider was chosen by
/// its user, and must not decide who is handed a key or a node.
async fn local_user(state: &AppState, name: &str) -> Result<rustscale_types::User, ApiError> {
    let users = state.tailnet.users().await?;
    let named = users.iter().filter(|user| user.is_local_user_named(name));
    only_user(named, name)?.ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            format!("no local user named {name:?}; create one with `users create`"),
        )
    })
}

async fn create_key(
    State(state): State<AppState>,
    Json(req): Json<CreatePreAuthKey>,
) -> ApiResult<PreAuthKey> {
    let user = match &req.user {
        Some(name) => Some(local_user(&state, name).await?.id),
        None => None,
    };
    if user.is_none() && req.tags.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "a key without tags needs a user: name one with --user".into(),
        ));
    }
    let now = SystemTime::now();
    let expires_at = match req.expires_in_secs {
        Some(secs) => Some(now.checked_add(Duration::from_secs(secs)).ok_or_else(|| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "expiration too far in the future".into(),
            )
        })?),
        None => None,
    };
    let created_by = match &req.created_by {
        Some(login) => Actor::User(user_by_login(&state, login).await?.id),
        None => Actor::Admin,
    };
    let opts = KeyOptions {
        reusable: req.reusable,
        ephemeral: req.ephemeral,
        tags: req.tags.into_iter().collect(),
        expires_at,
        preapproved: req.preapproved,
        zone: req.zone,
    };
    let (text, key) = rustscale_auth_preauth::make_key(user, created_by, opts, String::new(), now)?;
    let key = state.tailnet.create_auth_key(Actor::Admin, None, key).await;
    let key = key.map_err(|e| match e {
        CoreError::Plugin(PluginError::Invalid(reason)) => {
            ApiError(StatusCode::BAD_REQUEST, reason)
        }
        e => core_error(e),
    })?;
    let listed = state.tailnet.credentials().await?;
    let name_of = names_among(listed.users);
    let clients = &listed.oauth_clients;
    Ok(Json(key_view(key, name_of, clients, Some(text))))
}

async fn list_keys(State(state): State<AppState>) -> ApiResult<Vec<PreAuthKey>> {
    let listed = state.tailnet.credentials().await?;
    let name_of = names_among(listed.users);
    let clients = &listed.oauth_clients;
    Ok(Json(
        (listed.auth_keys.into_iter())
            .map(|k| key_view(k, &name_of, clients, None))
            .collect(),
    ))
}

fn no_such_key(id: u64) -> ApiError {
    ApiError(
        StatusCode::NOT_FOUND,
        format!("no pre-auth key with id {id}"),
    )
}

/// Stop a key from registering nodes, from now on. The key stays listed,
/// and the nodes it registered stay.
async fn expire_key(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
) -> Result<StatusCode, ApiError> {
    match state
        .tailnet
        .expire_auth_key(Actor::Admin, AuthKeyId(id))
        .await
    {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(no_such_key(id)),
        Err(e) => Err(core_error(e)),
    }
}

/// Remove a key. The nodes it registered stay.
async fn delete_key(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
) -> Result<StatusCode, ApiError> {
    match state
        .tailnet
        .delete_auth_key(Actor::Admin, AuthKeyId(id))
        .await
    {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(no_such_key(id)),
        Err(e) => Err(core_error(e)),
    }
}

fn oauth_client_view(client: rustscale_types::OAuthClient, secret: Option<String>) -> OAuthClient {
    OAuthClient {
        id: client.id.0,
        client_id: client.client_id,
        secret,
        scopes: client.scopes.into_iter().collect(),
        tags: client.tags.into_iter().collect(),
        description: client.description,
        created_at: format_time(client.created_at),
    }
}

async fn create_oauth_client(
    State(state): State<AppState>,
    Json(req): Json<CreateOAuthClient>,
) -> ApiResult<OAuthClient> {
    let (secret, client) = crate::api::auth::create_client(
        &state.tailnet,
        Actor::Admin,
        req.scopes.into_iter().collect(),
        req.tags.into_iter().collect(),
        req.description,
    )
    .await
    .map_err(core_error)?;
    Ok(Json(oauth_client_view(client, Some(secret))))
}

async fn list_oauth_clients(State(state): State<AppState>) -> ApiResult<Vec<OAuthClient>> {
    let clients = state.tailnet.oauth_clients().await?;
    Ok(Json(
        clients
            .into_iter()
            .map(|client| oauth_client_view(client, None))
            .collect(),
    ))
}

async fn delete_oauth_client(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
) -> Result<StatusCode, ApiError> {
    let id = rustscale_types::OAuthClientId(id);
    match state.tailnet.delete_oauth_client(Actor::Admin, id).await {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no OAuth client with id {}", id.0),
        )),
        Err(e) => Err(core_error(e)),
    }
}

fn personal_token_view(
    record: rustscale_types::PersonalToken,
    user: String,
    token: Option<String>,
) -> PersonalToken {
    PersonalToken {
        id: record.prefix,
        token,
        user,
        description: record.description,
        created_at: format_time(record.created_at),
        expires_at: format_time(record.expires_at),
    }
}

async fn create_personal_token(
    State(state): State<AppState>,
    Json(req): Json<CreatePersonalToken>,
) -> ApiResult<PersonalToken> {
    let user = user_by_login(&state, &req.user).await?;
    let login = state.tailnet.login_name(&user).await.map_err(core_error)?;
    let (token, record) = crate::api::auth::create_personal_token(
        &state.tailnet,
        Actor::Admin,
        user.id,
        req.description,
        req.days,
        SystemTime::now(),
    )
    .await
    .map_err(core_error)?;
    Ok(Json(personal_token_view(record, login, Some(token))))
}

async fn list_personal_tokens(State(state): State<AppState>) -> ApiResult<Vec<PersonalToken>> {
    let listed = state.tailnet.credentials().await?;
    let users = listed.users;
    let login = |id| {
        let user = users.iter().find(|user| user.id == id);
        user.map(|user| user.login_name(&users).into_owned())
    };
    let tokens = listed.personal_tokens;
    Ok(Json(
        tokens
            .into_iter()
            .map(|token| {
                let user = login(token.user).unwrap_or_else(|| format!("#{}", token.user.0));
                personal_token_view(token, user, None)
            })
            .collect(),
    ))
}

async fn delete_personal_token(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
) -> Result<StatusCode, ApiError> {
    let deleted = state.tailnet.delete_personal_token(Actor::Admin, &id);
    match deleted.await.map_err(core_error)? {
        true => Ok(StatusCode::NO_CONTENT),
        false => Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no API access token with id {id:?}"),
        )),
    }
}

async fn list_ssh_checks(State(state): State<AppState>) -> ApiResult<Vec<SshCheck>> {
    let pending = state
        .tailnet
        .pending_ssh_checks()
        .await
        .map_err(core_error)?;
    let mut checks = Vec::with_capacity(pending.len());
    for check in pending {
        checks.push(SshCheck {
            approval_covers: approval_covers(&check),
            id: check.id.to_string(),
            user: state
                .tailnet
                .login_name(&check.user)
                .await
                .map_err(core_error)?,
            source: check.source.short_name(),
            destination: check.destination.short_name(),
            ssh_user: check.ssh_user,
            local_user: check.local_user,
        });
    }
    Ok(Json(checks))
}

async fn decide_ssh_check(state: &AppState, id: &str, allow: bool) -> Result<StatusCode, ApiError> {
    let decided = match RegistrationId::parse(id.trim()) {
        Some(id) => state
            .tailnet
            .decide_ssh_check(Actor::Admin, &id, allow)
            .await
            .map_err(core_error)?
            .then_some(id),
        None => None,
    };
    if decided.is_some() {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError(
            StatusCode::NOT_FOUND,
            "no SSH connection is waiting under that id; it may have expired or been decided"
                .into(),
        ))
    }
}

/// Vouch for the person behind a held SSH connection: the device lets it
/// in, and for the rule's check period lets that node in again unasked.
async fn approve_ssh_check(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
) -> Result<StatusCode, ApiError> {
    decide_ssh_check(&state, &id, true).await
}

/// Have the device turn a held SSH connection away.
async fn deny_ssh_check(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
) -> Result<StatusCode, ApiError> {
    decide_ssh_check(&state, &id, false).await
}

/// Which nodes a listing is to show.
#[derive(Debug, Default, Deserialize)]
struct NodeFilter {
    /// Only the nodes of the user listings show under this name.
    user: Option<String>,
    /// Only the nodes of approved devices, or only those of waiting ones.
    approved: Option<bool>,
}

async fn list_nodes(
    State(state): State<AppState>,
    Query(filter): Query<NodeFilter>,
) -> ApiResult<Vec<Node>> {
    let Members { users, nodes } = state.tailnet.members().await?;
    // The users the filter fits.
    let owners: Option<BTreeSet<_>> = filter.user.as_ref().map(|login| {
        (users.iter())
            .filter(|user| is_known_by(user, &users, login))
            .map(|user| user.id)
            .collect()
    });
    let name_of = names_among(users);
    let serving = state.tailnet.serving_routes().await.map_err(core_error)?;
    let without_ipv4 = state
        .tailnet
        .nodes_without_ipv4()
        .await
        .map_err(core_error)?;
    Ok(Json(
        nodes
            .into_iter()
            .filter(|n| {
                (owners.as_ref()).is_none_or(|owners| n.user.is_some_and(|id| owners.contains(&id)))
            })
            .map(|n| {
                let user = name_of(n.user);
                node_view(&state, &serving, &without_ipv4, n, user)
            })
            .filter(|n| {
                filter
                    .approved
                    .is_none_or(|approved| n.approved == approved)
            })
            .collect(),
    ))
}

fn route_strings(routes: &[IpNet]) -> Vec<String> {
    routes.iter().map(IpNet::to_string).collect()
}

fn node_view(
    state: &AppState,
    serving: &BTreeMap<NodeId, Vec<IpNet>>,
    without_ipv4: &BTreeSet<NodeId>,
    n: rustscale_types::Node,
    user: Option<String>,
) -> Node {
    let expired = rustscale_core::key_expired(&n, SystemTime::now());
    let presence = state.tailnet.presence(&n);
    Node {
        // Without the build the client adds after a hyphen.
        client_version: rustscale_core::client_version(&n)
            .and_then(|version| version.split('-').next())
            .map(str::to_owned),
        client_updating: state.tailnet.client_updating(&n),
        update_available: state.tailnet.update_available(&n),
        advertised_routes: route_strings(&n.advertised_routes()),
        approved_routes: route_strings(&n.approved_routes),
        serving_routes: serving
            .get(&n.id)
            .map(|routes| route_strings(routes))
            .unwrap_or_default(),
        id: n.id.0,
        user,
        ipv4: n.ipv4.map(|a| a.to_string()),
        ipv4_disabled: without_ipv4.contains(&n.id),
        ipv6: n.ipv6.map(|a| a.to_string()),
        tags: n.tags.into_iter().collect(),
        ephemeral: n.ephemeral,
        online: presence.online,
        last_seen: presence.last_seen.map(format_time),
        unresponsive: state.tailnet.unhealthy_routers().contains(&n.id),
        created_at: format_time(n.created_at),
        expired,
        key_expiry: n.key_expiry.map(format_time),
        name: n.given_name,
        zone: n.zone,
        name_chosen: n.name_chosen,
        hostname: n.hostname,
        approved: n.approved,
    }
}

async fn register_node(
    State(state): State<AppState>,
    Json(req): Json<RegisterNode>,
) -> ApiResult<Node> {
    let no_such_key = || {
        ApiError(
            StatusCode::NOT_FOUND,
            "no node is waiting under that key; it may have expired".into(),
        )
    };
    let id = RegistrationId::parse(req.key.trim()).ok_or_else(no_such_key)?;
    let user = local_user(&state, &req.user).await?;
    match state
        .tailnet
        .complete_registration(&id, Approval::Admin(user.id))
        .await
    {
        Ok((node, _)) => shown_node(&state, node).await,
        Err(CoreError::NoSuchRegistration) => Err(no_such_key()),
        Err(
            e @ (CoreError::NodeKeyInUse
            | CoreError::AmbiguousMachine
            | CoreError::MachineTaggedByAnother),
        ) => Err(ApiError(StatusCode::CONFLICT, e.to_string())),
        Err(e) => Err(core_error(e)),
    }
}

async fn delete_node(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
) -> Result<StatusCode, ApiError> {
    match state.tailnet.delete_node(Actor::Admin, NodeId(id)).await {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no node with id {id}"),
        )),
        Err(e) => Err(core_error(e)),
    }
}

/// `node` as listings show it.
async fn shown_node(state: &AppState, node: rustscale_types::Node) -> ApiResult<Node> {
    let owner = user_names(state).await?(node.user);
    let serving = state.tailnet.serving_routes().await.map_err(core_error)?;
    let without_ipv4 = state
        .tailnet
        .nodes_without_ipv4()
        .await
        .map_err(core_error)?;
    Ok(Json(node_view(state, &serving, &without_ipv4, node, owner)))
}

/// A node an operation changed, as listings show it, or 404 if the
/// operation found no node `id`.
async fn changed_node(
    state: &AppState,
    id: u64,
    result: Result<Option<rustscale_types::Node>, CoreError>,
) -> ApiResult<Node> {
    let node = result
        .map_err(core_error)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("no node with id {id}")))?;
    shown_node(state, node).await
}

/// Name a node in MagicDNS, or hand its name back to the device. A name
/// is used as given or refused.
async fn rename_node(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
    Json(req): Json<RenameNode>,
) -> ApiResult<Node> {
    let result = state
        .tailnet
        .rename_node(Actor::Admin, NodeId(id), req.new_name.as_deref())
        .await;
    changed_node(&state, id, result).await
}

/// Place a node in a DNS zone, or take it out of the one it is in.
async fn place_node(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
    Json(req): Json<PlaceNode>,
) -> ApiResult<Node> {
    let result = state
        .tailnet
        .set_node_zone(Actor::Admin, NodeId(id), req.zone.as_deref())
        .await;
    changed_node(&state, id, result).await
}

/// The audit log, asked for and given as the API has it
/// (`/api/v2/tailnet/-/logging/configuration`).
async fn audit_log(
    State(state): State<AppState>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> ApiResult<crate::api::logs::Logs> {
    let logs = crate::api::logs::read(&state, query.as_deref()).await;
    logs.map(Json).map_err(|refused| {
        let (status, message) = refused.into_parts();
        ApiError(status, message)
    })
}

async fn list_zones(State(state): State<AppState>) -> ApiResult<Vec<Zone>> {
    let zones = state.tailnet.zones().await.map_err(core_error)?;
    let nodes = state.tailnet.nodes().await?;
    let base_domain = &state.tailnet.config().base_domain;
    let zones = zones.into_iter().map(|name| Zone {
        domain: format!("{name}.{base_domain}"),
        nodes: nodes
            .iter()
            .filter(|n| n.zone.as_ref() == Some(&name))
            .count(),
        name,
    });
    Ok(Json(zones.collect()))
}

/// Create a DNS zone. Creating one there already is changes nothing.
async fn create_zone(
    State(state): State<AppState>,
    Json(req): Json<CreateZone>,
) -> ApiResult<Zone> {
    state
        .tailnet
        .create_zone(Actor::Admin, &req.name)
        .await
        .map_err(core_error)?;
    let Json(zones) = list_zones(State(state)).await?;
    let zone = zones.into_iter().find(|zone| zone.name == req.name);
    zone.map(Json).ok_or_else(|| {
        ApiError(
            StatusCode::CONFLICT,
            format!("the DNS zone {:?} was deleted again", req.name),
        )
    })
}

async fn delete_zone(
    State(state): State<AppState>,
    UrlPath(name): UrlPath<String>,
) -> Result<StatusCode, ApiError> {
    match state
        .tailnet
        .delete_zone(Actor::Admin, &name)
        .await
        .map_err(core_error)?
    {
        true => Ok(StatusCode::NO_CONTENT),
        false => Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no DNS zone {name:?}"),
        )),
    }
}

/// Replace a node's tags.
async fn tag_node(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
    Json(req): Json<TagNode>,
) -> ApiResult<Node> {
    let tags = req.tags.into_iter().collect();
    let result = state
        .tailnet
        .set_node_tags(Actor::Admin, NodeId(id), tags)
        .await;
    changed_node(&state, id, result).await
}

/// Approve the device a node runs on, or take its approval back.
async fn approve_node(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
    Json(req): Json<ApproveNode>,
) -> ApiResult<Node> {
    let result = state
        .tailnet
        .set_node_approval(Actor::Admin, NodeId(id), req.approved)
        .await;
    changed_node(&state, id, result).await
}

/// The tailnet's settings.
async fn settings(State(state): State<AppState>) -> ApiResult<Settings> {
    Ok(Json(Settings {
        device_approval: state.tailnet.device_approval().await.map_err(core_error)?,
    }))
}

/// Change the tailnet's settings, and answer with all of them as they
/// now are. They take effect at once and are kept across restarts.
async fn change_settings(
    State(state): State<AppState>,
    Json(req): Json<ChangeSettings>,
) -> ApiResult<Settings> {
    if let Some(waits) = req.device_approval {
        state
            .tailnet
            .set_device_approval(Actor::Admin, waits)
            .await
            .map_err(core_error)?;
    }
    settings(State(state)).await
}

/// Give nodes that lack an address one.
async fn backfill_ips(State(state): State<AppState>) -> ApiResult<Backfill> {
    let changes = state
        .tailnet
        .backfill_addresses(Actor::Admin)
        .await
        .map_err(core_error)?;
    Ok(Json(Backfill { changes }))
}

async fn approve_routes(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
    Json(req): Json<ApproveRoutes>,
) -> ApiResult<Node> {
    let mut routes = Vec::with_capacity(req.routes.len());
    for route in &req.routes {
        let Ok(net) = route.trim().parse::<IpNet>() else {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("route {route:?} must be a prefix such as 10.0.0.0/24"),
            ));
        };
        routes.push(net);
    }
    let tailnet = &state.tailnet;
    let node = match tailnet
        .set_approved_routes(Actor::Admin, NodeId(id), &routes)
        .await
    {
        Ok(node) => node,
        Err(CoreError::Plugin(PluginError::NotFound(_))) => {
            return Err(ApiError(
                StatusCode::NOT_FOUND,
                format!("no node with id {id}"),
            ));
        }
        Err(e) => return Err(core_error(e)),
    };
    shown_node(&state, node).await
}

/// Why `node`'s client did not start to update, with the status to
/// answer: `None` if it did.
pub(crate) fn update_refusal(
    node: &rustscale_types::Node,
    outcome: ClientUpdate,
) -> Option<(StatusCode, String)> {
    let named = format!("node {} ({})", node.id.0, node.hostname);
    Some(match outcome {
        ClientUpdate::Started => return None,
        ClientUpdate::NotConnected => (
            StatusCode::CONFLICT,
            format!("{named} is not connected, so it cannot be asked to update"),
        ),
        ClientUpdate::NotAllowed => (
            StatusCode::CONFLICT,
            format!(
                "{named} does not allow remote updates; \
                 `tailscale set --auto-update` on the device allows them"
            ),
        ),
        ClientUpdate::Refused(why) if why.is_empty() => (
            StatusCode::CONFLICT,
            format!("the Tailscale client on {named} did not start an update, and did not say why"),
        ),
        ClientUpdate::Refused(why) => (
            StatusCode::CONFLICT,
            format!("the Tailscale client on {named} did not start an update: {why}"),
        ),
        ClientUpdate::BadAnswer => (
            StatusCode::BAD_GATEWAY,
            format!("{named} answered the request to update with an error"),
        ),
        ClientUpdate::NoAnswer => (
            StatusCode::GATEWAY_TIMEOUT,
            format!("{named} did not answer the request to update in time"),
        ),
    })
}

/// Ask a node to update its Tailscale client. Answers with the node
/// once its client has started the update, which goes on after that.
async fn update_client(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
) -> ApiResult<Node> {
    let tailnet = &state.tailnet;
    let no_such_node = || ApiError(StatusCode::NOT_FOUND, format!("no node with id {id}"));
    let outcome = tailnet
        .update_client(Actor::Admin, NodeId(id))
        .await
        .map_err(core_error)?;
    let outcome = outcome.ok_or_else(no_such_node)?;
    let node = tailnet.node(NodeId(id)).await?;
    let node = node.ok_or_else(no_such_node)?;
    match update_refusal(&node, outcome) {
        Some((status, why)) => Err(ApiError(status, why)),
        None => shown_node(&state, node).await,
    }
}

async fn expire_node(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<u64>,
    Json(req): Json<ExpireNode>,
) -> ApiResult<Node> {
    let bad_request = |why: String| ApiError(StatusCode::BAD_REQUEST, why);
    let now = SystemTime::now();
    let expiry = match (req.disable, req.expiry) {
        (true, Some(_)) => {
            return Err(bad_request(
                "give a time for the key to expire or disable its expiry, not both".into(),
            ));
        }
        (true, None) => None,
        (false, None) => Some(now),
        (false, Some(text)) => {
            let at = parse_time(&text).ok_or_else(|| {
                bad_request(format!(
                    "{text:?} is not a time in RFC 3339, such as 2030-01-31T10:00:00Z"
                ))
            })?;
            // Within what every store can hold; a longer life is no expiry.
            let latest = now + Duration::from_secs(crate::config::MAX_EXPIRY_SECS);
            if at < SystemTime::UNIX_EPOCH || at > latest {
                return Err(bad_request(format!(
                    "{text:?} is too far away: use a time within 100 years, or disable expiry"
                )));
            }
            Some(at)
        }
    };
    let result = state
        .tailnet
        .set_node_expiry(Actor::Admin, NodeId(id), expiry)
        .await;
    changed_node(&state, id, result).await
}

/// Fail if a server is listening at `path`. A socket whose server is gone
/// refuses connections.
async fn ensure_not_in_use(path: &Path) -> anyhow::Result<()> {
    use std::io::ErrorKind;
    match tokio::net::UnixStream::connect(path).await {
        Ok(_) => anyhow::bail!(
            "another server is already running with the admin socket {}",
            path.display()
        ),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => Ok(()),
        Err(e) => Err(e).with_context(|| {
            format!(
                "checking whether a server uses the admin socket {}",
                path.display()
            )
        }),
    }
}

/// The admin socket's file, removed when this is dropped unless another
/// server has put its own socket there since.
#[derive(Debug)]
pub struct SocketFile {
    path: std::path::PathBuf,
    /// Device and inode.
    id: (u64, u64),
}

impl SocketFile {
    /// The file that is at `path` now.
    pub fn new(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            path: path.to_owned(),
            id: Self::id(path)?,
        })
    }

    fn id(path: &Path) -> std::io::Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).map(|file| (file.dev(), file.ino()))
    }
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if Self::id(&self.path).is_ok_and(|id| id == self.id) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Bind the admin socket with file mode `mode`: who may open it
/// administers the server. A stale socket is replaced, one that another
/// server listens on is not.
///
/// A socket is created with whatever mode the process's umask leaves, and
/// a connection made before its mode is set stays open afterwards. So the
/// socket is made inside a directory only this user can enter, given its
/// mode there, and then moved into place.
pub async fn bind(path: &Path, mode: SocketMode) -> anyhow::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::DirBuilderExt;

    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    let dir = dir.unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    ensure_not_in_use(path).await?;

    // Socket paths are limited to about a hundred bytes, so the socket's
    // first path is no longer than its final one, for any file name of
    // three bytes or more: the directory's name shrinks with the file name.
    // The directory is always a new one of this call's own: nothing that
    // was already there is touched, and servers whose sockets share a
    // directory do not meet. One left behind by a server that was killed
    // mid-way stays, holding at most a socket nobody listens on.
    let name_len = path.file_name().map_or(0, |name| name.len());
    let digits = name_len.saturating_sub(3).clamp(1, 3);
    let hidden = if name_len >= 4 { "." } else { "" };
    let mut attempts = 0;
    let private = loop {
        let random = rustscale_secrets::random()?;
        let name = format!("{:03x}", u16::from_be_bytes(random) & 0xfff);
        let private = dir.join(format!("{hidden}{}", &name[..digits]));
        match std::fs::DirBuilder::new().mode(0o700).create(&private) {
            Ok(()) => break private,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 32 => {
                attempts += 1;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("creating {}", private.display()));
            }
        }
    };
    let staged = private.join("s");
    let made = (|| {
        let listener = tokio::net::UnixListener::bind(&staged).with_context(|| {
            format!(
                "binding admin socket {} (made at {} first)",
                path.display(),
                staged.display()
            )
        })?;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(mode.0))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
        // Replaces a stale socket in one step.
        std::fs::rename(&staged, path)
            .with_context(|| format!("putting the admin socket at {}", path.display()))?;
        Ok(listener)
    })();
    // After the move the directory is empty; after a failure it may still
    // hold the socket.
    let _ = std::fs::remove_file(&staged);
    let _ = std::fs::remove_dir(&private);
    made
}

/// Client for the admin API over its Unix socket.
#[derive(Debug, Clone)]
pub struct Client {
    socket: std::path::PathBuf,
}

impl Client {
    pub fn new(socket: impl Into<std::path::PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> anyhow::Result<T> {
        let body = self.send("GET", path, None).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    pub async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> anyhow::Result<T> {
        let body = self
            .send("POST", path, Some(serde_json::to_vec(body)?))
            .await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// A PUT whose response is the changed resource.
    pub async fn put_for<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> anyhow::Result<T> {
        let body = self
            .send("PUT", path, Some(serde_json::to_vec(body)?))
            .await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// A POST that sends nothing and expects nothing back.
    pub async fn post_empty(&self, path: &str) -> anyhow::Result<()> {
        self.send("POST", path, None).await.map(drop)
    }

    pub async fn put<B: Serialize>(&self, path: &str, body: &B) -> anyhow::Result<()> {
        self.send("PUT", path, Some(serde_json::to_vec(body)?))
            .await
            .map(drop)
    }

    pub async fn delete(&self, path: &str) -> anyhow::Result<()> {
        self.send("DELETE", path, None).await.map(drop)
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<Vec<u8>> {
        let stream = tokio::net::UnixStream::connect(&self.socket)
            .await
            .with_context(|| {
                format!(
                    "connecting to {} (is the server running?)",
                    self.socket.display()
                )
            })?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(conn);
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "rustscale");
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let res = sender
            .send_request(req.body(Full::<bytes::Bytes>::from(body.unwrap_or_default()))?)
            .await?;
        let status = res.status();
        let bytes = res.into_body().collect().await?.to_bytes();
        if !status.is_success() {
            let msg = serde_json::from_slice::<ErrorBody>(&bytes).map_or_else(
                |_| String::from_utf8_lossy(&bytes).into_owned(),
                |e| e.error,
            );
            anyhow::bail!("{msg}");
        }
        Ok(bytes.to_vec())
    }
}

//! Users through the API: `/api/v2/tailnet/{tailnet}/users` and
//! `/api/v2/users/{id}`, as Tailscale has them, and under
//! `/api/rustscale/v1/users` what Tailscale's API has no place for: users
//! created here, and what a login provider says of the others.

use std::time::{Duration, SystemTime};

use axum::Json;
use axum::extract::{Path, Query, State};
use rustscale_core::{CoreError, Members, Tailnet};
use rustscale_plugin_api::{LocalProfile, PluginError};
use rustscale_types::{Node, Role, UnknownRole, UserId};
use serde::{Deserialize, Serialize};

use super::auth::{Action, Caller};
use super::{ApiError, ApiJson, ApiResult, allow, check_tailnet};
use crate::AppState;
use crate::admin::{self, CreateUser, RenameUser};
use crate::tailcfg::format_time;

/// How long after they were last seen Tailscale calls a user active.
const ACTIVE: Duration = Duration::from_secs(28 * 24 * 3600);

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct User {
    id: String,
    display_name: String,
    login_name: String,
    profile_pic_url: String,
    tailnet_id: String,
    /// Not known of a user from before the store kept it.
    #[serde(skip_serializing_if = "Option::is_none")]
    created: Option<String>,
    #[serde(rename = "type")]
    kind: &'static str,
    role: String,
    /// Left out, with `last_seen`, for a user who was never here: one an
    /// administrator created and who has no device that connected yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_seen: Option<String>,
    device_count: usize,
    currently_connected: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct Users {
    users: Vec<User>,
}

/// What a view of a user is made from.
struct Everyone {
    users: Vec<rustscale_types::User>,
    nodes: Vec<Node>,
}

impl Everyone {
    async fn load(tailnet: &Tailnet) -> ApiResult<Self> {
        let Members { users, nodes } = tailnet.members().await?;
        Ok(Self { users, nodes })
    }

    fn view(&self, state: &AppState, user: &rustscale_types::User, now: SystemTime) -> User {
        let devices = || (self.nodes.iter()).filter(|node| node.person() == Some(user.id));
        let presences = || devices().map(|node| state.tailnet.presence(node));
        let last_seen = presences()
            .map(|presence| presence.seen_by(now))
            .fold(user.last_seen, Option::max);
        User {
            id: user.id.0.to_string(),
            display_name: user.display_name.as_ref().unwrap_or(&user.name).clone(),
            login_name: user.login_name(&self.users).into_owned(),
            profile_pic_url: user.profile_pic_url.clone().unwrap_or_default(),
            tailnet_id: state.tailnet.config().base_domain.clone(),
            created: user.created_at.map(format_time),
            kind: "member",
            role: user.role.to_string(),
            status: last_seen.map(|at| match now.duration_since(at) {
                Ok(ago) if ago > ACTIVE => "idle",
                _ => "active",
            }),
            last_seen: last_seen.map(format_time),
            device_count: devices().count(),
            currently_connected: presences().any(|presence| presence.online),
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct Filter {
    #[serde(rename = "type")]
    kind: Option<String>,
    role: Option<String>,
}

fn role(text: &str) -> ApiResult<Role> {
    text.parse()
        .map_err(|e: UnknownRole| ApiError::bad_request(e.to_string()))
}

/// `GET /api/v2/tailnet/{tailnet}/users`
pub(super) async fn list(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    Query(filter): Query<Filter>,
) -> ApiResult<Json<Users>> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::ReadUsers)?;
    // Nobody from another tailnet is shared a device here, so there are
    // no users of the type `shared`.
    let members = match filter.kind.as_deref() {
        None | Some("" | "member" | "all") => true,
        Some("shared") => false,
        Some(other) => {
            return Err(ApiError::bad_request(format!(
                "type {other:?} must be member, shared or all"
            )));
        }
    };
    let only = match filter.role.as_deref() {
        None | Some("" | "all") => None,
        Some(name) => Some(role(name)?),
    };
    let everyone = Everyone::load(&state.tailnet).await?;
    let now = SystemTime::now();
    let users = everyone
        .users
        .iter()
        .filter(|user| members && only.is_none_or(|role| user.role == role))
        .map(|user| everyone.view(&state, user, now))
        .collect();
    Ok(Json(Users { users }))
}

fn user_id(text: &str) -> ApiResult<UserId> {
    // An id that is not a number is the id of no user.
    let id = text.parse().map_err(|_| ApiError::not_found("user"))?;
    Ok(UserId(id))
}

/// `GET /api/v2/users/{id}`
pub(super) async fn get(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<User>> {
    allow(&caller, Action::ReadUsers)?;
    let id = user_id(&id)?;
    let everyone = Everyone::load(&state.tailnet).await?;
    let user = everyone.users.iter().find(|user| user.id == id);
    let user = user.ok_or_else(|| ApiError::not_found("user"))?;
    Ok(Json(everyone.view(&state, user, SystemTime::now())))
}

#[derive(Debug, Deserialize)]
pub(super) struct SetRole {
    role: String,
}

/// `POST /api/v2/users/{id}/role`: give the user another role. As on
/// Tailscale nobody changes their own, and only an Owner changes who is
/// an Owner.
pub(super) async fn set_role(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
    ApiJson(request): ApiJson<SetRole>,
) -> ApiResult<()> {
    allow(&caller, Action::WriteUsers)?;
    let id = user_id(&id)?;
    let role = role(&request.role)?;
    let changed = state.tailnet.set_user_role(caller.actor(), id, role);
    match changed.await {
        Err(CoreError::Plugin(PluginError::NotFound(_))) => Err(ApiError::not_found("user")),
        changed => Ok(changed?),
    }
}

/// `POST /api/v2/users/{id}/delete`: remove the user with their devices,
/// their pre-auth keys and the keys they created for other users. Tagged
/// nodes stay. As on Tailscale nobody removes themselves, and only an
/// Owner removes an Owner.
pub(super) async fn delete(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<()> {
    allow(&caller, Action::WriteUsers)?;
    let id = user_id(&id)?;
    match state.tailnet.delete_user(caller.actor(), id).await? {
        true => Ok(()),
        false => Err(ApiError::not_found("user")),
    }
}

/// Which users a listing is to show: those that fit every field given.
#[derive(Debug, Default, Deserialize)]
pub(super) struct Which {
    id: Option<u64>,
    name: Option<String>,
    email: Option<String>,
    /// What the user is known by to peers and in the policy. For a user
    /// created here the `@local` may be left out. It is never the name a
    /// user from a login provider chose there, which must not decide who
    /// is given a role.
    login: Option<String>,
}

/// `GET /api/rustscale/v1/users`: the users with what the server knows of
/// each, which is more than Tailscale's user object has room for: the
/// name a policy knows them by, and who they are to their login provider.
pub(super) async fn list_own(
    State(state): State<AppState>,
    caller: Caller,
    Query(which): Query<Which>,
) -> ApiResult<Json<Vec<admin::User>>> {
    allow(&caller, Action::ReadUsers)?;
    let users = state.tailnet.users().await?;
    let wanted = |u: &rustscale_types::User| {
        which.id.is_none_or(|id| u.id.0 == id)
            && (which.name.as_ref())
                .is_none_or(|name| &u.name == name || u.is_local_user_named(name))
            && (which.email.as_ref()).is_none_or(|email| u.email.as_ref() == Some(email))
            && (which.login.as_ref()).is_none_or(|login| admin::is_known_by(u, &users, login))
    };
    let views = users
        .iter()
        .filter(|u| wanted(u))
        .cloned()
        .map(|u| admin::User::view(u, &users));
    Ok(Json(views.collect()))
}

/// `user` as listings show them, among the users there are now.
async fn shown(state: &AppState, user: rustscale_types::User) -> ApiResult<Json<admin::User>> {
    let everyone = state.tailnet.users().await?;
    Ok(Json(admin::User::view(user, &everyone)))
}

/// A user name as an administrator typed it, without the space around it.
fn user_name(typed: &str) -> ApiResult<&str> {
    match typed.trim() {
        "" => Err(ApiError::bad_request("user name must not be empty")),
        name => Ok(name),
    }
}

/// `POST /api/rustscale/v1/users`: create a user of the `local` provider,
/// one that logs in to nothing and is given devices by an administrator.
pub(super) async fn create(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(request): ApiJson<CreateUser>,
) -> ApiResult<Json<admin::User>> {
    allow(&caller, Action::WriteUsers)?;
    let name = user_name(&request.name)?;
    // A field given must say something; left out, it is simply absent.
    let given = |what: &str, value: Option<String>| match value {
        Some(value) if value.trim().is_empty() => {
            Err(ApiError::bad_request(format!("{what} must not be empty")))
        }
        value => Ok(value.map(|value| value.trim().to_owned())),
    };
    let profile = LocalProfile {
        display_name: given("display name", request.display_name)?,
        email: given("email", request.email)?,
        profile_pic_url: given("picture URL", request.picture_url)?,
    };
    // Clients fetch the picture: nothing but a web address is passed on.
    if let Some(url) = &profile.profile_pic_url
        && !(url.starts_with("https://") || url.starts_with("http://"))
    {
        return Err(ApiError::bad_request(
            "picture URL must start with https:// or http://",
        ));
    }
    let created = state.tailnet.create_user(caller.actor(), name, profile);
    shown(&state, created.await?).await
}

/// `POST /api/rustscale/v1/users/{id}/rename`: rename a user created
/// here. A user from a login provider is named by the provider, and is
/// refused.
pub(super) async fn rename(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
    ApiJson(request): ApiJson<RenameUser>,
) -> ApiResult<Json<admin::User>> {
    allow(&caller, Action::WriteUsers)?;
    let id = user_id(&id)?;
    let name = user_name(&request.new_name)?;
    let renamed = state.tailnet.rename_user(caller.actor(), id, name);
    shown(&state, renamed.await?).await
}

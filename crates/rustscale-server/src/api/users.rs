//! Users through the API: `/api/v2/tailnet/{tailnet}/users` and
//! `/api/v2/users/{id}`.

use std::time::{Duration, SystemTime};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use rustscale_plugin_api::{Store, WebSession};
use rustscale_types::{Node, Role, UnknownRole, UserId};
use serde::{Deserialize, Serialize};

use super::auth::{Action, Caller};
use super::{ApiError, ApiJson, ApiResult, allow, check_tailnet};
use crate::AppState;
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
    /// Only given when it is known: see [`Everyone::view`].
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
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
    sessions: Vec<WebSession>,
}

impl Everyone {
    async fn load(store: &dyn Store) -> ApiResult<Self> {
        Ok(Self {
            users: store.list_users().await?,
            nodes: store.list_nodes().await?,
            sessions: store.list_web_sessions().await?,
        })
    }

    fn view(&self, state: &AppState, user: &rustscale_types::User, now: SystemTime) -> User {
        let devices = || self.nodes.iter().filter(|node| node.user == Some(user.id));
        let connected = devices().any(|node| state.tailnet.is_online(node.id));
        let in_console = self.sessions.iter().any(|session| {
            session.user == user.id
                && now
                    .duration_since(session.last_seen)
                    .is_ok_and(|ago| ago <= ACTIVE)
        });
        User {
            id: user.id.0.to_string(),
            display_name: user.display_name.as_ref().unwrap_or(&user.name).clone(),
            login_name: user.login_name(&self.users).into_owned(),
            profile_pic_url: user.profile_pic_url.clone().unwrap_or_default(),
            tailnet_id: state.tailnet.config().base_domain.clone(),
            created: user.created_at.map(format_time),
            kind: "member",
            role: user.role.to_string(),
            // TODO(#163): without the time a device was last connected
            // nobody can be called idle, nor `lastSeen` be told.
            status: (connected || in_console).then_some("active"),
            device_count: devices().count(),
            currently_connected: connected,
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
    let everyone = Everyone::load(&*state.tailnet.plugins().store).await?;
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
    let everyone = Everyone::load(&*state.tailnet.plugins().store).await?;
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
    let own = match caller {
        Caller::User { id, role } => Some((id, role)),
        Caller::OAuthClient { .. } => None,
    };
    if own.is_some_and(|(own, _)| own == id) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "you cannot change your own role",
        ));
    }
    let user = state.tailnet.plugins().store.get_user(id).await?;
    let user = user.ok_or_else(|| ApiError::not_found("user"))?;
    let by_owner = own.is_some_and(|(_, role)| role == Role::Owner);
    if (role == Role::Owner || user.role == Role::Owner) && !by_owner {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only an Owner can make someone an Owner or change an Owner's role",
        ));
    }
    state.tailnet.set_user_role(id, role).await?;
    tracing::info!(user = id.0, %role, by = ?caller.actor(), "user role changed through the API");
    Ok(())
}

//! The tailnet's settings through the API:
//! `/api/v2/tailnet/{tailnet}/settings`.

use axum::Json;
use axum::extract::{Path, State};
use serde::Serialize;
use serde_json::{Map, Value};

use super::auth::{Action, Caller};
use super::{ApiError, ApiJson, ApiResult, allow, check_tailnet};
use crate::AppState;

/// The settings that can be changed while the server runs. Tailscale's
/// others are left out of the answer: it does not have them, or they are
/// in its configuration file, like HTTPS certificates.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Settings {
    /// Whether new devices wait for approval.
    devices_approval_on: bool,
}

const DEVICES_APPROVAL: &str = "devicesApprovalOn";

/// Settings of Tailscale's that this server does not have and that are
/// off here. Asking for them to be off is no request for anything.
const ALWAYS_OFF: [&str; 6] = [
    "aclsExternallyManagedOn",
    "devicesAutoUpdatesOn",
    "networkFlowLoggingOn",
    "postureIdentityCollectionOn",
    "regionalRoutingOn",
    "usersApprovalOn",
];

async fn current(state: &AppState) -> ApiResult<Json<Settings>> {
    Ok(Json(Settings {
        devices_approval_on: state.tailnet.device_approval().await?,
    }))
}

/// `GET /api/v2/tailnet/{tailnet}/settings`
pub(super) async fn get(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
) -> ApiResult<Json<Settings>> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::ReadSettings)?;
    current(&state).await
}

/// `PATCH /api/v2/tailnet/{tailnet}/settings`: change the settings the
/// body names and answer with all of them. Another setting is refused,
/// and then nothing changes: a caller told that it was set would rely on
/// something that is not so.
pub(super) async fn update(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    ApiJson(request): ApiJson<Map<String, Value>>,
) -> ApiResult<Json<Settings>> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::WriteSettings)?;
    let mut approval = None;
    for (name, value) in &request {
        match (name.as_str(), value) {
            (_, Value::Null) => {}
            (DEVICES_APPROVAL, Value::Bool(on)) => approval = Some(*on),
            (DEVICES_APPROVAL, _) => {
                return Err(ApiError::bad_request(format!(
                    "{DEVICES_APPROVAL} must be true or false"
                )));
            }
            (name, Value::Bool(false)) if ALWAYS_OFF.contains(&name) => {}
            (name, _) => {
                return Err(ApiError::bad_request(format!(
                    "the setting {name:?} cannot be set through this server's API"
                )));
            }
        }
    }
    if let Some(on) = approval
        && state.tailnet.set_device_approval(on).await?
    {
        tracing::info!(on, by = ?caller.actor(), "device approval switched through the API");
    }
    current(&state).await
}

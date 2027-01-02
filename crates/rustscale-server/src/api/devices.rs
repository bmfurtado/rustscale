//! Devices through the API: `/api/v2/tailnet/{tailnet}/devices` and
//! `/api/v2/device/{id}`.

use std::collections::BTreeSet;
use std::time::SystemTime;

use axum::Json;
use axum::extract::{Path, Query, State};
use ipnet::IpNet;
use rustscale_core::CoreError;
use rustscale_plugin_api::PluginError;
use rustscale_types::{Node, NodeId, User};
use serde::{Deserialize, Serialize};

use super::auth::{Action, Caller};
use super::{ApiError, ApiJson, ApiResult, allow, check_tailnet};
use crate::AppState;
use crate::control::TAGGED_DEVICES_LOGIN;
use crate::tailcfg::format_time;

/// What Tailscale writes for a time that is not set.
const NO_TIME: &str = "0001-01-01T00:00:00Z";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Device {
    addresses: Vec<String>,
    /// The device's name in MagicDNS.
    name: String,
    /// Tailscale has two ids for a device, an older numeric one and
    /// `nodeId`. Here they are the same, and either names the device.
    id: String,
    node_id: String,
    authorized: bool,
    user: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    /// Ours, not Tailscale's: the DNS zone the device is in, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    zone: Option<String>,
    key_expiry_disabled: bool,
    blocks_incoming_connections: bool,
    client_version: String,
    created: String,
    expires: String,
    hostname: String,
    is_ephemeral: bool,
    is_external: bool,
    connected_to_control: bool,
    /// Now for one that is connected, as Tailscale's service answers
    /// (its documentation says it is left out then); left out for one
    /// that never was.
    #[serde(skip_serializing_if = "Option::is_none")]
    last_seen: Option<String>,
    machine_key: String,
    node_key: String,
    os: String,
    update_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    advertised_routes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled_routes: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
pub(super) struct Devices {
    devices: Vec<Device>,
}

/// `?fields=all` adds the routes to each device; the default leaves
/// them out, as on Tailscale.
#[derive(Debug, Deserialize)]
pub(super) struct Fields {
    #[serde(default)]
    fields: Option<String>,
}

impl Fields {
    fn all(&self) -> bool {
        self.fields.as_deref() == Some("all")
    }
}

fn route_strings(routes: &[IpNet]) -> Vec<String> {
    routes.iter().map(IpNet::to_string).collect()
}

fn view(state: &AppState, users: &[User], node: Node, all: bool) -> Device {
    let hostinfo = |field: &str| node.hostinfo.as_ref().and_then(|info| info.get(field));
    let text = |field: &str| {
        hostinfo(field)
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_owned()
    };
    let user = match node.user {
        Some(id) => users.iter().find(|user| user.id == id).map_or_else(
            || format!("#{}", id.0),
            |user| user.login_name(users).into_owned(),
        ),
        None => TAGGED_DEVICES_LOGIN.to_owned(),
    };
    let advertised = node.advertised_routes();
    let presence = state.tailnet.presence(&node);
    Device {
        addresses: (node.ipv4.map(|a| a.to_string()).into_iter())
            .chain(node.ipv6.map(|a| a.to_string()))
            .collect(),
        name: rustscale_core::dns::fqdn(&node, &state.tailnet.config().base_domain),
        id: node.id.0.to_string(),
        node_id: node.id.0.to_string(),
        authorized: node.approved,
        user,
        key_expiry_disabled: node.key_expiry.is_none(),
        blocks_incoming_connections: hostinfo("ShieldsUp")
            .and_then(|value| value.as_bool())
            .unwrap_or(false),
        client_version: rustscale_core::client_version(&node)
            .unwrap_or_default()
            .to_owned(),
        created: format_time(node.created_at),
        expires: node
            .key_expiry
            .map_or_else(|| NO_TIME.to_owned(), format_time),
        hostname: node.hostname.clone(),
        is_ephemeral: node.ephemeral,
        is_external: false,
        connected_to_control: presence.online,
        last_seen: presence.seen_by(SystemTime::now()).map(format_time),
        machine_key: node.machine_key.to_string(),
        node_key: node.node_key.to_string(),
        os: text("OS"),
        update_available: state.tailnet.update_available(&node),
        advertised_routes: all.then(|| route_strings(&advertised)),
        enabled_routes: all.then(|| route_strings(&node.approved_routes)),
        tags: node.tags.into_iter().collect(),
        zone: node.zone,
    }
}

/// `GET /api/v2/tailnet/{tailnet}/devices`
pub(super) async fn list(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    Query(fields): Query<Fields>,
) -> ApiResult<Json<Devices>> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::ReadDevices)?;
    let store = &state.tailnet.plugins().store;
    let users = store.list_users().await?;
    let nodes = store.list_nodes().await?;
    Ok(Json(Devices {
        devices: nodes
            .into_iter()
            .map(|node| view(&state, &users, node, fields.all()))
            .collect(),
    }))
}

fn device_id(text: &str) -> ApiResult<NodeId> {
    // An id that is not a number is the id of no device.
    let id = text.parse().map_err(|_| ApiError::not_found("device"))?;
    Ok(NodeId(id))
}

/// `GET /api/v2/device/{id}`
pub(super) async fn get(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
    Query(fields): Query<Fields>,
) -> ApiResult<Json<Device>> {
    allow(&caller, Action::ReadDevices)?;
    let store = &state.tailnet.plugins().store;
    let node = store.get_node(device_id(&id)?).await?;
    let node = node.ok_or_else(|| ApiError::not_found("device"))?;
    let users = store.list_users().await?;
    Ok(Json(view(&state, &users, node, fields.all())))
}

/// `DELETE /api/v2/device/{id}`: remove the device from the tailnet.
pub(super) async fn delete(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<()> {
    allow(&caller, Action::WriteDevices)?;
    let id = device_id(&id)?;
    match state.tailnet.delete_node(id).await? {
        true => {
            tracing::info!(node = id.0, by = ?caller.actor(), "node deleted through the API");
            Ok(())
        }
        false => Err(ApiError::not_found("device")),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct SetName {
    /// Alone or with the domain it is in. Without one, or with an empty one,
    /// the device's name follows its hostname again.
    #[serde(default)]
    name: Option<String>,
}

/// `POST /api/v2/device/{id}/name`: name the device, or let its name
/// follow its hostname again.
pub(super) async fn set_name(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
    ApiJson(request): ApiJson<SetName>,
) -> ApiResult<()> {
    allow(&caller, Action::WriteDevices)?;
    let id = device_id(&id)?;
    let node = state.tailnet.plugins().store.get_node(id).await?;
    let node = node.ok_or_else(|| ApiError::not_found("device"))?;
    let base_domain = &state.tailnet.config().base_domain;
    let domain = rustscale_core::dns::zone_domain(node.zone.as_deref(), base_domain);
    // Asked before the domain is taken off: a full name with nothing in
    // front of the domain is a mistake, not a reset.
    let name = request.name.as_deref().filter(|name| !name.is_empty());
    let name = name.map(|name| {
        name.strip_suffix(domain.as_str())
            .and_then(|name| name.strip_suffix('.'))
            .unwrap_or(name)
    });
    match state.tailnet.rename_node(id, name).await? {
        Some(node) => {
            tracing::info!(node = id.0, name = %node.given_name, by = ?caller.actor(), "device named through the API");
            Ok(())
        }
        None => Err(ApiError::not_found("device")),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SetKey {
    key_expiry_disabled: bool,
}

/// `POST /api/v2/device/{id}/key`: keep the device's key from expiring,
/// or let it expire again when it was to before.
pub(super) async fn set_key(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
    ApiJson(request): ApiJson<SetKey>,
) -> ApiResult<()> {
    allow(&caller, Action::WriteDevices)?;
    let id = device_id(&id)?;
    let node = match request.key_expiry_disabled {
        true => state.tailnet.set_node_expiry(id, None).await?,
        false => state.tailnet.resume_node_expiry(id).await?,
    };
    let node = node.ok_or_else(|| ApiError::not_found("device"))?;
    tracing::info!(node = id.0, expiry = ?node.key_expiry, by = ?caller.actor(), "key expiry switched through the API");
    Ok(())
}

/// `POST /api/v2/device/{id}/expire`: cut the device off until someone
/// logs in on it again.
pub(super) async fn expire(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<()> {
    allow(&caller, Action::WriteDevices)?;
    let id = device_id(&id)?;
    let now = SystemTime::now();
    let node = state.tailnet.set_node_expiry(id, Some(now)).await?;
    node.ok_or_else(|| ApiError::not_found("device"))?;
    tracing::info!(node = id.0, by = ?caller.actor(), "key expired through the API");
    Ok(())
}

/// The routes of a device. A route is served once it is both advertised
/// by the device and enabled here; either can come first.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DeviceRoutes {
    advertised_routes: Vec<String>,
    enabled_routes: Vec<String>,
}

impl DeviceRoutes {
    fn of(node: &Node) -> Self {
        Self {
            advertised_routes: route_strings(&node.advertised_routes()),
            enabled_routes: route_strings(&node.approved_routes),
        }
    }
}

/// `GET /api/v2/device/{id}/routes`
pub(super) async fn routes(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<DeviceRoutes>> {
    allow(&caller, Action::ReadRoutes)?;
    let store = &state.tailnet.plugins().store;
    let node = store.get_node(device_id(&id)?).await?;
    let node = node.ok_or_else(|| ApiError::not_found("device"))?;
    Ok(Json(DeviceRoutes::of(&node)))
}

#[derive(Debug, Deserialize)]
pub(super) struct SetRoutes {
    /// `null` is how Tailscale's Go library sends no routes. A body
    /// without the field is refused, so that a misspelt one does not
    /// take every route away.
    #[serde(deserialize_with = "Option::deserialize")]
    routes: Option<Vec<String>>,
}

/// `POST /api/v2/device/{id}/routes`: replace the routes enabled for the
/// device.
pub(super) async fn set_routes(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
    ApiJson(request): ApiJson<SetRoutes>,
) -> ApiResult<Json<DeviceRoutes>> {
    allow(&caller, Action::WriteRoutes)?;
    let id = device_id(&id)?;
    let routes = request
        .routes
        .unwrap_or_default()
        .iter()
        .map(|route| {
            route.parse::<IpNet>().map_err(|_| {
                ApiError::bad_request(format!(
                    "route {route:?} is not a prefix such as 10.0.0.0/24"
                ))
            })
        })
        .collect::<ApiResult<Vec<_>>>()?;
    let node = match state.tailnet.set_approved_routes(id, &routes).await {
        Err(CoreError::Plugin(PluginError::NotFound(_))) => {
            return Err(ApiError::not_found("device"));
        }
        node => node?,
    };
    tracing::info!(node = id.0, routes = ?node.approved_routes, by = ?caller.actor(), "routes enabled through the API");
    Ok(Json(DeviceRoutes::of(&node)))
}

#[derive(Debug, Deserialize)]
pub(super) struct SetAuthorized {
    authorized: bool,
}

/// `POST /api/v2/device/{id}/authorized`: approve the device, or take
/// its approval back. Works whether or not new devices wait for
/// approval.
pub(super) async fn set_authorized(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
    ApiJson(request): ApiJson<SetAuthorized>,
) -> ApiResult<()> {
    allow(&caller, Action::WriteDevices)?;
    let id = device_id(&id)?;
    let approved = request.authorized;
    match state.tailnet.set_node_approval(id, approved).await? {
        Some(_) => {
            tracing::info!(node = id.0, approved, by = ?caller.actor(), "device approval set through the API");
            Ok(())
        }
        None => Err(ApiError::not_found("device")),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct SetTags {
    tags: Vec<String>,
}

/// `POST /api/v2/device/{id}/tags`: give the device these tags in place
/// of those it has, and of its user. An OAuth client gives only tags
/// its token holds or that these own in the policy.
pub(super) async fn set_tags(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
    ApiJson(request): ApiJson<SetTags>,
) -> ApiResult<()> {
    allow(&caller, Action::WriteDevices)?;
    let id = device_id(&id)?;
    let tags: BTreeSet<String> = request.tags.into_iter().collect();
    if let Caller::OAuthClient { tags: held, .. } = &caller {
        // By what this token carries, which may be less than its
        // client holds.
        state.tailnet.check_tags_held(held, &tags).await?;
    }
    let tagged = state
        .tailnet
        .set_node_tags_by(id, caller.actor(), tags)
        .await?;
    match tagged {
        Some(_) => Ok(()),
        None => Err(ApiError::not_found("device")),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct SetZone {
    /// `null` takes the device out of its zone. A body without the field
    /// is refused, so that a misspelt one does not.
    #[serde(deserialize_with = "Option::deserialize")]
    zone: Option<String>,
}

/// `POST /api/v2/device/{id}/zone`: place the device in a DNS zone, or
/// in none. Ours, not Tailscale's.
pub(super) async fn set_zone(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
    ApiJson(request): ApiJson<SetZone>,
) -> ApiResult<()> {
    allow(&caller, Action::PlaceDevices)?;
    let id = device_id(&id)?;
    match state
        .tailnet
        .set_node_zone(id, request.zone.as_deref())
        .await?
    {
        Some(node) => {
            tracing::info!(node = id.0, zone = ?node.zone, by = ?caller.actor(), "device placed through the API");
            Ok(())
        }
        None => Err(ApiError::not_found("device")),
    }
}

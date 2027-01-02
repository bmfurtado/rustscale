//! The Tailscale control protocol: `/key`, the `/ts2021` Noise upgrade, and
//! the HTTP/2 endpoints served inside the Noise channel.

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustscale_core::{
    ChallengeError, CoreResult, NetMap, Presence, RegisterInput, RegisterOutcome, SshCheckAnswer,
    SshCheckRefusal, SshConnection, as_devices_name_it, key_expired,
};
use rustscale_noise::{ControlKey, HANDSHAKE_HEADER, UPGRADE_PROTOCOL};
use rustscale_plugin_api::RegistrationId;
use rustscale_types::{
    DiscoKey, IpNet, MachineKey, NodeId, NodeKey, UserId, check_hostinfo, is_exit_route,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};

pub(crate) mod peers;

use self::peers::WrittenPeers;
use crate::AppState;
use crate::clients::{CameFrom, Limit, Slot};
use crate::metrics::{self, MapResponse, Registration};
use crate::places::{Place, Places};
use crate::tailcfg::{self, parse_key};

/// How often an idle map stream gets a keep-alive. Clients treat a stream
/// silent for two minutes as dead.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(50);
/// How long a map stream waits before it builds its node's map again
/// after that failed, unless something changes before. Twice as long
/// after each failure in a row, up to [`LONGEST_MAP_RETRY`].
const FIRST_MAP_RETRY: Duration = Duration::from_secs(1);
const LONGEST_MAP_RETRY: Duration = Duration::from_secs(30);
/// How often a client is asked whether it is still there (an HTTP/2 ping),
/// and how long it has to answer. A client that is frozen or lost its
/// network goes offline within the two together. hyper counts from the last
/// frame it read, so pings are not in step with the keep-alives and cost an
/// idle client traffic of their own: a shorter interval finds dead clients
/// sooner and uses more of a phone's battery.
const PING_INTERVAL: Duration = Duration::from_secs(50);
const PING_TIMEOUT: Duration = Duration::from_secs(20);
/// Largest request body accepted inside the Noise channel. Requests carry
/// a `Hostinfo` that is stored and sent on to every peer, so it is kept
/// small; real clients send a few kilobytes.
const MAX_REQUEST_BYTES: usize = 256 * 1024;
/// Endpoints kept per node; clients put the preferred ones first.
const MAX_ENDPOINTS: usize = 256;

/// Connections of machines that are not in the tailnet, in all and from
/// one address. Anyone can open one, with a machine key made up for it;
/// a device holds one while someone logs it in. There is room for more of
/// them than for logins that wait at one address, so that those leave
/// some for devices that come with an auth key.
const MAX_STRANGERS: usize = 5_000;
const MAX_STRANGERS_PER_SOURCE: usize = 500;
/// How long a connection may take over its first request. Clients open
/// one when they have something to ask.
const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the store may take to say whether a machine is known.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// How many seconds a client is told to wait before it asks for a login
/// again when too many are in progress.
const LOGIN_RETRY_AFTER: &str = "60";

pub(crate) fn limit_strangers() -> Arc<Limit> {
    Limit::new(
        "connections of machines that are not in the tailnet",
        MAX_STRANGERS,
        MAX_STRANGERS_PER_SOURCE,
    )
}

/// Anyone who has seen a device open a connection can send its handshake
/// again, and only the first request shows that it is the device. So
/// there are only as many places again for devices let in past the limit
/// on strangers, until they ask for something.
pub(crate) fn limit_unproven() -> Arc<Places> {
    Places::new(
        "connections that name a device and have asked for nothing",
        MAX_STRANGERS,
        MAX_STRANGERS_PER_SOURCE,
    )
}

/// Routes served over plain HTTP(S).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/key", get(noise_key))
        .route("/ts2021", any(upgrade))
}

/// The client identity established by the Noise handshake.
#[derive(Debug, Clone)]
struct Session {
    machine_key: MachineKey,
    source: CameFrom,
    /// What counts the connection as a stranger's, until its machine is
    /// in the tailnet.
    stranger: Arc<Mutex<Option<Slot>>>,
    /// The capability version the client opened the connection with.
    version: u16,
}

impl Session {
    /// Count the connection as a stranger's no longer.
    fn is_no_stranger(&self) {
        let mut stranger = self.stranger.lock().unwrap_or_else(PoisonError::into_inner);
        stranger.take();
    }
}

/// Whether the tailnet has a device on the machine with `key`. No, if the
/// store does not say within [`LOOKUP_TIMEOUT`].
async fn is_in_tailnet(state: &AppState, key: &MachineKey) -> bool {
    let store = &state.tailnet.plugins().store;
    match tokio::time::timeout(LOOKUP_TIMEOUT, store.nodes_by_machine_key(key)).await {
        Ok(Ok(nodes)) => !nodes.is_empty(),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "looking up a client's machine key");
            false
        }
        Err(_) => false,
    }
}

/// The oldest Tailscale release served, and the capability version it
/// speaks: that of its first patch, as later ones may speak a higher one
/// (1.86.0 speaks 122, 1.86.2 speaks 123). The window is the latest ten
/// minor releases, as Headscale's is; the CI runs the official-client
/// tests with this release too, so the two move together.
const OLDEST_CLIENT: &str = "1.86";
const OLDEST_CLIENT_VERSION: u16 = 122;

async fn noise_key(State(state): State<AppState>) -> Json<tailcfg::OverTlsPublicKeyResponse> {
    Json(tailcfg::OverTlsPublicKeyResponse {
        legacy_public_key: MachineKey::from_bytes([0; 32]).to_string(),
        public_key: MachineKey::from_bytes(state.control_key.public()).to_string(),
    })
}

async fn upgrade(
    State(state): State<AppState>,
    Extension(source): Extension<CameFrom>,
    mut req: Request,
) -> Response {
    let wants_ts2021 = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case(UPGRADE_PROTOCOL));
    if !wants_ts2021 {
        return (
            StatusCode::BAD_REQUEST,
            "expected Upgrade: tailscale-control-protocol",
        )
            .into_response();
    }
    let init = req.headers().get(HANDSHAKE_HEADER).and_then(|v| {
        base64::engine::general_purpose::STANDARD
            .decode(v.as_bytes())
            .ok()
    });
    let Some(init) = init else {
        return (
            StatusCode::BAD_REQUEST,
            "missing or invalid handshake header",
        )
            .into_response();
    };
    let accepted = match rustscale_noise::accept(&state.control_key, &init) {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!(error = %e, "noise handshake rejected");
            return (StatusCode::BAD_REQUEST, "handshake failed").into_response();
        }
    };

    let machine_key = MachineKey::from_bytes(accepted.machine_key);
    // Devices of the tailnet are let in however many strangers there are.
    let (stranger, unproven) = match state.strangers.take(source.0) {
        Ok(slot) => (Some(slot), None),
        Err(full) => {
            let place = state.unproven.take(source.0);
            let known = tokio::select! {
                known = is_in_tailnet(&state, &machine_key) => known,
                () = place.lost() => false,
            };
            if !known {
                return full.into_response();
            }
            (None, Some(place))
        }
    };
    let session = Session {
        machine_key,
        source,
        stranger: Arc::new(Mutex::new(stranger)),
        version: accepted.protocol_version,
    };

    let on_upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let io = match on_upgrade.await {
            Ok(upgraded) => TokioIo::new(upgraded),
            Err(e) => {
                tracing::debug!(error = %e, "ts2021 upgrade failed");
                return;
            }
        };
        tracing::debug!(%machine_key, version = accepted.protocol_version, "noise session opened");
        if let Err(e) = serve_session(state, io, accepted, session, unproven).await {
            tracing::debug!(%machine_key, error = %e, "noise session ended");
        }
    });

    let mut res = StatusCode::SWITCHING_PROTOCOLS.into_response();
    res.headers_mut()
        .insert(header::UPGRADE, HeaderValue::from_static(UPGRADE_PROTOCOL));
    res.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    res
}

async fn serve_session<S>(
    state: AppState,
    mut io: S,
    accepted: rustscale_noise::Accepted,
    session: Session,
    unproven: Option<Place>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    io.write_all(&accepted.response).await?;
    io.flush().await?;
    if session.version < OLDEST_CLIENT_VERSION {
        tracing::info!(
            machine_key = %session.machine_key,
            version = session.version,
            oldest = OLDEST_CLIENT_VERSION,
            "refusing a client older than Tailscale {OLDEST_CLIENT}"
        );
    }
    let mut app = rustscale_noise::spawn_transport(io, accepted.tx, accepted.rx);

    // Clients accept an optional early payload before HTTP/2 starts. The
    // challenge is only used by clients that sign their node key with it,
    // which nothing here verifies yet, but Tailscale's server always sends one.
    let challenge = ControlKey::generate()?.public();
    let early = serde_json::to_vec(&tailcfg::EarlyNoise {
        node_key_challenge: format!("chalpub:{}", rustscale_types::hex(&challenge)),
    })?;
    app.write_all(&rustscale_noise::early_payload(&early))
        .await?;

    let asked = Arc::new(Notify::new());
    let asks = Arc::clone(&asked);
    let router = noise_routes()
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            refuse_old_clients,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.metrics.clone(),
            metrics::track_http,
        ))
        .with_state(state.clone())
        .layer(Extension(session.clone()))
        .layer(axum::middleware::map_request(move |request: Request| {
            asks.notify_one();
            std::future::ready(request)
        }));
    let silent = async {
        let lost = async {
            match &unproven {
                Some(place) => place.lost().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = asked.notified() => {}
            () = lost => return "others needed its place",
            () = tokio::time::sleep(FIRST_REQUEST_TIMEOUT) => return "it took too long",
        }
        // Only the machine the handshake named can have asked.
        drop(unproven);
        if is_in_tailnet(&state, &session.machine_key).await {
            session.is_no_stranger();
        }
        std::future::pending().await
    };
    let serving = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(PING_INTERVAL)
        .keep_alive_timeout(PING_TIMEOUT)
        .serve_connection(TokioIo::new(app), TowerToHyperService::new(router));
    tokio::select! {
        served = serving => Ok(served?),
        why = silent => anyhow::bail!("the client asked for nothing: {why}"),
    }
}

/// Answer every request of a client older than [`OLDEST_CLIENT`] with a
/// refusal, before anything acts on it: such a request must not use up
/// an auth key or log a device out.
///
/// The connection itself is let through, because a client shows its user
/// what a registration is answered and not why a connection failed.
async fn refuse_old_clients(
    State(state): State<AppState>,
    Extension(session): Extension<Session>,
    request: Request,
    next: Next,
) -> Response {
    if session.version >= OLDEST_CLIENT_VERSION {
        return next.run(request).await;
    }
    let refusal = format!(
        "this server needs Tailscale {OLDEST_CLIENT} or newer: \
         update Tailscale on this device and try again"
    );
    if request.uri().path() == REGISTER_PATH {
        state.metrics.registration(Registration::Denied);
        return Json(register_error(&refusal)).into_response();
    }
    bad_request(refusal)
}

const REGISTER_PATH: &str = "/machine/register";

/// Routes served over HTTP/2 inside the Noise channel.
fn noise_routes() -> Router<AppState> {
    Router::new()
        .route(REGISTER_PATH, post(register))
        .route("/machine/map", post(map))
        .route("/machine/set-dns", post(set_dns))
        .route(
            &format!("{SSH_ACTION_PATH}/{{source}}/to/{{destination}}"),
            get(ssh_action),
        )
        // The limit of its own goes on first, so that it is the one
        // that holds for this route.
        .route(
            rustscale_core::C2N_ANSWER_PATH,
            post(c2n_answer).layer(DefaultBodyLimit::max(rustscale_core::MAX_C2N_ANSWER_BYTES)),
        )
        .route(PING_RESPONSE_PATH, get(ping_response))
        .fallback(unknown_noise_endpoint)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
}

/// Where a device asks what to do with an SSH connection it holds.
const SSH_ACTION_PATH: &str = "/machine/ssh/action";

/// The URL a device asks under, up to the two nodes: `server_url` with
/// the scheme a device gives it and [`SSH_ACTION_PATH`].
///
/// A device sends the request over a Noise connection whatever the URL
/// says, but it keeps those connections by the host and port they are
/// for, and in its own requests names this server by the URL it was
/// given to log in at, with `https` for `http`. Written the same way,
/// the question travels on the connection the device already has. Under
/// any other name the device first opens another, and one opened soon
/// after the first is tried on port 443 only, where a server reached
/// over plain HTTP does not answer.
fn ssh_action_url(server_url: &str) -> String {
    format!("{}{SSH_ACTION_PATH}", as_devices_name_it(server_url))
}

/// Where a router answers a probe of whether it is still there.
const PING_RESPONSE_PATH: &str = "/machine/ping-response";

/// The URL a router is asked to call to answer the probe `id`. It is
/// written as [`ssh_action_url`] writes its own, so that the answer
/// travels on the Noise connection the router already has.
pub(crate) fn ping_response_url(server_url: &str, id: &str) -> String {
    format!(
        "{}{PING_RESPONSE_PATH}?id={}",
        as_devices_name_it(server_url),
        query_value(id)
    )
}

#[derive(Debug, serde::Deserialize)]
struct PingResponseQuery {
    #[serde(default)]
    id: String,
}

/// `HEAD /machine/ping-response?id=`: a router answers a probe. The
/// answer counts only when it comes from the machine the probe was sent
/// to, which the Noise handshake of this connection proved; anything
/// else is answered as a probe nobody waits for.
async fn ping_response(
    State(state): State<AppState>,
    Extension(session): Extension<Session>,
    Query(query): Query<PingResponseQuery>,
) -> StatusCode {
    if state
        .tailnet
        .probe_answered(&query.id, &session.machine_key)
    {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    }
}

#[derive(Debug, serde::Deserialize)]
struct SshActionQuery {
    #[serde(default)]
    ssh_user: String,
    #[serde(default)]
    local_user: String,
    /// The sign-in the device was told to wait for.
    #[serde(default)]
    auth_id: String,
}

/// Percent-encode `text` for use as a query value. Everything but
/// letters, digits and `-._~` is encoded, so that nothing in a login
/// name reads as a separator or as one of the device's `$` placeholders.
fn query_value(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `GET /machine/ssh/action/{source}/to/{destination}`: a device's SSH
/// server holds a connection under a check rule and asks whether to let
/// it in.
///
/// Every outcome the device is to act on is a `200`: it takes any other
/// status for a fault and asks again for up to half an hour.
async fn ssh_action(
    State(state): State<AppState>,
    Extension(session): Extension<Session>,
    Path((source, destination)): Path<(u64, u64)>,
    Query(query): Query<SshActionQuery>,
) -> Response {
    let connection = SshConnection {
        source: NodeId(source),
        destination: NodeId(destination),
        ssh_user: query.ssh_user,
        local_user: query.local_user,
    };
    let waiting_on = RegistrationId::parse(&query.auth_id);
    let answer = state
        .tailnet
        .ssh_check(&session.machine_key, &connection, waiting_on.as_ref())
        .await;
    let reject = |message: &str| tailcfg::SshAction {
        reject: true,
        message: format!("# {message}\n"),
        ..Default::default()
    };
    let action = match answer {
        Ok(Some(SshCheckAnswer::Accept)) => ssh_accept(),
        Ok(Some(SshCheckAnswer::SignIn(id))) => tailcfg::SshAction {
            message: format!(
                "# This connection needs you to confirm that it is you.\n\
                 # To continue, open: {}\n",
                crate::login::ssh_check_url(&state.server_url, &id),
            ),
            hold_and_delegate: format!(
                "{}/{source}/to/{destination}?ssh_user={}&local_user={}&auth_id={id}",
                ssh_action_url(&state.server_url),
                query_value(&connection.ssh_user),
                query_value(&connection.local_user),
            ),
            ..Default::default()
        },
        Ok(Some(SshCheckAnswer::Refuse(why))) => reject(match why {
            SshCheckRefusal::NoRule => {
                "The tailnet policy has no check rule for this connection any more."
            }
            SshCheckRefusal::Denied => "The connection was not approved.",
            SshCheckRefusal::TimedOut => "Nobody confirmed the connection in time.",
            SshCheckRefusal::Replaced => {
                "This connection gave way to a newer one from the same device. Try again."
            }
            SshCheckRefusal::Busy => {
                "Too many connections are waiting to be confirmed. Try again in a few minutes."
            }
        }),
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(e) => {
            tracing::error!(error = %e, source, destination, "answering an SSH check failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    Json(action).into_response()
}

/// `POST /machine/set-dns`: a node that is getting a certificate asks
/// for the DNS record that proves it holds its name. The answer comes
/// once the record can be seen, since the node has the certificate
/// authority look for it right after.
async fn set_dns(
    State(state): State<AppState>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let req: tailcfg::SetDnsRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid set-dns request: {e}")),
    };
    let Ok(Some(node_key)) = parse_key::<NodeKey>(&req.node_key) else {
        return bad_request("invalid NodeKey");
    };
    let published = state
        .tailnet
        .publish_challenge(
            &session.machine_key,
            &node_key,
            &req.name,
            &req.kind,
            &req.value,
        )
        .await;
    let error = match published {
        // The client fails on an empty body: this is `SetDNSResponse`.
        Ok(()) => return Json(serde_json::json!({})).into_response(),
        Err(e) => e,
    };
    let status = match &error {
        ChallengeError::NotEnabled => StatusCode::NOT_IMPLEMENTED,
        ChallengeError::NoSuchNode => StatusCode::NOT_FOUND,
        ChallengeError::Expired
        | ChallengeError::NoCertificateName
        | ChallengeError::WrongName
        | ChallengeError::NameInUse => StatusCode::FORBIDDEN,
        ChallengeError::NotTxt | ChallengeError::BadValue => StatusCode::BAD_REQUEST,
        ChallengeError::TooMany => StatusCode::TOO_MANY_REQUESTS,
        ChallengeError::ShuttingDown => StatusCode::SERVICE_UNAVAILABLE,
        ChallengeError::Provider(_) | ChallengeError::NameUnchecked(_) => StatusCode::BAD_GATEWAY,
        ChallengeError::NotPropagated(_) => StatusCode::GATEWAY_TIMEOUT,
        ChallengeError::Core(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    // What a provider or a nameserver said stays in the log: it may name
    // hosts and accounts that are none of the node's business.
    let source = std::error::Error::source(&error).map(ToString::to_string);
    if status.is_server_error() {
        tracing::warn!(error = %error, source, name = ?req.name, "publishing a certificate challenge failed");
    } else {
        tracing::debug!(error = %error, name = ?req.name, "certificate challenge refused");
    }
    let message = match &error {
        ChallengeError::Core(_) => "internal error".to_owned(),
        other => other.to_string(),
    };
    (status, message).into_response()
}

#[derive(Debug, serde::Deserialize)]
struct C2nAnswerQuery {
    #[serde(default)]
    id: String,
}

/// `POST /machine/c2n-response?id=`: a client posts the HTTP response
/// it made for a request the server sent it. The id is one nobody can
/// guess, and the answer counts only on the Noise session of the
/// machine that was asked. An answer that is not taken is not found,
/// whatever the reason, so that the id of a waiting request cannot be
/// told from any other.
async fn c2n_answer(
    State(state): State<AppState>,
    Extension(session): Extension<Session>,
    Query(query): Query<C2nAnswerQuery>,
    body: Bytes,
) -> StatusCode {
    let taken = state
        .tailnet
        .answer_c2n(&session.machine_key, &query.id, body.to_vec())
        .await;
    match taken {
        Ok(true) => StatusCode::NO_CONTENT,
        Ok(false) => StatusCode::NOT_FOUND,
        Err(e) => {
            tracing::error!(error = %e, "taking a client's answer failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

async fn unknown_noise_endpoint(req: Request) -> StatusCode {
    tracing::debug!(method = %req.method(), path = %req.uri().path(), "unhandled noise endpoint");
    StatusCode::NOT_FOUND
}

fn bad_request(msg: impl Into<String>) -> Response {
    (StatusCode::BAD_REQUEST, msg.into()).into_response()
}

/// Refuse a request whose `Hostinfo` Tailscale's clients could not read:
/// it is stored and sent to every peer of the device, and each of them
/// would refuse the map it is in.
fn refuse_unreadable(
    session: &Session,
    hostinfo: &mut Option<serde_json::Value>,
) -> Option<Response> {
    let e = check_hostinfo(hostinfo.as_mut()?).err()?;
    tracing::info!(machine_key = %session.machine_key, reason = %e, "malformed Hostinfo refused");
    Some(bad_request(format!("malformed request: {e}")))
}

async fn register(
    State(state): State<AppState>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let mut req: tailcfg::RegisterRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid register request: {e}")),
    };
    if let Some(refusal) = refuse_unreadable(&session, &mut req.hostinfo) {
        return refusal;
    }
    let Ok(Some(node_key)) = parse_key::<NodeKey>(&req.node_key) else {
        return bad_request("invalid NodeKey");
    };
    let hostname = req
        .hostinfo
        .as_ref()
        .and_then(|h| h.get("Hostname"))
        .and_then(|h| h.as_str())
        .unwrap_or_default()
        .to_owned();
    let input = RegisterInput {
        machine_key: session.machine_key,
        node_key,
        hostname,
        hostinfo: req.hostinfo,
        auth_key: req.auth.map(|a| a.auth_key).filter(|k| !k.is_empty()),
        expiry: req.expiry,
        followup: crate::login::registration_in_url(&req.followup),
    };

    let registered = state.tailnet.register_from(input, session.source.0).await;
    match &registered {
        Ok(RegisterOutcome::Busy) => {
            tracing::info!(machine_key = %session.machine_key, source = ?session.source.0,
                "registration refused: too many logins are in progress");
            state.metrics.registration(Registration::Denied);
            // Clients since 1.98 tell their user so and ask again after
            // that time; older ones ask again on their own.
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, LOGIN_RETRY_AFTER)],
                "too many logins are in progress; try again later",
            )
                .into_response();
        }
        Ok(RegisterOutcome::Authorized { .. }) => session.is_no_stranger(),
        _ => {}
    }
    let (resp, outcome) = register_response(&state, &session, registered).await;
    state.metrics.registration(outcome);
    Json(resp).into_response()
}

/// The answer to a registration, and how it ended.
async fn register_response(
    state: &AppState,
    session: &Session,
    registered: CoreResult<RegisterOutcome>,
) -> (tailcfg::RegisterResponse, Registration) {
    let outcome = match registered {
        Ok(o) => o,
        Err(e) => {
            tracing::error!(error = %e, "registration failed");
            return (register_error("internal error"), Registration::Error);
        }
    };
    match outcome {
        RegisterOutcome::Authorized { node, .. } if !node.tags.is_empty() => {
            let tagged = tagged_devices();
            let resp = tailcfg::RegisterResponse {
                user: tailcfg::TsUser {
                    id: tagged.id,
                    display_name: tagged.display_name.clone(),
                },
                login: tailcfg::Login {
                    id: tagged.id,
                    provider: String::new(),
                    login_name: tagged.login_name,
                    display_name: tagged.display_name,
                },
                machine_authorized: node.approved,
                ..Default::default()
            };
            (resp, Registration::Authorized)
        }
        // Only a tagged node has no user, and those were answered above.
        RegisterOutcome::Authorized { user: None, .. } => {
            tracing::error!("a node without tags was registered without a user");
            (register_error("internal error"), Registration::Error)
        }
        RegisterOutcome::Authorized {
            user: Some(user),
            node,
        } => {
            let login_name = match state.tailnet.login_name(&user).await {
                Ok(name) => name,
                Err(e) => {
                    tracing::error!(error = %e, "registration failed");
                    return (register_error("internal error"), Registration::Error);
                }
            };
            let resp = tailcfg::RegisterResponse {
                user: tailcfg::TsUser {
                    id: user.id.0,
                    display_name: display_name(&user).to_owned(),
                },
                login: tailcfg::Login {
                    id: user.id.0,
                    provider: if user.signs_in() {
                        "oidc".into()
                    } else {
                        String::new()
                    },
                    login_name,
                    display_name: display_name(&user).to_owned(),
                },
                machine_authorized: node.approved,
                ..Default::default()
            };
            (resp, Registration::Authorized)
        }
        RegisterOutcome::Pending { registration } => (
            tailcfg::RegisterResponse {
                auth_url: crate::login::register_url(&state.server_url, &registration),
                ..Default::default()
            },
            Registration::LoginRequired,
        ),
        RegisterOutcome::LoggedOut => (
            tailcfg::RegisterResponse {
                node_key_expired: true,
                ..Default::default()
            },
            Registration::LoggedOut,
        ),
        RegisterOutcome::Interactive { url } => (
            tailcfg::RegisterResponse {
                auth_url: url,
                ..Default::default()
            },
            Registration::LoginRequired,
        ),
        RegisterOutcome::Busy => (
            register_error("too many logins are in progress; try again later"),
            Registration::Denied,
        ),
        RegisterOutcome::Denied { reason } => {
            tracing::info!(machine_key = %session.machine_key, %reason, "registration denied");
            (register_error(&reason), Registration::Denied)
        }
    }
}

/// Clients show `Error` to the user; the HTTP status must stay 200.
fn register_error(msg: &str) -> tailcfg::RegisterResponse {
    tailcfg::RegisterResponse {
        error: msg.to_owned(),
        ..Default::default()
    }
}

async fn map(
    State(state): State<AppState>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let mut req: tailcfg::MapRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid map request: {e}")),
    };
    if let Some(refusal) = refuse_unreadable(&session, &mut req.hostinfo) {
        return refusal;
    }
    let Ok(Some(node_key)) = parse_key::<NodeKey>(&req.node_key) else {
        return bad_request("invalid NodeKey");
    };
    let Ok(disco_key) = parse_key::<DiscoKey>(&req.disco_key) else {
        return bad_request("invalid DiscoKey");
    };
    let tailnet = &state.tailnet;
    let server_url = state.server_url.clone();
    tracing::debug!(
        %node_key,
        stream = req.stream,
        omit_peers = req.omit_peers,
        endpoints = req.endpoints.len(),
        "map request"
    );

    let node = match tailnet
        .node_for_session(&session.machine_key, &node_key)
        .await
    {
        Ok(Some(node)) => node,
        Ok(None) if req.stream => {
            // The client does not know its node is gone. Clients only leave
            // the map loop for a self node with an expired key.
            let frame = encode_frame(&req.compress, &deleted_node(&node_key));
            state.metrics.map_response(MapResponse::NodeGone);
            return stream_body(vec![frame]);
        }
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(error = %e, "looking up node");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // In case the store did not say so when the client first asked. This
    // may be the last request on the connection for days.
    session.is_no_stranger();

    req.endpoints.truncate(MAX_ENDPOINTS);
    let (endpoints, hostinfo) = (std::mem::take(&mut req.endpoints), req.hostinfo.take());
    let recorded = if req.stream {
        tailnet
            .fill_in_endpoints(node.id, disco_key, endpoints, hostinfo, req.version)
            .await
    } else {
        tailnet
            .update_endpoints(node.id, disco_key, endpoints, hostinfo, req.version)
            .await
    };
    if let Err(e) = recorded {
        tracing::error!(error = %e, "updating endpoints");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    if !req.stream {
        if req.omit_peers {
            // An endpoint update: the client only checks the status.
            return StatusCode::OK.into_response();
        }
        return match tailnet.netmap(node.id).await {
            Ok(Some(netmap)) => {
                state.metrics.map_response(MapResponse::Full);
                stream_body(vec![encode_frame(
                    &req.compress,
                    &map_response(&netmap, &server_url, &state.written_peers),
                )])
            }
            Ok(None) => StatusCode::NOT_FOUND.into_response(),
            Err(e) => {
                tracing::error!(error = %e, "building netmap");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        };
    }

    let (tx, rx) = mpsc::channel::<Bytes>(4);
    let tailnet = tailnet.clone();
    let metrics = state.metrics.clone();
    let written = Arc::clone(&state.written_peers);
    tokio::spawn(async move {
        // Held for the life of the stream: the node is online while it lives.
        let mut connection = tailnet.connect(node.id);
        let mut changes = tailnet.subscribe();
        changes.mark_changed();
        let start = tokio::time::Instant::now() + KEEPALIVE_INTERVAL;
        let mut keepalive = tokio::time::interval_at(start, KEEPALIVE_INTERVAL);
        // When the next key in the map the client holds runs out. In the
        // past if it did while the map was being built or sent: the
        // client may not have been told then.
        let mut next_expiry: Option<SystemTime> = None;
        // The map as the client holds it: what it was sent first, with
        // every change sent since.
        let mut sent_whole: Option<tailcfg::MapResponse> = None;
        // After a map could not be built: when to try again, if nothing
        // changes before, and how long was waited the last time.
        let mut retry: Option<(tokio::time::Instant, Duration)> = None;
        loop {
            let until_expiry =
                next_expiry.map(|at| at.duration_since(SystemTime::now()).unwrap_or_default());
            let key_expired = async {
                match until_expiry {
                    // A moment late rather than early, so the rebuilt map
                    // sees the key as expired. Not while a map that
                    // could not be built is waited for: a key that has
                    // run out by then would ask for it without pause.
                    Some(wait) if retry.is_none() => {
                        tokio::time::sleep(wait + Duration::from_millis(50)).await
                    }
                    _ => std::future::pending().await,
                }
            };
            let try_again = async {
                match retry {
                    Some((at, _)) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let (frame, kind) = tokio::select! {
                () = tx.closed() => break,
                changed = async {
                    tokio::select! {
                        changed = changes.changed() => changed.is_ok(),
                        () = key_expired => true,
                        () = try_again => true,
                    }
                } => {
                    if !changed {
                        break;
                    }
                    let asked = SystemTime::now();
                    let built = tailnet.netmap(node.id).await;
                    let waited = retry.take().map(|(_, waited)| waited);
                    match built {
                        Ok(Some(netmap)) => {
                            next_expiry = next_key_expiry(&netmap, asked);
                            let whole = map_response(&netmap, &server_url, &written);
                            // Every change in the tailnet wakes every
                            // stream, also those whose client is told
                            // nothing new.
                            let sent = match &sent_whole {
                                None => Some((
                                    encode_frame(&req.compress, &whole),
                                    MapResponse::Full,
                                )),
                                Some(held) => map_changes(&whole, held).map(|changes| {
                                    (encode_frame(&req.compress, &changes), MapResponse::Changes)
                                }),
                            };
                            sent_whole = Some(whole);
                            let Some(sent) = sent else { continue };
                            sent
                        }
                        Ok(None) => {
                            let frame = encode_frame(&req.compress, &deleted_node(&node_key));
                            if tx.send(frame).await.is_ok() {
                                metrics.map_response(MapResponse::NodeGone);
                            }
                            break;
                        }
                        // Whatever fails here fails for every stream at
                        // once. Closing them would mark every node
                        // offline and have all clients come back
                        // together for a whole map each. The client
                        // keeps the map it has, and the core has said
                        // so in the log.
                        Err(_) => {
                            metrics.map_build_failed();
                            let wait = waited.map_or(FIRST_MAP_RETRY, |waited| {
                                (waited * 2).min(LONGEST_MAP_RETRY)
                            });
                            retry = Some((tokio::time::Instant::now() + wait, wait));
                            continue;
                        }
                    }
                }
                // After the first map, so that a client always learns
                // its own node before it is asked anything.
                ping = connection.next_ping(), if sent_whole.is_some() => {
                    let frame = encode_frame(&req.compress, &tailcfg::MapResponse {
                        ping_request: Some(ping_request(ping)),
                        ..Default::default()
                    });
                    (frame, MapResponse::Ping)
                }
                _ = keepalive.tick(), if req.keep_alive => {
                    let frame = encode_frame(&req.compress, &tailcfg::MapResponse { keep_alive: true, ..Default::default() });
                    (frame, MapResponse::KeepAlive)
                }
            };
            if tx.send(frame).await.is_err() {
                break;
            }
            metrics.map_response(kind);
        }
        tracing::debug!(node = node.id.0, "map stream closed");
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|b| (Ok::<_, Infallible>(b), rx))
    });
    Response::new(Body::from_stream(stream))
}

fn ping_request(ping: rustscale_core::Ping) -> tailcfg::PingRequest {
    tailcfg::PingRequest {
        url: ping.url,
        url_is_noise: ping.url_is_noise,
        log: ping.log,
        types: ping.types,
        payload: ping.payload,
    }
}

fn stream_body(frames: Vec<Bytes>) -> Response {
    let stream = futures_util::stream::iter(frames.into_iter().map(Ok::<_, Infallible>));
    Response::new(Body::from_stream(stream))
}

/// The self node of a node the server no longer knows, expired so that the
/// client stops polling and asks the user to log in again.
fn deleted_node(node_key: &NodeKey) -> tailcfg::MapResponse {
    tailcfg::MapResponse {
        node: Some(tailcfg::Node {
            key: node_key.to_string(),
            key_expiry: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1)),
            expired: true,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// One map response on the wire: a little-endian `u32` length, then the
/// JSON body, zstd-compressed if the client asked for it.
fn encode_frame(compress: &str, msg: &tailcfg::MapResponse) -> Bytes {
    let json = serde_json::to_vec(msg).expect("map responses always serialize");
    let body = if compress == "zstd" {
        ruzstd::encoding::compress_to_vec(
            json.as_slice(),
            ruzstd::encoding::CompressionLevel::Fastest,
        )
    } else {
        json
    };
    let len = u32::try_from(body.len()).expect("map response under 4 GiB");
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&body);
    Bytes::from(out)
}

/// The full map for a node, its peers taken from `written` as far as
/// other maps have them already.
fn map_response(netmap: &NetMap, server_url: &str, written: &WrittenPeers) -> tailcfg::MapResponse {
    let now = SystemTime::now();
    // The accounts of the nodes in this map: the users of the untagged
    // ones, and the stand-in for the tagged ones.
    let shown = || netmap.peers.iter().map(|(n, _)| &**n).chain([&netmap.node]);
    let owners: HashSet<UserId> = shown()
        .filter(|n| n.tags.is_empty())
        .filter_map(|n| n.user)
        .collect();
    let any_tagged = shown().any(|n| !n.tags.is_empty());
    let mut node = ts_node(
        netmap.node.clone(),
        netmap.fqdn(&netmap.node),
        &netmap.own_routes,
        routes_of(netmap, netmap.node.id),
        // The node asking is connected, or it would not be asking.
        Presence::ONLINE,
        now,
    );
    node.cap_map = netmap.capabilities.clone();
    let mut user_profiles: Vec<tailcfg::UserProfile> = netmap
        .users
        .iter()
        .filter(|u| owners.contains(&u.id))
        .map(|u| tailcfg::UserProfile {
            id: u.id.0,
            login_name: netmap.login_names.get(&u.id).cloned().unwrap_or_default(),
            display_name: display_name(u).to_owned(),
            profile_pic_url: u.profile_pic_url.clone().unwrap_or_default(),
        })
        .collect();
    if any_tagged {
        user_profiles.push(tagged_devices());
    }
    tailcfg::MapResponse {
        node: Some(node),
        derp_map: Some(derp_map(&netmap.derp)),
        peers: Some(written.of(netmap, now)),
        domain: netmap.base_domain.clone(),
        packet_filter: Some(netmap.filter.iter().map(filter_rule).collect()),
        user_profiles,
        dns_config: Some(dns_config(&netmap.dns)),
        ssh_policy: Some(tailcfg::SshPolicy {
            rules: netmap
                .ssh
                .iter()
                .map(|rule| ssh_rule(rule, server_url))
                .collect(),
        }),
        control_time: Some(now),
        // In every map, because a client forgets it when it restarts.
        debug: (!netmap.client_log_upload).then_some(tailcfg::Debug {
            disable_log_tail: true,
        }),
        ..Default::default()
    }
}

/// What a connection that is let in may do.
fn ssh_accept() -> tailcfg::SshAction {
    tailcfg::SshAction {
        accept: true,
        allow_agent_forwarding: true,
        allow_local_port_forwarding: true,
        allow_remote_port_forwarding: true,
        ..Default::default()
    }
}

fn ssh_rule(rule: &rustscale_types::SshRule, server_url: &str) -> tailcfg::SshRule {
    let action = match rule.action {
        rustscale_types::SshAction::Accept => ssh_accept(),
        // The device holds the connection and asks `ssh_action`. Like
        // Tailscale, no forwarding is promised before the answer.
        rustscale_types::SshAction::Check => tailcfg::SshAction {
            hold_and_delegate: format!(
                "{}/$SRC_NODE_ID/to/$DST_NODE_ID?ssh_user=$SSH_USER&local_user=$LOCAL_USER",
                ssh_action_url(server_url)
            ),
            ..Default::default()
        },
    };
    tailcfg::SshRule {
        principals: rule
            .principals
            .iter()
            .map(|ip| tailcfg::SshPrincipal { node_ip: *ip })
            .collect(),
        ssh_users: rule.ssh_users.clone(),
        action,
        accept_env: rule.accept_env.clone(),
    }
}

/// The id of the account every tagged node is shown under, the one
/// Tailscale and Headscale use. User ids are handed out from 1, far
/// below it.
const TAGGED_DEVICES_USER_ID: u64 = 2_147_455_555;

/// The login name of that account.
pub(crate) const TAGGED_DEVICES_LOGIN: &str = "tagged-devices";

/// The account tagged nodes are shown under. A tagged node belongs to its
/// tags, not to the user who registered it, and clients must not take
/// the two for the same owner: they let a user's own nodes do things to
/// each other, such as send files, that other nodes may not.
fn tagged_devices() -> tailcfg::UserProfile {
    tailcfg::UserProfile {
        id: TAGGED_DEVICES_USER_ID,
        login_name: TAGGED_DEVICES_LOGIN.into(),
        display_name: "Tagged Devices".into(),
        profile_pic_url: String::new(),
    }
}

/// What turns `old`, the whole map as a client holds it, into `new`:
/// only the parts that differ, and of the peers only those that are
/// new, changed or gone. `None` if the client would be told nothing.
///
/// Both are whole maps as [`map_response`] writes them, so whatever the
/// answer leaves out is exactly what the client already holds. That also
/// sorts the peers of both by id.
fn map_changes(
    new: &tailcfg::MapResponse,
    old: &tailcfg::MapResponse,
) -> Option<tailcfg::MapResponse> {
    let changed = |differs: bool| differs.then_some(());
    let peers = peer_changes(
        new.peers.as_deref().unwrap_or_default(),
        old.peers.as_deref().unwrap_or_default(),
    );
    // Clients add the profiles they are sent to those they hold.
    let user_profiles: Vec<tailcfg::UserProfile> = new
        .user_profiles
        .iter()
        .filter(|profile| !old.user_profiles.contains(profile))
        .cloned()
        .collect();
    let response = tailcfg::MapResponse {
        node: changed(old.node != new.node).and(new.node.clone()),
        derp_map: changed(old.derp_map != new.derp_map).and(new.derp_map.clone()),
        peers_changed: peers.changed,
        peers_changed_patch: peers.patched,
        peers_removed: peers.removed,
        domain: changed(old.domain != new.domain)
            .map(|()| new.domain.clone())
            .unwrap_or_default(),
        packet_filter: changed(old.packet_filter != new.packet_filter)
            .and(new.packet_filter.clone()),
        user_profiles,
        dns_config: changed(old.dns_config != new.dns_config).and(new.dns_config.clone()),
        ssh_policy: changed(old.ssh_policy != new.ssh_policy).and(new.ssh_policy.clone()),
        ..Default::default()
    };
    (response != tailcfg::MapResponse::default()).then(|| tailcfg::MapResponse {
        control_time: new.control_time,
        debug: new.debug.clone(),
        ..response
    })
}

/// How one peer list differs from another.
#[derive(Default)]
struct PeerChanges {
    /// Peers that are new, or differ in more than a patch can say.
    changed: Vec<Arc<tailcfg::Node>>,
    patched: Vec<tailcfg::PeerChange>,
    removed: Vec<u64>,
}

/// What turns the peers `old` into `new`, both sorted by id.
fn peer_changes(new: &[Arc<tailcfg::Node>], old: &[Arc<tailcfg::Node>]) -> PeerChanges {
    debug_assert!(new.is_sorted_by_key(|peer| peer.id) && old.is_sorted_by_key(|peer| peer.id));
    let mut changes = PeerChanges::default();
    let mut old = old.iter().peekable();
    for peer in new {
        while let Some(gone) = old.next_if(|old| old.id < peer.id) {
            changes.removed.push(gone.id);
        }
        match old.next_if(|old| old.id == peer.id) {
            // Mostly the very same: a peer is written once for all maps.
            Some(old) if Arc::ptr_eq(old, peer) || old == peer => {}
            Some(old) => match tailcfg::PeerChange::between(old, peer) {
                Some(patch) => changes.patched.push(patch),
                None => changes.changed.push(Arc::clone(peer)),
            },
            None => changes.changed.push(Arc::clone(peer)),
        }
    }
    changes.removed.extend(old.map(|gone| gone.id));
    changes
}

fn dns_config(dns: &rustscale_core::DnsConfig) -> tailcfg::DnsConfig {
    let resolvers = |list: &[rustscale_core::Resolver]| {
        list.iter()
            .map(|r| tailcfg::Resolver {
                addr: r.addr.to_string(),
                use_with_exit_node: r.use_with_exit_node,
            })
            .collect::<Vec<_>>()
    };
    tailcfg::DnsConfig {
        domains: dns.search_domains.clone(),
        proxied: dns.magic_dns,
        resolvers: resolvers(&dns.resolvers),
        fallback_resolvers: resolvers(&dns.fallback_resolvers),
        routes: dns
            .routes
            .iter()
            .map(|(domain, list)| (domain.clone(), resolvers(list)))
            .collect(),
        extra_records: dns
            .extra_records
            .iter()
            .map(|record| tailcfg::DnsRecord {
                name: record.name.clone(),
                kind: if record.addr.is_ipv4() { "A" } else { "AAAA" },
                value: record.addr.to_string(),
            })
            .collect(),
        cert_domains: dns.cert_domains.clone(),
        exit_node_filtered_set: dns.exit_node_filtered.clone(),
    }
}

fn display_name(user: &rustscale_types::User) -> &str {
    user.display_name.as_deref().unwrap_or(&user.name)
}

/// When the next key in this map expires after `now`: the map has to be
/// sent again then, even if nothing else changes, to cut the expired node
/// off.
fn next_key_expiry(netmap: &NetMap, now: SystemTime) -> Option<SystemTime> {
    netmap
        .peers
        .iter()
        .map(|(peer, _)| &**peer)
        .chain([&netmap.node])
        .filter_map(|node| node.key_expiry)
        .filter(|expiry| *expiry > now)
        .min()
}

/// The routes `node` serves according to `netmap`.
fn routes_of(netmap: &NetMap, node: NodeId) -> &[IpNet] {
    netmap.routes.get(&node).map_or(&[], Vec::as_slice)
}

/// `fqdn` is the node's full name without a trailing dot. `allowed` are
/// the routes traffic is accepted from the node for, and `serving` those
/// of them it is serving now; both sorted.
fn ts_node(
    node: rustscale_types::Node,
    fqdn: String,
    allowed: &[IpNet],
    serving: &[IpNet],
    presence: Presence,
    now: SystemTime,
) -> tailcfg::Node {
    let expired = key_expired(&node, now);
    let mut addresses = Vec::new();
    if let Some(v4) = node.ipv4 {
        addresses.push(format!("{v4}/32"));
    }
    if let Some(v6) = node.ipv6 {
        addresses.push(format!("{v6}/128"));
    }
    let home_derp = node
        .hostinfo
        .as_ref()
        .and_then(|h| h.pointer("/NetInfo/PreferredDERP"))
        .and_then(|d| d.as_u64())
        .and_then(|d| u32::try_from(d).ok())
        .unwrap_or(0);
    tailcfg::Node {
        id: node.id.0,
        stable_id: node.id.0.to_string(),
        name: format!("{fqdn}."),
        user: match node.user {
            Some(user) if node.tags.is_empty() => user.0,
            _ => TAGGED_DEVICES_USER_ID,
        },
        key: node.node_key.to_string(),
        key_expiry: node.key_expiry,
        machine: node.machine_key.to_string(),
        disco_key: node.disco_key.map(|k| k.to_string()),
        allowed_ips: addresses
            .iter()
            .cloned()
            .chain(allowed.iter().map(IpNet::to_string))
            .collect(),
        primary_routes: serving
            .iter()
            .filter(|route| !is_exit_route(route))
            .map(IpNet::to_string)
            .collect(),
        addresses,
        endpoints: node.endpoints,
        home_derp,
        hostinfo: node.hostinfo,
        created: Some(node.created_at),
        tags: node.tags.into_iter().collect(),
        online: Some(presence.online),
        last_seen: presence.last_seen,
        // Of a peer this is always so: a device that waits for approval
        // is nobody's peer.
        machine_authorized: node.approved,
        expired,
        cap: node.cap_version.unwrap_or(0),
        cap_map: Default::default(),
    }
}

fn derp_map(map: &rustscale_types::DerpMap) -> tailcfg::DerpMap {
    tailcfg::DerpMap {
        regions: map
            .regions
            .iter()
            .map(|r| {
                let region = tailcfg::DerpRegion {
                    region_id: r.id,
                    region_code: r.code.clone(),
                    region_name: r.name.clone(),
                    avoid: r.avoid,
                    no_measure_no_home: r.no_measure_no_home,
                    nodes: r
                        .nodes
                        .iter()
                        .map(|n| tailcfg::DerpNode {
                            name: n.name.clone(),
                            region_id: r.id,
                            host_name: n.host_name.clone(),
                            cert_name: n.cert_name.clone().unwrap_or_default(),
                            ipv4: derp_address(n.ipv4, n.no_ipv4),
                            ipv6: derp_address(n.ipv6, n.no_ipv6),
                            // Clients read a missing port as the default
                            // one, so "no STUN" has to be said outright.
                            stun_port: n.stun_port.map_or(-1, i32::from),
                            stun_only: n.stun_only,
                            derp_port: i32::from(n.derp_port),
                            can_port80: n.can_port_80,
                        })
                        .collect(),
                };
                (r.id.to_string(), region)
            })
            .collect(),
    }
}

/// An address of a DERP node as clients read it: an address to use, empty
/// to look the node's name up, or `none` to leave that address family
/// alone.
fn derp_address(fixed: Option<impl ToString>, unused: bool) -> String {
    match fixed {
        Some(address) => address.to_string(),
        None if unused => "none".into(),
        None => String::new(),
    }
}

fn filter_rule(rule: &rustscale_types::FilterRule) -> tailcfg::FilterRule {
    tailcfg::FilterRule {
        src_ips: rule.src_ips.clone(),
        dst_ports: rule
            .dst_ports
            .iter()
            .map(|dst| tailcfg::NetPortRange {
                ip: dst.ip.clone(),
                ports: tailcfg::PortRange {
                    first: dst.ports.first,
                    last: dst.ports.last,
                },
            })
            .collect(),
        ip_proto: rule.ip_proto.iter().map(|p| i32::from(*p)).collect(),
        cap_grant: rule
            .cap_grant
            .iter()
            .map(|grant| tailcfg::CapGrant {
                dsts: grant.dsts.clone(),
                cap_map: grant.cap_map.clone(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests;

//! The DERP relay and STUN server rustscale runs itself (`[derp.server]`).
//!
//! Clients reach the relay on the server's own address: they ask for
//! `/derp` with `Upgrade: DERP`, and the connection then carries the DERP
//! protocol, served by `rustscale-derp-server`.

use std::sync::Arc;
use std::time::SystemTime;

use anyhow::Context;
use axum::Router;
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use hyper_util::rt::TokioIo;
use rustscale_core::{Tailnet, key_expired};
use rustscale_derp_server::{
    Admission, AdmitAll, PROTOCOL_VERSION, PUBLIC_KEY_HEADER, Relay, RelayKey, UPGRADE_PROTOCOL,
    VERSION_HEADER, async_trait, stun,
};
use rustscale_types::NodeKey;

use crate::AppState;
use crate::clients::CameFrom;
use crate::config::{Config, DerpServer};
use crate::places::Places;

/// Connections that may be proving their key to the relay at once, in all
/// and from one address. Each takes a moment, and ten seconds at most.
const MAX_HANDSHAKES: usize = 2_000;
const MAX_HANDSHAKES_PER_SOURCE: usize = 200;

pub(crate) fn limit_handshakes() -> Arc<Places> {
    Places::new(
        "connections to the relay that have not proven their key",
        MAX_HANDSHAKES,
        MAX_HANDSHAKES_PER_SOURCE,
    )
}

/// Routes of the relay. They answer 404 on a server that runs none.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/derp", any(upgrade))
        // Clients that cannot use UDP time a request to these instead of
        // a STUN exchange to find their nearest relay.
        .route("/derp/probe", get(probe))
        .route("/derp/latency-check", get(probe))
}

async fn probe(State(state): State<AppState>) -> Response {
    if state.relay.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    // Clients running in a browser ask from another origin.
    ([(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], StatusCode::OK).into_response()
}

async fn upgrade(
    State(state): State<AppState>,
    Extension(CameFrom(source)): Extension<CameFrom>,
    mut req: Request,
) -> Response {
    let Some(relay) = state.relay.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let wanted = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if wanted.eq_ignore_ascii_case("websocket") {
        // Only clients running in a browser speak DERP inside WebSocket.
        return (
            StatusCode::NOT_IMPLEMENTED,
            "this relay does not serve DERP over WebSocket",
        )
            .into_response();
    }
    if !wanted.eq_ignore_ascii_case(UPGRADE_PROTOCOL) {
        return (
            StatusCode::UPGRADE_REQUIRED,
            "DERP requires connection upgrade",
        )
            .into_response();
    }

    let place = state.relay_handshakes.take(source);
    let on_upgrade = hyper::upgrade::on(&mut req);
    let served = Arc::clone(&relay);
    tokio::spawn(async move {
        let mut given_up = Box::pin(async move { place.lost().await });
        let upgraded = tokio::select! {
            upgraded = on_upgrade => upgraded,
            () = &mut given_up => return,
        };
        let io = match upgraded {
            Ok(upgraded) => TokioIo::new(upgraded),
            Err(e) => {
                tracing::debug!(error = %e, "DERP upgrade failed");
                return;
            }
        };
        let ended = served.serve(io, given_up).await;
        tracing::debug!(reason = %ended, "DERP connection ended");
    });

    let mut res = StatusCode::SWITCHING_PROTOCOLS.into_response();
    let headers = res.headers_mut();
    headers.insert(header::UPGRADE, HeaderValue::from_static(UPGRADE_PROTOCOL));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(VERSION_HEADER, HeaderValue::from(PROTOCOL_VERSION));
    if let Ok(key) = HeaderValue::from_str(&relay.public_key_hex()) {
        headers.insert(PUBLIC_KEY_HEADER, key);
    }
    res
}

/// Admits the nodes of this server whose key has not expired and whose
/// device does not wait for approval, the same nodes the server sends to
/// each other as peers.
#[derive(Debug)]
pub struct NodesOnly(pub Tailnet);

#[async_trait]
impl Admission for NodesOnly {
    async fn admits(&self, key: &NodeKey) -> bool {
        match self.0.plugins().store.node_by_node_key(key).await {
            Ok(Some(node)) => node.approved && !key_expired(&node, SystemTime::now()),
            Ok(None) => false,
            Err(e) => {
                // Not knowing is a no: the client asks again shortly.
                tracing::warn!(error = %e, "looking up a relay client's node key");
                false
            }
        }
    }
}

/// The relay's key, which is made if there is none yet.
pub(crate) fn load_key(server: &DerpServer) -> anyhow::Result<RelayKey> {
    let path = &server.private_key_path;
    RelayKey::load_or_create(path)
        .with_context(|| format!("loading the relay's key {}", path.display()))
}

/// Start what `[derp.server]` asks for: the relay, to be served by
/// [`routes`], and the STUN server on its UDP port. `None` when the
/// relay is not enabled.
pub async fn start(
    config: &Config,
    tailnet: &Tailnet,
    background: &crate::Background,
) -> anyhow::Result<Option<Arc<Relay>>> {
    let server = &config.derp.server;
    if !server.enabled {
        return Ok(None);
    }
    let key = load_key(server)?;
    let admission: Arc<dyn Admission> = match server.verify_clients {
        true => Arc::new(NodesOnly(tailnet.clone())),
        false => {
            tracing::warn!(
                "derp.server.verify_clients is off: anyone who can reach this server can \
                 relay through it"
            );
            Arc::new(AdmitAll)
        }
    };
    let relay = Relay::new(key, admission);

    let socket = tokio::net::UdpSocket::bind(server.stun_listen_addr)
        .await
        .with_context(|| format!("binding STUN on UDP {}", server.stun_listen_addr))?;
    let stun_addr = socket.local_addr()?;
    let socket = Arc::new(socket);
    background.run("stun", move || {
        let socket = Arc::clone(&socket);
        async move { stun::serve(&socket).await }
    });

    if config.server_url.starts_with("http://") {
        tracing::warn!(
            "server_url is plain http: Tailscale clients only connect to a relay over TLS, \
             so nodes will not be able to use the embedded relay"
        );
    }
    tracing::info!(
        region = server.region_id,
        stun = %stun_addr,
        verify_clients = server.verify_clients,
        "embedded DERP relay enabled"
    );
    Ok(Some(relay))
}

#[cfg(test)]
mod tests;

//! Connections to the public listener on which nothing is asked.
//!
//! Anyone can open a connection, send nothing or half a request, and
//! leave it there. So each has a time in which the next request has to
//! come, and takes one of a limited number of places until it is upgraded:
//! then what it is upgraded to has limits of its own. See
//! `docs/decisions/0034-limits-per-client-address.md`.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::connect_info::{ConnectInfo, Connected, IntoMakeServiceWithConnectInfo};
use axum::extract::{Extension, Request};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::serve::{IncomingStream, Listener};
use rustscale_core::Source;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::AppState;
use crate::clients::Proxies;
use crate::places::Places;
use crate::tcp::keep_alive;

/// How long a new connection may take to send the head of a request.
pub(crate) const FIRST_REQUEST: Duration = Duration::from_secs(30);
/// How long there may be between the heads of two requests. Reverse
/// proxies keep a connection for some time, nginx for one minute and Caddy
/// for two, and should be the ones to close it: one closed as they send a
/// request on it is an error for their client.
pub(crate) const NEXT_REQUEST: Duration = Duration::from_secs(180);

const MAX_CONNECTIONS: usize = 5_000;
const MAX_CONNECTIONS_PER_SOURCE: usize = 500;

pub(crate) fn limit_connections() -> Arc<Places> {
    Places::new(
        "connections by their last request",
        MAX_CONNECTIONS,
        MAX_CONNECTIONS_PER_SOURCE,
    )
}

/// What the client of a connection has done.
#[derive(Debug, Clone, Copy)]
enum Stage {
    New,
    /// It has sent the head of a request.
    Asked,
    Upgraded,
}

/// The public listener.
#[derive(Debug)]
pub(crate) struct Public {
    listener: TcpListener,
    proxies: Arc<Proxies>,
    places: Arc<Places>,
}

impl Public {
    pub(crate) fn new(listener: TcpListener, state: &AppState) -> Self {
        Self {
            listener,
            proxies: Arc::clone(&state.proxies),
            places: Arc::clone(&state.connections),
        }
    }
}

impl Listener for Public {
    type Io = Connection;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Connection, SocketAddr) {
        let (stream, peer) = Listener::accept(&mut self.listener).await;
        keep_alive(&stream);
        // Nothing waits in the kernel for more to send along, as in
        // servers written in Go: much of what goes out here is small.
        if let Err(e) = stream.set_nodelay(true) {
            tracing::debug!(error = %e, "switching TCP_NODELAY on failed");
        }
        let (stage, changes) = watch::channel(Stage::New);
        let source = self.proxies.source_of_connection(peer.ip());
        let connection = Connection {
            stream,
            stage: Arc::new(stage),
            given_up: false,
            giving_up: Box::pin(give_up(changes, Arc::clone(&self.places), source)),
        };
        (connection, peer)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

/// Returns when the connection is to be closed: the next request took too
/// long, or a newer connection needs the place.
async fn give_up(mut stage: watch::Receiver<Stage>, places: Arc<Places>, source: Option<Source>) {
    loop {
        let time = match *stage.borrow_and_update() {
            Stage::New => FIRST_REQUEST,
            Stage::Asked => NEXT_REQUEST,
            Stage::Upgraded => break,
        };
        let place = places.take(source);
        tokio::select! {
            changed = stage.changed() => if changed.is_err() { break },
            () = place.lost() => return,
            () = tokio::time::sleep(time) => return,
        }
    }
    std::future::pending().await
}

/// A connection that fails once its client is given up on.
pub(crate) struct Connection {
    stream: TcpStream,
    stage: Arc<watch::Sender<Stage>>,
    given_up: bool,
    giving_up: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl Connection {
    /// The stream, if the client is not given up on.
    fn open(&mut self, context: &mut Context<'_>) -> io::Result<Pin<&mut TcpStream>> {
        if !self.given_up {
            self.given_up = self.giving_up.as_mut().poll(context).is_ready();
        }
        match self.given_up {
            true => Err(io::ErrorKind::TimedOut.into()),
            false => Ok(Pin::new(&mut self.stream)),
        }
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.open(context)?.poll_read(context, buffer)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.open(context)?.poll_write(context, bytes)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.open(context)?.poll_write_vectored(context, slices)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// What a request knows of its connection.
#[derive(Debug, Clone)]
pub(crate) struct Peer {
    address: SocketAddr,
    stage: Arc<watch::Sender<Stage>>,
}

impl Connected<IncomingStream<'_, Public>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Public>) -> Self {
        Self {
            address: *stream.remote_addr(),
            stage: Arc::clone(&stream.io().stage),
        }
    }
}

/// `router` for the connections of a [`Public`] listener.
pub(crate) fn service(router: Router) -> IntoMakeServiceWithConnectInfo<Router, Peer> {
    router
        .layer(middleware::from_fn(note_request))
        .into_make_service_with_connect_info()
}

async fn note_request(
    Extension(ConnectInfo(peer)): Extension<ConnectInfo<Peer>>,
    mut request: Request,
    next: Next,
) -> Response {
    peer.stage.send_replace(Stage::Asked);
    request.extensions_mut().insert(ConnectInfo(peer.address));
    let response = next.run(request).await;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        peer.stage.send_replace(Stage::Upgraded);
    }
    response
}

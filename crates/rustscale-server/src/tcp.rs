//! Noticing TCP peers that are gone.

use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;

/// Have the kernel ask the peer of an idle connection whether it is still
/// there, and close the connection if it does not answer: about two
/// minutes after a machine lost its power or its network. Without this a
/// connection the server only reads from stays open for good.
///
/// It says nothing about the program at the other end, for which the
/// kernel of its machine answers.
pub fn keep_alive(stream: &TcpStream) {
    let probes = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15))
        .with_retries(4);
    if let Err(e) = SockRef::from(stream).set_tcp_keepalive(&probes) {
        tracing::debug!(error = %e, "switching TCP keep-alive on failed");
    }
}

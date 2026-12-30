//! A DERP relay and STUN server that rustscale can run itself, so a
//! deployment needs no relay from anyone else.
//!
//! DERP is Tailscale's relay protocol: every client keeps a connection to
//! a relay near it, and two clients that cannot reach each other directly
//! (yet) pass their encrypted packets through it. STUN tells a client
//! what its address looks like from outside, which it needs to get a
//! direct path.
//!
//! This crate knows nothing of HTTP or of rustscale's nodes. The server
//! upgrades a request on `/derp` and hands the connection to
//! [`Relay::serve`]; which keys may connect is asked of an [`Admission`].

mod frame;
mod key;
mod relay;
pub mod stun;
#[cfg(any(test, feature = "test-client"))]
pub mod testing;
#[cfg(test)]
mod tests;

use rustscale_types::NodeKey;

pub use async_trait::async_trait;
pub use key::{KeyError, RelayKey};
pub use relay::{
    ADMISSION_RECHECK, KEEP_ALIVE, MAX_PACKET_SIZE, PROTOCOL_VERSION, PeerGone, Relay, RelayError,
    Stats,
};

/// Value of the `Upgrade` header a client asks for and gets back.
pub const UPGRADE_PROTOCOL: &str = "DERP";
/// Response header carrying [`PROTOCOL_VERSION`].
pub const VERSION_HEADER: &str = "Derp-Version";
/// Response header carrying the relay's public key as hex.
pub const PUBLIC_KEY_HEADER: &str = "Derp-Public-Key";
/// Decides which node keys may use the relay.
///
/// It is asked once a client has proven it holds the key, before
/// anything is relayed for it, and again every [`ADMISSION_RECHECK`] for
/// as long as the client stays connected.
#[async_trait]
pub trait Admission: Send + Sync + std::fmt::Debug {
    /// Whether the holder of `key` may connect. When this cannot be
    /// found out, the answer is no.
    async fn admits(&self, key: &NodeKey) -> bool;
}

/// Admits every key: a relay open to anyone who can reach it.
#[derive(Debug, Clone, Copy, Default)]
pub struct AdmitAll;

#[async_trait]
impl Admission for AdmitAll {
    async fn admits(&self, _key: &NodeKey) -> bool {
        true
    }
}

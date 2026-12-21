//! Server side of Tailscale's TS2021 control transport.
//!
//! A client opens `POST /ts2021` with its Noise handshake initiation in the
//! `X-Tailscale-Handshake` header. The server completes a
//! `Noise_IK_25519_ChaChaPoly_BLAKE2s` handshake, after which both sides
//! exchange length-framed, encrypted records carrying an HTTP/2 session.
//!
//! The handshake is standard Noise IK with an empty payload in both
//! messages. The record layer is Tailscale's own: frames are a 1-byte type
//! and a 2-byte big-endian length, and the ChaCha20-Poly1305 nonce is the
//! message counter in **big-endian** (the Noise spec says little-endian),
//! so generic Noise libraries cannot be used for the transport phase.
//!
//! Ported from Tailscale's `control/controlbase` package
//! (BSD-3-Clause, Copyright (c) Tailscale Inc & AUTHORS).

mod handshake;
mod keys;
mod transport;

pub use handshake::{Accepted, HandshakeError, accept};
#[cfg(any(test, feature = "test-client"))]
pub use handshake::{ClientHandshake, client_initiate};
pub use keys::{ControlKey, KeyError};
pub use transport::{CipherState, MAX_PLAINTEXT, TransportError, error_frame, spawn_transport};

/// Header carrying the base64 handshake initiation on the upgrade request.
pub const HANDSHAKE_HEADER: &str = "X-Tailscale-Handshake";
/// Value of the `Upgrade` header for the TS2021 protocol.
pub const UPGRADE_PROTOCOL: &str = "tailscale-control-protocol";
/// Magic prefix of the optional early payload the server sends before HTTP/2.
pub const EARLY_PAYLOAD_MAGIC: &[u8; 5] = b"\xff\xff\xffTS";

/// Frame the early payload (`tailcfg.EarlyNoise` JSON) that precedes the
/// HTTP/2 session: magic, 4-byte big-endian length, then the JSON.
pub fn early_payload(json: &[u8]) -> Vec<u8> {
    let len = u32::try_from(json.len()).expect("early payload under 4 GiB");
    let mut out = Vec::with_capacity(9 + json.len());
    out.extend_from_slice(EARLY_PAYLOAD_MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(json);
    out
}

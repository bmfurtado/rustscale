//! Curve25519 public keys as Tailscale prints them (`mkey:<hex>`, `nodekey:<hex>`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Error returned when a textual key cannot be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyParseError {
    #[error("expected prefix {expected:?}")]
    MissingPrefix { expected: &'static str },
    #[error("expected 64 hex characters, got {0}")]
    BadLength(usize),
    #[error("invalid hex character")]
    BadHex,
}

fn parse_hex32(s: &str) -> Result<[u8; 32], KeyParseError> {
    if s.len() != 64 {
        return Err(KeyParseError::BadLength(s.len()));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Result<u8, KeyParseError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(KeyParseError::BadHex),
    }
}

/// `key` in lower-case hex. Written in one go: every key of every peer is
/// written out for each network map.
fn hex32(key: &[u8; 32]) -> [u8; 64] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0; 64];
    for (pair, byte) in out.chunks_exact_mut(2).zip(key) {
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 15)];
    }
    out
}

macro_rules! public_key {
    ($(#[$doc:meta])* $name:ident, $prefix:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Textual prefix used by Tailscale for this key type.
            pub const PREFIX: &'static str = $prefix;

            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl AsRef<[u8; 32]> for $name {
            fn as_ref(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(Self::PREFIX)?;
                let digits = hex32(&self.0);
                f.write_str(std::str::from_utf8(&digits).expect("hex digits are ASCII"))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl FromStr for $name {
            type Err = KeyParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let hex = s
                    .strip_prefix(Self::PREFIX)
                    .ok_or(KeyParseError::MissingPrefix { expected: Self::PREFIX })?;
                parse_hex32(hex).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

public_key!(
    /// A machine's long-lived public key. It identifies the device and is the
    /// client's static key in the TS2021 Noise handshake.
    MachineKey,
    "mkey:"
);

public_key!(
    /// A node's WireGuard public key. Rotates on re-login.
    NodeKey,
    "nodekey:"
);

public_key!(
    /// A node's disco key, used by clients for NAT traversal pings.
    DiscoKey,
    "discokey:"
);

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn machine_key_round_trips_through_text() {
        let text = format!("mkey:{HEX}");
        let key: MachineKey = text.parse().unwrap();
        assert_eq!(key.as_bytes()[1], 0x11);
        assert_eq!(key.to_string(), text);
    }

    #[test]
    fn node_key_rejects_wrong_prefix() {
        let err = format!("mkey:{HEX}").parse::<NodeKey>().unwrap_err();
        assert_eq!(
            err,
            KeyParseError::MissingPrefix {
                expected: "nodekey:"
            }
        );
    }

    #[test]
    fn key_rejects_bad_length_and_hex() {
        assert_eq!(
            "mkey:abcd".parse::<MachineKey>(),
            Err(KeyParseError::BadLength(4))
        );
        let bad = format!("mkey:{}zz", &HEX[..62]);
        assert_eq!(bad.parse::<MachineKey>(), Err(KeyParseError::BadHex));
    }

    #[test]
    fn key_serializes_as_tailscale_string() {
        let key = NodeKey::from_bytes([0xab; 32]);
        let json = serde_json::to_string(&key).unwrap();
        assert_eq!(json, format!("\"nodekey:{}\"", "ab".repeat(32)));
        let back: NodeKey = serde_json::from_str(&json).unwrap();
        assert_eq!(back, key);
    }
}

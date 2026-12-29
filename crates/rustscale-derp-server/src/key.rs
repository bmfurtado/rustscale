//! The relay's key pair and NaCl `crypto_box`, which seals the two
//! handshake frames.
//!
//! `crypto_box` is X25519, then HSalsa20 over the shared secret to make a
//! key, then XSalsa20 with a Poly1305 tag over the ciphertext
//! (`crypto_secretbox`). Tailscale's wire form puts the 24-byte nonce in
//! front of the box.

use std::fmt;
use std::path::Path;

use poly1305::Poly1305;
use poly1305::universal_hash::KeyInit;
use rustscale_types::NodeKey;
use salsa20::XSalsa20;
use salsa20::cipher::consts::U10;
use salsa20::cipher::{KeyIvInit, StreamCipher};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Length of the nonce in front of a sealed message.
pub const NONCE_LEN: usize = 24;
/// Length of the Poly1305 tag that follows the nonce.
pub const TAG_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("reading or writing key file: {0}")]
    Io(#[from] std::io::Error),
    #[error("key file must contain \"privkey:\" followed by 64 hex characters")]
    Format,
    #[error("no randomness available: {0}")]
    Random(String),
    #[error("peer key is not a valid public key")]
    InvalidPeer,
}

/// The relay's long-lived key pair. Clients are told the public half when
/// they connect, and seal their first frame to it.
#[derive(Clone)]
pub struct RelayKey(StaticSecret);

impl fmt::Debug for RelayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelayKey(public={})", hex(&self.public()))
    }
}

impl RelayKey {
    const PREFIX: &'static str = "privkey:";

    pub fn generate() -> Result<Self, KeyError> {
        Ok(Self(StaticSecret::from(random::<32>()?)))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    pub fn public(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// The public key as lowercase hex, as the `Derp-Public-Key` header
    /// carries it.
    pub fn public_hex(&self) -> String {
        hex(&self.public())
    }

    /// Load the key from `path`, creating it with mode 0600 if missing.
    pub fn load_or_create(path: &Path) -> Result<Self, KeyError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(text.trim()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = Self::generate()?;
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                let text = Zeroizing::new(format!("{}{}", Self::PREFIX, hex(key.0.as_bytes())));
                write_private(path, &text)?;
                Ok(key)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn parse(text: &str) -> Result<Self, KeyError> {
        let hexpart = text.strip_prefix(Self::PREFIX).ok_or(KeyError::Format)?;
        Ok(Self::from_bytes(unhex32(hexpart).ok_or(KeyError::Format)?))
    }

    /// The secretbox key shared with `peer`, or `None` if `peer` is not a
    /// usable public key: a low-order point gives every holder the same
    /// all-zero secret.
    fn shared_key(&self, peer: &NodeKey) -> Option<Zeroizing<[u8; 32]>> {
        let shared = self.0.diffie_hellman(&PublicKey::from(*peer.as_bytes()));
        if !shared.was_contributory() {
            return None;
        }
        let key = salsa20::hsalsa::<U10>(shared.as_bytes().into(), &[0u8; 16].into());
        Some(Zeroizing::new(key.into()))
    }

    /// Seal `message` so that only `peer` can read it and knows it is from
    /// this key: a fresh nonce, then the box.
    pub fn seal_to(&self, peer: &NodeKey, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        let key = self.shared_key(peer).ok_or(KeyError::InvalidPeer)?;
        Ok(seal(&key, &random::<NONCE_LEN>()?, message))
    }

    /// Open a message `peer` sealed to this key with [`seal_to`]. `None`
    /// if it was not sealed by `peer` for this key, or was altered.
    ///
    /// [`seal_to`]: Self::seal_to
    pub fn open_from(&self, peer: &NodeKey, sealed: &[u8]) -> Option<Vec<u8>> {
        let key = self.shared_key(peer)?;
        open(&key, sealed)
    }
}

/// XSalsa20 keyed for one message; its first 32 bytes of key stream are
/// the Poly1305 key and are consumed here.
fn cipher(key: &[u8; 32], nonce: &[u8; NONCE_LEN]) -> (XSalsa20, Zeroizing<[u8; 32]>) {
    let mut cipher = XSalsa20::new(key.into(), nonce.into());
    let mut mac_key = Zeroizing::new([0u8; 32]);
    cipher.apply_keystream(mac_key.as_mut_slice());
    (cipher, mac_key)
}

fn tag(mac_key: &[u8; 32], ciphertext: &[u8]) -> [u8; TAG_LEN] {
    Poly1305::new(mac_key.into())
        .compute_unpadded(ciphertext)
        .into()
}

fn seal(key: &[u8; 32], nonce: &[u8; NONCE_LEN], message: &[u8]) -> Vec<u8> {
    let (mut cipher, mac_key) = cipher(key, nonce);
    let mut out = Vec::with_capacity(NONCE_LEN + TAG_LEN + message.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&[0u8; TAG_LEN]);
    out.extend_from_slice(message);
    cipher.apply_keystream(&mut out[NONCE_LEN + TAG_LEN..]);
    let tag = tag(&mac_key, &out[NONCE_LEN + TAG_LEN..]);
    out[NONCE_LEN..NONCE_LEN + TAG_LEN].copy_from_slice(&tag);
    out
}

fn open(key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, rest) = sealed.split_first_chunk::<NONCE_LEN>()?;
    let (got_tag, ciphertext) = rest.split_first_chunk::<TAG_LEN>()?;
    let (mut cipher, mac_key) = cipher(key, nonce);
    // The tag is checked before anything is decrypted, in constant time.
    if !bool::from(tag(&mac_key, ciphertext).ct_eq(got_tag)) {
        return None;
    }
    let mut message = ciphertext.to_vec();
    cipher.apply_keystream(&mut message);
    Some(message)
}

fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(contents.as_bytes())
}

fn random<const N: usize>() -> Result<[u8; N], KeyError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| KeyError::Random(e.to_string()))?;
    Ok(out)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The test vector of NaCl itself (`tests/box.c`): what any other
    /// implementation of `crypto_box`, such as a Tailscale client's,
    /// produces and accepts.
    #[test]
    fn sealing_matches_nacls_own_test_vector() {
        let alice = RelayKey::from_bytes(
            unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .unwrap(),
        );
        let bob = NodeKey::from_bytes(
            unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .try_into()
                .unwrap(),
        );
        let nonce: [u8; NONCE_LEN] = unhex("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")
            .try_into()
            .unwrap();
        let message = unhex(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc\
             e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31\
             0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde\
             048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864\
             5e0705",
        );
        let boxed = unhex(
            "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce\
             48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c972\
             71d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae\
             90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b3\
             7973f622a43d14a6599b1f654cb45a74e355a5",
        );

        let key = alice.shared_key(&bob).unwrap();
        let sealed = seal(&key, &nonce, &message);
        assert_eq!(sealed[..NONCE_LEN], nonce);
        assert_eq!(hex(&sealed[NONCE_LEN..]), hex(&boxed));
        assert_eq!(alice.open_from(&bob, &sealed).unwrap(), message);
    }

    #[test]
    fn a_message_opens_only_for_its_two_keys_and_only_unaltered() {
        let relay = RelayKey::generate().unwrap();
        let client = RelayKey::generate().unwrap();
        let other = RelayKey::generate().unwrap();
        let relay_pub = NodeKey::from_bytes(relay.public());
        let client_pub = NodeKey::from_bytes(client.public());
        let other_pub = NodeKey::from_bytes(other.public());

        let sealed = client.seal_to(&relay_pub, b"{\"version\":2}").unwrap();
        assert_eq!(
            relay.open_from(&client_pub, &sealed).unwrap(),
            b"{\"version\":2}"
        );
        // A fresh nonce each time.
        assert_ne!(
            sealed,
            client.seal_to(&relay_pub, b"{\"version\":2}").unwrap()
        );

        // Not from the key it claims to be from, not for this key.
        assert!(relay.open_from(&other_pub, &sealed).is_none());
        assert!(other.open_from(&client_pub, &sealed).is_none());
        // Any changed byte, in the nonce, the tag or the text.
        for i in [0, NONCE_LEN, sealed.len() - 1] {
            let mut altered = sealed.clone();
            altered[i] ^= 1;
            assert!(relay.open_from(&client_pub, &altered).is_none(), "byte {i}");
        }
        // Too short to hold a nonce and a tag.
        assert!(
            relay
                .open_from(&client_pub, &sealed[..NONCE_LEN + TAG_LEN - 1])
                .is_none()
        );
    }

    /// Keys of low order make the shared secret zero whatever the private
    /// key, so anyone could seal and open as that "key".
    #[test]
    fn low_order_public_keys_are_refused() {
        let relay = RelayKey::generate().unwrap();
        let mut order_8 = [0u8; 32];
        order_8[0] = 1;
        for low in [[0u8; 32], order_8] {
            let key = NodeKey::from_bytes(low);
            assert!(matches!(
                relay.seal_to(&key, b"x"),
                Err(KeyError::InvalidPeer)
            ));
            let forged = seal(&[0u8; 32], &[0u8; NONCE_LEN], b"{}");
            assert!(relay.open_from(&key, &forged).is_none());
        }
    }

    #[test]
    fn key_file_is_created_private_then_reloaded() {
        let dir = std::env::temp_dir().join(format!("rsderp-{}", std::process::id()));
        let path = dir.join("derp.key");
        let _ = std::fs::remove_file(&path);
        let first = RelayKey::load_or_create(&path).unwrap();
        let second = RelayKey::load_or_create(&path).unwrap();
        assert_eq!(first.public(), second.public());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, "nope").unwrap();
        assert!(matches!(
            RelayKey::load_or_create(&path),
            Err(KeyError::Format)
        ));
        std::fs::remove_dir_all(dir).unwrap();
        // The private half never shows in debug output.
        assert!(!format!("{first:?}").contains(&hex(first.0.as_bytes())));
    }
}

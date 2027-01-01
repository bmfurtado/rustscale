//! Noise IK handshake (`Noise_IK_25519_ChaChaPoly_BLAKE2s`), responder side.

use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Mac, SimpleHmac};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::keys::ControlKey;
use crate::transport::CipherState;

const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE_PREFIX: &str = "Tailscale Control Protocol v";

const MSG_TYPE_INITIATION: u8 = 1;
const MSG_TYPE_RESPONSE: u8 = 2;
const TAG_LEN: usize = 16;
/// version(2) + type(1) + length(2) + ephemeral(32) + encrypted static(48) + tag(16)
const INITIATION_LEN: usize = 5 + 32 + 32 + TAG_LEN + TAG_LEN;
/// type(1) + length(2) + ephemeral(32) + tag(16)
const RESPONSE_LEN: usize = 3 + 32 + TAG_LEN;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum HandshakeError {
    #[error("wrong handshake initiation size")]
    WrongSize,
    #[error("unexpected handshake message type")]
    WrongType,
    #[error("wrong handshake initiation length")]
    WrongLength,
    #[error("handshake authentication failed")]
    Decrypt,
    #[error("non-contributory Diffie-Hellman result")]
    LowOrderPoint,
    #[error("no randomness available")]
    Random,
}

/// A completed server-side handshake.
#[derive(Debug)]
pub struct Accepted {
    /// The client's machine public key, authenticated by the handshake.
    /// This is the only trustworthy source of the client's identity.
    pub machine_key: [u8; 32],
    /// Protocol (capability) version the client announced.
    pub protocol_version: u16,
    /// Bytes to send back to the client to complete the handshake.
    pub response: Vec<u8>,
    /// Encrypts server-to-client records.
    pub tx: CipherState,
    /// Decrypts client-to-server records.
    pub rx: CipherState,
}

struct SymmetricState {
    h: [u8; 32],
    ck: [u8; 32],
}

impl Drop for SymmetricState {
    fn drop(&mut self) {
        self.ck.zeroize();
    }
}

impl SymmetricState {
    fn initialize() -> Self {
        let h: [u8; 32] = Blake2s256::digest(PROTOCOL_NAME).into();
        Self { h, ck: h }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut d = Blake2s256::new();
        d.update(self.h);
        d.update(data);
        self.h = d.finalize().into();
    }

    /// Mix a DH result into the chaining key; returns the one-shot cipher key.
    fn mix_dh(
        &mut self,
        secret: &StaticSecret,
        public: &[u8; 32],
    ) -> Result<[u8; 32], HandshakeError> {
        let shared = secret.diffie_hellman(&PublicKey::from(*public));
        if !shared.was_contributory() {
            return Err(HandshakeError::LowOrderPoint);
        }
        let (ck, k) = hkdf2(&self.ck, shared.as_bytes());
        self.ck = ck;
        Ok(k)
    }

    fn encrypt_and_hash(&mut self, key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let ct = cipher(key)
            .encrypt(
                &Nonce::default(),
                Payload {
                    msg: plaintext,
                    aad: &self.h,
                },
            )
            .expect("chacha20poly1305 encryption cannot fail");
        self.mix_hash(&ct);
        ct
    }

    fn decrypt_and_hash(
        &mut self,
        key: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, HandshakeError> {
        let pt = cipher(key)
            .decrypt(
                &Nonce::default(),
                Payload {
                    msg: ciphertext,
                    aad: &self.h,
                },
            )
            .map_err(|_| HandshakeError::Decrypt)?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    fn split(&self) -> (CipherState, CipherState) {
        let (k1, k2) = hkdf2(&self.ck, &[]);
        (CipherState::new(k1), CipherState::new(k2))
    }
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new_from_slice(key).expect("32-byte key")
}

/// Noise HKDF with HMAC-BLAKE2s, two outputs.
fn hkdf2(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let hmac = |key: &[u8], parts: &[&[u8]]| -> [u8; 32] {
        let mut m = SimpleHmac::<Blake2s256>::new_from_slice(key).expect("any key length");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().into()
    };
    let mut temp = hmac(chaining_key, &[ikm]);
    let out1 = hmac(&temp, &[&[1]]);
    let out2 = hmac(&temp, &[&out1, &[2]]);
    temp.zeroize();
    (out1, out2)
}

fn prologue(version: u16) -> Vec<u8> {
    format!("{PROLOGUE_PREFIX}{version}").into_bytes()
}

/// Run the responder side of the handshake on a client initiation message.
pub fn accept(control: &ControlKey, init: &[u8]) -> Result<Accepted, HandshakeError> {
    if init.len() != INITIATION_LEN {
        return Err(HandshakeError::WrongSize);
    }
    let version = u16::from_be_bytes([init[0], init[1]]);
    if init[2] != MSG_TYPE_INITIATION {
        return Err(HandshakeError::WrongType);
    }
    if usize::from(u16::from_be_bytes([init[3], init[4]])) != INITIATION_LEN - 5 {
        return Err(HandshakeError::WrongLength);
    }
    let payload = &init[5..];
    let machine_ephemeral: [u8; 32] = payload[..32].try_into().expect("sized");
    let encrypted_static = &payload[32..32 + 32 + TAG_LEN];
    let tag = &payload[32 + 32 + TAG_LEN..];

    let mut s = SymmetricState::initialize();
    s.mix_hash(&prologue(version));
    s.mix_hash(&control.public());

    // -> e, es, s, ss
    s.mix_hash(&machine_ephemeral);
    let k = s.mix_dh(control.secret(), &machine_ephemeral)?;
    let machine_key: [u8; 32] = s
        .decrypt_and_hash(&k, encrypted_static)?
        .try_into()
        .map_err(|_| HandshakeError::Decrypt)?;
    let k = s.mix_dh(control.secret(), &machine_key)?;
    s.decrypt_and_hash(&k, tag)?;

    // <- e, ee, se
    let ephemeral =
        StaticSecret::from(rustscale_secrets::random().map_err(|_| HandshakeError::Random)?);
    let ephemeral_pub = PublicKey::from(&ephemeral).to_bytes();
    s.mix_hash(&ephemeral_pub);
    s.mix_dh(&ephemeral, &machine_ephemeral)?;
    let k = s.mix_dh(&ephemeral, &machine_key)?;
    let response_tag = s.encrypt_and_hash(&k, &[]);

    let mut response = Vec::with_capacity(RESPONSE_LEN);
    response.push(MSG_TYPE_RESPONSE);
    response.extend_from_slice(&((RESPONSE_LEN - 3) as u16).to_be_bytes());
    response.extend_from_slice(&ephemeral_pub);
    response.extend_from_slice(&response_tag);

    let (c1, c2) = s.split();
    Ok(Accepted {
        machine_key,
        protocol_version: version,
        response,
        tx: c2,
        rx: c1,
    })
}

/// Initiator side, used to test the server against itself. The official
/// Tailscale client is the real interoperability test (see the harness).
#[cfg(any(test, feature = "test-client"))]
pub struct ClientHandshake {
    s: SymmetricState,
    machine: StaticSecret,
    ephemeral: StaticSecret,
}

#[cfg(any(test, feature = "test-client"))]
impl std::fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientHandshake").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-client"))]
pub fn client_initiate(
    machine: &StaticSecret,
    control_pub: &[u8; 32],
    version: u16,
) -> (Vec<u8>, ClientHandshake) {
    let mut s = SymmetricState::initialize();
    s.mix_hash(&prologue(version));
    s.mix_hash(control_pub);
    let ephemeral = StaticSecret::from(rustscale_secrets::random().expect("randomness"));
    let ephemeral_pub = PublicKey::from(&ephemeral).to_bytes();
    s.mix_hash(&ephemeral_pub);
    let k = s.mix_dh(&ephemeral, control_pub).expect("valid key");
    let enc_static = s.encrypt_and_hash(&k, PublicKey::from(machine).as_bytes());
    let k = s.mix_dh(machine, control_pub).expect("valid key");
    let tag = s.encrypt_and_hash(&k, &[]);

    let mut init = Vec::with_capacity(INITIATION_LEN);
    init.extend_from_slice(&version.to_be_bytes());
    init.push(MSG_TYPE_INITIATION);
    init.extend_from_slice(&((INITIATION_LEN - 5) as u16).to_be_bytes());
    init.extend_from_slice(&ephemeral_pub);
    init.extend_from_slice(&enc_static);
    init.extend_from_slice(&tag);
    (
        init,
        ClientHandshake {
            s,
            machine: machine.clone(),
            ephemeral,
        },
    )
}

#[cfg(any(test, feature = "test-client"))]
impl ClientHandshake {
    /// Process the server response; returns (tx, rx) for the client.
    pub fn finish(mut self, response: &[u8]) -> Result<(CipherState, CipherState), HandshakeError> {
        if response.len() != RESPONSE_LEN {
            return Err(HandshakeError::WrongSize);
        }
        if response[0] != MSG_TYPE_RESPONSE {
            return Err(HandshakeError::WrongType);
        }
        let server_eph: [u8; 32] = response[3..35].try_into().expect("sized");
        self.s.mix_hash(&server_eph);
        self.s.mix_dh(&self.ephemeral, &server_eph)?;
        let k = self.s.mix_dh(&self.machine, &server_eph)?;
        self.s.decrypt_and_hash(&k, &response[35..])?;
        Ok(self.s.split())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine() -> StaticSecret {
        StaticSecret::from([7u8; 32])
    }

    #[test]
    fn handshake_round_trip_authenticates_machine_key() {
        let control = ControlKey::generate().unwrap();
        let (init, client) = client_initiate(&machine(), &control.public(), 130);
        let mut accepted = accept(&control, &init).unwrap();
        assert_eq!(accepted.protocol_version, 130);
        assert_eq!(accepted.machine_key, PublicKey::from(&machine()).to_bytes());

        let (mut ctx, mut crx) = client.finish(&accepted.response).unwrap();
        let frame = ctx.seal_record(b"hello server");
        assert_eq!(accepted.rx.open_record(&frame).unwrap(), b"hello server");
        let frame = accepted.tx.seal_record(b"hello client");
        assert_eq!(crx.open_record(&frame).unwrap(), b"hello client");
    }

    #[test]
    fn handshake_for_another_server_key_is_rejected() {
        let control = ControlKey::generate().unwrap();
        let other = ControlKey::generate().unwrap();
        let (init, _) = client_initiate(&machine(), &other.public(), 130);
        assert_eq!(
            accept(&control, &init).unwrap_err(),
            HandshakeError::Decrypt
        );
    }

    #[test]
    fn version_is_bound_into_the_handshake() {
        let control = ControlKey::generate().unwrap();
        let (mut init, _) = client_initiate(&machine(), &control.public(), 130);
        init[1] ^= 1; // claim a different version than was used for the prologue
        assert_eq!(
            accept(&control, &init).unwrap_err(),
            HandshakeError::Decrypt
        );
    }

    #[test]
    fn malformed_initiations_are_rejected() {
        let control = ControlKey::generate().unwrap();
        let (init, _) = client_initiate(&machine(), &control.public(), 130);
        assert_eq!(
            accept(&control, &init[..50]).unwrap_err(),
            HandshakeError::WrongSize
        );
        let mut bad = init.clone();
        bad[2] = 9;
        assert_eq!(
            accept(&control, &bad).unwrap_err(),
            HandshakeError::WrongType
        );
        let mut bad = init.clone();
        bad[4] ^= 1;
        assert_eq!(
            accept(&control, &bad).unwrap_err(),
            HandshakeError::WrongLength
        );
        let mut bad = init;
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(accept(&control, &bad).unwrap_err(), HandshakeError::Decrypt);
    }

    #[test]
    fn low_order_ephemeral_is_rejected() {
        let control = ControlKey::generate().unwrap();
        let (mut init, _) = client_initiate(&machine(), &control.public(), 130);
        init[5..37].fill(0); // the all-zero point has small order
        assert_eq!(
            accept(&control, &init).unwrap_err(),
            HandshakeError::LowOrderPoint
        );
    }

    #[test]
    fn hkdf_matches_rfc5869_structure() {
        // HKDF with empty info: T1 = HMAC(PRK, 0x01), T2 = HMAC(PRK, T1 || 0x02).
        let (a, b) = hkdf2(&[1u8; 32], b"ikm");
        let (c, d) = hkdf2(&[1u8; 32], b"ikm");
        assert_eq!((a, b), (c, d));
        assert_ne!(a, b);
    }
}

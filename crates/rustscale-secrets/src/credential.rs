//! Keys and tokens as people and programs hold them:
//! `<kind><id>-<secret>`.
//!
//! The id is public and finds the record; of the secret only a SHA-256
//! is stored, and compared in constant time. The secret is 256 random
//! bits, so a fast hash is enough: there is nothing to brute-force that
//! a slow hash would protect.

use std::fmt;

use rustscale_types::hex;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{NoRandomness, random, random_token};

/// A credential just made.
#[derive(Clone)]
pub struct Credential {
    /// What its holder presents. Shown once and never stored.
    pub text: String,
    /// The public part, by which the record is found.
    pub id: String,
    /// What is stored of the secret part.
    pub secret_hash: [u8; 32],
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Credential {
    /// Make one whose text starts with `kind` and whose id is `ID_BYTES`
    /// random bytes, written as twice as many characters.
    pub fn make<const ID_BYTES: usize>(kind: &str) -> Result<Self, NoRandomness> {
        let id = hex(&random::<ID_BYTES>()?);
        let secret = random_token()?;
        Ok(Self {
            text: format!("{kind}{id}-{secret}"),
            secret_hash: hash(&secret),
            id,
        })
    }
}

/// The id and the secret in `text`, if it starts with `kind` and its id
/// is `ID_BYTES` bytes in length.
pub fn parts<'a, const ID_BYTES: usize>(text: &'a str, kind: &str) -> Option<(&'a str, &'a str)> {
    let (id, secret) = text.strip_prefix(kind)?.split_once('-')?;
    (id.len() == 2 * ID_BYTES && !secret.is_empty()).then_some((id, secret))
}

/// The SHA-256 of a secret, which is what is stored of it.
pub fn hash(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

/// Whether `stored` is the [`hash`] of `secret`. Takes as long whether
/// or not it is.
pub fn matches(secret: &str, stored: &[u8; 32]) -> bool {
    hash(secret).ct_eq(stored).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_is_read_back_and_only_its_own_secret_matches() {
        let made = Credential::make::<6>("kind-").unwrap();
        let (id, secret) = parts::<6>(&made.text, "kind-").unwrap();
        assert_eq!((id, id.len(), secret.len()), (made.id.as_str(), 12, 64));
        assert!(matches(secret, &made.secret_hash));
        let other = Credential::make::<6>("kind-").unwrap();
        assert!(!matches(secret, &other.secret_hash));
        assert_ne!(other.id, made.id);
        assert!(!matches("", &made.secret_hash));
        // Neither the secret nor its hash is shown when logged.
        assert_eq!(
            format!("{made:?}"),
            format!("Credential {{ id: {id:?}, .. }}")
        );
    }

    #[test]
    fn what_is_not_of_the_kind_has_no_parts() {
        for text in [
            "",
            "kind-",
            "kind-aabb",
            "kind-aabb-",
            "kind-aab-secret",
            "kind-aabbc-secret",
            "other-aabb-secret",
            "aabb-secret",
        ] {
            assert_eq!(parts::<2>(text, "kind-"), None, "{text}");
        }
        assert_eq!(
            parts::<2>("kind-aabb-se-cret", "kind-"),
            Some(("aabb", "se-cret"))
        );
    }

    #[test]
    fn the_hash_is_sha_256() {
        assert_eq!(
            hex(&hash("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

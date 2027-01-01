//! Secrets: random bytes, the keys and tokens handed out as text, and
//! the files that hold the server's own private keys.
//!
//! A crate of its own rather than a part of `rustscale-plugin-api`, so
//! that a plugin without secrets does not depend on all this.

mod credential;
mod key_file;

pub use credential::{Credential, hash, matches, parts};
pub use key_file::{KeyFileError, load_or_create};
pub use rustscale_types::hex;

/// The operating system gave no random bytes.
#[derive(Debug, thiserror::Error)]
#[error("no randomness available: {0}")]
pub struct NoRandomness(String);

/// `N` random bytes from the operating system.
pub fn random<const N: usize>() -> Result<[u8; N], NoRandomness> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| NoRandomness(e.to_string()))?;
    Ok(bytes)
}

/// 256 random bits in hex: a secret nobody can guess.
pub fn random_token() -> Result<String, NoRandomness> {
    Ok(hex(&random::<32>()?))
}

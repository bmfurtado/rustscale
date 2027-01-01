use std::fmt;
use std::path::Path;

use rustscale_secrets::{KeyFileError, NoRandomness, hex, random};
use x25519_dalek::{PublicKey, StaticSecret};

/// The server's long-lived Noise static key. Clients learn its public half
/// from `GET /key` and pin it for the handshake.
#[derive(Clone)]
pub struct ControlKey(StaticSecret);

impl fmt::Debug for ControlKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ControlKey(public={})", hex(&self.public()))
    }
}

impl ControlKey {
    pub fn generate() -> Result<Self, NoRandomness> {
        Ok(Self(StaticSecret::from(random()?)))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    pub fn public(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }

    pub(crate) fn secret(&self) -> &StaticSecret {
        &self.0
    }

    /// Load the key from `path`, creating it with mode 0600 if missing.
    pub fn load_or_create(path: &Path) -> Result<Self, KeyFileError> {
        Ok(Self::from_bytes(*rustscale_secrets::load_or_create(path)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_file_is_created_then_reloaded() {
        let dir = std::env::temp_dir().join(format!("rsnoise-{}", std::process::id()));
        let path = dir.join("noise.key");
        let _ = std::fs::remove_file(&path);
        let first = ControlKey::load_or_create(&path).unwrap();
        let second = ControlKey::load_or_create(&path).unwrap();
        assert_eq!(first.public(), second.public());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("privkey:") && text.len() == 8 + 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

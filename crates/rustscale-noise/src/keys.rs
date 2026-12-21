use std::fmt;
use std::path::Path;

use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("reading or writing key file: {0}")]
    Io(#[from] std::io::Error),
    #[error("key file must contain \"privkey:\" followed by 64 hex characters")]
    Format,
    #[error("no randomness available: {0}")]
    Random(String),
}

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
    const PREFIX: &'static str = "privkey:";

    pub fn generate() -> Result<Self, KeyError> {
        Ok(Self(StaticSecret::from(random32()?)))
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
    pub fn load_or_create(path: &Path) -> Result<Self, KeyError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(text.trim()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = Self::generate()?;
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                write_private(path, &key.to_text())?;
                Ok(key)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn parse(text: &str) -> Result<Self, KeyError> {
        let hexpart = text.strip_prefix(Self::PREFIX).ok_or(KeyError::Format)?;
        Ok(Self::from_bytes(unhex32(hexpart).ok_or(KeyError::Format)?))
    }

    fn to_text(&self) -> String {
        format!("{}{}", Self::PREFIX, hex(self.0.as_bytes()))
    }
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

pub(crate) fn random32() -> Result<[u8; 32], KeyError> {
    let mut out = [0u8; 32];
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

    #[test]
    fn malformed_key_text_is_rejected() {
        assert!(matches!(ControlKey::parse("nope"), Err(KeyError::Format)));
        assert!(matches!(
            ControlKey::parse("privkey:zz"),
            Err(KeyError::Format)
        ));
    }
}

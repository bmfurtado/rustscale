//! Files that hold one of the server's own private keys, as
//! `privkey:<64 hex characters>`.

use std::io::{ErrorKind, Write};
use std::path::Path;

use rustscale_types::{hex, unhex32};
use zeroize::Zeroizing;

use crate::{NoRandomness, random};

const PREFIX: &str = "privkey:";

/// Why a key file could not be used.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    #[error("reading or writing key file: {0}")]
    Io(#[from] std::io::Error),
    #[error("key file must contain \"privkey:\" followed by 64 hex characters")]
    Format,
    #[error(transparent)]
    Random(#[from] NoRandomness),
}

/// The private key in the file at `path`. A missing file is made, with a
/// new random key, readable by its owner alone.
///
/// The file is there whole or not at all, whenever the process or the
/// machine stops. One that is there is never replaced: of two processes
/// that find none, both use the key of the one that is first.
pub fn load_or_create(path: &Path) -> Result<Zeroizing<[u8; 32]>, KeyFileError> {
    match load(path) {
        Err(KeyFileError::Io(e)) if e.kind() == ErrorKind::NotFound => {}
        found => return found,
    }
    let key = Zeroizing::new(random::<32>()?);
    match create(path, &key) {
        Ok(()) => Ok(key),
        Err(KeyFileError::Io(e)) if e.kind() == ErrorKind::AlreadyExists => load(path),
        Err(e) => Err(e),
    }
}

fn load(path: &Path) -> Result<Zeroizing<[u8; 32]>, KeyFileError> {
    let text = Zeroizing::new(std::fs::read_to_string(path)?);
    let digits = text.trim().strip_prefix(PREFIX);
    let key = digits.and_then(|digits| unhex32(digits).ok());
    key.map(Zeroizing::new).ok_or(KeyFileError::Format)
}

/// Write the file under another name and put it in place once it is
/// whole. Fails with [`ErrorKind::AlreadyExists`] if there is one.
fn create(path: &Path, key: &[u8; 32]) -> Result<(), KeyFileError> {
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let dir = dir.unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    // A name of its own, so that nobody else writes to it. A process that
    // is killed on the way can leave it behind, as private as the key
    // file: a key nobody uses, or a second name of the one in use.
    let staged = dir.join(format!(".new-key-{}", hex(&random::<8>()?)));
    let placed = write(&staged, key).and_then(|()| place(&staged, path));
    // Gone already where it was renamed.
    let _ = std::fs::remove_file(&staged);
    placed?;
    // So that the new name, too, outlasts a loss of power.
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn write(path: &Path, key: &[u8; 32]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let digits = Zeroizing::new(hex(key));
    let mut file = opts.open(path)?;
    file.write_all(PREFIX.as_bytes())?;
    file.write_all(digits.as_bytes())?;
    file.sync_all()
}

/// Give the file at `staged` the name `path`, unless that is taken.
fn place(staged: &Path, path: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(staged, path) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => {
            // Some file systems have no hard links. A rename would
            // replace a file put there since the question is asked, which
            // takes two servers started at once on the same empty state.
            if std::fs::symlink_metadata(path).is_ok() {
                return Err(ErrorKind::AlreadyExists.into());
            }
            std::fs::rename(staged, path)
        }
        done => done,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(dir: &Path) -> Vec<String> {
        let entries = std::fs::read_dir(dir).unwrap();
        let name = |e: std::io::Result<std::fs::DirEntry>| e.unwrap().file_name();
        entries
            .map(|e| name(e).into_string().unwrap())
            .collect::<Vec<_>>()
    }

    #[test]
    fn a_missing_file_is_made_private_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("a.key");
        let made = load_or_create(&path).unwrap();
        assert_eq!(load_or_create(&path).unwrap(), made);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, format!("privkey:{}", hex(&*made)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Nothing else is left there.
        assert_eq!(names(path.parent().unwrap()), ["a.key"]);
    }

    #[test]
    fn a_file_that_is_there_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.key");
        for text in ["", "nope", "privkey:zz", &"0".repeat(64)] {
            std::fs::write(&path, text).unwrap();
            let refused = load_or_create(&path);
            assert!(matches!(refused, Err(KeyFileError::Format)), "{text:?}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
        // Nor by one that found none a moment ago.
        let late = create(&path, &[1; 32]);
        assert!(
            matches!(&late, Err(KeyFileError::Io(e)) if e.kind() == ErrorKind::AlreadyExists),
            "{late:?}"
        );
        assert_eq!(names(dir.path()), ["a.key"]);
        let digits = "0f".repeat(32);
        std::fs::write(&path, format!("privkey:{digits}\n")).unwrap();
        assert_eq!(*load_or_create(&path).unwrap(), [15; 32]);
    }

    #[test]
    fn servers_started_at_once_agree_on_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.key");
        let start = std::sync::Barrier::new(8);
        let keys: Vec<_> = std::thread::scope(|scope| {
            let load = || {
                start.wait();
                load_or_create(&path).unwrap()
            };
            let threads: Vec<_> = (0..8).map(|_| scope.spawn(load)).collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(keys.iter().all(|key| *key == keys[0]));
        assert_eq!(names(dir.path()), ["a.key"]);
    }
}

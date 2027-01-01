//! Who has a server's database: one running server, or a command that
//! works on it while the server is stopped.

use std::ffi::OsString;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::Context;
use rustscale_core::{Plugins, Tailnet};

use crate::config::{Config, StoreConfig};
use crate::{core_config, open_store, policy_engine};

/// The database is this process's until this is dropped or the process
/// ends, however it ends.
///
/// It is a lock on a file beside the database, because that is what every
/// process that opens the database shares: one in another container has
/// its own addresses and admin socket. The database itself is not locked,
/// since closing a second handle on it would drop SQLite's own locks.
#[derive(Debug)]
#[must_use = "the database is given up when this is dropped"]
pub struct DatabaseInUse(#[expect(dead_code, reason = "held for its lock")] Option<File>);

impl DatabaseInUse {
    /// Take the database for a server. Fails if another server has it.
    pub fn by_server(config: &Config) -> anyhow::Result<Self> {
        let StoreConfig::Sqlite { path } = &config.store else {
            return Ok(Self(None));
        };
        let lock = lock_file(path);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&lock)
            .with_context(|| format!("opening {}", lock.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(Self(Some(file))),
            Err(TryLockError::WouldBlock) => Err(in_use(path)),
            // Some network file systems have no locks.
            Err(TryLockError::Error(error)) => {
                tracing::warn!(
                    path = %lock.display(),
                    %error,
                    "the database cannot be locked: make sure that no other server uses it"
                );
                Ok(Self(None))
            }
        }
    }

    /// Take the database at `path` for a command.
    fn by_command(path: &Path) -> anyhow::Result<Self> {
        let lock = lock_file(path);
        // Without the file no server has run on this database. It is not
        // made here: root's would be closed to the server's user.
        let file = match OpenOptions::new().write(true).open(&lock) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self(None)),
            Err(e) => return Err(e).with_context(|| format!("opening {}", lock.display())),
        };
        match file.try_lock() {
            Ok(()) => Ok(Self(Some(file))),
            Err(TryLockError::WouldBlock) => Err(in_use(path)),
            Err(TryLockError::Error(e)) => {
                Err(e).with_context(|| format!("locking {}", lock.display()))
            }
        }
    }
}

fn lock_file(database: &Path) -> PathBuf {
    let mut name = OsString::from(database);
    name.push(".lock");
    name.into()
}

fn in_use(database: &Path) -> anyhow::Error {
    anyhow::anyhow!("a server is running on the database {}", database.display())
}

/// The tailnet of a server that is not running, to read and replace the
/// policy stored for it. Unlike [`crate::build_tailnet`] it starts
/// nothing, contacts nobody, and takes a stored policy as it is, also
/// one the server refuses to start with.
///
/// Fails if a server runs on the database: that one would go on telling
/// its clients the old policy. None can start while the second value is
/// held. Fails too if there is no database yet, rather than making one
/// for what may be a wrong path.
pub fn stopped_tailnet(config: &Config) -> anyhow::Result<(Tailnet, DatabaseInUse)> {
    let StoreConfig::Sqlite { path } = &config.store else {
        anyhow::bail!("the in-memory store keeps nothing while the server is stopped")
    };
    anyhow::ensure!(
        crate::is_there(path)?,
        "there is no database at {}",
        path.display()
    );
    let in_use =
        DatabaseInUse::by_command(path).context("--offline is for a server that is stopped")?;
    let mut plugins = Plugins::with_store(open_store(&config.store)?);
    plugins.policy = Some(policy_engine(config));
    let tailnet = Tailnet::with_config(plugins, core_config(config)?);
    Ok((tailnet, in_use))
}

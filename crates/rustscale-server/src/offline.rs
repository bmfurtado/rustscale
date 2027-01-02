//! Who has a server's database: one running server, or a command that
//! works on it while the server is stopped.

use std::ffi::OsString;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use rustscale_core::{Plugins, Tailnet};
use rustscale_plugin_api::{Plugin, StorePurpose};

use crate::config::{Config, StoreConfig};
use crate::plugins::Extensions;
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
    /// A plugin's database is taken when it is opened.
    pub fn by_server(config: &Config) -> anyhow::Result<Self> {
        let StoreConfig::Sqlite { path } = &config.store else {
            return Ok(Self(None));
        };
        let file = open_lock_file(path)?;
        let attempt = file.try_lock();
        Self::locked(file, attempt, path, |warning| tracing::warn!("{warning}"))
    }

    /// Take the database at `path` for a command.
    fn by_command(path: &Path) -> anyhow::Result<Self> {
        let file = open_lock_file(path)?;
        let attempt = file.try_lock();
        Self::locked(file, attempt, path, |warning| {
            eprintln!("warning: {warning}");
        })
    }

    /// What an attempt to lock `file` for the database at `path` comes to.
    /// Some network file systems have no locks. Neither a server nor the
    /// way to mend its policy is refused for that, only warned.
    fn locked(
        file: File,
        attempt: Result<(), TryLockError>,
        path: &Path,
        warn: impl FnOnce(String),
    ) -> anyhow::Result<Self> {
        match attempt {
            Ok(()) => Ok(Self(Some(file))),
            Err(TryLockError::WouldBlock) => {
                anyhow::bail!("a server is running on the database {}", path.display())
            }
            Err(TryLockError::Error(error)) => {
                warn(format!(
                    "the database {} cannot be locked ({error}): make sure that no \
                     other server uses it",
                    path.display()
                ));
                Ok(Self(None))
            }
        }
    }
}

/// The file whose lock stands for `database`, made if it is missing. It
/// gets the owner of the database, if there is one yet: root may run a
/// command, and the server's user has to open the file afterwards.
fn open_lock_file(database: &Path) -> anyhow::Result<File> {
    let mut path = OsString::from(database);
    path.push(".lock");
    let path = PathBuf::from(path);
    let open = || {
        let mut options = OpenOptions::new();
        options.write(true).mode(0o600);
        match options.clone().create_new(true).open(&path) {
            Ok(file) => {
                if let Ok(owner) = std::fs::metadata(database) {
                    fchown(&file, Some(owner.uid()), Some(owner.gid()))?;
                }
                Ok(file)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => options.open(&path),
            Err(e) => Err(e),
        }
    };
    open().with_context(|| format!("opening {}", path.display()))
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
pub async fn stopped_tailnet(
    config: &Config,
    plugins: &[Arc<dyn Plugin>],
) -> anyhow::Result<(Tailnet, DatabaseInUse)> {
    let extensions = Extensions::build_for_command(config, plugins)?;
    let in_use = match &config.store {
        StoreConfig::Sqlite { path } => {
            anyhow::ensure!(
                crate::is_there(path)?,
                "there is no database at {}",
                path.display()
            );
            DatabaseInUse::by_command(path).context("--offline is for a server that is stopped")?
        }
        StoreConfig::Memory {} => {
            anyhow::bail!("the in-memory store keeps nothing while the server is stopped")
        }
        // Opening it takes it.
        StoreConfig::Plugin {} => DatabaseInUse(None),
    };
    let store = open_store(&config.store, extensions.store, StorePurpose::Command).await?;
    let mut plugins = Plugins::with_store(store);
    plugins.policy = Some(policy_engine(config));
    let tailnet = Tailnet::with_config(plugins, core_config(config)?);
    Ok((tailnet, in_use))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_system_without_locks_is_warned_about_and_used() {
        let database = Path::new("/data/db.sqlite");
        let locked = |attempt| {
            let mut warnings = Vec::new();
            let file = tempfile::tempfile().unwrap();
            let taken = DatabaseInUse::locked(file, attempt, database, |w| warnings.push(w));
            (taken.map(|_| ()).map_err(|e| e.to_string()), warnings)
        };
        assert_eq!(locked(Ok(())), (Ok(()), vec![]));
        let (taken, warnings) = locked(Err(TryLockError::WouldBlock));
        assert!(taken.unwrap_err().contains("a server is running"));
        assert!(warnings.is_empty());

        let (taken, warnings) = locked(Err(TryLockError::Error(ErrorKind::Unsupported.into())));
        assert_eq!(taken, Ok(()));
        assert!(warnings[0].contains("/data/db.sqlite cannot be locked"));
    }
}

//! The SQLite database as a plugin of the server, and what keeps a
//! second process off a database that is in use.

use std::ffi::OsString;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use rustscale_plugin_api::{
    Extension, OpenStore, Plugin, PluginError, PluginResult, Settings, Store, StorePurpose,
    async_trait,
};
use serde::Deserialize;

use crate::{PLUGIN, SqliteStore};

/// The database of a server whose `[store]` has `backend = "sqlite"`,
/// which is also what a file without that key gets: the file at
/// `store.path`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SqlitePlugin;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    store: Keys,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    backend: String,
    path: Option<PathBuf>,
}

/// Where the database is when `store.path` is left out.
const DEFAULT_PATH: &str = "/var/lib/rustscale/db.sqlite";

impl Plugin for SqlitePlugin {
    fn name(&self) -> &'static str {
        "store-sqlite"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn reads(&self) -> &'static [&'static str] {
        &["store.backend", "store.path"]
    }

    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>> {
        let Keys { backend, path } = settings.parse::<Written>()?.store;
        if backend != "sqlite" {
            return match path {
                None => Ok(Vec::new()),
                Some(_) => Err(PluginError::Invalid(format!(
                    "store.path is the file of backend = \"sqlite\", and [store] has \
                     backend = {backend:?}"
                ))),
            };
        }
        let path = path.unwrap_or_else(|| PathBuf::from(DEFAULT_PATH));
        Ok(vec![Extension::Store(Arc::new(Database { path }))])
    }
}

/// Opens the database file at `path`.
#[derive(Debug)]
struct Database {
    path: PathBuf,
}

fn failed(what: String) -> PluginError {
    PluginError::Backend {
        plugin: PLUGIN,
        source: what.into(),
    }
}

#[async_trait]
impl OpenStore for Database {
    async fn open(&self, purpose: StorePurpose) -> PluginResult<Arc<dyn Store>> {
        let path = &self.path;
        let in_use = match purpose {
            StorePurpose::Serve => InUse::take(path, |warning| tracing::warn!("{warning}"))?,
            // Not an empty database for what may be a wrong path.
            StorePurpose::Command => {
                let there = path
                    .try_exists()
                    .map_err(|e| failed(format!("looking for {}: {e}", path.display())))?;
                if !there {
                    return Err(failed(format!(
                        "there is no database at {}",
                        path.display()
                    )));
                }
                InUse::take(path, |warning| eprintln!("warning: {warning}")).map_err(|e| {
                    failed(format!(
                        "--offline is for a server that is stopped: {}",
                        reason(&e)
                    ))
                })?
            }
        };
        let store = SqliteStore::open(path).map_err(|e| {
            failed(format!(
                "opening database {}: {}",
                path.display(),
                reason(&e)
            ))
        })?;
        Ok(Arc::new(store.holding(in_use)))
    }
}

/// What went wrong, without the name of this plugin in front.
fn reason(error: &PluginError) -> String {
    match error {
        PluginError::Backend { source, .. } => source.to_string(),
        other => other.to_string(),
    }
}

/// The database is this process's until the last of these for it is
/// dropped or the process ends, however it ends.
///
/// It is a lock on a file beside the database, because that is what every
/// process that opens the database shares: one in another container has
/// its own addresses and admin socket. The database itself is not locked,
/// since closing a second handle on it would drop SQLite's own locks.
#[derive(Debug)]
pub(crate) struct InUse(Option<Arc<File>>);

/// The lock files this process holds, by their paths. It is other
/// processes that a database is kept from: what opens it twice in one
/// process shares the lock, as the tasks of one server do.
static HELD: Mutex<Vec<(PathBuf, Weak<File>)>> = Mutex::new(Vec::new());

impl InUse {
    /// Take the database at `path`. Fails if another process has it.
    fn take(path: &Path, warn: impl FnOnce(String)) -> PluginResult<Self> {
        let lock_path = lock_path(path)?;
        let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|(_, file)| file.strong_count() > 0);
        let ours = held.iter().find(|(held, _)| *held == lock_path);
        if let Some(file) = ours.and_then(|(_, file)| file.upgrade()) {
            return Ok(Self(Some(file)));
        }
        let file = open_lock_file(path, &lock_path)?;
        let attempt = file.try_lock();
        let taken = Self::locked(file, attempt, path, warn)?;
        if let Some(file) = &taken.0 {
            held.push((lock_path, Arc::downgrade(file)));
        }
        Ok(taken)
    }

    /// What an attempt to lock `file` for the database at `path` comes to.
    /// Some network file systems have no locks. Neither a server nor the
    /// way to mend its policy is refused for that, only warned.
    fn locked(
        file: File,
        attempt: Result<(), TryLockError>,
        path: &Path,
        warn: impl FnOnce(String),
    ) -> PluginResult<Self> {
        match attempt {
            Ok(()) => Ok(Self(Some(Arc::new(file)))),
            Err(TryLockError::WouldBlock) => Err(failed(format!(
                "a server is running on the database {}",
                path.display()
            ))),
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

/// Where the file is whose lock stands for `database`.
fn lock_path(database: &Path) -> PluginResult<PathBuf> {
    let mut path = OsString::from(database);
    path.push(".lock");
    std::path::absolute(&path)
        .map_err(|e| failed(format!("finding {}: {e}", Path::new(&path).display())))
}

/// The file at `path`, whose lock stands for `database`, made if it is
/// missing. It gets the owner of the database, if there is one yet: root
/// may run a command, and the server's user has to open the file
/// afterwards.
fn open_lock_file(database: &Path, path: &Path) -> PluginResult<File> {
    let open = || {
        let mut options = OpenOptions::new();
        options.write(true).mode(0o600);
        match options.clone().create_new(true).open(path) {
            Ok(file) => {
                if let Ok(owner) = std::fs::metadata(database) {
                    fchown(&file, Some(owner.uid()), Some(owner.gid()))?;
                }
                Ok(file)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => options.open(path),
            Err(e) => Err(e),
        }
    };
    open().map_err(|e: std::io::Error| failed(format!("opening {}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(store: serde_json::Value) -> PluginResult<Vec<Extension>> {
        let file = serde_json::json!({ "store": store });
        SqlitePlugin.build(&serde_json::from_value(file).unwrap())
    }

    fn database(store: serde_json::Value) -> Arc<dyn OpenStore> {
        match build(store).unwrap().pop() {
            Some(Extension::Store(database)) => database,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_file_is_for_sqlite_alone() {
        use serde_json::json;
        let default = format!("{:?}", database(json!({"backend": "sqlite"})));
        assert!(default.contains(DEFAULT_PATH), "{default}");
        for other in ["memory", "plugin"] {
            assert!(build(json!({"backend": other})).unwrap().is_empty());
            let error = build(json!({"backend": other, "path": "/data/db"})).unwrap_err();
            assert!(matches!(error, PluginError::Invalid(_)), "{error}");
            assert!(error.to_string().contains("store.path"), "{error}");
        }
        assert!(build(json!({"backend": "sqlite", "pth": "/data/db"})).is_err());
    }

    #[tokio::test]
    async fn one_process_has_a_database_and_a_command_makes_none() {
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let database = database(json!({"backend": "sqlite", "path": path}));

        // A command does not make a database of a wrong path.
        let error = database.open(StorePurpose::Command).await.unwrap_err();
        assert!(
            error.to_string().contains("there is no database at"),
            "{error}"
        );
        assert!(!path.exists());

        let store = database.open(StorePurpose::Serve).await.unwrap();
        store.create_user("alice").await.unwrap();
        // What the server's process opens besides shares the database.
        let again = database.open(StorePurpose::Serve).await.unwrap();
        assert_eq!(again.list_users().await.unwrap().len(), 1);
        drop((store, again));

        // Another process has its own handle on the file that is locked.
        let lock = lock_path(&path).unwrap();
        let other = open_lock_file(&path, &lock).unwrap();
        other.try_lock().unwrap();
        for purpose in [StorePurpose::Serve, StorePurpose::Command] {
            let error = database.open(purpose).await.unwrap_err().to_string();
            assert!(
                error.contains("a server is running on the database"),
                "{error}"
            );
        }
        drop(other);
        let store = database.open(StorePurpose::Command).await.unwrap();
        assert_eq!(store.list_users().await.unwrap().len(), 1);
        // For as long as the store is there.
        let other = open_lock_file(&path, &lock).unwrap();
        assert!(other.try_lock().is_err());
        drop(store);
        other.try_lock().unwrap();
    }

    #[test]
    fn a_file_system_without_locks_is_warned_about_and_used() {
        let database = Path::new("/data/db.sqlite");
        let locked = |attempt| {
            let mut warnings = Vec::new();
            let file = tempfile::tempfile().unwrap();
            let taken = InUse::locked(file, attempt, database, |w| warnings.push(w));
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

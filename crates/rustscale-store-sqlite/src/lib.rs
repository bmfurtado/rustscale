//! A [`Store`] backed by a SQLite database file.
//!
//! SQLite calls block, so each connection lives on a thread of its own,
//! which runs the operations sent to it one at a time, in the order they
//! were sent. There are two:
//!
//! - **The writing connection** makes every change and serves every call
//!   of a transaction. A control server writes rarely (registrations,
//!   endpoint changes), so one is enough and keeps writes trivially
//!   serialised. A transaction holds it until it ends: one gate
//!   serialises transactions with each other and with every other write,
//!   so nothing else runs between its `BEGIN` and its `COMMIT`.
//! - **The reading connection** answers what is read on the store itself.
//!   It is read-only and passes no gate: in WAL mode SQLite shows it the
//!   last committed state while the other connection writes, so a read
//!   never waits for an open transaction and never sees its changes
//!   early. A change is visible to it as soon as the call that made it,
//!   or the commit, has returned.
//!
//! A caller may give up on a call at any await, for example when its
//! client disconnects. The operation it sent still runs, and whatever is
//! sent afterwards runs after it: the rollback of an abandoned
//! transaction always follows the last statement of that transaction,
//! and the gate it held opens only once the rollback has run.
//!
//! The database runs in WAL mode with `synchronous = FULL`: a change that
//! was acknowledged, such as a spent single-use key, survives power loss.

mod plugin;
mod rows;
mod schema;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::{Duration, SystemTime};

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};
use rustscale_plugin_api::{
    AuditRecord, LocalProfile, NewAuditRecord, NewAuthKey, NewNode, NewOAuthClient, NewWebSession,
    PluginError, PluginResult, SshCheckProof, Store, StoreOps, Transaction, WebSession,
    WebSessionId, async_trait,
};
use rustscale_types::{
    Actor, ApiToken, AuthKey, AuthKeyId, MachineKey, Node, NodeId, NodeKey, OAuthClient,
    OAuthClientId, PersonalToken, ProviderIdentity, Role, TailnetSettings, User, UserId,
    UserProfile,
};

pub use plugin::SqlitePlugin;
use rows::{from_json, from_nanos, to_json, to_nanos};

const PLUGIN: &str = "sqlite";

/// How long a statement waits for a lock another connection holds.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

fn backend(e: impl std::error::Error + Send + Sync + 'static) -> PluginError {
    PluginError::Backend {
        plugin: PLUGIN,
        source: Box::new(e),
    }
}

/// A stored value this version cannot interpret: the file was edited by
/// hand or is damaged.
fn corrupt(what: &str, e: impl std::fmt::Display) -> PluginError {
    PluginError::Backend {
        plugin: PLUGIN,
        source: format!("stored {what} is invalid: {e}").into(),
    }
}

type Gate = tokio::sync::Mutex<()>;

/// Work for a connection's thread.
type Job = Box<dyn FnOnce(&mut Connection) + Send>;

/// Feeds the thread that owns a connection.
type Jobs = mpsc::Sender<Job>;

/// Run the jobs sent for `conn` in order until every sender is gone.
fn serve(mut conn: Connection, jobs: mpsc::Receiver<Job>) {
    for job in jobs {
        // A panic mid-operation drops its savepoint, which rolls back, so
        // the connection is consistent and the thread carries on. The
        // caller sees its reply channel close.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(&mut conn)));
    }
}

/// Give `conn` a thread of its own, called `name`, and return what feeds
/// it. The thread ends, and closes the connection, once nothing can send
/// to it any more.
fn spawn(name: &str, conn: Connection) -> PluginResult<Jobs> {
    let (jobs, queue) = mpsc::channel();
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || serve(conn, queue))
        .map_err(backend)?;
    Ok(jobs)
}

fn send(jobs: &Jobs, job: Job) -> PluginResult<()> {
    jobs.send(job).map_err(|_| PluginError::Backend {
        plugin: PLUGIN,
        source: "the database thread has stopped".into(),
    })
}

/// Send `op` to a connection's thread and wait for its result.
async fn run_on<T, F>(jobs: &Jobs, op: F) -> PluginResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> PluginResult<T> + Send + 'static,
{
    let (reply, result) = tokio::sync::oneshot::channel();
    send(
        jobs,
        Box::new(move |conn| {
            // The caller may have stopped waiting.
            let _ = reply.send(op(conn));
        }),
    )?;
    result.await.map_err(backend)?
}

/// The store or one of its transactions. Every operation is written once,
/// for both; `A` is what tells them apart.
#[derive(Debug)]
pub struct Sqlite<A> {
    /// Feeds the thread that owns the writing connection.
    jobs: Jobs,
    access: A,
}

pub type SqliteStore = Sqlite<Shared>;

/// How the operations of a [`Sqlite`] get at the database.
pub trait Access: Send + Sync + std::fmt::Debug {
    /// What a write has to hold while it runs. `None` in a transaction,
    /// which holds the gate already.
    fn gate(&self) -> Option<&Gate>;

    /// The connection that answers reads without the gate. `None` in a
    /// transaction, which reads where it writes and so sees its own
    /// changes.
    fn reads(&self) -> Option<&Jobs>;
}

/// The store itself: a write holds the gate for its duration, and so
/// waits for an open transaction to end. A read goes to a connection of
/// its own and waits for neither.
#[derive(Debug)]
pub struct Shared {
    gate: Arc<Gate>,
    /// Feeds the thread that owns the reading connection.
    reads: Jobs,
    /// The directory of a [`SqliteStore::temporary`] database, removed
    /// with the store.
    _directory: Option<tempfile::TempDir>,
    /// What keeps other processes off the database while this store
    /// is there, for one that a server or a command opened.
    in_use: Option<plugin::InUse>,
}

impl Access for Shared {
    fn gate(&self) -> Option<&Gate> {
        Some(&self.gate)
    }

    fn reads(&self) -> Option<&Jobs> {
        Some(&self.reads)
    }
}

/// An open transaction, which holds the gate for its lifetime.
#[derive(Debug)]
pub struct Open {
    jobs: Jobs,
    /// `None` once the transaction is committed.
    gate: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Access for Open {
    fn gate(&self) -> Option<&Gate> {
        None
    }

    fn reads(&self) -> Option<&Jobs> {
        None
    }
}

impl Drop for Open {
    /// An open transaction that was not committed is rolled back, after
    /// any statement of it that is still on its way. The gate is released
    /// only afterwards, so no other call can run inside the abandoned
    /// transaction.
    fn drop(&mut self) {
        let Some(gate) = self.gate.take() else {
            return;
        };
        // If the thread is gone so is the connection, and the transaction
        // with it.
        let _ = self.jobs.send(Box::new(move |conn| {
            // After a failed BEGIN there is nothing to roll back.
            if !conn.is_autocommit()
                && let Err(e) = conn.execute_batch("ROLLBACK")
            {
                tracing::error!(error = %e, "rolling back an abandoned transaction");
            }
            drop(gate);
        }));
    }
}

impl SqliteStore {
    /// Open the database at `path`, creating it (readable by its owner
    /// only) if needed, and apply pending schema migrations.
    pub fn open(path: &Path) -> PluginResult<Self> {
        Self::open_in(path, None)
    }

    /// Keep `in_use` for as long as this store is there.
    fn holding(mut self, in_use: plugin::InUse) -> Self {
        self.access.in_use = Some(in_use);
        self
    }

    /// A database of its own that is deleted when the store is dropped,
    /// for tests. It is a file like any other, so that it behaves as the
    /// database of a server does: SQLite has no database in memory that
    /// one connection can read while another holds a transaction open.
    pub fn temporary() -> PluginResult<Self> {
        let directory = tempfile::Builder::new()
            .prefix("rustscale-sqlite-")
            .tempdir()
            .map_err(backend)?;
        let path = directory.path().join("db.sqlite");
        Self::open_in(&path, Some(directory))
    }

    fn open_in(path: &Path, directory: Option<tempfile::TempDir>) -> PluginResult<Self> {
        create_private(path)?;
        let mut conn = Connection::open(path).map_err(backend)?;
        conn.busy_timeout(BUSY_TIMEOUT).map_err(backend)?;
        // journal_mode returns the mode the database is in afterwards,
        // which is another one where SQLite cannot use WAL, as on some
        // network file systems. Only in WAL mode does the reading
        // connection see the last commit while a transaction is open; in
        // any other the two would wait for each other's locks.
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .map_err(backend)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(PluginError::Backend {
                plugin: PLUGIN,
                source: format!(
                    "the database at {} cannot be put in WAL mode (it is in {mode:?} mode); \
                     keep it on a local disk",
                    path.display()
                )
                .into(),
            });
        }
        // Nothing of a temporary database has to survive power loss, and
        // waiting for the disk at every commit would only slow tests.
        let synchronous = if directory.is_some() { "OFF" } else { "FULL" };
        conn.pragma_update(None, "synchronous", synchronous)
            .map_err(backend)?;
        conn.pragma_update(None, "foreign_keys", true)
            .map_err(backend)?;
        schema::migrate(&mut conn, schema::MIGRATIONS)?;

        // Opened after the migrations, so it never sees an older schema.
        // Read-only, so nothing sent to it by mistake can change the
        // database behind the gate's back.
        let reader = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(backend)?;
        reader.busy_timeout(BUSY_TIMEOUT).map_err(backend)?;

        Ok(Self {
            jobs: spawn("rustscale-sqlite", conn)?,
            access: Shared {
                gate: Arc::default(),
                reads: spawn("rustscale-sqlite-read", reader)?,
                _directory: directory,
                in_use: None,
            },
        })
    }
}

impl<A: Access> Sqlite<A> {
    /// Run `op` on the writing connection's thread, after everything sent
    /// before.
    async fn with<T, F>(&self, op: F) -> PluginResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> PluginResult<T> + Send + 'static,
    {
        // The open transaction already holds the gate; anything else
        // waits for it to end.
        let gate = match self.access.gate() {
            Some(gate) => Some(gate.lock().await),
            None => None,
        };
        // SQLite ends a transaction by itself after some errors (disk
        // full, I/O error, out of memory). A statement sent after that
        // would take effect on its own, so it is refused instead.
        let in_transaction = gate.is_none();
        self.run(move |conn| {
            if in_transaction && conn.is_autocommit() {
                return Err(PluginError::Backend {
                    plugin: PLUGIN,
                    source: "the database ended the transaction after an error".into(),
                });
            }
            op(conn)
        })
        .await
    }

    /// Run `op`, which only reads and does so in one statement: on the
    /// reading connection for the store, whatever transaction is open,
    /// and with the transaction's other calls for a transaction.
    async fn read<T, F>(&self, op: F) -> PluginResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> PluginResult<T> + Send + 'static,
    {
        match self.access.reads() {
            Some(reads) => run_on(reads, move |conn| op(conn)).await,
            None => self.with(move |conn| op(conn)).await,
        }
    }

    /// Send `op` to the writing connection's thread and wait for its
    /// result.
    async fn run<T, F>(&self, op: F) -> PluginResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> PluginResult<T> + Send + 'static,
    {
        run_on(&self.jobs, op).await
    }
}

/// Create the database file with mode 0600 before SQLite opens it. SQLite
/// gives its `-wal` and `-shm` files the same permissions as the database.
fn create_private(path: &Path) -> PluginResult<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(backend(e)),
    }
}

fn is_foreign_key_violation(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _)
            if f.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY
    )
}

fn is_unique_violation(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

/// Whether `e` is the unique index on `nodes.given_name` refusing a row.
fn is_given_name_violation(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, Some(message))
            if f.code == rusqlite::ErrorCode::ConstraintViolation
                && message.contains("nodes.given_name")
    )
}

fn name_taken(name: &str) -> PluginError {
    PluginError::Conflict(format!("another node is named {name:?}"))
}

fn is_address_violation(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, Some(message))
            if f.code == rusqlite::ErrorCode::ConstraintViolation
                && (message.contains("nodes.ipv4") || message.contains("nodes.ipv6"))
    )
}

fn address_taken() -> PluginError {
    PluginError::Conflict("another node has one of these addresses".into())
}

/// Rows of the `counters` table.
const POLICY_VERSION: &str = "policy_version";
const GENERATION: &str = "generation";

/// A counter's value; one that was never counted up is 0.
fn counter(conn: &Connection, name: &str) -> PluginResult<u64> {
    let value: Option<i64> = conn
        .query_row(
            "SELECT value FROM counters WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()
        .map_err(backend)?;
    Ok(value.unwrap_or(0) as u64)
}

/// Add one to a counter and return the new value.
fn count_up(conn: &Connection, name: &str) -> PluginResult<u64> {
    let value: i64 = conn
        .query_row(
            "INSERT INTO counters (name, value) VALUES (?1, 1)
             ON CONFLICT (name) DO UPDATE SET value = value + 1
             RETURNING value",
            [name],
            |row| row.get(0),
        )
        .map_err(backend)?;
    Ok(value as u64)
}

fn user_exists(conn: &Connection, id: UserId) -> PluginResult<bool> {
    conn.query_row("SELECT 1 FROM users WHERE id = ?1", [id.0 as i64], |_| {
        Ok(())
    })
    .optional()
    .map(|found| found.is_some())
    .map_err(backend)
}

const USER_COLUMNS: &str =
    "id, name, issuer, subject, display_name, email, profile_pic_url, role, created_at, last_seen";

/// What is wrong with whom a node or a pre-auth key is to belong to:
/// a user who does not exist, or neither a user nor tags.
fn check_owner(
    conn: &Connection,
    what: &str,
    user: Option<UserId>,
    tags: &BTreeSet<String>,
) -> PluginResult<()> {
    match user {
        Some(user) if !user_exists(conn, user)? => {
            Err(PluginError::NotFound(format!("user {}", user.0)))
        }
        None if tags.is_empty() => Err(PluginError::Invalid(format!(
            "a {what} without tags needs a user"
        ))),
        _ => Ok(()),
    }
}

fn user_from(row: &Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: UserId(row.get::<_, i64>(0)? as u64),
        name: row.get(1)?,
        provider: ProviderIdentity {
            issuer: row.get(2)?,
            subject: row.get(3)?,
        },
        display_name: row.get(4)?,
        email: row.get(5)?,
        profile_pic_url: row.get(6)?,
        role: {
            let role: String = row.get(7)?;
            role.parse().map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    7,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?
        },
        created_at: row.get::<_, Option<i64>>(8)?.map(from_nanos),
        last_seen: row.get::<_, Option<i64>>(9)?.map(from_nanos),
    })
}

fn oauth_client_exists(conn: &Connection, id: OAuthClientId) -> PluginResult<bool> {
    conn.query_row(
        "SELECT 1 FROM oauth_clients WHERE id = ?1",
        [id.0 as i64],
        |_| Ok(()),
    )
    .optional()
    .map(|found| found.is_some())
    .map_err(backend)
}

#[async_trait]
impl<A: Access> StoreOps for Sqlite<A> {
    fn name(&self) -> &'static str {
        PLUGIN
    }

    async fn create_user(&self, name: &str) -> PluginResult<User> {
        let name = name.to_owned();
        self.with(move |conn| {
            let now = to_nanos(SystemTime::now())?;
            // The user's number is part of their identity, so it is taken
            // here rather than by AUTOINCREMENT, which would pick the same.
            let created = conn.query_row(
                &format!(
                    "INSERT INTO users (id, name, issuer, subject, created_at) \
                     SELECT next, ?1, ?2, CAST(next AS TEXT), ?3 FROM (SELECT 1 + coalesce( \
                         (SELECT seq FROM sqlite_sequence WHERE name = 'users'), 0) AS next) \
                     RETURNING {USER_COLUMNS}"
                ),
                params![name, ProviderIdentity::LOCAL, now],
                user_from,
            );
            match created {
                Ok(user) => Ok(user),
                Err(e) if is_unique_violation(&e) => {
                    Err(PluginError::Conflict(format!("user {name:?} exists")))
                }
                Err(e) => Err(backend(e)),
            }
        })
        .await
    }

    async fn get_user(&self, id: UserId) -> PluginResult<Option<User>> {
        self.read(move |conn| {
            conn.query_row(
                &format!("SELECT {USER_COLUMNS} FROM users WHERE id = ?1"),
                [id.0 as i64],
                user_from,
            )
            .optional()
            .map_err(backend)
        })
        .await
    }

    async fn user_by_provider_identity(
        &self,
        identity: &ProviderIdentity,
    ) -> PluginResult<Option<User>> {
        let identity = identity.clone();
        self.read(move |conn| {
            conn.query_row(
                &format!("SELECT {USER_COLUMNS} FROM users WHERE issuer = ?1 AND subject = ?2"),
                [&identity.issuer, &identity.subject],
                user_from,
            )
            .optional()
            .map_err(backend)
        })
        .await
    }

    async fn upsert_provider_user(&self, profile: UserProfile) -> PluginResult<User> {
        if profile.identity.is_local() {
            return Err(PluginError::Invalid(
                "nobody logs in as a local user".into(),
            ));
        }
        self.with(move |conn| {
            conn.query_row(
                &format!(
                    "INSERT INTO users (name, issuer, subject, display_name, email, \
                     profile_pic_url, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                     ON CONFLICT (issuer, subject) DO UPDATE SET name = excluded.name, \
                     display_name = excluded.display_name, email = excluded.email, \
                     profile_pic_url = excluded.profile_pic_url \
                     RETURNING {USER_COLUMNS}"
                ),
                params![
                    profile.name,
                    profile.identity.issuer,
                    profile.identity.subject,
                    profile.display_name,
                    profile.email,
                    profile.profile_pic_url,
                    to_nanos(SystemTime::now())?
                ],
                user_from,
            )
            .map_err(backend)
        })
        .await
    }

    async fn list_users(&self) -> PluginResult<Vec<User>> {
        self.read(|conn| {
            let mut stmt = conn
                .prepare_cached(&format!("SELECT {USER_COLUMNS} FROM users ORDER BY id"))
                .map_err(backend)?;
            let rows = stmt.query_map([], user_from).map_err(backend)?;
            rows.map(|row| row.map_err(backend)).collect()
        })
        .await
    }

    async fn set_user_role(&self, id: UserId, role: Role) -> PluginResult<()> {
        self.with(move |conn| {
            // First, so that whatever happens next no session outlives
            // the role it was made under.
            if !role.opens_console() {
                conn.execute(
                    "DELETE FROM web_sessions WHERE user_id = ?1",
                    params![id.0 as i64],
                )
                .map_err(backend)?;
            }
            let changed = conn
                .execute(
                    "UPDATE users SET role = ?2 WHERE id = ?1",
                    params![id.0 as i64, role.as_str()],
                )
                .map_err(backend)?;
            match changed {
                0 => Err(PluginError::NotFound(format!("user {}", id.0))),
                _ => Ok(()),
            }
        })
        .await
    }

    async fn rename_user(&self, id: UserId, name: &str) -> PluginResult<User> {
        let name = name.to_owned();
        self.with(move |conn| {
            let renamed = conn.query_row(
                &format!(
                    "UPDATE users SET name = ?2 WHERE id = ?1 AND issuer = 'local' \
                     RETURNING {USER_COLUMNS}"
                ),
                params![id.0 as i64, name],
                user_from,
            );
            match renamed.optional() {
                Ok(Some(user)) => Ok(user),
                Ok(None) if user_exists(conn, id)? => Err(PluginError::Invalid(
                    "a user from an identity provider is named by the provider".into(),
                )),
                Ok(None) => Err(PluginError::NotFound(format!("user {}", id.0))),
                Err(e) if is_unique_violation(&e) => {
                    Err(PluginError::Conflict(format!("user {name:?} exists")))
                }
                Err(e) => Err(backend(e)),
            }
        })
        .await
    }

    async fn set_user_profile(&self, id: UserId, profile: LocalProfile) -> PluginResult<User> {
        self.with(move |conn| {
            let updated = conn.query_row(
                &format!(
                    "UPDATE users SET display_name = ?2, email = ?3, profile_pic_url = ?4 \
                     WHERE id = ?1 AND issuer = 'local' RETURNING {USER_COLUMNS}"
                ),
                params![
                    id.0 as i64,
                    profile.display_name,
                    profile.email,
                    profile.profile_pic_url
                ],
                user_from,
            );
            match updated.optional().map_err(backend)? {
                Some(user) => Ok(user),
                None if user_exists(conn, id)? => Err(PluginError::Invalid(
                    "a user from an identity provider is described by the provider".into(),
                )),
                None => Err(PluginError::NotFound(format!("user {}", id.0))),
            }
        })
        .await
    }

    async fn delete_user(&self, id: UserId) -> PluginResult<bool> {
        self.with(move |conn| {
            // One statement, so nothing can come to belong to the user
            // between the check and the removal.
            let deleted = conn
                .execute(
                    "DELETE FROM users WHERE id = ?1 \
                     AND NOT EXISTS (SELECT 1 FROM nodes WHERE user_id = ?1) \
                     AND NOT EXISTS (SELECT 1 FROM auth_keys \
                                     WHERE user_id = ?1 OR created_by = ?1)",
                    [id.0 as i64],
                )
                .map_err(backend)?;
            if deleted == 0 && user_exists(conn, id)? {
                return Err(PluginError::Conflict(format!(
                    "user {} still has nodes or pre-auth keys",
                    id.0
                )));
            }
            Ok(deleted > 0)
        })
        .await
    }

    async fn create_node(&self, new: NewNode) -> PluginResult<Node> {
        self.with(move |conn| {
            // A savepoint, not a transaction: this may run inside one.
            let tx = conn.savepoint().map_err(backend)?;
            check_owner(&tx, "node", new.user, &new.tags)?;
            let mut node = new.into_node(NodeId(0));
            node.id = match rows::insert(&tx, "nodes", rows::node_columns(&node)?) {
                Ok(id) => NodeId(id),
                Err(e) if is_given_name_violation(&e) => return Err(name_taken(&node.given_name)),
                Err(e) if is_address_violation(&e) => return Err(address_taken()),
                Err(e) => return Err(backend(e)),
            };
            tx.commit().map_err(backend)?;
            Ok(node)
        })
        .await
    }

    async fn update_node(&self, node: Node) -> PluginResult<()> {
        self.with(move |conn| {
            if node.user.is_none() && node.tags.is_empty() {
                let exists = !rows::nodes(conn, "WHERE id = ?1", [node.id.0 as i64])?.is_empty();
                return Err(match exists {
                    true => PluginError::Invalid("a node without tags needs a user".into()),
                    false => PluginError::NotFound(format!("node {}", node.id.0)),
                });
            }
            let updated = rows::update(conn, "nodes", node.id.0, rows::node_columns(&node)?);
            match updated {
                Ok(0) => Err(PluginError::NotFound(format!("node {}", node.id.0))),
                Ok(_) => Ok(()),
                Err(e) if is_given_name_violation(&e) => Err(name_taken(&node.given_name)),
                Err(e) if is_address_violation(&e) => Err(address_taken()),
                // The user is all a node refers to.
                Err(e) if is_foreign_key_violation(&e) => Err(PluginError::NotFound(format!(
                    "user {}",
                    node.user.map_or(0, |user| user.0)
                ))),
                Err(e) if is_unique_violation(&e) => Err(PluginError::Conflict(format!(
                    "node {} cannot take these values: {e}",
                    node.id.0
                ))),
                Err(e) => Err(backend(e)),
            }
        })
        .await
    }

    async fn get_node(&self, id: NodeId) -> PluginResult<Option<Node>> {
        self.read(move |conn| Ok(rows::nodes(conn, "WHERE id = ?1", [id.0 as i64])?.pop()))
            .await
    }

    async fn nodes_by_machine_key(&self, key: &MachineKey) -> PluginResult<Vec<Node>> {
        let key = *key.as_bytes();
        self.read(move |conn| rows::nodes(conn, "WHERE machine_key = ?1 ORDER BY id", [key]))
            .await
    }

    async fn node_by_node_key(&self, key: &NodeKey) -> PluginResult<Option<Node>> {
        let key = *key.as_bytes();
        self.read(move |conn| {
            let mut nodes = rows::nodes(conn, "WHERE node_key = ?1 ORDER BY id", [key])?;
            nodes.truncate(1);
            Ok(nodes.pop())
        })
        .await
    }

    async fn list_nodes(&self) -> PluginResult<Vec<Node>> {
        self.read(|conn| rows::nodes(conn, "ORDER BY id", [])).await
    }

    async fn delete_node(&self, id: NodeId) -> PluginResult<bool> {
        self.with(move |conn| {
            conn.execute("DELETE FROM nodes WHERE id = ?1", [id.0 as i64])
                .map(|deleted| deleted > 0)
                .map_err(backend)
        })
        .await
    }

    async fn mark_seen(
        &self,
        nodes: &[NodeId],
        users: &[UserId],
        at: SystemTime,
    ) -> PluginResult<()> {
        let nodes: Vec<u64> = nodes.iter().map(|id| id.0).collect();
        let users: Vec<u64> = users.iter().map(|id| id.0).collect();
        self.with(move |conn| {
            let at = to_nanos(at)?;
            // A savepoint, not a transaction: this may run inside one.
            let tx = conn.savepoint().map_err(backend)?;
            for (table, ids) in [("nodes", nodes), ("users", users)] {
                let mut mark = tx
                    .prepare_cached(&format!(
                        "UPDATE {table} SET last_seen = ?2 \
                         WHERE id = ?1 AND (last_seen IS NULL OR last_seen < ?2)"
                    ))
                    .map_err(backend)?;
                for id in ids {
                    mark.execute(params![id as i64, at]).map_err(backend)?;
                }
            }
            tx.commit().map_err(backend)
        })
        .await
    }

    async fn create_auth_key(&self, new: NewAuthKey) -> PluginResult<AuthKey> {
        self.with(move |conn| {
            // A savepoint, not a transaction: this may run inside one.
            let tx = conn.savepoint().map_err(backend)?;
            check_owner(&tx, "pre-auth key", new.user, &new.tags)?;
            match new.created_by {
                Actor::User(creator) if !user_exists(&tx, creator)? => {
                    return Err(PluginError::NotFound(format!("user {}", creator.0)));
                }
                Actor::OAuthClient(creator) if !oauth_client_exists(&tx, creator)? => {
                    return Err(PluginError::NotFound(format!("OAuth client {}", creator.0)));
                }
                Actor::Admin | Actor::User(_) | Actor::OAuthClient(_) => {}
            }
            let mut key = new.into_auth_key(AuthKeyId(0));
            key.id = match rows::insert(&tx, "auth_keys", rows::auth_key_columns(&key)?) {
                Ok(id) => AuthKeyId(id),
                Err(e) if is_unique_violation(&e) => {
                    return Err(PluginError::Conflict("auth key prefix exists".into()));
                }
                Err(e) => return Err(backend(e)),
            };
            tx.commit().map_err(backend)?;
            Ok(key)
        })
        .await
    }

    async fn auth_key_by_prefix(&self, prefix: &str) -> PluginResult<Option<AuthKey>> {
        let prefix = prefix.to_owned();
        self.read(move |conn| Ok(rows::auth_keys(conn, "WHERE prefix = ?1", [&prefix])?.pop()))
            .await
    }

    async fn get_auth_key(&self, id: AuthKeyId) -> PluginResult<Option<AuthKey>> {
        self.read(move |conn| Ok(rows::auth_keys(conn, "WHERE id = ?1", [id.0 as i64])?.pop()))
            .await
    }

    async fn list_auth_keys(&self) -> PluginResult<Vec<AuthKey>> {
        self.read(|conn| rows::auth_keys(conn, "ORDER BY id", []))
            .await
    }

    async fn mark_auth_key_used(&self, id: AuthKeyId, at: SystemTime) -> PluginResult<bool> {
        self.with(move |conn| {
            // One statement, so the check and the write cannot be split.
            let changed = conn
                .execute(
                    "UPDATE auth_keys SET used_at = ?2 WHERE id = ?1 AND used_at IS NULL",
                    params![id.0 as i64, to_nanos(at)?],
                )
                .map_err(backend)?;
            if changed > 0 {
                return Ok(true);
            }
            let exists = conn
                .query_row(
                    "SELECT 1 FROM auth_keys WHERE id = ?1",
                    [id.0 as i64],
                    |_| Ok(()),
                )
                .optional()
                .map_err(backend)?
                .is_some();
            if exists {
                Ok(false)
            } else {
                Err(PluginError::NotFound(format!("auth key {}", id.0)))
            }
        })
        .await
    }

    async fn set_auth_key_expiry(
        &self,
        id: AuthKeyId,
        expires_at: SystemTime,
    ) -> PluginResult<bool> {
        self.with(move |conn| {
            conn.execute(
                "UPDATE auth_keys SET expires_at = ?2 WHERE id = ?1",
                params![id.0 as i64, to_nanos(expires_at)?],
            )
            .map(|changed| changed > 0)
            .map_err(backend)
        })
        .await
    }

    async fn delete_auth_key(&self, id: AuthKeyId) -> PluginResult<bool> {
        self.with(move |conn| {
            conn.execute("DELETE FROM auth_keys WHERE id = ?1", [id.0 as i64])
                .map(|deleted| deleted > 0)
                .map_err(backend)
        })
        .await
    }

    async fn revoke_auth_key(&self, id: AuthKeyId, at: SystemTime) -> PluginResult<bool> {
        self.with(move |conn| {
            conn.execute(
                "UPDATE auth_keys SET revoked_at = ifnull(revoked_at, ?2) WHERE id = ?1",
                params![id.0 as i64, to_nanos(at)?],
            )
            .map(|changed| changed > 0)
            .map_err(backend)
        })
        .await
    }

    async fn delete_auth_keys_dead_by(&self, at: SystemTime) -> PluginResult<u64> {
        self.with(move |conn| {
            conn.execute(
                "DELETE FROM auth_keys \
                 WHERE expires_at <= ?1 OR revoked_at <= ?1 \
                 OR (reusable = 0 AND used_at <= ?1)",
                [to_nanos(at)?],
            )
            .map(|deleted| deleted as u64)
            .map_err(backend)
        })
        .await
    }

    async fn create_oauth_client(&self, new: NewOAuthClient) -> PluginResult<OAuthClient> {
        self.with(move |conn| {
            let mut client = new.into_oauth_client(OAuthClientId(0));
            let columns = rows::oauth_client_columns(&client)?;
            client.id = match rows::insert(conn, "oauth_clients", columns) {
                Ok(id) => OAuthClientId(id),
                Err(e) if is_unique_violation(&e) => {
                    return Err(PluginError::Conflict("OAuth client id exists".into()));
                }
                Err(e) => return Err(backend(e)),
            };
            Ok(client)
        })
        .await
    }

    async fn get_oauth_client(&self, id: OAuthClientId) -> PluginResult<Option<OAuthClient>> {
        self.read(move |conn| Ok(rows::oauth_clients(conn, "WHERE id = ?1", [id.0 as i64])?.pop()))
            .await
    }

    async fn oauth_client_by_client_id(
        &self,
        client_id: &str,
    ) -> PluginResult<Option<OAuthClient>> {
        let client_id = client_id.to_owned();
        self.read(move |conn| {
            Ok(rows::oauth_clients(conn, "WHERE client_id = ?1", [&client_id])?.pop())
        })
        .await
    }

    async fn list_oauth_clients(&self) -> PluginResult<Vec<OAuthClient>> {
        self.read(|conn| rows::oauth_clients(conn, "ORDER BY id", []))
            .await
    }

    async fn delete_oauth_client(&self, id: OAuthClientId) -> PluginResult<bool> {
        self.with(move |conn| {
            // Its tokens and the keys it created go with it: both
            // reference it with ON DELETE CASCADE.
            conn.execute("DELETE FROM oauth_clients WHERE id = ?1", [id.0 as i64])
                .map(|deleted| deleted > 0)
                .map_err(backend)
        })
        .await
    }

    async fn create_api_token(&self, token: ApiToken) -> PluginResult<()> {
        self.with(move |conn| {
            // A savepoint, not a transaction: this may run inside one.
            let tx = conn.savepoint().map_err(backend)?;
            if !oauth_client_exists(&tx, token.client)? {
                return Err(PluginError::NotFound(format!(
                    "OAuth client {}",
                    token.client.0
                )));
            }
            let inserted = rows::insert(&tx, "api_tokens", rows::api_token_columns(&token)?);
            match inserted {
                Ok(_) => tx.commit().map_err(backend),
                Err(e) if is_unique_violation(&e) => {
                    Err(PluginError::Conflict("access token prefix exists".into()))
                }
                Err(e) => Err(backend(e)),
            }
        })
        .await
    }

    async fn api_token_by_prefix(&self, prefix: &str) -> PluginResult<Option<ApiToken>> {
        let prefix = prefix.to_owned();
        self.read(move |conn| Ok(rows::api_tokens(conn, "WHERE prefix = ?1", [&prefix])?.pop()))
            .await
    }

    async fn delete_api_tokens_expired_by(&self, at: SystemTime) -> PluginResult<u64> {
        self.with(move |conn| {
            conn.execute(
                "DELETE FROM api_tokens WHERE expires_at <= ?1",
                [to_nanos(at)?],
            )
            .map(|deleted| deleted as u64)
            .map_err(backend)
        })
        .await
    }

    async fn create_personal_token(&self, token: PersonalToken) -> PluginResult<()> {
        self.with(move |conn| {
            let columns = rows::personal_token_columns(&token)?;
            let inserted = rows::insert(conn, "personal_tokens", columns);
            match inserted {
                Ok(_) => Ok(()),
                Err(e) if is_foreign_key_violation(&e) => {
                    Err(PluginError::NotFound(format!("user {}", token.user.0)))
                }
                Err(e) if is_unique_violation(&e) => {
                    Err(PluginError::Conflict("access token prefix exists".into()))
                }
                Err(e) => Err(backend(e)),
            }
        })
        .await
    }

    async fn personal_token_by_prefix(&self, prefix: &str) -> PluginResult<Option<PersonalToken>> {
        let prefix = prefix.to_owned();
        self.read(move |conn| {
            let mut found = rows::personal_tokens(conn, "WHERE prefix = ?1", [&prefix])?;
            Ok(found.pop())
        })
        .await
    }

    async fn list_personal_tokens(&self) -> PluginResult<Vec<PersonalToken>> {
        self.read(|conn| rows::personal_tokens(conn, "ORDER BY created_at, prefix", []))
            .await
    }

    async fn delete_personal_token(&self, prefix: &str) -> PluginResult<bool> {
        let prefix = prefix.to_owned();
        self.with(move |conn| {
            conn.execute("DELETE FROM personal_tokens WHERE prefix = ?1", [&prefix])
                .map(|deleted| deleted > 0)
                .map_err(backend)
        })
        .await
    }

    async fn delete_personal_tokens_expired_by(&self, at: SystemTime) -> PluginResult<u64> {
        self.with(move |conn| {
            conn.execute(
                "DELETE FROM personal_tokens WHERE expires_at <= ?1",
                [to_nanos(at)?],
            )
            .map(|deleted| deleted as u64)
            .map_err(backend)
        })
        .await
    }

    async fn put_ssh_check_proof(&self, proof: SshCheckProof) -> PluginResult<()> {
        self.with(move |conn| {
            let put = rows::replace(conn, "ssh_check_proofs", rows::proof_columns(&proof)?);
            match put {
                Ok(_) => Ok(()),
                Err(e) if is_foreign_key_violation(&e) => Err(PluginError::NotFound(format!(
                    "node {} or node {}",
                    proof.source.0, proof.destination.0
                ))),
                Err(e) => Err(backend(e)),
            }
        })
        .await
    }

    async fn ssh_check_proofs(&self, source: NodeId) -> PluginResult<Vec<SshCheckProof>> {
        self.read(move |conn| {
            rows::proofs(
                conn,
                "WHERE source = ?1 ORDER BY destination",
                [source.0 as i64],
            )
        })
        .await
    }

    async fn delete_ssh_check_proofs_before(&self, at: SystemTime) -> PluginResult<u64> {
        self.with(move |conn| {
            conn.execute(
                "DELETE FROM ssh_check_proofs WHERE proved_at < ?1",
                [to_nanos(at)?],
            )
            .map(|deleted| deleted as u64)
            .map_err(backend)
        })
        .await
    }

    async fn add_audit_record(&self, record: NewAuditRecord) -> PluginResult<AuditRecord> {
        self.with(move |conn| {
            let columns = rows::audit_record_columns(&record)?;
            let id = rows::insert(conn, "audit_records", columns).map_err(backend)?;
            Ok(record.into_record(id))
        })
        .await
    }

    async fn audit_records(
        &self,
        from: SystemTime,
        to: SystemTime,
    ) -> PluginResult<Vec<AuditRecord>> {
        self.read(move |conn| {
            rows::audit_records(
                conn,
                "WHERE at >= ?1 AND at <= ?2 ORDER BY at, id",
                [to_nanos(from)?, to_nanos(to)?],
            )
        })
        .await
    }

    async fn delete_audit_records_before(&self, at: SystemTime) -> PluginResult<u64> {
        self.with(move |conn| {
            conn.execute("DELETE FROM audit_records WHERE at < ?1", [to_nanos(at)?])
                .map(|deleted| deleted as u64)
                .map_err(backend)
        })
        .await
    }

    async fn create_web_session(&self, new: NewWebSession) -> PluginResult<WebSession> {
        self.with(move |conn| {
            let mut session = new.into_web_session(WebSessionId(0));
            let columns = rows::web_session_columns(&session)?;
            session.id = match rows::insert(conn, "web_sessions", columns) {
                Ok(id) => WebSessionId(id),
                Err(e) if is_foreign_key_violation(&e) => {
                    return Err(PluginError::NotFound(format!("user {}", session.user.0)));
                }
                Err(e) if is_unique_violation(&e) => {
                    return Err(PluginError::Conflict("session token in use".into()));
                }
                Err(e) => return Err(backend(e)),
            };
            Ok(session)
        })
        .await
    }

    async fn web_session_by_token_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> PluginResult<Option<WebSession>> {
        let token_hash = *token_hash;
        self.read(move |conn| {
            let mut found =
                rows::web_sessions(conn, "WHERE token_hash = ?1", [token_hash.as_slice()])?;
            Ok(found.pop())
        })
        .await
    }

    async fn list_web_sessions(&self) -> PluginResult<Vec<WebSession>> {
        self.read(|conn| rows::web_sessions(conn, "ORDER BY id", []))
            .await
    }

    async fn touch_web_session(&self, id: WebSessionId, at: SystemTime) -> PluginResult<bool> {
        self.with(move |conn| {
            conn.execute(
                "UPDATE web_sessions SET last_seen = ?2 WHERE id = ?1",
                params![id.0 as i64, to_nanos(at)?],
            )
            .map(|touched| touched > 0)
            .map_err(backend)
        })
        .await
    }

    async fn delete_web_session(&self, id: WebSessionId) -> PluginResult<bool> {
        self.with(move |conn| {
            conn.execute("DELETE FROM web_sessions WHERE id = ?1", [id.0 as i64])
                .map(|deleted| deleted > 0)
                .map_err(backend)
        })
        .await
    }

    async fn delete_web_sessions_expiring_by(&self, at: SystemTime) -> PluginResult<u64> {
        self.with(move |conn| {
            conn.execute(
                "DELETE FROM web_sessions WHERE expires_at <= ?1",
                [to_nanos(at)?],
            )
            .map(|deleted| deleted as u64)
            .map_err(backend)
        })
        .await
    }

    async fn policy(&self) -> PluginResult<Option<String>> {
        self.read(|conn| {
            conn.query_row("SELECT text FROM policy WHERE id = 1", [], |row| row.get(0))
                .optional()
                .map_err(backend)
        })
        .await
    }

    async fn set_policy(&self, text: Option<&str>) -> PluginResult<()> {
        let text = text.map(str::to_owned);
        self.with(move |conn| {
            let tx = conn.savepoint().map_err(backend)?;
            match text {
                Some(text) => tx.execute(
                    "INSERT INTO policy (id, text) VALUES (1, ?1)
                     ON CONFLICT (id) DO UPDATE SET text = excluded.text",
                    [text],
                ),
                None => tx.execute("DELETE FROM policy", []),
            }
            .map_err(backend)?;
            count_up(&tx, POLICY_VERSION)?;
            tx.commit().map_err(backend)
        })
        .await
    }

    async fn policy_version(&self) -> PluginResult<u64> {
        self.read(|conn| counter(conn, POLICY_VERSION)).await
    }

    async fn tailnet_settings(&self) -> PluginResult<TailnetSettings> {
        self.read(|conn| {
            let row = conn
                .query_row(
                    "SELECT device_approval, dns, zones FROM tailnet_settings WHERE id = 1",
                    [],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(backend)?;
            let Some((device_approval, dns, zones)) = row else {
                return Ok(TailnetSettings::default());
            };
            Ok(TailnetSettings {
                device_approval,
                dns: from_json("dns settings", &dns)?,
                zones: from_json("dns zones", &zones)?,
            })
        })
        .await
    }

    async fn set_tailnet_settings(&self, settings: &TailnetSettings) -> PluginResult<()> {
        let settings = settings.clone();
        self.with(move |conn| {
            conn.execute(
                "INSERT INTO tailnet_settings (id, device_approval, dns, zones) VALUES (1, ?1, ?2, ?3)
                 ON CONFLICT (id) DO UPDATE SET device_approval = excluded.device_approval,
                                                dns = excluded.dns,
                                                zones = excluded.zones",
                params![
                    settings.device_approval,
                    to_json("dns settings", &settings.dns)?,
                    to_json("dns zones", &settings.zones)?
                ],
            )
            .map_err(backend)?;
            Ok(())
        })
        .await
    }

    async fn generation(&self) -> PluginResult<u64> {
        self.read(|conn| counter(conn, GENERATION)).await
    }

    async fn bump_generation(&self) -> PluginResult<u64> {
        self.with(|conn| count_up(conn, GENERATION)).await
    }
}

#[async_trait]
impl Store for SqliteStore {
    async fn begin(&self) -> PluginResult<Box<dyn Transaction>> {
        let gate = Arc::clone(&self.access.gate).lock_owned().await;
        let tx = Sqlite {
            jobs: self.jobs.clone(),
            access: Open {
                jobs: self.jobs.clone(),
                gate: Some(gate),
            },
        };
        // IMMEDIATE takes the write lock now, so a later statement cannot
        // fail on it halfway through the transaction. If this fails or
        // is abandoned, dropping `tx` rolls back whatever was begun and
        // releases the gate.
        tx.run(|conn| conn.execute_batch("BEGIN IMMEDIATE").map_err(backend))
            .await?;
        Ok(Box::new(tx))
    }
}

#[async_trait]
impl Transaction for Sqlite<Open> {
    async fn commit(mut self: Box<Self>) -> PluginResult<()> {
        // On failure the transaction is still open and dropping it rolls
        // it back.
        self.with(|conn| conn.execute_batch("COMMIT").map_err(backend))
            .await?;
        self.access.gate = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

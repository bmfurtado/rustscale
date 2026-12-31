//! A [`Store`] backed by a SQLite database file.
//!
//! SQLite calls block, so the single connection lives on a thread of its
//! own, which runs the operations sent to it one at a time, in the order
//! they were sent. A control server writes rarely (registrations,
//! endpoint changes), so one connection is enough and keeps every
//! operation trivially serialised.
//!
//! A transaction holds the connection until it ends: one gate serialises
//! transactions with each other and with every other call, so nothing
//! else runs between its `BEGIN` and its `COMMIT`.
//!
//! A caller may give up on a call at any await, for example when its
//! client disconnects. The operation it sent still runs, and whatever is
//! sent afterwards runs after it: the rollback of an abandoned
//! transaction always follows the last statement of that transaction,
//! and the gate it held opens only once the rollback has run.
//!
//! The database runs in WAL mode with `synchronous = FULL`: a change that
//! was acknowledged, such as a spent single-use key, survives power loss.

mod schema;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::{Duration, SystemTime};

use rusqlite::{Connection, OptionalExtension, Row, params};
use rustscale_plugin_api::{
    LocalProfile, NewAuthKey, NewNode, NewOAuthClient, NewWebSession, PluginError, PluginResult,
    SshCheckProof, Store, Transaction, WebSession, WebSessionId, async_trait,
};
use rustscale_types::{
    Actor, ApiToken, AuthKey, AuthKeyId, DiscoKey, MachineKey, Node, NodeId, NodeKey, OAuthClient,
    OAuthClientId, PersonalToken, ProviderIdentity, Role, TailnetSettings, User, UserId,
    UserProfile,
};

const PLUGIN: &str = "sqlite";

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

/// Work for the connection's thread.
type Job = Box<dyn FnOnce(&mut Connection) + Send>;

/// Run the jobs sent for `conn` in order until every sender is gone.
fn serve(mut conn: Connection, jobs: mpsc::Receiver<Job>) {
    for job in jobs {
        // A panic mid-operation drops its savepoint, which rolls back, so
        // the connection is consistent and the thread carries on. The
        // caller sees its reply channel close.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(&mut conn)));
    }
}

#[derive(Debug)]
pub struct SqliteStore {
    /// Feeds the thread that owns the connection.
    jobs: mpsc::Sender<Job>,
    /// Held by the open transaction for its lifetime, and by every other
    /// call for its duration.
    gate: Arc<Gate>,
    /// Set when this value is an open transaction.
    tx: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl SqliteStore {
    /// Open the database at `path`, creating it (readable by its owner
    /// only) if needed, and apply pending schema migrations.
    pub fn open(path: &Path) -> PluginResult<Self> {
        create_private(path)?;
        Self::init(Connection::open(path).map_err(backend)?)
    }

    /// A database that lives in memory, for tests.
    pub fn in_memory() -> PluginResult<Self> {
        Self::init(Connection::open_in_memory().map_err(backend)?)
    }

    fn init(mut conn: Connection) -> PluginResult<Self> {
        conn.busy_timeout(Duration::from_secs(5)).map_err(backend)?;
        // journal_mode returns the resulting mode as a row.
        conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
            .map_err(backend)?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(backend)?;
        conn.pragma_update(None, "foreign_keys", true)
            .map_err(backend)?;
        schema::migrate(&mut conn, schema::MIGRATIONS)?;
        let (jobs, queue) = mpsc::channel();
        std::thread::Builder::new()
            .name("rustscale-sqlite".into())
            .spawn(move || serve(conn, queue))
            .map_err(backend)?;
        Ok(Self {
            jobs,
            gate: Arc::new(Gate::default()),
            tx: None,
        })
    }

    /// Run `op` on the connection's thread, after everything sent before.
    async fn with<T, F>(&self, op: F) -> PluginResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> PluginResult<T> + Send + 'static,
    {
        // The open transaction already holds the gate; anything else
        // waits for it to end.
        let _gate = match self.tx {
            Some(_) => None,
            None => Some(self.gate.lock().await),
        };
        // SQLite ends a transaction by itself after some errors (disk
        // full, I/O error, out of memory). A statement sent after that
        // would take effect on its own, so it is refused instead.
        let in_transaction = self.tx.is_some();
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

    /// Send `op` to the connection's thread and wait for its result.
    async fn run<T, F>(&self, op: F) -> PluginResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> PluginResult<T> + Send + 'static,
    {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.send(Box::new(move |conn| {
            // The caller may have stopped waiting.
            let _ = reply.send(op(conn));
        }))?;
        result.await.map_err(backend)?
    }

    fn send(&self, job: Job) -> PluginResult<()> {
        self.jobs.send(job).map_err(|_| PluginError::Backend {
            plugin: PLUGIN,
            source: "the database thread has stopped".into(),
        })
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

fn to_nanos(t: SystemTime) -> PluginResult<i64> {
    let nanos = match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => i128::try_from(after.as_nanos()).ok(),
        Err(before) => i128::try_from(before.duration().as_nanos())
            .ok()
            .map(|n| -n),
    };
    nanos
        .and_then(|n| i64::try_from(n).ok())
        .ok_or_else(|| PluginError::Invalid("time out of range".into()))
}

fn from_nanos(n: i64) -> SystemTime {
    let magnitude = Duration::from_nanos(n.unsigned_abs());
    if n >= 0 {
        SystemTime::UNIX_EPOCH + magnitude
    } else {
        SystemTime::UNIX_EPOCH - magnitude
    }
}

fn to_json<T: serde::Serialize>(what: &str, value: &T) -> PluginResult<String> {
    serde_json::to_string(value).map_err(|e| PluginError::Invalid(format!("{what}: {e}")))
}

fn key32(what: &str, bytes: Vec<u8>) -> PluginResult<[u8; 32]> {
    <[u8; 32]>::try_from(bytes).map_err(|b| corrupt(what, format!("{} bytes", b.len())))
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

/// The personal access tokens `filter` picks.
fn personal_tokens<P: rusqlite::Params>(
    conn: &Connection,
    filter: &str,
    args: P,
) -> PluginResult<Vec<PersonalToken>> {
    type Raw = (String, Vec<u8>, i64, String, i64, i64);
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT prefix, secret_hash, user_id, description, created_at, expires_at \
             FROM personal_tokens {filter}"
        ))
        .map_err(backend)?;
    let rows = stmt
        .query_map(args, |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })
        .map_err(backend)?;
    let mut tokens = Vec::new();
    for row in rows {
        let (prefix, secret_hash, user, description, created_at, expires_at): Raw =
            row.map_err(backend)?;
        tokens.push(PersonalToken {
            prefix,
            secret_hash: key32("token hash", secret_hash)?,
            user: UserId(user as u64),
            description,
            created_at: from_nanos(created_at),
            expires_at: from_nanos(expires_at),
        });
    }
    Ok(tokens)
}

/// The console sessions `filter` selects.
fn web_sessions<P: rusqlite::Params>(
    conn: &Connection,
    filter: &str,
    params: P,
) -> PluginResult<Vec<WebSession>> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT id, user_id, token_hash, created_at, expires_at, last_seen
             FROM web_sessions {filter}"
        ))
        .map_err(backend)?;
    let rows = stmt
        .query_map(params, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })
        .map_err(backend)?;
    let mut sessions = Vec::new();
    for row in rows {
        let (id, user, token_hash, created_at, expires_at, last_seen) = row.map_err(backend)?;
        sessions.push(WebSession {
            id: WebSessionId(id as u64),
            user: UserId(user as u64),
            token_hash: key32("session token hash", token_hash)?,
            created_at: from_nanos(created_at),
            expires_at: from_nanos(expires_at),
            last_seen: from_nanos(last_seen),
        });
    }
    Ok(sessions)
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
    "id, name, issuer, subject, display_name, email, profile_pic_url, role, created_at";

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
    })
}

const NODE_COLUMNS: &str = "id, user_id, hostname, machine_key, node_key, disco_key, ipv4, ipv6, \
                            tags, endpoints, hostinfo, ephemeral, created_at, key_expiry, \
                            given_name, approved_routes, name_chosen, tags_given, \
                            cap_version, approved, paused_key_expiry";

/// A node row as SQLite returns it, before validation.
struct RawNode {
    id: i64,
    user: Option<i64>,
    hostname: String,
    given_name: String,
    machine_key: Vec<u8>,
    node_key: Vec<u8>,
    disco_key: Option<Vec<u8>>,
    ipv4: Option<String>,
    ipv6: Option<String>,
    tags: String,
    endpoints: String,
    hostinfo: Option<String>,
    ephemeral: bool,
    created_at: i64,
    key_expiry: Option<i64>,
    approved_routes: String,
    name_chosen: bool,
    tags_given: bool,
    cap_version: Option<u32>,
    approved: bool,
    paused_key_expiry: Option<i64>,
}

fn raw_node(row: &Row<'_>) -> rusqlite::Result<RawNode> {
    Ok(RawNode {
        id: row.get(0)?,
        user: row.get(1)?,
        hostname: row.get(2)?,
        machine_key: row.get(3)?,
        node_key: row.get(4)?,
        disco_key: row.get(5)?,
        ipv4: row.get(6)?,
        ipv6: row.get(7)?,
        tags: row.get(8)?,
        endpoints: row.get(9)?,
        hostinfo: row.get(10)?,
        ephemeral: row.get(11)?,
        created_at: row.get(12)?,
        key_expiry: row.get(13)?,
        given_name: row.get(14)?,
        approved_routes: row.get(15)?,
        name_chosen: row.get(16)?,
        tags_given: row.get(17)?,
        cap_version: row.get(18)?,
        approved: row.get(19)?,
        paused_key_expiry: row.get(20)?,
    })
}

impl RawNode {
    fn into_node(self) -> PluginResult<Node> {
        Ok(Node {
            id: NodeId(self.id as u64),
            user: self.user.map(|user| UserId(user as u64)),
            hostname: self.hostname,
            given_name: self.given_name,
            machine_key: MachineKey::from_bytes(key32("machine key", self.machine_key)?),
            node_key: NodeKey::from_bytes(key32("node key", self.node_key)?),
            disco_key: self
                .disco_key
                .map(|k| key32("disco key", k).map(DiscoKey::from_bytes))
                .transpose()?,
            ipv4: self
                .ipv4
                .map(|a| a.parse().map_err(|e| corrupt("IPv4 address", e)))
                .transpose()?,
            ipv6: self
                .ipv6
                .map(|a| a.parse().map_err(|e| corrupt("IPv6 address", e)))
                .transpose()?,
            tags: serde_json::from_str(&self.tags).map_err(|e| corrupt("tags", e))?,
            endpoints: serde_json::from_str(&self.endpoints)
                .map_err(|e| corrupt("endpoints", e))?,
            hostinfo: self
                .hostinfo
                .map(|h| serde_json::from_str(&h).map_err(|e| corrupt("hostinfo", e)))
                .transpose()?,
            ephemeral: self.ephemeral,
            created_at: from_nanos(self.created_at),
            key_expiry: self.key_expiry.map(from_nanos),
            paused_key_expiry: self.paused_key_expiry.map(from_nanos),
            approved_routes: serde_json::from_str(&self.approved_routes)
                .map_err(|e| corrupt("approved routes", e))?,
            name_chosen: self.name_chosen,
            tags_given: self.tags_given,
            cap_version: self.cap_version,
            approved: self.approved,
        })
    }
}

fn query_nodes(
    conn: &Connection,
    filter: &str,
    args: impl rusqlite::Params,
) -> PluginResult<Vec<Node>> {
    let sql = format!("SELECT {NODE_COLUMNS} FROM nodes {filter} ORDER BY id");
    let mut stmt = conn.prepare_cached(&sql).map_err(backend)?;
    let rows = stmt.query_map(args, raw_node).map_err(backend)?;
    rows.map(|row| row.map_err(backend)?.into_node()).collect()
}

/// The values of a node's mutable columns, in the order both INSERT and
/// UPDATE bind them.
struct NodeColumns {
    user: Option<i64>,
    hostname: String,
    given_name: String,
    machine_key: [u8; 32],
    node_key: [u8; 32],
    disco_key: Option<[u8; 32]>,
    ipv4: Option<String>,
    ipv6: Option<String>,
    tags: String,
    endpoints: String,
    hostinfo: Option<String>,
    ephemeral: bool,
    created_at: i64,
    key_expiry: Option<i64>,
    approved_routes: String,
    approved: bool,
}

impl NodeColumns {
    fn encode(node: &NewNode) -> PluginResult<Self> {
        Ok(Self {
            user: node.user.map(|user| user.0 as i64),
            hostname: node.hostname.clone(),
            given_name: node.given_name.clone(),
            machine_key: *node.machine_key.as_bytes(),
            node_key: *node.node_key.as_bytes(),
            disco_key: node.disco_key.map(|k| *k.as_bytes()),
            ipv4: node.ipv4.map(|a| a.to_string()),
            ipv6: node.ipv6.map(|a| a.to_string()),
            tags: to_json("tags", &node.tags)?,
            endpoints: to_json("endpoints", &node.endpoints)?,
            hostinfo: node
                .hostinfo
                .as_ref()
                .map(|h| to_json("hostinfo", h))
                .transpose()?,
            ephemeral: node.ephemeral,
            created_at: to_nanos(node.created_at)?,
            key_expiry: node.key_expiry.map(to_nanos).transpose()?,
            approved_routes: to_json("approved routes", &node.approved_routes)?,
            approved: node.approved,
        })
    }
}

fn node_fields(node: &Node) -> NewNode {
    NewNode {
        user: node.user,
        hostname: node.hostname.clone(),
        given_name: node.given_name.clone(),
        machine_key: node.machine_key,
        node_key: node.node_key,
        disco_key: node.disco_key,
        ipv4: node.ipv4,
        ipv6: node.ipv6,
        tags: node.tags.clone(),
        endpoints: node.endpoints.clone(),
        hostinfo: node.hostinfo.clone(),
        ephemeral: node.ephemeral,
        created_at: node.created_at,
        key_expiry: node.key_expiry,
        approved_routes: node.approved_routes.clone(),
        approved: node.approved,
    }
}

const AUTH_KEY_COLUMNS: &str = "id, prefix, secret_hash, user_id, reusable, ephemeral, used, tags, created_at, expires_at, \
     created_by, created_by_client, description, preapproved";

struct RawAuthKey {
    id: i64,
    prefix: String,
    secret_hash: Vec<u8>,
    user: Option<i64>,
    reusable: bool,
    ephemeral: bool,
    used: bool,
    tags: String,
    created_at: i64,
    expires_at: Option<i64>,
    created_by: Option<i64>,
    created_by_client: Option<i64>,
    description: String,
    preapproved: bool,
}

fn raw_auth_key(row: &Row<'_>) -> rusqlite::Result<RawAuthKey> {
    Ok(RawAuthKey {
        id: row.get(0)?,
        prefix: row.get(1)?,
        secret_hash: row.get(2)?,
        user: row.get(3)?,
        reusable: row.get(4)?,
        ephemeral: row.get(5)?,
        used: row.get(6)?,
        tags: row.get(7)?,
        created_at: row.get(8)?,
        expires_at: row.get(9)?,
        created_by: row.get(10)?,
        created_by_client: row.get(11)?,
        description: row.get(12)?,
        preapproved: row.get(13)?,
    })
}

impl RawAuthKey {
    fn into_key(self) -> PluginResult<AuthKey> {
        let tags: BTreeSet<String> =
            serde_json::from_str(&self.tags).map_err(|e| corrupt("tags", e))?;
        Ok(AuthKey {
            id: AuthKeyId(self.id as u64),
            prefix: self.prefix,
            secret_hash: key32("key hash", self.secret_hash)?,
            user: self.user.map(|user| UserId(user as u64)),
            created_by: match (self.created_by, self.created_by_client) {
                (Some(id), _) => Actor::User(UserId(id as u64)),
                (None, Some(id)) => Actor::OAuthClient(OAuthClientId(id as u64)),
                (None, None) => Actor::Admin,
            },
            reusable: self.reusable,
            ephemeral: self.ephemeral,
            used: self.used,
            tags,
            created_at: from_nanos(self.created_at),
            expires_at: self.expires_at.map(from_nanos),
            preapproved: self.preapproved,
            description: self.description,
        })
    }
}

const OAUTH_CLIENT_COLUMNS: &str =
    "id, client_id, secret_hash, scopes, tags, description, created_at";

type RawOAuthClient = (i64, String, Vec<u8>, String, String, String, i64);

fn raw_oauth_client(row: &Row<'_>) -> rusqlite::Result<RawOAuthClient> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

fn oauth_client_from(raw: RawOAuthClient) -> PluginResult<OAuthClient> {
    let (id, client_id, secret_hash, scopes, tags, description, created_at) = raw;
    Ok(OAuthClient {
        id: OAuthClientId(id as u64),
        client_id,
        secret_hash: key32("client secret hash", secret_hash)?,
        scopes: serde_json::from_str(&scopes).map_err(|e| corrupt("scopes", e))?,
        tags: serde_json::from_str(&tags).map_err(|e| corrupt("tags", e))?,
        description,
        created_at: from_nanos(created_at),
    })
}

fn query_oauth_clients(
    conn: &Connection,
    filter: &str,
    args: impl rusqlite::Params,
) -> PluginResult<Vec<OAuthClient>> {
    let sql = format!("SELECT {OAUTH_CLIENT_COLUMNS} FROM oauth_clients {filter} ORDER BY id");
    let mut stmt = conn.prepare_cached(&sql).map_err(backend)?;
    let rows = stmt.query_map(args, raw_oauth_client).map_err(backend)?;
    rows.map(|row| oauth_client_from(row.map_err(backend)?))
        .collect()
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

fn query_auth_keys(
    conn: &Connection,
    filter: &str,
    args: impl rusqlite::Params,
) -> PluginResult<Vec<AuthKey>> {
    let sql = format!("SELECT {AUTH_KEY_COLUMNS} FROM auth_keys {filter} ORDER BY id");
    let mut stmt = conn.prepare_cached(&sql).map_err(backend)?;
    let rows = stmt.query_map(args, raw_auth_key).map_err(backend)?;
    rows.map(|row| row.map_err(backend)?.into_key()).collect()
}

#[async_trait]
impl Store for SqliteStore {
    fn name(&self) -> &'static str {
        PLUGIN
    }

    async fn begin(&self) -> PluginResult<Box<dyn Transaction>> {
        if self.tx.is_some() {
            return Err(PluginError::Invalid("transactions do not nest".into()));
        }
        let gate = Arc::clone(&self.gate).lock_owned().await;
        let tx = SqliteStore {
            jobs: self.jobs.clone(),
            gate: Arc::clone(&self.gate),
            tx: Some(gate),
        };
        // IMMEDIATE takes the write lock now, so a later statement cannot
        // fail on it halfway through the transaction. If this fails or
        // is abandoned, dropping `tx` rolls back whatever was begun and
        // releases the gate.
        tx.run(|conn| conn.execute_batch("BEGIN IMMEDIATE").map_err(backend))
            .await?;
        Ok(Box::new(tx))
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
        self.with(move |conn| {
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

    async fn user_by_name(&self, name: &str) -> PluginResult<Option<User>> {
        let name = name.to_owned();
        self.with(move |conn| {
            // Local users first; at most one of them has the name.
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {USER_COLUMNS} FROM users WHERE name = ?1 \
                     ORDER BY issuer <> 'local', id LIMIT 2"
                ))
                .map_err(backend)?;
            let mut found = stmt
                .query_map([&name], user_from)
                .map_err(backend)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(backend)?;
            match found.as_slice() {
                [first, _] if !first.provider.is_local() => Err(PluginError::Conflict(format!(
                    "several users are named {name:?}"
                ))),
                _ => Ok((!found.is_empty()).then(|| found.swap_remove(0))),
            }
        })
        .await
    }

    async fn user_by_provider_identity(
        &self,
        identity: &ProviderIdentity,
    ) -> PluginResult<Option<User>> {
        let identity = identity.clone();
        self.with(move |conn| {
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
        self.with(|conn| {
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
            // First, so that whatever happens next no session or token
            // outlives the role it was made under.
            let ended = [
                ("web_sessions", !role.opens_console()),
                ("personal_tokens", !role.has_personal_tokens()),
            ];
            for (table, ended) in ended {
                if ended {
                    conn.execute(
                        &format!("DELETE FROM {table} WHERE user_id = ?1"),
                        params![id.0 as i64],
                    )
                    .map_err(backend)?;
                }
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
            let c = NodeColumns::encode(&new)?;
            // A savepoint, not a transaction: this may run inside one.
            let tx = conn.savepoint().map_err(backend)?;
            check_owner(&tx, "node", new.user, &new.tags)?;
            let inserted = tx.execute(
                "INSERT INTO nodes (user_id, hostname, machine_key, node_key, disco_key, ipv4, \
                 ipv6, tags, endpoints, hostinfo, ephemeral, created_at, key_expiry, given_name, \
                 approved_routes, approved) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    c.user,
                    c.hostname,
                    c.machine_key,
                    c.node_key,
                    c.disco_key,
                    c.ipv4,
                    c.ipv6,
                    c.tags,
                    c.endpoints,
                    c.hostinfo,
                    c.ephemeral,
                    c.created_at,
                    c.key_expiry,
                    c.given_name,
                    c.approved_routes,
                    c.approved
                ],
            );
            match inserted {
                Ok(_) => {}
                Err(e) if is_given_name_violation(&e) => {
                    return Err(name_taken(&new.given_name));
                }
                Err(e) if is_address_violation(&e) => return Err(address_taken()),
                Err(e) => return Err(backend(e)),
            }
            let id = NodeId(tx.last_insert_rowid() as u64);
            tx.commit().map_err(backend)?;
            Ok(Node {
                id,
                user: new.user,
                hostname: new.hostname,
                given_name: new.given_name,
                machine_key: new.machine_key,
                node_key: new.node_key,
                disco_key: new.disco_key,
                ipv4: new.ipv4,
                ipv6: new.ipv6,
                tags: new.tags,
                endpoints: new.endpoints,
                hostinfo: new.hostinfo,
                ephemeral: new.ephemeral,
                created_at: new.created_at,
                key_expiry: new.key_expiry,
                paused_key_expiry: None,
                approved_routes: new.approved_routes,
                approved: new.approved,
                name_chosen: false,
                tags_given: false,
                cap_version: None,
            })
        })
        .await
    }

    async fn update_node(&self, node: Node) -> PluginResult<()> {
        self.with(move |conn| {
            let c = NodeColumns::encode(&node_fields(&node))?;
            if node.user.is_none() && node.tags.is_empty() {
                let exists = !query_nodes(conn, "WHERE id = ?1", [node.id.0 as i64])?.is_empty();
                return Err(match exists {
                    true => PluginError::Invalid("a node without tags needs a user".into()),
                    false => PluginError::NotFound(format!("node {}", node.id.0)),
                });
            }
            let updated = conn.execute(
                "UPDATE nodes SET user_id = ?1, hostname = ?2, machine_key = ?3, node_key = ?4, \
                 disco_key = ?5, ipv4 = ?6, ipv6 = ?7, tags = ?8, endpoints = ?9, hostinfo = ?10, \
                 ephemeral = ?11, created_at = ?12, key_expiry = ?13, given_name = ?14, \
                 approved_routes = ?15, name_chosen = ?16, tags_given = ?17, cap_version = ?18, \
                 approved = ?19, paused_key_expiry = ?20 \
                 WHERE id = ?21",
                params![
                    c.user,
                    c.hostname,
                    c.machine_key,
                    c.node_key,
                    c.disco_key,
                    c.ipv4,
                    c.ipv6,
                    c.tags,
                    c.endpoints,
                    c.hostinfo,
                    c.ephemeral,
                    c.created_at,
                    c.key_expiry,
                    c.given_name,
                    c.approved_routes,
                    node.name_chosen,
                    node.tags_given,
                    node.cap_version,
                    c.approved,
                    node.paused_key_expiry.map(to_nanos).transpose()?,
                    node.id.0 as i64
                ],
            );
            match updated {
                Ok(0) => Err(PluginError::NotFound(format!("node {}", node.id.0))),
                Ok(_) => Ok(()),
                Err(e) if is_given_name_violation(&e) => Err(name_taken(&node.given_name)),
                Err(e) if is_address_violation(&e) => Err(address_taken()),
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
        self.with(move |conn| Ok(query_nodes(conn, "WHERE id = ?1", [id.0 as i64])?.pop()))
            .await
    }

    async fn nodes_by_machine_key(&self, key: &MachineKey) -> PluginResult<Vec<Node>> {
        let key = *key.as_bytes();
        self.with(move |conn| query_nodes(conn, "WHERE machine_key = ?1", [key]))
            .await
    }

    async fn node_by_node_key(&self, key: &NodeKey) -> PluginResult<Option<Node>> {
        let key = *key.as_bytes();
        self.with(move |conn| {
            let mut nodes = query_nodes(conn, "WHERE node_key = ?1", [key])?;
            nodes.truncate(1);
            Ok(nodes.pop())
        })
        .await
    }

    async fn list_nodes(&self) -> PluginResult<Vec<Node>> {
        self.with(|conn| query_nodes(conn, "", [])).await
    }

    async fn delete_node(&self, id: NodeId) -> PluginResult<bool> {
        self.with(move |conn| {
            conn.execute("DELETE FROM nodes WHERE id = ?1", [id.0 as i64])
                .map(|deleted| deleted > 0)
                .map_err(backend)
        })
        .await
    }

    async fn create_auth_key(&self, new: NewAuthKey) -> PluginResult<AuthKey> {
        self.with(move |conn| {
            let tags = to_json("tags", &new.tags)?;
            let created_at = to_nanos(new.created_at)?;
            let expires_at = new.expires_at.map(to_nanos).transpose()?;
            // A savepoint, not a transaction: this may run inside one.
            let tx = conn.savepoint().map_err(backend)?;
            check_owner(&tx, "pre-auth key", new.user, &new.tags)?;
            let (created_by, created_by_client) = match new.created_by {
                Actor::Admin => (None, None),
                Actor::User(creator) if user_exists(&tx, creator)? => {
                    (Some(creator.0 as i64), None)
                }
                Actor::User(creator) => {
                    return Err(PluginError::NotFound(format!("user {}", creator.0)));
                }
                Actor::OAuthClient(creator) if oauth_client_exists(&tx, creator)? => {
                    (None, Some(creator.0 as i64))
                }
                Actor::OAuthClient(creator) => {
                    return Err(PluginError::NotFound(format!("OAuth client {}", creator.0)));
                }
            };
            let inserted = tx.execute(
                "INSERT INTO auth_keys (prefix, secret_hash, user_id, reusable, ephemeral, used, \
                 tags, created_at, expires_at, created_by, created_by_client, description, \
                 preapproved) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    new.prefix,
                    new.secret_hash,
                    new.user.map(|user| user.0 as i64),
                    new.reusable,
                    new.ephemeral,
                    tags,
                    created_at,
                    expires_at,
                    created_by,
                    created_by_client,
                    new.description,
                    new.preapproved
                ],
            );
            match inserted {
                Ok(_) => {}
                Err(e) if is_unique_violation(&e) => {
                    return Err(PluginError::Conflict("auth key prefix exists".into()));
                }
                Err(e) => return Err(backend(e)),
            }
            let id = AuthKeyId(tx.last_insert_rowid() as u64);
            tx.commit().map_err(backend)?;
            Ok(AuthKey {
                id,
                prefix: new.prefix,
                secret_hash: new.secret_hash,
                user: new.user,
                created_by: new.created_by,
                reusable: new.reusable,
                ephemeral: new.ephemeral,
                used: false,
                tags: new.tags,
                created_at: new.created_at,
                expires_at: new.expires_at,
                preapproved: new.preapproved,
                description: new.description,
            })
        })
        .await
    }

    async fn auth_key_by_prefix(&self, prefix: &str) -> PluginResult<Option<AuthKey>> {
        let prefix = prefix.to_owned();
        self.with(move |conn| Ok(query_auth_keys(conn, "WHERE prefix = ?1", [&prefix])?.pop()))
            .await
    }

    async fn list_auth_keys(&self) -> PluginResult<Vec<AuthKey>> {
        self.with(|conn| query_auth_keys(conn, "", [])).await
    }

    async fn mark_auth_key_used(&self, id: AuthKeyId) -> PluginResult<bool> {
        self.with(move |conn| {
            // One statement, so the check and the write cannot be split.
            let changed = conn
                .execute(
                    "UPDATE auth_keys SET used = 1 WHERE id = ?1 AND used = 0",
                    [id.0 as i64],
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

    async fn create_oauth_client(&self, new: NewOAuthClient) -> PluginResult<OAuthClient> {
        self.with(move |conn| {
            let inserted = conn.execute(
                "INSERT INTO oauth_clients (client_id, secret_hash, scopes, tags, description, \
                 created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    new.client_id,
                    new.secret_hash,
                    to_json("scopes", &new.scopes)?,
                    to_json("tags", &new.tags)?,
                    new.description,
                    to_nanos(new.created_at)?
                ],
            );
            match inserted {
                Ok(_) => {}
                Err(e) if is_unique_violation(&e) => {
                    return Err(PluginError::Conflict("OAuth client id exists".into()));
                }
                Err(e) => return Err(backend(e)),
            }
            Ok(OAuthClient {
                id: OAuthClientId(conn.last_insert_rowid() as u64),
                client_id: new.client_id,
                secret_hash: new.secret_hash,
                scopes: new.scopes,
                tags: new.tags,
                description: new.description,
                created_at: new.created_at,
            })
        })
        .await
    }

    async fn get_oauth_client(&self, id: OAuthClientId) -> PluginResult<Option<OAuthClient>> {
        self.with(move |conn| Ok(query_oauth_clients(conn, "WHERE id = ?1", [id.0 as i64])?.pop()))
            .await
    }

    async fn oauth_client_by_client_id(
        &self,
        client_id: &str,
    ) -> PluginResult<Option<OAuthClient>> {
        let client_id = client_id.to_owned();
        self.with(move |conn| {
            Ok(query_oauth_clients(conn, "WHERE client_id = ?1", [&client_id])?.pop())
        })
        .await
    }

    async fn list_oauth_clients(&self) -> PluginResult<Vec<OAuthClient>> {
        self.with(|conn| query_oauth_clients(conn, "", [])).await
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
            let inserted = tx.execute(
                "INSERT INTO api_tokens (prefix, secret_hash, client, scopes, tags, created_at, \
                 expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    token.prefix,
                    token.secret_hash,
                    token.client.0 as i64,
                    to_json("scopes", &token.scopes)?,
                    to_json("tags", &token.tags)?,
                    to_nanos(token.created_at)?,
                    to_nanos(token.expires_at)?
                ],
            );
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
        self.with(move |conn| {
            type Raw = (String, Vec<u8>, i64, String, String, i64, i64);
            let raw: Option<Raw> = conn
                .query_row(
                    "SELECT prefix, secret_hash, client, scopes, tags, created_at, expires_at \
                     FROM api_tokens WHERE prefix = ?1",
                    [&prefix],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                        ))
                    },
                )
                .optional()
                .map_err(backend)?;
            let Some((prefix, secret_hash, client, scopes, tags, created_at, expires_at)) = raw
            else {
                return Ok(None);
            };
            Ok(Some(ApiToken {
                prefix,
                secret_hash: key32("token hash", secret_hash)?,
                client: OAuthClientId(client as u64),
                scopes: serde_json::from_str(&scopes).map_err(|e| corrupt("scopes", e))?,
                tags: serde_json::from_str(&tags).map_err(|e| corrupt("tags", e))?,
                created_at: from_nanos(created_at),
                expires_at: from_nanos(expires_at),
            }))
        })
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
            let inserted = conn.execute(
                "INSERT INTO personal_tokens (prefix, secret_hash, user_id, description, \
                 created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    token.prefix,
                    token.secret_hash,
                    token.user.0 as i64,
                    token.description,
                    to_nanos(token.created_at)?,
                    to_nanos(token.expires_at)?
                ],
            );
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
        self.with(move |conn| {
            let mut found = personal_tokens(conn, "WHERE prefix = ?1", [&prefix])?;
            Ok(found.pop())
        })
        .await
    }

    async fn list_personal_tokens(&self) -> PluginResult<Vec<PersonalToken>> {
        self.with(|conn| personal_tokens(conn, "ORDER BY created_at, prefix", []))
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

    async fn put_ssh_check_proof(&self, proof: SshCheckProof) -> PluginResult<()> {
        self.with(move |conn| {
            let key_expiry = proof.key_expiry.map(to_nanos).transpose()?;
            let for_every_device = proof.for_every_device.map(to_nanos).transpose()?;
            let period = i64::try_from(proof.period.as_nanos()).map_err(|_| {
                PluginError::Invalid(format!("a period of {:?} is too long", proof.period))
            })?;
            let put = conn.execute(
                "INSERT OR REPLACE INTO ssh_check_proofs
                     (source, destination, user_id, node_key, key_expiry, proved_at,
                      period, for_every_device_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    proof.source.0 as i64,
                    proof.destination.0 as i64,
                    proof.user.0 as i64,
                    proof.node_key.as_bytes().as_slice(),
                    key_expiry,
                    to_nanos(proof.at)?,
                    period,
                    for_every_device,
                ],
            );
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
        self.with(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT destination, user_id, node_key, key_expiry, proved_at,
                            for_every_device_at, period
                     FROM ssh_check_proofs WHERE source = ?1 ORDER BY destination",
                )
                .map_err(backend)?;
            let rows = stmt
                .query_map([source.0 as i64], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                })
                .map_err(backend)?;
            let mut proofs = Vec::new();
            for row in rows {
                let (destination, user, node_key, key_expiry, at, for_every_device, period) =
                    row.map_err(backend)?;
                proofs.push(SshCheckProof {
                    source,
                    destination: NodeId(destination as u64),
                    user: UserId(user as u64),
                    node_key: NodeKey::from_bytes(key32("node key", node_key)?),
                    key_expiry: key_expiry.map(from_nanos),
                    at: from_nanos(at),
                    period: Duration::from_nanos(period.unsigned_abs()),
                    for_every_device: for_every_device.map(from_nanos),
                });
            }
            Ok(proofs)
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

    async fn create_web_session(&self, new: NewWebSession) -> PluginResult<WebSession> {
        self.with(move |conn| {
            let created = to_nanos(new.created_at)?;
            let inserted = conn.execute(
                "INSERT INTO web_sessions (user_id, token_hash, created_at, expires_at, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?3)",
                params![
                    new.user.0 as i64,
                    new.token_hash.as_slice(),
                    created,
                    to_nanos(new.expires_at)?,
                ],
            );
            match inserted {
                Ok(_) => Ok(WebSession {
                    id: WebSessionId(conn.last_insert_rowid() as u64),
                    user: new.user,
                    token_hash: new.token_hash,
                    created_at: from_nanos(created),
                    expires_at: new.expires_at,
                    last_seen: from_nanos(created),
                }),
                Err(e) if is_foreign_key_violation(&e) => {
                    Err(PluginError::NotFound(format!("user {}", new.user.0)))
                }
                Err(e) if is_unique_violation(&e) => {
                    Err(PluginError::Conflict("session token in use".into()))
                }
                Err(e) => Err(backend(e)),
            }
        })
        .await
    }

    async fn web_session_by_token_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> PluginResult<Option<WebSession>> {
        let token_hash = *token_hash;
        self.with(move |conn| {
            let mut found = web_sessions(conn, "WHERE token_hash = ?1", [token_hash.as_slice()])?;
            Ok(found.pop())
        })
        .await
    }

    async fn list_web_sessions(&self) -> PluginResult<Vec<WebSession>> {
        self.with(|conn| web_sessions(conn, "ORDER BY id", []))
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
        self.with(|conn| {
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
        self.with(|conn| counter(conn, POLICY_VERSION)).await
    }

    async fn tailnet_settings(&self) -> PluginResult<TailnetSettings> {
        self.with(|conn| {
            let row = conn
                .query_row(
                    "SELECT device_approval, dns FROM tailnet_settings WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get::<_, String>(1)?)),
                )
                .optional()
                .map_err(backend)?;
            let Some((device_approval, dns)) = row else {
                return Ok(TailnetSettings::default());
            };
            Ok(TailnetSettings {
                device_approval,
                dns: serde_json::from_str(&dns).map_err(|e| corrupt("dns settings", e))?,
            })
        })
        .await
    }

    async fn set_tailnet_settings(&self, settings: &TailnetSettings) -> PluginResult<()> {
        let settings = settings.clone();
        self.with(move |conn| {
            conn.execute(
                "INSERT INTO tailnet_settings (id, device_approval, dns) VALUES (1, ?1, ?2)
                 ON CONFLICT (id) DO UPDATE SET device_approval = excluded.device_approval,
                                                dns = excluded.dns",
                params![
                    settings.device_approval,
                    to_json("dns settings", &settings.dns)?
                ],
            )
            .map_err(backend)?;
            Ok(())
        })
        .await
    }

    async fn generation(&self) -> PluginResult<u64> {
        self.with(|conn| counter(conn, GENERATION)).await
    }

    async fn bump_generation(&self) -> PluginResult<u64> {
        self.with(|conn| count_up(conn, GENERATION)).await
    }
}

#[async_trait]
impl Transaction for SqliteStore {
    async fn commit(mut self: Box<Self>) -> PluginResult<()> {
        if self.tx.is_none() {
            return Err(PluginError::Invalid("not a transaction".into()));
        }
        // On failure the transaction is still open and Drop rolls it back.
        self.with(|conn| conn.execute_batch("COMMIT").map_err(backend))
            .await?;
        self.tx = None;
        Ok(())
    }
}

impl Drop for SqliteStore {
    /// An open transaction that was not committed is rolled back, after
    /// any statement of it that is still on its way. The gate is released
    /// only afterwards, so no other call can run inside the abandoned
    /// transaction.
    fn drop(&mut self) {
        let Some(gate) = self.tx.take() else {
            return;
        };
        // If the thread is gone so is the connection, and the transaction
        // with it.
        let _ = self.send(Box::new(move |conn| {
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

#[cfg(test)]
mod tests;

//! Schema migrations. The database records how many have been applied in
//! SQLite's `user_version`; opening applies the rest, each in its own
//! transaction.
//!
//! Migrations are append-only: never edit one that has been released, add
//! a new one. Times are nanoseconds since the Unix epoch, keys are their
//! 32 raw bytes, and sets and lists are JSON arrays.

use rusqlite::Connection;
use rustscale_plugin_api::{PluginError, PluginResult};

use crate::backend;

pub(crate) const MIGRATIONS: &[&str] = &[
    // 1: users, nodes and pre-auth keys.
    //
    // AUTOINCREMENT keeps ids of deleted rows from being handed out again.
    "CREATE TABLE users (
        id   INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE
    ) STRICT;

    CREATE TABLE nodes (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id     INTEGER NOT NULL REFERENCES users(id),
        hostname    TEXT NOT NULL,
        machine_key BLOB NOT NULL UNIQUE CHECK (length(machine_key) = 32),
        node_key    BLOB NOT NULL CHECK (length(node_key) = 32),
        disco_key   BLOB CHECK (disco_key IS NULL OR length(disco_key) = 32),
        ipv4        TEXT,
        ipv6        TEXT,
        tags        TEXT NOT NULL,
        endpoints   TEXT NOT NULL,
        hostinfo    TEXT,
        ephemeral   INTEGER NOT NULL CHECK (ephemeral IN (0, 1)),
        created_at  INTEGER NOT NULL,
        key_expiry  INTEGER
    ) STRICT;
    CREATE INDEX nodes_by_node_key ON nodes(node_key);

    CREATE TABLE auth_keys (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        prefix      TEXT NOT NULL UNIQUE,
        secret_hash BLOB NOT NULL CHECK (length(secret_hash) = 32),
        user_id     INTEGER NOT NULL REFERENCES users(id),
        reusable    INTEGER NOT NULL CHECK (reusable IN (0, 1)),
        ephemeral   INTEGER NOT NULL CHECK (ephemeral IN (0, 1)),
        used        INTEGER NOT NULL CHECK (used IN (0, 1)),
        tags        TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        expires_at  INTEGER
    ) STRICT;",
    // 2: the tailnet policy file. At most one row; no row means no policy
    // has been set.
    "CREATE TABLE policy (
        id   INTEGER PRIMARY KEY CHECK (id = 1),
        text TEXT NOT NULL
    ) STRICT;",
    // 3: the DNS label each node is known by, unique among nodes. Nodes
    // from before are named by `name_existing_nodes`, which then adds the
    // unique index.
    "ALTER TABLE nodes ADD COLUMN given_name TEXT NOT NULL DEFAULT '';",
    // 4: users from an identity provider. They are identified by the
    // provider's issuer and its subject for them, as two columns that are
    // unique as a pair, so names are unique among local users only. SQLite
    // cannot drop the UNIQUE on users.name in place: the table is rebuilt,
    // keeping every id and the AUTOINCREMENT counter.
    "CREATE TABLE users_new (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        name            TEXT NOT NULL,
        issuer          TEXT,
        subject         TEXT,
        display_name    TEXT,
        email           TEXT,
        profile_pic_url TEXT,
        UNIQUE (issuer, subject),
        CHECK ((issuer IS NULL) = (subject IS NULL))
    ) STRICT;
    INSERT INTO users_new (id, name) SELECT id, name FROM users;
    DELETE FROM sqlite_sequence WHERE name = 'users_new';
    INSERT INTO sqlite_sequence (name, seq)
        SELECT 'users_new', seq FROM sqlite_sequence WHERE name = 'users';
    DROP TABLE users;
    ALTER TABLE users_new RENAME TO users;
    CREATE UNIQUE INDEX users_local_name ON users(name) WHERE issuer IS NULL;",
    // 5: counters the store keeps: the policy's version and the tailnet
    // generation. A counter without a row is 0. A policy set before
    // versions existed counts as the first.
    "CREATE TABLE counters (
        name  TEXT PRIMARY KEY,
        value INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
    INSERT INTO counters (name, value)
        SELECT 'policy_version', 1 WHERE EXISTS (SELECT 1 FROM policy);",
    // 6: no two nodes share an address. Until now only the server's own
    // locking kept them apart.
    "CREATE UNIQUE INDEX nodes_by_ipv4 ON nodes(ipv4) WHERE ipv4 IS NOT NULL;
    CREATE UNIQUE INDEX nodes_by_ipv6 ON nodes(ipv6) WHERE ipv6 IS NOT NULL;",
    // 7: the routes each node is approved to serve, as a JSON list of
    // prefixes. Nodes from before have none.
    "ALTER TABLE nodes ADD COLUMN approved_routes TEXT NOT NULL DEFAULT '[]';",
    // 8: a machine may hold several nodes, one for each user who logged
    // in on it, so its key is no longer unique. SQLite cannot drop the
    // UNIQUE on nodes.machine_key in place: the table is rebuilt, keeping
    // every id and the AUTOINCREMENT counter, and its indexes with it.
    "CREATE TABLE nodes_new (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id     INTEGER NOT NULL REFERENCES users(id),
        hostname    TEXT NOT NULL,
        machine_key BLOB NOT NULL CHECK (length(machine_key) = 32),
        node_key    BLOB NOT NULL CHECK (length(node_key) = 32),
        disco_key   BLOB CHECK (disco_key IS NULL OR length(disco_key) = 32),
        ipv4        TEXT,
        ipv6        TEXT,
        tags        TEXT NOT NULL,
        endpoints   TEXT NOT NULL,
        hostinfo    TEXT,
        ephemeral   INTEGER NOT NULL CHECK (ephemeral IN (0, 1)),
        created_at  INTEGER NOT NULL,
        key_expiry  INTEGER,
        given_name  TEXT NOT NULL DEFAULT '',
        approved_routes TEXT NOT NULL DEFAULT '[]'
    ) STRICT;
    INSERT INTO nodes_new (id, user_id, hostname, machine_key, node_key, disco_key, ipv4,
                           ipv6, tags, endpoints, hostinfo, ephemeral, created_at,
                           key_expiry, given_name, approved_routes)
        SELECT id, user_id, hostname, machine_key, node_key, disco_key, ipv4, ipv6, tags,
               endpoints, hostinfo, ephemeral, created_at, key_expiry, given_name,
               approved_routes
        FROM nodes;
    DELETE FROM sqlite_sequence WHERE name = 'nodes_new';
    INSERT INTO sqlite_sequence (name, seq)
        SELECT 'nodes_new', seq FROM sqlite_sequence WHERE name = 'nodes';
    DROP TABLE nodes;
    ALTER TABLE nodes_new RENAME TO nodes;
    CREATE INDEX nodes_by_node_key ON nodes(node_key);
    CREATE INDEX nodes_by_machine_key ON nodes(machine_key);
    CREATE UNIQUE INDEX nodes_by_given_name ON nodes(given_name);
    CREATE UNIQUE INDEX nodes_by_ipv4 ON nodes(ipv4) WHERE ipv4 IS NOT NULL;
    CREATE UNIQUE INDEX nodes_by_ipv6 ON nodes(ipv6) WHERE ipv6 IS NOT NULL;",
    // 9: a role for every user, and for every key the user who created
    // it. Null is the server's administrator, who made every key so far.
    "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'member';
    ALTER TABLE auth_keys ADD COLUMN created_by INTEGER REFERENCES users(id);",
    // 10: whether an administrator chose a node's name, which then stops
    // following the device's hostname, and whether one gave it its
    // tags after a login. No node from before had either done to it.
    "ALTER TABLE nodes ADD COLUMN name_chosen INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE nodes ADD COLUMN tags_given INTEGER NOT NULL DEFAULT 0;",
    // 11: when the person behind a node last proved who they are for an
    // SSH check rule, for each device they did it for, and what the node
    // was then.
    "CREATE TABLE ssh_check_proofs (
        source      INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
        destination INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
        user_id     INTEGER NOT NULL,
        node_key    BLOB NOT NULL CHECK (length(node_key) = 32),
        key_expiry  INTEGER,
        proved_at   INTEGER NOT NULL,
        period      INTEGER NOT NULL CHECK (period >= 0),
        for_every_device_at INTEGER,
        PRIMARY KEY (source, destination)
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX ssh_check_proofs_by_destination ON ssh_check_proofs(destination);",
    // 12: a tagged node, and a pre-auth key that gives tags, may belong
    // to no user. SQLite cannot drop the NOT NULL on `user_id` in place:
    // both tables are rebuilt, keeping every id and the AUTOINCREMENT
    // counters, and their indexes with them. One with neither a user
    // nor tags is refused.
    "CREATE TABLE nodes_new (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id     INTEGER REFERENCES users(id),
        hostname    TEXT NOT NULL,
        machine_key BLOB NOT NULL CHECK (length(machine_key) = 32),
        node_key    BLOB NOT NULL CHECK (length(node_key) = 32),
        disco_key   BLOB CHECK (disco_key IS NULL OR length(disco_key) = 32),
        ipv4        TEXT,
        ipv6        TEXT,
        tags        TEXT NOT NULL,
        endpoints   TEXT NOT NULL,
        hostinfo    TEXT,
        ephemeral   INTEGER NOT NULL CHECK (ephemeral IN (0, 1)),
        created_at  INTEGER NOT NULL,
        key_expiry  INTEGER,
        given_name  TEXT NOT NULL DEFAULT '',
        approved_routes TEXT NOT NULL DEFAULT '[]',
        name_chosen INTEGER NOT NULL DEFAULT 0,
        tags_given  INTEGER NOT NULL DEFAULT 0,
        CHECK (user_id IS NOT NULL OR tags <> '[]')
    ) STRICT;
    INSERT INTO nodes_new (id, user_id, hostname, machine_key, node_key, disco_key, ipv4,
                           ipv6, tags, endpoints, hostinfo, ephemeral, created_at,
                           key_expiry, given_name, approved_routes, name_chosen, tags_given)
        SELECT id, user_id, hostname, machine_key, node_key, disco_key, ipv4, ipv6, tags,
               endpoints, hostinfo, ephemeral, created_at, key_expiry, given_name,
               approved_routes, name_chosen, tags_given
        FROM nodes;
    DELETE FROM sqlite_sequence WHERE name = 'nodes_new';
    INSERT INTO sqlite_sequence (name, seq)
        SELECT 'nodes_new', seq FROM sqlite_sequence WHERE name = 'nodes';
    DROP TABLE nodes;
    ALTER TABLE nodes_new RENAME TO nodes;
    CREATE INDEX nodes_by_node_key ON nodes(node_key);
    CREATE INDEX nodes_by_machine_key ON nodes(machine_key);
    CREATE UNIQUE INDEX nodes_by_given_name ON nodes(given_name);
    CREATE UNIQUE INDEX nodes_by_ipv4 ON nodes(ipv4) WHERE ipv4 IS NOT NULL;
    CREATE UNIQUE INDEX nodes_by_ipv6 ON nodes(ipv6) WHERE ipv6 IS NOT NULL;

    CREATE TABLE auth_keys_new (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        prefix      TEXT NOT NULL UNIQUE,
        secret_hash BLOB NOT NULL CHECK (length(secret_hash) = 32),
        user_id     INTEGER REFERENCES users(id),
        reusable    INTEGER NOT NULL CHECK (reusable IN (0, 1)),
        ephemeral   INTEGER NOT NULL CHECK (ephemeral IN (0, 1)),
        used        INTEGER NOT NULL CHECK (used IN (0, 1)),
        tags        TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        expires_at  INTEGER,
        created_by  INTEGER REFERENCES users(id),
        CHECK (user_id IS NOT NULL OR tags <> '[]')
    ) STRICT;
    INSERT INTO auth_keys_new (id, prefix, secret_hash, user_id, reusable, ephemeral, used,
                               tags, created_at, expires_at, created_by)
        SELECT id, prefix, secret_hash, user_id, reusable, ephemeral, used, tags,
               created_at, expires_at, created_by
        FROM auth_keys;
    DELETE FROM sqlite_sequence WHERE name = 'auth_keys_new';
    INSERT INTO sqlite_sequence (name, seq)
        SELECT 'auth_keys_new', seq FROM sqlite_sequence WHERE name = 'auth_keys';
    DROP TABLE auth_keys;
    ALTER TABLE auth_keys_new RENAME TO auth_keys;",
    // 13: OAuth clients of the API and the access tokens they are
    // given, and for each pre-auth key the client that created it, if
    // one did, and what its creator wrote about it. Deleting a client
    // deletes its tokens and the keys it created.
    "CREATE TABLE oauth_clients (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        client_id   TEXT NOT NULL UNIQUE,
        secret_hash BLOB NOT NULL CHECK (length(secret_hash) = 32),
        scopes      TEXT NOT NULL,
        tags        TEXT NOT NULL,
        description TEXT NOT NULL,
        created_at  INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE api_tokens (
        prefix      TEXT PRIMARY KEY,
        secret_hash BLOB NOT NULL CHECK (length(secret_hash) = 32),
        client      INTEGER NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
        scopes      TEXT NOT NULL,
        tags        TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        expires_at  INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX api_tokens_by_client ON api_tokens(client);
    CREATE INDEX api_tokens_by_expiry ON api_tokens(expires_at);
    ALTER TABLE auth_keys ADD COLUMN created_by_client INTEGER
        REFERENCES oauth_clients(id) ON DELETE CASCADE;
    ALTER TABLE auth_keys ADD COLUMN description TEXT NOT NULL DEFAULT '';",
    // 14: the capability version of each node's client, unknown until
    // the node next asks for a map.
    "ALTER TABLE nodes ADD COLUMN cap_version INTEGER;",
    // 15: whether a device is part of the tailnet or waits for an
    // administrator's approval, and whether a key approves the devices
    // that join with it. Every node from before was let in without
    // waiting and stays so; no key from before approves. With them, the
    // tailnet's settings, which say whether new devices wait: at most
    // one row, and no row means the defaults.
    "ALTER TABLE nodes ADD COLUMN approved INTEGER NOT NULL DEFAULT 1
        CHECK (approved IN (0, 1));
    ALTER TABLE auth_keys ADD COLUMN preapproved INTEGER NOT NULL DEFAULT 0
        CHECK (preapproved IN (0, 1));
    CREATE TABLE tailnet_settings (
        id              INTEGER PRIMARY KEY CHECK (id = 1),
        device_approval INTEGER NOT NULL DEFAULT 0 CHECK (device_approval IN (0, 1))
    ) STRICT;",
    // 16: when the key of a node whose key expiry is switched off was
    // to expire. It is not known for a node it was switched off for
    // before.
    "ALTER TABLE nodes ADD COLUMN paused_key_expiry INTEGER;",
    // 17: every user comes from a provider. Those an administrator
    // created, who had none, come from `local`, which knows them by
    // their id. SQLite cannot make a column NOT NULL in place: the table
    // is rebuilt, keeping every id and the AUTOINCREMENT counter.
    "CREATE TABLE users_new (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        name            TEXT NOT NULL,
        issuer          TEXT NOT NULL,
        subject         TEXT NOT NULL,
        display_name    TEXT,
        email           TEXT,
        profile_pic_url TEXT,
        role            TEXT NOT NULL DEFAULT 'member',
        UNIQUE (issuer, subject)
    ) STRICT;
    INSERT INTO users_new (id, name, issuer, subject, display_name, email, profile_pic_url,
                           role)
        SELECT id, name, coalesce(issuer, 'local'), coalesce(subject, CAST(id AS TEXT)),
               display_name, email, profile_pic_url, role
        FROM users;
    DELETE FROM sqlite_sequence WHERE name = 'users_new';
    INSERT INTO sqlite_sequence (name, seq)
        SELECT 'users_new', seq FROM sqlite_sequence WHERE name = 'users';
    DROP TABLE users;
    ALTER TABLE users_new RENAME TO users;
    CREATE UNIQUE INDEX users_local_name ON users(name) WHERE issuer = 'local';",
    // 18: the browsers signed in to the admin console. Only the hash of
    // a session's token is kept. Never reusing an id keeps a revoked
    // session's id from naming a later one.
    "CREATE TABLE web_sessions (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        last_seen  INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX web_sessions_by_user ON web_sessions(user_id);",
    // 19: the personal access tokens of the API. Only the hash of a
    // token's secret is kept. A token goes with its user.
    "CREATE TABLE personal_tokens (
        prefix      TEXT PRIMARY KEY,
        secret_hash BLOB NOT NULL CHECK (length(secret_hash) = 32),
        user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        description TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        expires_at  INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX personal_tokens_by_user ON personal_tokens(user_id);",
    // 20: when a user was created. Not known of those already there.
    "ALTER TABLE users ADD COLUMN created_at INTEGER;",
    // 21: the DNS settings chosen while the server runs, as a JSON
    // object with the ones that were.
    "ALTER TABLE tailnet_settings ADD COLUMN dns TEXT NOT NULL DEFAULT '{}';",
    // 22: when a single-use key was spent, in place of whether it was.
    // For those already spent the creation stands in, the only time known.
    "ALTER TABLE auth_keys ADD COLUMN used_at INTEGER;
    UPDATE auth_keys SET used_at = created_at WHERE used = 1;
    ALTER TABLE auth_keys DROP COLUMN used;",
    // 23: when a key was revoked.
    "ALTER TABLE auth_keys ADD COLUMN revoked_at INTEGER;",
    // 24: DNS zones: those there are, as a JSON list, and the one each
    // node is in, empty for none. A name is now unique within its zone.
    "ALTER TABLE tailnet_settings ADD COLUMN zones TEXT NOT NULL DEFAULT '[]';
    ALTER TABLE nodes ADD COLUMN zone TEXT NOT NULL DEFAULT '';
    DROP INDEX nodes_by_given_name;
    CREATE UNIQUE INDEX nodes_by_given_name ON nodes(zone, given_name);",
    // 25: when a node was last connected and a user last here. Not known
    // from before.
    "ALTER TABLE nodes ADD COLUMN last_seen INTEGER;
    ALTER TABLE users ADD COLUMN last_seen INTEGER;",
    // 26: the DNS zone a key places its devices in, empty for none.
    "ALTER TABLE auth_keys ADD COLUMN zone TEXT NOT NULL DEFAULT '';",
    // 27: the audit log: who changed what, and when. A record names its
    // actor without referring to it, so that it outlives the user or
    // the OAuth client.
    "CREATE TABLE audit_records (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        at           INTEGER NOT NULL,
        actor_user   INTEGER,
        actor_client INTEGER,
        actor_name   TEXT NOT NULL,
        action       TEXT NOT NULL,
        target       TEXT NOT NULL,
        details      TEXT NOT NULL
    ) STRICT;
    CREATE INDEX audit_records_by_time ON audit_records(at);",
];

/// The schema version whose migration is finished by `name_existing_nodes`.
const GIVEN_NAMES_VERSION: usize = 3;

/// Give every node from before given names one: the oldest node of a
/// hostname keeps it, and the others get the lowest free `-1`, `-2`, ...
/// appended, shortened to fit a DNS label. Hostnames are all kept before
/// any suffix is chosen, so unlike nodes registering one after another,
/// a later device really called `laptop-1` keeps that name. Whatever the
/// hostnames are, the names come out distinct, so the unique index that
/// follows cannot fail.
///
/// Hostnames stored by earlier versions may end in a hyphen, having been
/// cut to length after trimming; a name does not.
fn name_existing_nodes(conn: &Connection) -> PluginResult<()> {
    let nodes: Vec<(i64, String)> = {
        let mut stmt = conn
            .prepare("SELECT id, hostname FROM nodes ORDER BY id")
            .map_err(backend)?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(backend)?;
        rows.collect::<Result<_, _>>().map_err(backend)?
    };
    // Hostnames first, so a device really called `laptop-1` keeps that
    // name rather than losing it to the second `laptop`.
    let mut taken = std::collections::HashSet::new();
    let mut unnamed = Vec::new();
    for (id, hostname) in &nodes {
        let label = match hostname.trim_end_matches('-') {
            "" => "node",
            label => label,
        };
        if taken.insert(label.to_owned()) {
            set_given_name(conn, *id, label)?;
        } else {
            unnamed.push((*id, label));
        }
    }
    for (id, hostname) in unnamed {
        let name = (1u64..)
            .map(|n| {
                let suffix = format!("-{n}");
                let stem: String = hostname.chars().take(63 - suffix.len()).collect();
                format!("{}{suffix}", stem.trim_end_matches('-'))
            })
            .find(|name| !taken.contains(name))
            .expect("fewer nodes than integers");
        set_given_name(conn, id, &name)?;
        taken.insert(name);
    }
    conn.execute_batch("CREATE UNIQUE INDEX nodes_by_given_name ON nodes(given_name);")
        .map_err(backend)
}

fn set_given_name(conn: &Connection, id: i64, name: &str) -> PluginResult<()> {
    conn.execute(
        "UPDATE nodes SET given_name = ?1 WHERE id = ?2",
        rusqlite::params![name, id],
    )
    .map(drop)
    .map_err(backend)
}

fn version(conn: &Connection) -> PluginResult<usize> {
    let v: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(backend)?;
    usize::try_from(v).map_err(|_| PluginError::Invalid(format!("schema version {v}")))
}

/// Bring the schema up to date. Refuses a database written by a newer
/// rustscale, whose schema this version does not understand.
pub(crate) fn migrate(conn: &mut Connection, migrations: &[&str]) -> PluginResult<()> {
    let current = version(conn)?;
    if current > migrations.len() {
        return Err(PluginError::Invalid(format!(
            "database schema version {current} is newer than this rustscale supports ({}); \
             upgrade rustscale or restore an older backup",
            migrations.len()
        )));
    }
    if current == migrations.len() {
        return Ok(());
    }
    // Rebuilding a table that others reference only works with foreign
    // keys off, and the setting cannot change inside a transaction. Each
    // migration instead proves, before it commits, that it left no row
    // pointing at nothing.
    let enforced: bool = conn
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .map_err(backend)?;
    conn.pragma_update(None, "foreign_keys", false)
        .map_err(backend)?;
    let result = apply(conn, migrations, current);
    conn.pragma_update(None, "foreign_keys", enforced)
        .map_err(backend)?;
    result
}

fn apply(conn: &mut Connection, migrations: &[&str], current: usize) -> PluginResult<()> {
    for (index, sql) in migrations.iter().enumerate().skip(current) {
        let tx = conn.transaction().map_err(backend)?;
        tx.execute_batch(sql).map_err(backend)?;
        if index + 1 == GIVEN_NAMES_VERSION {
            name_existing_nodes(&tx)?;
        }
        let dangling = tx
            .prepare("PRAGMA foreign_key_check")
            .and_then(|mut stmt| stmt.exists([]))
            .map_err(backend)?;
        if dangling {
            return Err(PluginError::Invalid(format!(
                "schema migration {} would leave rows referencing missing rows",
                index + 1
            )));
        }
        tx.pragma_update(None, "user_version", (index + 1) as i64)
            .map_err(backend)?;
        tx.commit().map_err(backend)?;
        tracing::info!(version = index + 1, "database schema migrated");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tables(conn: &Connection) -> Vec<String> {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn migrations_apply_once_and_in_order() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        assert_eq!(version(&conn).unwrap(), MIGRATIONS.len());
        assert_eq!(
            tables(&conn),
            [
                "api_tokens",
                "audit_records",
                "auth_keys",
                "counters",
                "nodes",
                "oauth_clients",
                "personal_tokens",
                "policy",
                "ssh_check_proofs",
                "tailnet_settings",
                "users",
                "web_sessions"
            ]
        );
        // Running again changes nothing (and would fail on CREATE TABLE if it did).
        migrate(&mut conn, MIGRATIONS).unwrap();

        // A later release adds a migration: only the new one runs.
        let mut next = MIGRATIONS.to_vec();
        next.push("CREATE TABLE extra (id INTEGER PRIMARY KEY) STRICT;");
        migrate(&mut conn, &next).unwrap();
        assert_eq!(version(&conn).unwrap(), next.len());
        assert!(tables(&conn).contains(&"extra".to_owned()));
    }

    #[test]
    fn an_older_database_is_upgraded_and_keeps_its_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..1]).unwrap();
        conn.execute("INSERT INTO users (name) VALUES ('alice')", [])
            .unwrap();

        migrate(&mut conn, MIGRATIONS).unwrap();
        assert_eq!(version(&conn).unwrap(), MIGRATIONS.len());
        let name: String = conn
            .query_row("SELECT name FROM users", [], |row| row.get(0))
            .unwrap();
        assert_eq!(name, "alice");
        // The policy table arrived empty and holds at most one row.
        conn.execute("INSERT INTO policy (id, text) VALUES (1, '{}')", [])
            .unwrap();
        assert!(
            conn.execute("INSERT INTO policy (id, text) VALUES (2, '{}')", [])
                .is_err()
        );
    }

    #[test]
    fn a_policy_from_before_versions_counts_as_the_first() {
        let version = |conn: &Connection| {
            conn.query_row(
                "SELECT value FROM counters WHERE name = 'policy_version'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .ok()
        };

        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..4]).unwrap();
        conn.execute("INSERT INTO policy (id, text) VALUES (1, '{}')", [])
            .unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        assert_eq!(version(&conn), Some(1));

        // Without a policy there is nothing to count.
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..4]).unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        assert_eq!(version(&conn), None);
    }

    #[test]
    fn users_and_keys_from_before_roles_are_members_and_the_administrators() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..8]).unwrap();
        conn.execute("INSERT INTO users (name) VALUES ('alice')", [])
            .unwrap();
        conn.execute(
            "INSERT INTO auth_keys (prefix, secret_hash, user_id, reusable, ephemeral, used, \
             tags, created_at) VALUES ('abc', ?1, 1, 0, 0, 0, '[]', 0)",
            [[0u8; 32]],
        )
        .unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        let role: String = conn
            .query_row("SELECT role FROM users", [], |row| row.get(0))
            .unwrap();
        assert_eq!(role, "member");
        let creator: Option<i64> = conn
            .query_row("SELECT created_by FROM auth_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(creator, None);
    }

    #[test]
    fn nodes_from_before_unique_addresses_keep_theirs() {
        let insert = |conn: &Connection, key: u8, ipv4: Option<&str>| {
            conn.execute(
                "INSERT INTO nodes (user_id, hostname, given_name, machine_key, node_key, ipv4, \
                 tags, endpoints, ephemeral, created_at) \
                 VALUES (1, 'h', ?1, ?2, ?2, ?3, '[]', '[]', 0, 0)",
                rusqlite::params![format!("h{key}"), [key; 32], ipv4],
            )
        };
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..5]).unwrap();
        conn.execute("INSERT INTO users (name) VALUES ('alice')", [])
            .unwrap();
        insert(&conn, 1, Some("100.64.0.1")).unwrap();
        insert(&conn, 2, Some("100.64.0.2")).unwrap();
        // Nodes without an address do not count as sharing one.
        insert(&conn, 3, None).unwrap();
        insert(&conn, 4, None).unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();

        insert(&conn, 5, Some("100.64.0.1")).unwrap_err();
        insert(&conn, 5, Some("100.64.0.3")).unwrap();
        insert(&conn, 6, None).unwrap();
    }

    #[test]
    fn nodes_from_before_approved_routes_have_none() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..6]).unwrap();
        conn.execute_batch(
            "INSERT INTO users (name) VALUES ('alice');
             INSERT INTO nodes (user_id, hostname, given_name, machine_key, node_key, tags, \
                                endpoints, ephemeral, created_at) \
             VALUES (1, 'h', 'h', zeroblob(32), zeroblob(32), '[]', '[]', 0, 0);",
        )
        .unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        let routes: String = conn
            .query_row("SELECT approved_routes FROM nodes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(routes, "[]");
    }

    #[test]
    fn node_table_rebuild_keeps_rows_and_rules_and_lets_a_machine_hold_several() {
        let insert = |conn: &Connection, name: &str, machine: u8, node: u8, ipv4: &str| {
            conn.execute(
                "INSERT INTO nodes (user_id, hostname, given_name, machine_key, node_key, ipv4, \
                 tags, endpoints, ephemeral, created_at, key_expiry, approved_routes) \
                 VALUES (1, 'h', ?1, ?2, ?3, ?4, '[\"tag:a\"]', '[]', 1, 5, 6, \
                 '[\"10.0.0.0/8\"]')",
                rusqlite::params![name, [machine; 32], [node; 32], ipv4],
            )
        };
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        migrate(&mut conn, &MIGRATIONS[..7]).unwrap();
        conn.execute("INSERT INTO users (name) VALUES ('alice')", [])
            .unwrap();
        insert(&conn, "one", 1, 1, "100.64.0.1").unwrap();
        insert(&conn, "two", 2, 2, "100.64.0.2").unwrap();
        insert(&conn, "three", 3, 3, "100.64.0.3").unwrap();
        // One machine, one node, until now.
        insert(&conn, "four", 1, 4, "100.64.0.4").unwrap_err();
        // A node removed before the upgrade: its id stays retired.
        conn.execute("DELETE FROM nodes WHERE given_name = 'three'", [])
            .unwrap();
        let rows = |conn: &Connection| -> Vec<String> {
            conn.prepare(
                "SELECT id || ' ' || user_id || ' ' || hostname || ' ' || given_name || ' ' \
                 || hex(machine_key) || ' ' || hex(node_key) || ' ' || ipv4 || ' ' || tags \
                 || ' ' || endpoints || ' ' || ephemeral || ' ' || created_at || ' ' \
                 || key_expiry || ' ' || approved_routes FROM nodes ORDER BY id",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
        };
        let before = rows(&conn);
        assert_eq!(before.len(), 2);

        migrate(&mut conn, MIGRATIONS).unwrap();
        assert_eq!(rows(&conn), before);
        assert_eq!(
            tables(&conn),
            [
                "api_tokens",
                "audit_records",
                "auth_keys",
                "counters",
                "nodes",
                "oauth_clients",
                "personal_tokens",
                "policy",
                "ssh_check_proofs",
                "tailnet_settings",
                "users",
                "web_sessions"
            ]
        );

        // The machine's second node is taken now, with the next id.
        insert(&conn, "four", 1, 4, "100.64.0.4").unwrap();
        assert_eq!(conn.last_insert_rowid(), 4);
        // Names and addresses are still unique, users still have to exist.
        insert(&conn, "one", 5, 5, "100.64.0.5").unwrap_err();
        insert(&conn, "five", 5, 5, "100.64.0.1").unwrap_err();
        let orphan = conn.execute(
            "INSERT INTO nodes (user_id, hostname, given_name, machine_key, node_key, tags, \
             endpoints, ephemeral, created_at) \
             VALUES (9, 'h', 'six', zeroblob(32), zeroblob(32), '[]', '[]', 0, 0)",
            [],
        );
        assert!(orphan.is_err());
        // Lookups by either key use an index.
        for column in ["machine_key", "node_key"] {
            let plan: String = conn
                .query_row(
                    &format!(
                        "EXPLAIN QUERY PLAN SELECT id FROM nodes WHERE {column} = zeroblob(32)"
                    ),
                    [],
                    |r| r.get(3),
                )
                .unwrap();
            assert!(plan.contains(&format!("nodes_by_{column}")), "{plan}");
        }
    }

    #[test]
    fn nodes_and_keys_from_before_keep_their_users_and_new_ones_need_none() {
        let node = |conn: &Connection, user: Option<i64>, name: &str, byte: u8, tags: &str| {
            conn.execute(
                "INSERT INTO nodes (user_id, hostname, given_name, machine_key, node_key, \
                 tags, endpoints, ephemeral, created_at) \
                 VALUES (?1, 'h', ?2, ?3, ?3, ?4, '[]', 0, 5)",
                rusqlite::params![user, name, [byte; 32], tags],
            )
        };
        let key = |conn: &Connection, user: Option<i64>, prefix: &str, tags: &str| {
            let used = match conn.prepare("SELECT used FROM auth_keys") {
                Ok(_) => "used",
                Err(_) => "used_at",
            };
            conn.execute(
                &format!(
                    "INSERT INTO auth_keys (prefix, secret_hash, user_id, reusable, \
                     ephemeral, {used}, tags, created_at) \
                     VALUES (?1, zeroblob(32), ?2, 0, 0, 0, ?3, 0)"
                ),
                rusqlite::params![prefix, user, tags],
            )
        };
        let tagged = "[\"tag:a\"]";
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        migrate(&mut conn, &MIGRATIONS[..11]).unwrap();
        conn.execute_batch("INSERT INTO users (name) VALUES ('alice'), ('bob');")
            .unwrap();
        node(&conn, Some(1), "one", 1, "[]").unwrap();
        node(&conn, Some(2), "two", 2, tagged).unwrap();
        node(&conn, Some(1), "three", 3, "[]").unwrap();
        // Until now everything belonged to a user.
        node(&conn, None, "four", 4, tagged).unwrap_err();
        key(&conn, None, "k0", tagged).unwrap_err();
        key(&conn, Some(1), "k1", "[]").unwrap();
        key(&conn, Some(2), "k2", tagged).unwrap();
        // Rows removed before the upgrade: their ids stay retired.
        conn.execute_batch(
            "UPDATE nodes SET name_chosen = 1, tags_given = 1 WHERE id = 2;
             UPDATE auth_keys SET created_by = 1, used = 1, expires_at = 9 WHERE id = 2;
             INSERT INTO ssh_check_proofs
                 (source, destination, user_id, node_key, proved_at, period)
                 VALUES (1, 2, 1, zeroblob(32), 7, 8);
             DELETE FROM nodes WHERE id = 3;
             INSERT INTO auth_keys (prefix, secret_hash, user_id, reusable, ephemeral, used,
                 tags, created_at) VALUES ('k3', zeroblob(32), 1, 0, 0, 0, '[]', 0);
             DELETE FROM auth_keys WHERE id = 3;",
        )
        .unwrap();
        let rows = |conn: &Connection, sql: &str| -> Vec<String> {
            conn.prepare(sql)
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let nodes = "SELECT id || ' ' || user_id || ' ' || hostname || ' ' || given_name \
            || ' ' || hex(machine_key) || ' ' || hex(node_key) || ' ' || tags || ' ' \
            || endpoints || ' ' || ephemeral || ' ' || created_at || ' ' || approved_routes \
            || ' ' || name_chosen || ' ' || tags_given FROM nodes ORDER BY id";
        let keys = "SELECT id || ' ' || prefix || ' ' || hex(secret_hash) || ' ' || user_id \
            || ' ' || reusable || ' ' || ephemeral || ' ' || used || ' ' || tags || ' ' \
            || created_at || ' ' || ifnull(expires_at, '-') || ' ' || ifnull(created_by, '-') \
            FROM auth_keys ORDER BY id";
        let proofs = "SELECT source || ' ' || destination || ' ' || user_id || ' ' \
            || proved_at || ' ' || period FROM ssh_check_proofs";
        let before = (rows(&conn, nodes), rows(&conn, keys), rows(&conn, proofs));
        assert_eq!((before.0.len(), before.1.len(), before.2.len()), (2, 2, 1));

        migrate(&mut conn, MIGRATIONS).unwrap();
        let keys = keys.replace(" used ", " (used_at IS NOT NULL) ");
        let after = (rows(&conn, nodes), rows(&conn, &keys), rows(&conn, proofs));
        assert_eq!(after, before);
        assert_eq!(
            tables(&conn),
            [
                "api_tokens",
                "audit_records",
                "auth_keys",
                "counters",
                "nodes",
                "oauth_clients",
                "personal_tokens",
                "policy",
                "ssh_check_proofs",
                "tailnet_settings",
                "users",
                "web_sessions"
            ]
        );

        // What is tagged may belong to nobody now, with the next id.
        node(&conn, None, "four", 4, tagged).unwrap();
        assert_eq!(conn.last_insert_rowid(), 4);
        key(&conn, None, "k4", tagged).unwrap();
        assert_eq!(conn.last_insert_rowid(), 4);
        // Nothing belongs to nobody without tags, or to a missing user.
        node(&conn, None, "five", 5, "[]").unwrap_err();
        key(&conn, None, "k5", "[]").unwrap_err();
        node(&conn, Some(9), "five", 5, tagged).unwrap_err();
        key(&conn, Some(9), "k5", tagged).unwrap_err();
        conn.execute("UPDATE nodes SET user_id = NULL WHERE id = 1", [])
            .unwrap_err();
        // The other rules stand: names, addresses and prefixes are
        // unique, users with nodes or keys cannot go, and a node takes
        // its proofs with it.
        node(&conn, Some(1), "one", 6, "[]").unwrap_err();
        key(&conn, Some(1), "k1", "[]").unwrap_err();
        conn.execute("UPDATE nodes SET ipv4 = '100.64.0.1' WHERE id = 1", [])
            .unwrap();
        conn.execute("UPDATE nodes SET ipv4 = '100.64.0.1' WHERE id = 2", [])
            .unwrap_err();
        conn.execute("DELETE FROM users WHERE id = 2", [])
            .unwrap_err();
        conn.execute("DELETE FROM nodes WHERE id = 2", []).unwrap();
        assert!(rows(&conn, proofs).is_empty());
        for column in ["machine_key", "node_key"] {
            let plan: String = conn
                .query_row(
                    &format!(
                        "EXPLAIN QUERY PLAN SELECT id FROM nodes WHERE {column} = zeroblob(32)"
                    ),
                    [],
                    |r| r.get(3),
                )
                .unwrap();
            assert!(plan.contains(&format!("nodes_by_{column}")), "{plan}");
        }
    }

    #[test]
    fn nodes_from_before_client_versions_were_kept_have_none() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..13]).unwrap();
        conn.execute_batch(
            "INSERT INTO users (name) VALUES ('alice');
             INSERT INTO nodes (user_id, hostname, given_name, machine_key, node_key, tags, \
                                endpoints, ephemeral, created_at) \
             VALUES (1, 'h', 'h', zeroblob(32), zeroblob(32), '[]', '[]', 0, 0);",
        )
        .unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        let version: Option<u32> = conn
            .query_row("SELECT cap_version FROM nodes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, None);
    }

    #[test]
    fn devices_from_before_approval_existed_stay_approved_and_no_key_approves() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..14]).unwrap();
        conn.execute_batch(
            "INSERT INTO users (name) VALUES ('alice');
             INSERT INTO nodes (user_id, hostname, given_name, machine_key, node_key, tags, \
                                endpoints, ephemeral, created_at) \
             VALUES (1, 'h', 'h', zeroblob(32), zeroblob(32), '[]', '[]', 0, 0);
             INSERT INTO auth_keys (prefix, secret_hash, user_id, reusable, ephemeral, used, \
                                    tags, created_at) \
             VALUES ('p', zeroblob(32), 1, 1, 0, 0, '[]', 0);",
        )
        .unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        let approved: bool = conn
            .query_row("SELECT approved FROM nodes", [], |row| row.get(0))
            .unwrap();
        let preapproved: bool = conn
            .query_row("SELECT preapproved FROM auth_keys", [], |row| row.get(0))
            .unwrap();
        assert!(approved);
        assert!(!preapproved);
    }

    #[test]
    fn names_from_before_they_could_be_chosen_follow_the_hostname() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..9]).unwrap();
        conn.execute_batch(
            "INSERT INTO users (name) VALUES ('alice');
             INSERT INTO nodes (user_id, hostname, given_name, machine_key, node_key, tags, \
                                endpoints, ephemeral, created_at) \
             VALUES (1, 'h', 'h', zeroblob(32), zeroblob(32), '[]', '[]', 0, 0);",
        )
        .unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        let done: (bool, bool) = conn
            .query_row("SELECT name_chosen, tags_given FROM nodes", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(done, (false, false));
    }

    #[test]
    fn nodes_from_before_given_names_get_unique_ones() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..2]).unwrap();
        conn.execute("INSERT INTO users (name) VALUES ('alice')", [])
            .unwrap();
        let long = "x".repeat(63);
        // Two of the devices really are called what a second `laptop`
        // would be named.
        // An earlier version could store a hostname ending in a hyphen.
        let hyphen = format!("{}-", "y".repeat(62));
        let hostnames = [
            "laptop", "laptop-3", "laptop", "laptop-1", "laptop", &long, &long, &hyphen, &hyphen,
        ];
        for (key, hostname) in (1u8..).zip(hostnames) {
            conn.execute(
                "INSERT INTO nodes (user_id, hostname, machine_key, node_key, tags, endpoints, \
                 ephemeral, created_at) VALUES (1, ?1, ?2, ?2, '[]', '[]', 0, 0)",
                rusqlite::params![hostname, [key; 32]],
            )
            .unwrap();
        }

        migrate(&mut conn, MIGRATIONS).unwrap();
        let mut stmt = conn
            .prepare("SELECT given_name FROM nodes ORDER BY id")
            .unwrap();
        let names: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        // Every hostname stays with its oldest node; later nodes get the
        // lowest suffix nobody has, and the result still fits a DNS label.
        let shortened = format!("{}-1", "x".repeat(61));
        assert_eq!(
            names,
            [
                "laptop",
                "laptop-3",
                "laptop-2",
                "laptop-1",
                "laptop-4",
                &long,
                &shortened,
                &"y".repeat(62),
                &format!("{}-1", "y".repeat(61)),
            ]
        );
        assert!(names.iter().all(|n| !n.ends_with('-')));
        assert!(names.iter().all(|n| n.len() <= 63));
        // From here on the database refuses a second node of the same name.
        assert!(
            conn.execute("UPDATE nodes SET given_name = 'laptop-3' WHERE id = 1", [])
                .is_err()
        );
    }

    #[test]
    fn failed_migration_leaves_the_database_untouched() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        let mut broken = MIGRATIONS.to_vec();
        broken.push("CREATE TABLE half_done (id INTEGER PRIMARY KEY) STRICT; THIS IS NOT SQL;");
        assert!(migrate(&mut conn, &broken).is_err());
        assert_eq!(version(&conn).unwrap(), MIGRATIONS.len());
        assert!(!tables(&conn).contains(&"half_done".to_owned()));
    }

    #[test]
    fn user_table_rebuild_keeps_rows_references_and_id_counter() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        migrate(&mut conn, &MIGRATIONS[..2]).unwrap();
        conn.execute_batch(
            "INSERT INTO policy (id, text) VALUES (1, 'the policy');
             INSERT INTO users (name) VALUES ('alice'), ('bob'), ('carol');
             INSERT INTO auth_keys (prefix, secret_hash, user_id, reusable, ephemeral, used,
                                    tags, created_at) VALUES ('p', zeroblob(32), 2, 0, 0, 0, '[]', 0);
             INSERT INTO nodes (user_id, hostname, machine_key, node_key, tags, endpoints,
                                ephemeral, created_at)
                 VALUES (1, 'laptop', zeroblob(32), zeroblob(32), '[]', '[]', 0, 0);",
        )
        .unwrap();
        // Simulates a user removed before the upgrade: its id stays retired.
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute("DELETE FROM users WHERE name = 'carol'", [])
            .unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();

        migrate(&mut conn, MIGRATIONS).unwrap();

        let names: Vec<(i64, String)> = conn
            .prepare("SELECT id, name FROM users ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(names, [(1, "alice".to_owned()), (2, "bob".to_owned())]);
        let policy: String = conn
            .query_row("SELECT text FROM policy", [], |r| r.get(0))
            .unwrap();
        assert_eq!(policy, "the policy");
        assert_eq!(
            tables(&conn),
            [
                "api_tokens",
                "audit_records",
                "auth_keys",
                "counters",
                "nodes",
                "oauth_clients",
                "personal_tokens",
                "policy",
                "ssh_check_proofs",
                "tailnet_settings",
                "users",
                "web_sessions"
            ]
        );
        conn.execute(
            "INSERT INTO users (name, issuer, subject) VALUES ('dave', 'local', '4')",
            [],
        )
        .unwrap();
        assert_eq!(conn.last_insert_rowid(), 4);

        // Foreign keys are enforced again and point at the rebuilt table.
        let enforced: bool = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert!(enforced);
        let orphan = conn.execute(
            "INSERT INTO auth_keys (prefix, secret_hash, user_id, reusable, ephemeral, used,
                                    tags, created_at) VALUES ('q', zeroblob(32), 99, 0, 0, 0, '[]', 0)",
            [],
        );
        assert!(orphan.is_err());
        assert!(conn.execute("DELETE FROM users WHERE id = 1", []).is_err());

        // Local names stay unique; provider users may share one.
        assert!(
            conn.execute(
                "INSERT INTO users (name, issuer, subject) VALUES ('alice', 'local', '5')",
                []
            )
            .is_err()
        );
        conn.execute_batch(
            "INSERT INTO users (name, issuer, subject) VALUES ('alice', 'idp', '1');
             INSERT INTO users (name, issuer, subject) VALUES ('alice', 'idp', '2');
             INSERT INTO users (name, issuer, subject) VALUES ('alice', 'idp2', '1');",
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO users (name, issuer, subject) VALUES ('zed', 'idp', '1')",
                []
            )
            .is_err()
        );
    }

    #[test]
    fn users_from_before_their_creation_was_noted_have_no_time() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..19]).unwrap();
        conn.execute_batch(
            "INSERT INTO users (name, issuer, subject) VALUES ('alice', 'local', '1');",
        )
        .unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        let created: Option<i64> = conn
            .query_row("SELECT created_at FROM users", [], |row| row.get(0))
            .unwrap();
        assert_eq!(created, None);
    }

    #[test]
    fn keys_spent_before_the_time_was_noted_count_from_their_creation() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &MIGRATIONS[..21]).unwrap();
        conn.execute_batch(
            "INSERT INTO auth_keys (prefix, secret_hash, reusable, ephemeral, used,
                                    tags, created_at)
                 VALUES ('spent', zeroblob(32), 0, 0, 1, '[\"tag:a\"]', 7),
                        ('unused', zeroblob(32), 0, 0, 0, '[\"tag:a\"]', 7);",
        )
        .unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        let keys = crate::rows::auth_keys(&conn, "", []).unwrap();
        let at = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(7);
        let used: Vec<_> = keys.iter().map(|key| key.used_at).collect();
        assert_eq!(used, [Some(at), None]);
    }

    #[test]
    fn users_from_before_every_user_had_a_provider_become_local() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        migrate(&mut conn, &MIGRATIONS[..16]).unwrap();
        // An id was given out and taken back, so ids and positions differ.
        conn.execute_batch(
            "INSERT INTO users (name) VALUES ('gone');
             DELETE FROM users;
             INSERT INTO users (name, display_name, email, profile_pic_url, role)
                 VALUES ('alice', 'Alice', 'alice@example.com', 'https://pic', 'admin');
             INSERT INTO users (name, issuer, subject, email, role)
                 VALUES ('alice', 'https://idp.example', 's', 'al@example.com', 'owner');
             INSERT INTO auth_keys (prefix, secret_hash, user_id, reusable, ephemeral, used,
                                    tags, created_at, created_by)
                 VALUES ('p', zeroblob(32), 2, 0, 0, 0, '[]', 0, 3);
             INSERT INTO users (name) VALUES ('last');
             DELETE FROM users WHERE name = 'last';",
        )
        .unwrap();

        migrate(&mut conn, MIGRATIONS).unwrap();

        let users: Vec<String> = conn
            .prepare(
                "SELECT concat_ws('|', id, name, issuer, subject, display_name, email,
                                  profile_pic_url, role) FROM users ORDER BY id",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            users,
            [
                "2|alice|local|2|Alice|alice@example.com|https://pic|admin",
                "3|alice|https://idp.example|s|al@example.com|owner",
            ]
        );
        // Ids given out before stay retired, and nobody is without a
        // provider any more.
        let next: i64 = conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'users'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(next, 4);
        assert!(
            conn.execute("INSERT INTO users (name) VALUES ('bob')", [])
                .is_err()
        );
        assert!(conn.execute("DELETE FROM users WHERE id = 3", []).is_err());
    }

    #[test]
    fn migration_leaving_dangling_references_is_rolled_back() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        conn.execute_batch(
            "INSERT INTO users (name, issuer, subject) VALUES ('alice', 'local', '1');
             INSERT INTO auth_keys (prefix, secret_hash, user_id, reusable, ephemeral,
                                    tags, created_at) VALUES ('p', zeroblob(32), 1, 0, 0, '[]', 0);",
        )
        .unwrap();
        let mut broken = MIGRATIONS.to_vec();
        broken.push("DELETE FROM users;");
        let err = migrate(&mut conn, &broken).unwrap_err();
        assert!(err.to_string().contains("referencing"), "{err}");
        let users: i64 = conn
            .query_row("SELECT count(*) FROM users", [], |r| r.get(0))
            .unwrap();
        assert_eq!(users, 1);
        assert_eq!(version(&conn).unwrap(), MIGRATIONS.len());
    }

    #[test]
    fn newer_database_is_refused() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "user_version", (MIGRATIONS.len() + 1) as i64)
            .unwrap();
        let err = migrate(&mut conn, MIGRATIONS).unwrap_err();
        assert!(err.to_string().contains("newer"), "{err}");
    }
}

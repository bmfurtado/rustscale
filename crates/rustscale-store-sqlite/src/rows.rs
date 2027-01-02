//! How each stored value maps to a row of its table: one function that
//! writes its columns and one that reads them, by name. The statements are
//! made from what the first gives, so a new column is added in these two
//! and in the schema.

use std::str::FromStr;
use std::time::{Duration, SystemTime};

use rusqlite::types::{FromSql, Value};
use rusqlite::{Connection, Params, Row, params_from_iter};
use rustscale_plugin_api::{
    AuditRecord, NewAuditRecord, PluginError, PluginResult, SshCheckProof, WebSession, WebSessionId,
};
use rustscale_types::{
    Actor, ApiToken, AuthKey, AuthKeyId, DiscoKey, MachineKey, Node, NodeId, NodeKey, OAuthClient,
    OAuthClientId, PersonalToken, UserId,
};
use serde::de::DeserializeOwned;

use crate::{backend, corrupt};

/// The columns of a row and what they hold, except an id SQLite assigns.
type Columns = Vec<(&'static str, Value)>;

/// Add a row and return its id.
pub(crate) fn insert(conn: &Connection, table: &str, columns: Columns) -> rusqlite::Result<u64> {
    write(conn, "INSERT", table, columns)?;
    Ok(conn.last_insert_rowid() as u64)
}

/// Add a row in place of the one with the same key, if there is one.
pub(crate) fn replace(conn: &Connection, table: &str, columns: Columns) -> rusqlite::Result<()> {
    write(conn, "INSERT OR REPLACE", table, columns)
}

fn write(conn: &Connection, verb: &str, table: &str, columns: Columns) -> rusqlite::Result<()> {
    let (names, values): (Vec<_>, Vec<_>) = columns.into_iter().unzip();
    let sql = format!(
        "{verb} INTO {table} ({}) VALUES ({})",
        names.join(", "),
        vec!["?"; names.len()].join(", ")
    );
    conn.prepare_cached(&sql)?
        .execute(params_from_iter(values))?;
    Ok(())
}

/// Give the row with this id these values. Returns how many rows there
/// were to change.
pub(crate) fn update(
    conn: &Connection,
    table: &str,
    id: u64,
    columns: Columns,
) -> rusqlite::Result<usize> {
    let (names, mut values): (Vec<_>, Vec<_>) = columns.into_iter().unzip();
    let sql = format!(
        "UPDATE {table} SET {} = ? WHERE id = ?",
        names.join(" = ?, ")
    );
    values.push(int(id));
    conn.prepare_cached(&sql)?.execute(params_from_iter(values))
}

/// A row that is read by column name. The names are taken from the
/// statement once: asking SQLite for each of them again on every row
/// doubles the time a list of nodes takes.
struct Record<'a> {
    row: &'a Row<'a>,
    names: &'a [String],
}

/// The rows of `table` that `filter` picks, in the order it asks for.
fn select<T>(
    conn: &Connection,
    table: &str,
    filter: &str,
    args: impl Params,
    read: fn(&Record<'_>) -> PluginResult<T>,
) -> PluginResult<Vec<T>> {
    let mut stmt = conn
        .prepare_cached(&format!("SELECT * FROM {table} {filter}"))
        .map_err(backend)?;
    let names: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let mut rows = stmt.query(args).map_err(backend)?;
    let mut found = Vec::new();
    while let Some(row) = rows.next().map_err(backend)? {
        found.push(read(&Record { row, names: &names })?);
    }
    Ok(found)
}

pub(crate) fn node_columns(node: &Node) -> PluginResult<Columns> {
    Ok(vec![
        ("user_id", node.user.map(|user| user.0 as i64).into()),
        ("hostname", node.hostname.clone().into()),
        ("given_name", node.given_name.clone().into()),
        // No zone is the empty text, which no zone is called: a unique
        // index takes every NULL for a different value.
        ("zone", node.zone.clone().unwrap_or_default().into()),
        ("name_chosen", node.name_chosen.into()),
        ("tags_given", node.tags_given.into()),
        ("machine_key", blob(node.machine_key.as_bytes())),
        ("node_key", blob(node.node_key.as_bytes())),
        (
            "disco_key",
            node.disco_key.map(|key| key.as_bytes().to_vec()).into(),
        ),
        ("ipv4", node.ipv4.map(|addr| addr.to_string()).into()),
        ("ipv6", node.ipv6.map(|addr| addr.to_string()).into()),
        ("tags", json("tags", &node.tags)?),
        ("endpoints", json("endpoints", &node.endpoints)?),
        (
            "hostinfo",
            match &node.hostinfo {
                Some(hostinfo) => json("hostinfo", hostinfo)?,
                None => Value::Null,
            },
        ),
        ("ephemeral", node.ephemeral.into()),
        ("created_at", time(node.created_at)?),
        ("key_expiry", optional_time(node.key_expiry)?),
        ("paused_key_expiry", optional_time(node.paused_key_expiry)?),
        (
            "approved_routes",
            json("approved routes", &node.approved_routes)?,
        ),
        ("cap_version", node.cap_version.into()),
        ("approved", node.approved.into()),
        ("last_seen", optional_time(node.last_seen)?),
    ])
}

fn node(row: &Record<'_>) -> PluginResult<Node> {
    Ok(Node {
        id: NodeId(get_id(row, "id")?),
        user: get_optional_id(row, "user_id")?.map(UserId),
        hostname: get(row, "hostname")?,
        given_name: get(row, "given_name")?,
        zone: Some(get::<String>(row, "zone")?).filter(|zone| !zone.is_empty()),
        name_chosen: get(row, "name_chosen")?,
        tags_given: get(row, "tags_given")?,
        machine_key: MachineKey::from_bytes(get_bytes(row, "machine_key")?),
        node_key: NodeKey::from_bytes(get_bytes(row, "node_key")?),
        disco_key: get::<Option<Vec<u8>>>(row, "disco_key")?
            .map(|key| bytes32("disco_key", key).map(DiscoKey::from_bytes))
            .transpose()?,
        ipv4: get_parsed(row, "ipv4")?,
        ipv6: get_parsed(row, "ipv6")?,
        tags: get_json(row, "tags")?,
        endpoints: get_json(row, "endpoints")?,
        hostinfo: get::<Option<String>>(row, "hostinfo")?
            .map(|text| from_json("hostinfo", &text))
            .transpose()?,
        ephemeral: get(row, "ephemeral")?,
        created_at: get_time(row, "created_at")?,
        key_expiry: get_optional_time(row, "key_expiry")?,
        paused_key_expiry: get_optional_time(row, "paused_key_expiry")?,
        approved_routes: get_json(row, "approved_routes")?,
        cap_version: get(row, "cap_version")?,
        approved: get(row, "approved")?,
        last_seen: get_optional_time(row, "last_seen")?,
    })
}

pub(crate) fn nodes(conn: &Connection, filter: &str, args: impl Params) -> PluginResult<Vec<Node>> {
    select(conn, "nodes", filter, args, node)
}

pub(crate) fn auth_key_columns(key: &AuthKey) -> PluginResult<Columns> {
    let (created_by, created_by_client) = match key.created_by {
        Actor::Admin => (None, None),
        Actor::User(id) => (Some(id.0 as i64), None),
        Actor::OAuthClient(id) => (None, Some(id.0 as i64)),
    };
    Ok(vec![
        ("prefix", key.prefix.clone().into()),
        ("secret_hash", blob(&key.secret_hash)),
        ("user_id", key.user.map(|user| user.0 as i64).into()),
        ("created_by", created_by.into()),
        ("created_by_client", created_by_client.into()),
        ("reusable", key.reusable.into()),
        ("ephemeral", key.ephemeral.into()),
        ("used_at", optional_time(key.used_at)?),
        ("revoked_at", optional_time(key.revoked_at)?),
        ("tags", json("tags", &key.tags)?),
        ("created_at", time(key.created_at)?),
        ("expires_at", optional_time(key.expires_at)?),
        ("preapproved", key.preapproved.into()),
        ("description", key.description.clone().into()),
        ("zone", key.zone.clone().unwrap_or_default().into()),
    ])
}

fn auth_key(row: &Record<'_>) -> PluginResult<AuthKey> {
    let created_by = get_optional_id(row, "created_by")?;
    let created_by_client = get_optional_id(row, "created_by_client")?;
    Ok(AuthKey {
        id: AuthKeyId(get_id(row, "id")?),
        prefix: get(row, "prefix")?,
        secret_hash: get_bytes(row, "secret_hash")?,
        user: get_optional_id(row, "user_id")?.map(UserId),
        created_by: match (created_by, created_by_client) {
            (Some(id), _) => Actor::User(UserId(id)),
            (None, Some(id)) => Actor::OAuthClient(OAuthClientId(id)),
            (None, None) => Actor::Admin,
        },
        reusable: get(row, "reusable")?,
        ephemeral: get(row, "ephemeral")?,
        used_at: get_optional_time(row, "used_at")?,
        revoked_at: get_optional_time(row, "revoked_at")?,
        tags: get_json(row, "tags")?,
        created_at: get_time(row, "created_at")?,
        expires_at: get_optional_time(row, "expires_at")?,
        preapproved: get(row, "preapproved")?,
        description: get(row, "description")?,
        zone: Some(get::<String>(row, "zone")?).filter(|zone| !zone.is_empty()),
    })
}

pub(crate) fn auth_keys(
    conn: &Connection,
    filter: &str,
    args: impl Params,
) -> PluginResult<Vec<AuthKey>> {
    select(conn, "auth_keys", filter, args, auth_key)
}

pub(crate) fn oauth_client_columns(client: &OAuthClient) -> PluginResult<Columns> {
    Ok(vec![
        ("client_id", client.client_id.clone().into()),
        ("secret_hash", blob(&client.secret_hash)),
        ("scopes", json("scopes", &client.scopes)?),
        ("tags", json("tags", &client.tags)?),
        ("description", client.description.clone().into()),
        ("created_at", time(client.created_at)?),
    ])
}

fn oauth_client(row: &Record<'_>) -> PluginResult<OAuthClient> {
    Ok(OAuthClient {
        id: OAuthClientId(get_id(row, "id")?),
        client_id: get(row, "client_id")?,
        secret_hash: get_bytes(row, "secret_hash")?,
        scopes: get_json(row, "scopes")?,
        tags: get_json(row, "tags")?,
        description: get(row, "description")?,
        created_at: get_time(row, "created_at")?,
    })
}

pub(crate) fn oauth_clients(
    conn: &Connection,
    filter: &str,
    args: impl Params,
) -> PluginResult<Vec<OAuthClient>> {
    select(conn, "oauth_clients", filter, args, oauth_client)
}

pub(crate) fn api_token_columns(token: &ApiToken) -> PluginResult<Columns> {
    Ok(vec![
        ("prefix", token.prefix.clone().into()),
        ("secret_hash", blob(&token.secret_hash)),
        ("client", int(token.client.0)),
        ("scopes", json("scopes", &token.scopes)?),
        ("tags", json("tags", &token.tags)?),
        ("created_at", time(token.created_at)?),
        ("expires_at", time(token.expires_at)?),
    ])
}

fn api_token(row: &Record<'_>) -> PluginResult<ApiToken> {
    Ok(ApiToken {
        prefix: get(row, "prefix")?,
        secret_hash: get_bytes(row, "secret_hash")?,
        client: OAuthClientId(get_id(row, "client")?),
        scopes: get_json(row, "scopes")?,
        tags: get_json(row, "tags")?,
        created_at: get_time(row, "created_at")?,
        expires_at: get_time(row, "expires_at")?,
    })
}

pub(crate) fn api_tokens(
    conn: &Connection,
    filter: &str,
    args: impl Params,
) -> PluginResult<Vec<ApiToken>> {
    select(conn, "api_tokens", filter, args, api_token)
}

pub(crate) fn personal_token_columns(token: &PersonalToken) -> PluginResult<Columns> {
    Ok(vec![
        ("prefix", token.prefix.clone().into()),
        ("secret_hash", blob(&token.secret_hash)),
        ("user_id", int(token.user.0)),
        ("description", token.description.clone().into()),
        ("created_at", time(token.created_at)?),
        ("expires_at", time(token.expires_at)?),
    ])
}

fn personal_token(row: &Record<'_>) -> PluginResult<PersonalToken> {
    Ok(PersonalToken {
        prefix: get(row, "prefix")?,
        secret_hash: get_bytes(row, "secret_hash")?,
        user: UserId(get_id(row, "user_id")?),
        description: get(row, "description")?,
        created_at: get_time(row, "created_at")?,
        expires_at: get_time(row, "expires_at")?,
    })
}

pub(crate) fn personal_tokens(
    conn: &Connection,
    filter: &str,
    args: impl Params,
) -> PluginResult<Vec<PersonalToken>> {
    select(conn, "personal_tokens", filter, args, personal_token)
}

pub(crate) fn web_session_columns(session: &WebSession) -> PluginResult<Columns> {
    Ok(vec![
        ("user_id", int(session.user.0)),
        ("token_hash", blob(&session.token_hash)),
        ("created_at", time(session.created_at)?),
        ("expires_at", time(session.expires_at)?),
        ("last_seen", time(session.last_seen)?),
    ])
}

fn web_session(row: &Record<'_>) -> PluginResult<WebSession> {
    Ok(WebSession {
        id: WebSessionId(get_id(row, "id")?),
        user: UserId(get_id(row, "user_id")?),
        token_hash: get_bytes(row, "token_hash")?,
        created_at: get_time(row, "created_at")?,
        expires_at: get_time(row, "expires_at")?,
        last_seen: get_time(row, "last_seen")?,
    })
}

pub(crate) fn web_sessions(
    conn: &Connection,
    filter: &str,
    args: impl Params,
) -> PluginResult<Vec<WebSession>> {
    select(conn, "web_sessions", filter, args, web_session)
}

pub(crate) fn proof_columns(proof: &SshCheckProof) -> PluginResult<Columns> {
    let period = i64::try_from(proof.period.as_nanos())
        .map_err(|_| PluginError::Invalid(format!("a period of {:?} is too long", proof.period)))?;
    Ok(vec![
        ("source", int(proof.source.0)),
        ("destination", int(proof.destination.0)),
        ("user_id", int(proof.user.0)),
        ("node_key", blob(proof.node_key.as_bytes())),
        ("key_expiry", optional_time(proof.key_expiry)?),
        ("proved_at", time(proof.at)?),
        ("period", period.into()),
        (
            "for_every_device_at",
            optional_time(proof.for_every_device)?,
        ),
    ])
}

fn proof(row: &Record<'_>) -> PluginResult<SshCheckProof> {
    Ok(SshCheckProof {
        source: NodeId(get_id(row, "source")?),
        destination: NodeId(get_id(row, "destination")?),
        user: UserId(get_id(row, "user_id")?),
        node_key: NodeKey::from_bytes(get_bytes(row, "node_key")?),
        key_expiry: get_optional_time(row, "key_expiry")?,
        at: get_time(row, "proved_at")?,
        period: Duration::from_nanos(get::<i64>(row, "period")?.unsigned_abs()),
        for_every_device: get_optional_time(row, "for_every_device_at")?,
    })
}

pub(crate) fn proofs(
    conn: &Connection,
    filter: &str,
    args: impl Params,
) -> PluginResult<Vec<SshCheckProof>> {
    select(conn, "ssh_check_proofs", filter, args, proof)
}

pub(crate) fn audit_record_columns(record: &NewAuditRecord) -> PluginResult<Columns> {
    let (user, client) = match record.actor {
        Actor::Admin => (None, None),
        Actor::User(id) => (Some(id.0 as i64), None),
        Actor::OAuthClient(id) => (None, Some(id.0 as i64)),
    };
    Ok(vec![
        ("at", time(record.at)?),
        ("actor_user", user.into()),
        ("actor_client", client.into()),
        ("actor_name", record.actor_name.clone().into()),
        ("action", record.action.clone().into()),
        ("target", record.target.clone().into()),
        ("details", json("details", &record.details)?),
    ])
}

fn audit_record(row: &Record<'_>) -> PluginResult<AuditRecord> {
    let user = get_optional_id(row, "actor_user")?;
    let client = get_optional_id(row, "actor_client")?;
    Ok(AuditRecord {
        id: get_id(row, "id")?,
        at: get_time(row, "at")?,
        actor: match (user, client) {
            (Some(id), _) => Actor::User(UserId(id)),
            (None, Some(id)) => Actor::OAuthClient(OAuthClientId(id)),
            (None, None) => Actor::Admin,
        },
        actor_name: get(row, "actor_name")?,
        action: get(row, "action")?,
        target: get(row, "target")?,
        details: get_json(row, "details")?,
    })
}

pub(crate) fn audit_records(
    conn: &Connection,
    filter: &str,
    args: impl Params,
) -> PluginResult<Vec<AuditRecord>> {
    select(conn, "audit_records", filter, args, audit_record)
}

fn int(id: u64) -> Value {
    Value::Integer(id as i64)
}

fn blob(bytes: &[u8; 32]) -> Value {
    Value::Blob(bytes.to_vec())
}

fn json<T: serde::Serialize>(what: &str, value: &T) -> PluginResult<Value> {
    Ok(to_json(what, value)?.into())
}

fn time(t: SystemTime) -> PluginResult<Value> {
    Ok(to_nanos(t)?.into())
}

fn optional_time(t: Option<SystemTime>) -> PluginResult<Value> {
    Ok(t.map(to_nanos).transpose()?.into())
}

fn get<T: FromSql>(row: &Record<'_>, column: &str) -> PluginResult<T> {
    let Some(index) = row.names.iter().position(|name| name == column) else {
        return Err(backend(rusqlite::Error::InvalidColumnName(column.into())));
    };
    row.row.get(index).map_err(backend)
}

fn get_id(row: &Record<'_>, column: &str) -> PluginResult<u64> {
    Ok(get::<i64>(row, column)? as u64)
}

fn get_optional_id(row: &Record<'_>, column: &str) -> PluginResult<Option<u64>> {
    Ok(get::<Option<i64>>(row, column)?.map(|id| id as u64))
}

fn get_time(row: &Record<'_>, column: &str) -> PluginResult<SystemTime> {
    Ok(from_nanos(get(row, column)?))
}

fn get_optional_time(row: &Record<'_>, column: &str) -> PluginResult<Option<SystemTime>> {
    Ok(get::<Option<i64>>(row, column)?.map(from_nanos))
}

fn get_bytes(row: &Record<'_>, column: &str) -> PluginResult<[u8; 32]> {
    bytes32(column, get(row, column)?)
}

fn bytes32(what: &str, bytes: Vec<u8>) -> PluginResult<[u8; 32]> {
    <[u8; 32]>::try_from(bytes).map_err(|b| corrupt(what, format!("{} bytes", b.len())))
}

fn get_json<T: DeserializeOwned>(row: &Record<'_>, column: &str) -> PluginResult<T> {
    from_json(column, &get::<String>(row, column)?)
}

pub(crate) fn from_json<T: DeserializeOwned>(what: &str, text: &str) -> PluginResult<T> {
    serde_json::from_str(text).map_err(|e| corrupt(what, e))
}

fn get_parsed<T>(row: &Record<'_>, column: &str) -> PluginResult<Option<T>>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    get::<Option<String>>(row, column)?
        .map(|text| text.parse().map_err(|e| corrupt(column, e)))
        .transpose()
}

pub(crate) fn to_json<T: serde::Serialize>(what: &str, value: &T) -> PluginResult<String> {
    serde_json::to_string(value).map_err(|e| PluginError::Invalid(format!("{what}: {e}")))
}

pub(crate) fn to_nanos(t: SystemTime) -> PluginResult<i64> {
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

pub(crate) fn from_nanos(n: i64) -> SystemTime {
    let magnitude = Duration::from_nanos(n.unsigned_abs());
    if n >= 0 {
        SystemTime::UNIX_EPOCH + magnitude
    } else {
        SystemTime::UNIX_EPOCH - magnitude
    }
}

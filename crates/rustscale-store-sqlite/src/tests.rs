use std::sync::Arc;

use rustscale_plugin_api::testing::store as suite;

use super::*;

fn store() -> SqliteStore {
    SqliteStore::temporary().unwrap()
}

rustscale_plugin_api::store_tests!(Arc::new(store()));

#[tokio::test]
async fn versions_survive_reopening_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite");

    let store = SqliteStore::open(&path).unwrap();
    store.set_policy(Some("{}")).await.unwrap();
    store.set_policy(None).await.unwrap();
    store.bump_generation().await.unwrap();
    drop(store);

    let store = SqliteStore::open(&path).unwrap();
    assert_eq!(store.policy_version().await.unwrap(), 2);
    assert_eq!(store.generation().await.unwrap(), 1);
    assert_eq!(store.bump_generation().await.unwrap(), 2);
}

#[tokio::test]
async fn state_survives_reopening_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite");

    let store = SqliteStore::open(&path).unwrap();
    let alice = store.create_user("alice").await.unwrap();
    let node = store
        .create_node(suite::new_node(alice.id, 1))
        .await
        .unwrap();
    let deleted = store
        .create_node(suite::new_node(alice.id, 2))
        .await
        .unwrap();
    store.delete_node(deleted.id).await.unwrap();
    let key = store
        .create_auth_key(suite::new_key(alice.id, "abc"))
        .await
        .unwrap();
    assert!(
        store
            .mark_auth_key_used(key.id, std::time::SystemTime::now())
            .await
            .unwrap()
    );
    store.set_policy(Some("{ \"acls\": [] }")).await.unwrap();
    drop(store);

    let store = SqliteStore::open(&path).unwrap();
    assert_eq!(store.list_users().await.unwrap(), vec![alice.clone()]);
    assert_eq!(store.list_nodes().await.unwrap(), vec![node]);
    assert_eq!(
        store.policy().await.unwrap().as_deref(),
        Some("{ \"acls\": [] }")
    );
    // A spent key stays spent, and ids keep counting from where they were.
    assert!(
        !store
            .mark_auth_key_used(key.id, std::time::SystemTime::now())
            .await
            .unwrap()
    );
    let next = store
        .create_node(suite::new_node(alice.id, 3))
        .await
        .unwrap();
    assert!(next.id > deleted.id);
}

#[cfg(unix)]
#[tokio::test]
async fn database_files_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    let store = SqliteStore::open(&path).unwrap();
    store.create_user("alice").await.unwrap();

    let mut checked = 0;
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let entry = entry.unwrap();
        let mode = entry.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{:?}", entry.file_name());
        checked += 1;
    }
    assert!(checked >= 2, "expected the database and its WAL");
}

#[tokio::test]
async fn open_fails_cleanly_on_a_bad_path_or_file() {
    let dir = tempfile::tempdir().unwrap();
    assert!(SqliteStore::open(&dir.path().join("missing").join("db.sqlite")).is_err());

    let garbage = dir.path().join("garbage.sqlite");
    std::fs::write(&garbage, b"this is not a database, just some bytes").unwrap();
    assert!(SqliteStore::open(&garbage).is_err());
}

#[tokio::test]
async fn rows_cannot_reference_missing_users() {
    // The trait methods check the user first; this checks the schema
    // itself refuses, so no other writer can create orphans either.
    let store = store();
    let result = store
        .with(|conn| {
            conn.execute(
                "INSERT INTO auth_keys (prefix, secret_hash, user_id, reusable, ephemeral, \
                 used, tags, created_at) VALUES ('p', zeroblob(32), 42, 0, 0, 0, '[]', 0)",
                [],
            )
            .map_err(backend)
        })
        .await;
    assert!(result.is_err());
}

#[test]
fn times_round_trip_through_nanoseconds() {
    let after = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 123_456_789);
    let before = SystemTime::UNIX_EPOCH - Duration::new(5, 1);
    for t in [SystemTime::UNIX_EPOCH, after, before] {
        assert_eq!(from_nanos(to_nanos(t).unwrap()), t);
    }
    let far = SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX) * 1000);
    assert!(matches!(to_nanos(far), Err(PluginError::Invalid(_))));
}

#[tokio::test]
async fn only_committed_transactions_survive_reopening_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite");

    let store = SqliteStore::open(&path).unwrap();
    let tx = store.begin().await.unwrap();
    tx.create_user("alice").await.unwrap();
    tx.commit().await.unwrap();
    // The process dies with a transaction open: nothing of it was written.
    let tx = store.begin().await.unwrap();
    tx.create_user("bob").await.unwrap();
    std::mem::forget(tx);
    drop(store);

    let store = SqliteStore::open(&path).unwrap();
    let names: Vec<_> = store
        .list_users()
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.name)
        .collect();
    assert_eq!(names, ["alice"]);
}

#[test]
fn a_transaction_dropped_outside_the_runtime_is_rolled_back() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let store = store();
    let tx = runtime.block_on(async {
        let tx = store.begin().await.unwrap();
        tx.create_user("alice").await.unwrap();
        tx
    });
    // No runtime is entered here; the rollback does not need one.
    drop(tx);
    runtime.block_on(async {
        assert!(store.list_users().await.unwrap().is_empty());
        store.begin().await.unwrap().commit().await.unwrap();
    });
}

#[tokio::test]
async fn a_transaction_the_database_ended_refuses_further_calls() {
    let store = store();
    let tx = store.begin().await.unwrap();
    tx.create_user("alice").await.unwrap();
    // What SQLite does by itself on a full disk or an I/O error.
    store
        .run(|conn| conn.execute_batch("ROLLBACK").map_err(backend))
        .await
        .unwrap();

    // Without the refusal these would be written one by one.
    assert!(tx.create_user("bob").await.is_err());
    assert!(tx.list_users().await.is_err());
    assert!(tx.commit().await.is_err());
    assert!(store.list_users().await.unwrap().is_empty());
    store.begin().await.unwrap().commit().await.unwrap();
}

/// Reads beside an open transaction depend on it.
#[tokio::test]
async fn the_database_is_in_wal_mode() {
    let dir = tempfile::tempdir().unwrap();
    let mode = |store: SqliteStore| async move {
        store
            .read(|conn| {
                conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                    .map_err(backend)
            })
            .await
            .unwrap()
    };
    assert_eq!(mode(store()).await, "wal");
    // Also a database that something left in another mode.
    let path = dir.path().join("db.sqlite");
    let conn = Connection::open(&path).unwrap();
    let left: String = conn
        .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, "delete");
    conn.execute_batch("CREATE TABLE other (x)").unwrap();
    drop(conn);
    assert_eq!(mode(SqliteStore::open(&path).unwrap()).await, "wal");
}

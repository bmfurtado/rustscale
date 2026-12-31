use std::sync::Arc;

use rustscale_plugin_api::testing::store as suite;

use super::*;

fn store() -> SqliteStore {
    SqliteStore::in_memory().unwrap()
}

#[tokio::test]
async fn users_get_sequential_ids_and_unique_names() {
    suite::users_get_sequential_ids_and_unique_names(&store()).await;
}

#[tokio::test]
async fn local_users_are_given_a_profile() {
    suite::local_users_are_given_a_profile(&store()).await;
}

#[tokio::test]
async fn users_are_renamed_and_deleted() {
    suite::users_are_renamed_and_deleted(&store()).await;
}

#[tokio::test]
async fn provider_users_are_matched_only_by_issuer_and_subject() {
    suite::provider_users_are_matched_only_by_issuer_and_subject(&store()).await;
}

#[tokio::test]
async fn provider_user_profile_is_refreshed_on_login() {
    suite::provider_user_profile_is_refreshed_on_login(&store()).await;
}

#[tokio::test]
async fn roles_are_set_by_hand_and_survive_logins() {
    suite::roles_are_set_by_hand_and_survive_logins(&store()).await;
}

#[tokio::test]
async fn auth_keys_record_who_created_them() {
    suite::auth_keys_record_who_created_them(&store()).await;
}

#[tokio::test]
async fn provider_users_may_share_a_name() {
    suite::provider_users_may_share_a_name(&store()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_first_logins_share_one_user() {
    suite::concurrent_first_logins_share_one_user(Arc::new(store())).await;
}

#[tokio::test]
async fn node_lifecycle() {
    suite::node_lifecycle(&store()).await;
}

#[tokio::test]
async fn node_fields_round_trip() {
    suite::node_fields_round_trip(&store()).await;
}

#[tokio::test]
async fn node_creation_validates_user_and_name() {
    suite::node_creation_validates_user_and_name(&store()).await;
}

#[tokio::test]
async fn a_node_is_only_given_to_a_user_who_exists() {
    suite::a_node_is_only_given_to_a_user_who_exists(&store()).await;
}

#[tokio::test]
async fn tagged_nodes_and_keys_need_no_user() {
    suite::tagged_nodes_and_keys_need_no_user(&store()).await;
}

#[tokio::test]
async fn personal_tokens_are_found_by_prefix_and_go_with_their_user() {
    suite::personal_tokens_are_found_by_prefix_and_go_with_their_user(&store()).await;
}

#[tokio::test]
async fn oauth_clients_take_their_tokens_and_keys_with_them() {
    suite::oauth_clients_take_their_tokens_and_keys_with_them(&store()).await;
}

#[tokio::test]
async fn a_machine_can_hold_several_nodes() {
    suite::a_machine_can_hold_several_nodes(&store()).await;
}

#[tokio::test]
async fn addresses_are_unique() {
    suite::addresses_are_unique(&store()).await;
}

#[tokio::test]
async fn given_names_are_unique() {
    suite::given_names_are_unique(&store()).await;
}

#[tokio::test]
async fn node_ids_are_never_reused() {
    suite::node_ids_are_never_reused(&store()).await;
}

#[tokio::test]
async fn auth_key_lifecycle() {
    suite::auth_key_lifecycle(&store()).await;
}

#[tokio::test]
async fn auth_keys_are_expired_and_deleted() {
    suite::auth_keys_are_expired_and_deleted(&store()).await;
}

#[tokio::test]
async fn ssh_check_proofs_are_kept_per_pair_and_go_with_their_nodes() {
    suite::ssh_check_proofs_are_kept_per_pair_and_go_with_their_nodes(&store()).await;
}

#[tokio::test]
async fn web_sessions_are_found_by_token_and_go_with_their_user() {
    suite::web_sessions_are_found_by_token_and_go_with_their_user(&store()).await;
}

#[tokio::test]
async fn auth_key_can_be_marked_used_only_once() {
    suite::auth_key_can_be_marked_used_only_once(&store()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_use_of_a_key_has_one_winner() {
    suite::concurrent_use_of_a_key_has_one_winner(Arc::new(store())).await;
}

#[tokio::test]
async fn policy_text_is_kept_verbatim() {
    suite::policy_text_is_kept_verbatim(&store()).await;
}

#[tokio::test]
async fn policy_version_counts_every_change() {
    suite::policy_version_counts_every_change(&store()).await;
}

#[tokio::test]
async fn tailnet_settings_are_kept() {
    suite::tailnet_settings_are_kept(&store()).await;
}

#[tokio::test]
async fn generation_only_goes_up() {
    suite::generation_only_goes_up(&store()).await;
}

#[tokio::test]
async fn versions_follow_their_transaction() {
    suite::versions_follow_their_transaction(&store()).await;
}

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
    assert!(store.mark_auth_key_used(key.id).await.unwrap());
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
    assert!(!store.mark_auth_key_used(key.id).await.unwrap());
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

#[tokio::test(flavor = "multi_thread")]
async fn transaction_commits_everything_together() {
    suite::transaction_commits_everything_together(Arc::new(store())).await;
}

#[tokio::test]
async fn dropped_transaction_changes_nothing() {
    suite::dropped_transaction_changes_nothing(&store()).await;
}

#[tokio::test]
async fn failed_call_leaves_the_transaction_usable() {
    suite::failed_call_leaves_the_transaction_usable(&store()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn abandoned_calls_leave_no_trace() {
    suite::abandoned_calls_leave_no_trace(&store()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_transactions_run_one_at_a_time() {
    suite::concurrent_transactions_run_one_at_a_time(Arc::new(store())).await;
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

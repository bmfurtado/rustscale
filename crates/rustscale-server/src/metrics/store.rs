//! Times every call the core makes on the store.

use std::sync::Arc;
use std::time::{Instant, SystemTime};

use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::histogram::Histogram;
use rustscale_plugin_api::{
    LocalProfile, NewAuthKey, NewNode, NewOAuthClient, NewWebSession, PluginResult, SshCheckProof,
    Store, Transaction, WebSession, WebSessionId, async_trait,
};
use rustscale_types::{
    ApiToken, AuthKey, AuthKeyId, MachineKey, Node, NodeId, NodeKey, OAuthClient, OAuthClientId,
    PersonalToken, ProviderIdentity, Role, TailnetSettings, User, UserId, UserProfile,
};

/// Upper bounds, in seconds, of the duration buckets: from a lookup in
/// memory to an operation about to be abandoned for taking too long.
const BUCKETS: [f64; 16] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
    5.0, 10.0,
];

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
pub(super) struct OperationLabels {
    /// The name of the [`Store`] or [`Transaction`] method.
    operation: &'static str,
}

pub(super) type Timings = Family<OperationLabels, Histogram>;

pub(super) fn timings() -> Timings {
    Family::new_with_constructor(|| Histogram::new(BUCKETS))
}

/// `store`, with the duration of every call recorded in `timings`,
/// calls on its transactions included.
pub(super) fn timed(store: Arc<dyn Store>, timings: Timings) -> Arc<dyn Store> {
    Arc::new(Timed {
        inner: store,
        timings,
    })
}

/// A store or a transaction whose calls are timed.
#[derive(Debug)]
struct Timed<S> {
    inner: S,
    timings: Timings,
}

/// Records how long a call took when it goes away, whether the call
/// finished or the core gave up waiting for it: the calls an operation
/// is abandoned over are the slowest ones, and belong in the histogram.
struct Timer<'a> {
    timings: &'a Timings,
    operation: &'static str,
    start: Instant,
}

impl<'a> Timer<'a> {
    fn start(timings: &'a Timings, operation: &'static str) -> Self {
        Self {
            timings,
            operation,
            start: Instant::now(),
        }
    }
}

impl Drop for Timer<'_> {
    fn drop(&mut self) {
        let operation = self.operation;
        self.timings
            .get_or_create(&OperationLabels { operation })
            .observe(self.start.elapsed().as_secs_f64());
    }
}

impl<S> Timed<S> {
    async fn time<T>(
        &self,
        operation: &'static str,
        call: impl Future<Output = PluginResult<T>>,
    ) -> PluginResult<T> {
        let _timer = Timer::start(&self.timings, operation);
        call.await
    }
}

/// What is wrapped: a store, or a transaction seen as one.
trait Inner: Send + Sync + std::fmt::Debug {
    fn store(&self) -> &dyn Store;
}

impl Inner for Arc<dyn Store> {
    fn store(&self) -> &dyn Store {
        &**self
    }
}

impl Inner for Box<dyn Transaction> {
    fn store(&self) -> &dyn Store {
        &**self
    }
}

/// Implements [`Store`] for [`Timed`]: each listed method is passed on
/// to the wrapped store and timed under its own name. A method added to
/// the trait is added here with its signature.
macro_rules! timed_store {
    ($( $name:ident ( $( $arg:ident : $ty:ty ),* ) -> $ret:ty; )*) => {
        #[async_trait]
        impl<S: Inner> Store for Timed<S> {
            fn name(&self) -> &'static str {
                self.inner.store().name()
            }

            /// Timed from the request to the transaction being open,
            /// which includes the wait for another one to end.
            async fn begin(&self) -> PluginResult<Box<dyn Transaction>> {
                let tx = self.time("begin", self.inner.store().begin()).await?;
                Ok(Box::new(Timed {
                    inner: tx,
                    timings: self.timings.clone(),
                }))
            }

            $(
                async fn $name(&self, $( $arg: $ty ),*) -> PluginResult<$ret> {
                    self.time(stringify!($name), self.inner.store().$name($( $arg ),*))
                        .await
                }
            )*
        }
    };
}

timed_store! {
    create_user(name: &str) -> User;
    get_user(id: UserId) -> Option<User>;
    user_by_name(name: &str) -> Option<User>;
    user_by_provider_identity(identity: &ProviderIdentity) -> Option<User>;
    upsert_provider_user(profile: UserProfile) -> User;
    list_users() -> Vec<User>;
    set_user_role(id: UserId, role: Role) -> ();
    set_user_profile(id: UserId, profile: LocalProfile) -> User;
    rename_user(id: UserId, name: &str) -> User;
    delete_user(id: UserId) -> bool;
    create_node(node: NewNode) -> Node;
    update_node(node: Node) -> ();
    get_node(id: NodeId) -> Option<Node>;
    nodes_by_machine_key(key: &MachineKey) -> Vec<Node>;
    node_by_node_key(key: &NodeKey) -> Option<Node>;
    list_nodes() -> Vec<Node>;
    delete_node(id: NodeId) -> bool;
    create_auth_key(key: NewAuthKey) -> AuthKey;
    auth_key_by_prefix(prefix: &str) -> Option<AuthKey>;
    list_auth_keys() -> Vec<AuthKey>;
    mark_auth_key_used(id: AuthKeyId) -> bool;
    set_auth_key_expiry(id: AuthKeyId, expires_at: SystemTime) -> bool;
    delete_auth_key(id: AuthKeyId) -> bool;
    create_oauth_client(client: NewOAuthClient) -> OAuthClient;
    get_oauth_client(id: OAuthClientId) -> Option<OAuthClient>;
    oauth_client_by_client_id(client_id: &str) -> Option<OAuthClient>;
    list_oauth_clients() -> Vec<OAuthClient>;
    delete_oauth_client(id: OAuthClientId) -> bool;
    create_api_token(token: ApiToken) -> ();
    api_token_by_prefix(prefix: &str) -> Option<ApiToken>;
    delete_api_tokens_expired_by(at: SystemTime) -> u64;
    create_personal_token(token: PersonalToken) -> ();
    personal_token_by_prefix(prefix: &str) -> Option<PersonalToken>;
    list_personal_tokens() -> Vec<PersonalToken>;
    delete_personal_token(prefix: &str) -> bool;
    put_ssh_check_proof(proof: SshCheckProof) -> ();
    ssh_check_proofs(source: NodeId) -> Vec<SshCheckProof>;
    delete_ssh_check_proofs_before(at: SystemTime) -> u64;
    create_web_session(session: NewWebSession) -> WebSession;
    web_session_by_token_hash(token_hash: &[u8; 32]) -> Option<WebSession>;
    list_web_sessions() -> Vec<WebSession>;
    touch_web_session(id: WebSessionId, at: SystemTime) -> bool;
    delete_web_session(id: WebSessionId) -> bool;
    delete_web_sessions_expiring_by(at: SystemTime) -> u64;
    policy() -> Option<String>;
    set_policy(text: Option<&str>) -> ();
    policy_version() -> u64;
    tailnet_settings() -> TailnetSettings;
    set_tailnet_settings(settings: &TailnetSettings) -> ();
    generation() -> u64;
    bump_generation() -> u64;
}

#[async_trait]
impl Transaction for Timed<Box<dyn Transaction>> {
    async fn commit(self: Box<Self>) -> PluginResult<()> {
        let Timed { inner, timings } = *self;
        let _timer = Timer::start(&timings, "commit");
        inner.commit().await
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustscale_plugin_api::testing::store as suite;
    use rustscale_store_memory::MemoryStore;

    use super::*;

    fn store() -> (Arc<dyn Store>, Timings) {
        let timings = timings();
        (
            timed(Arc::new(MemoryStore::new()), timings.clone()),
            timings,
        )
    }

    /// One series of the histogram for `operation`: `count` or `sum`.
    fn series(timings: &Timings, series: &str, operation: &str) -> f64 {
        let mut text = String::new();
        let mut registry = prometheus_client::registry::Registry::default();
        registry.register("store", "", timings.clone());
        prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
        let name = format!("store_{series}{{operation=\"{operation}\"}}");
        crate::metrics::sample(&text, &name).unwrap_or(0.0)
    }

    /// How many calls of `operation` were timed.
    fn count(timings: &Timings, operation: &str) -> u64 {
        series(timings, "count", operation) as u64
    }

    /// The seconds all calls of `operation` took together.
    fn sum(timings: &Timings, operation: &str) -> f64 {
        series(timings, "sum", operation)
    }

    /// Timing changes nothing about the store: the suite every backend
    /// passes, passed through the wrapper.
    #[tokio::test]
    async fn a_timed_store_behaves_like_the_store_it_wraps() {
        suite::policy_text_is_kept_verbatim(&*store().0).await;
        suite::policy_version_counts_every_change(&*store().0).await;
        suite::tailnet_settings_are_kept(&*store().0).await;
        suite::generation_only_goes_up(&*store().0).await;
        suite::versions_follow_their_transaction(&*store().0).await;
        suite::users_get_sequential_ids_and_unique_names(&*store().0).await;
        suite::users_are_renamed_and_deleted(&*store().0).await;
        suite::roles_are_set_by_hand_and_survive_logins(&*store().0).await;
        suite::auth_keys_record_who_created_them(&*store().0).await;
        suite::local_users_are_given_a_profile(&*store().0).await;
        suite::provider_users_are_matched_only_by_issuer_and_subject(&*store().0).await;
        suite::provider_user_profile_is_refreshed_on_login(&*store().0).await;
        suite::names_shared_by_provider_users_are_ambiguous(&*store().0).await;
        suite::node_lifecycle(&*store().0).await;
        suite::node_fields_round_trip(&*store().0).await;
        suite::node_creation_validates_user_and_name(&*store().0).await;
        suite::a_machine_can_hold_several_nodes(&*store().0).await;
        suite::tagged_nodes_and_keys_need_no_user(&*store().0).await;
        suite::personal_tokens_are_found_by_prefix_and_go_with_their_user(&*store().0).await;
        suite::oauth_clients_take_their_tokens_and_keys_with_them(&*store().0).await;
        suite::addresses_are_unique(&*store().0).await;
        suite::given_names_are_unique(&*store().0).await;
        suite::node_ids_are_never_reused(&*store().0).await;
        suite::auth_key_lifecycle(&*store().0).await;
        suite::auth_keys_are_expired_and_deleted(&*store().0).await;
        suite::ssh_check_proofs_are_kept_per_pair_and_go_with_their_nodes(&*store().0).await;
        suite::web_sessions_are_found_by_token_and_go_with_their_user(&*store().0).await;
        suite::auth_key_can_be_marked_used_only_once(&*store().0).await;
        suite::transaction_commits_everything_together(store().0).await;
        suite::dropped_transaction_changes_nothing(&*store().0).await;
        suite::failed_call_leaves_the_transaction_usable(&*store().0).await;
        suite::transactions_do_not_nest(&*store().0).await;
        suite::abandoned_calls_leave_no_trace(&*store().0).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_timed_store_behaves_like_the_store_it_wraps_under_concurrency() {
        suite::concurrent_first_logins_share_one_user(store().0).await;
        suite::concurrent_use_of_a_key_has_one_winner(store().0).await;
        suite::concurrent_transactions_run_one_at_a_time(store().0).await;
    }

    #[tokio::test]
    async fn calls_are_timed_under_their_own_names_in_and_out_of_transactions() {
        let (store, timings) = store();
        assert_eq!(store.name(), MemoryStore::new().name());
        let alice = store.create_user("alice").await.unwrap();
        // A call that fails took time too.
        store.create_user("alice").await.unwrap_err();
        assert_eq!(store.get_user(alice.id).await.unwrap(), Some(alice));
        assert_eq!(count(&timings, "create_user"), 2);
        assert_eq!(count(&timings, "get_user"), 1);
        assert_eq!(count(&timings, "list_users"), 0);

        let tx = store.begin().await.unwrap();
        tx.create_user("bob").await.unwrap();
        assert_eq!(tx.list_users().await.unwrap().len(), 2);
        // A transaction opens no transaction, but the attempt is a call.
        tx.begin().await.unwrap_err();
        tx.commit().await.unwrap();
        assert_eq!(count(&timings, "begin"), 2);
        assert_eq!(count(&timings, "commit"), 1);
        assert_eq!(count(&timings, "create_user"), 3);
        assert_eq!(count(&timings, "list_users"), 1);
        assert_eq!(store.list_users().await.unwrap().len(), 2);

        // A call the caller stops waiting for is timed for as long as it
        // was waited for: here a `begin` behind an open transaction.
        let held = store.begin().await.unwrap();
        let waited = Duration::from_millis(50);
        assert!(tokio::time::timeout(waited, store.begin()).await.is_err());
        assert_eq!(count(&timings, "begin"), 4);
        assert!(sum(&timings, "begin") >= waited.as_secs_f64());
        drop(held);

        // A dropped transaction is not a commit.
        drop(store.begin().await.unwrap());
        assert_eq!(count(&timings, "begin"), 5);
        assert_eq!(count(&timings, "commit"), 1);
    }
}

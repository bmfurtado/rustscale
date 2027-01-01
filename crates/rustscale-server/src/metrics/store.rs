//! Times every call the core makes on the store.

use std::sync::Arc;
use std::time::{Instant, SystemTime};

use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::histogram::Histogram;
use rustscale_plugin_api::{
    LocalProfile, NewAuthKey, NewNode, NewOAuthClient, NewWebSession, PluginResult, SshCheckProof,
    Store, StoreOps, Transaction, WebSession, WebSessionId, async_trait,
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
    /// The name of the [`StoreOps`], [`Store`] or [`Transaction`] method.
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

/// What is wrapped: a store or a transaction.
trait Inner: Send + Sync + std::fmt::Debug {
    fn ops(&self) -> &dyn StoreOps;
}

impl Inner for Arc<dyn Store> {
    fn ops(&self) -> &dyn StoreOps {
        &**self
    }
}

impl Inner for Box<dyn Transaction> {
    fn ops(&self) -> &dyn StoreOps {
        &**self
    }
}

/// Implements [`StoreOps`] for [`Timed`]: each listed method is passed on
/// to what is wrapped and timed under its own name. A method added to
/// the trait is added here with its signature.
macro_rules! timed_store {
    ($( $name:ident ( $( $arg:ident : $ty:ty ),* ) -> $ret:ty; )*) => {
        #[async_trait]
        impl<S: Inner> StoreOps for Timed<S> {
            fn name(&self) -> &'static str {
                self.inner.ops().name()
            }

            $(
                async fn $name(&self, $( $arg: $ty ),*) -> PluginResult<$ret> {
                    self.time(stringify!($name), self.inner.ops().$name($( $arg ),*))
                        .await
                }
            )*
        }
    };
}

timed_store! {
    create_user(name: &str) -> User;
    get_user(id: UserId) -> Option<User>;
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
    mark_seen(nodes: &[NodeId], users: &[UserId], at: SystemTime) -> ();
    create_auth_key(key: NewAuthKey) -> AuthKey;
    auth_key_by_prefix(prefix: &str) -> Option<AuthKey>;
    get_auth_key(id: AuthKeyId) -> Option<AuthKey>;
    list_auth_keys() -> Vec<AuthKey>;
    mark_auth_key_used(id: AuthKeyId, at: SystemTime) -> bool;
    set_auth_key_expiry(id: AuthKeyId, expires_at: SystemTime) -> bool;
    delete_auth_key(id: AuthKeyId) -> bool;
    revoke_auth_key(id: AuthKeyId, at: SystemTime) -> bool;
    delete_auth_keys_dead_by(at: SystemTime) -> u64;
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
    delete_personal_tokens_expired_by(at: SystemTime) -> u64;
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
impl Store for Timed<Arc<dyn Store>> {
    /// Timed from the request to the transaction being open, which
    /// includes the wait for another one to end.
    async fn begin(&self) -> PluginResult<Box<dyn Transaction>> {
        let tx = self.time("begin", self.inner.begin()).await?;
        Ok(Box::new(Timed {
            inner: tx,
            timings: self.timings.clone(),
        }))
    }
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

    // Timing changes nothing about the store: the suite every backend
    // passes, passed through the wrapper.
    rustscale_plugin_api::store_tests!(store().0);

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
        tx.commit().await.unwrap();
        assert_eq!(count(&timings, "begin"), 1);
        assert_eq!(count(&timings, "commit"), 1);
        assert_eq!(count(&timings, "create_user"), 3);
        assert_eq!(count(&timings, "list_users"), 1);
        assert_eq!(store.list_users().await.unwrap().len(), 2);

        // A call the caller stops waiting for is timed for as long as it
        // was waited for: here a `begin` behind an open transaction.
        let held = store.begin().await.unwrap();
        let waited = Duration::from_millis(50);
        // The wait is measured from after the call has started: a timeout
        // set before could run out a little sooner than the call is old.
        let mut call = store.begin();
        assert!(futures_util::poll!(&mut call).is_pending());
        tokio::time::sleep(waited).await;
        assert!(futures_util::poll!(&mut call).is_pending());
        drop(call);
        assert_eq!(count(&timings, "begin"), 3);
        assert!(sum(&timings, "begin") >= waited.as_secs_f64());
        drop(held);

        // A dropped transaction is not a commit.
        drop(store.begin().await.unwrap());
        assert_eq!(count(&timings, "begin"), 4);
        assert_eq!(count(&timings, "commit"), 1);
    }
}

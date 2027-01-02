//! Times every call the core makes on the store.

use std::sync::Arc;
use std::time::Instant;

use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::histogram::Histogram;
use rustscale_plugin_api::{PluginResult, Store, StoreOps, Transaction, async_trait};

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

/// Implements [`StoreOps`] for [`Timed`]: each method is passed on to
/// what is wrapped and timed under its own name.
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

rustscale_plugin_api::store_ops!(timed_store);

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

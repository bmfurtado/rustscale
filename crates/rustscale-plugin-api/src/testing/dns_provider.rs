//! What every [`DnsProvider`] must do.

use std::sync::Arc;
use std::time::Duration;

use crate::{Ctx, DnsProvider, RequestId, TxtRecord, async_trait};

/// A provider and a zone it may write to, whose nameserver the suite can
/// look into. The zone holds no TXT records at first.
#[async_trait]
pub trait WritableZone: Send + Sync {
    fn provider(&self) -> &dyn DnsProvider;
    /// The zone's name, as in [`TxtRecord::zone`].
    fn zone(&self) -> &str;
    /// The values of the TXT records at `name` now, asked of the
    /// nameserver and not of the provider.
    async fn txt(&self, name: &str) -> Vec<String>;
}

/// Holds a [`DnsProvider`] to everything in this module: one test per
/// case. The argument makes an `Arc<dyn WritableZone>` and may await; an
/// attribute after it, such as `#[ignore]`, goes to every test.
#[macro_export]
macro_rules! dns_provider_tests {
    ($($plugin:tt)+) => {
        $crate::plugin_tests! {
            dns_provider: $crate::testing::dns_provider::WritableZone = $($plugin)+;
            values_are_added_beside_each_other,
            a_value_can_be_added_twice,
            a_value_is_removed_alone,
            a_value_that_is_not_there_can_be_removed,
        }
    };
}

fn ctx() -> Ctx {
    Ctx::start(RequestId(0))
}

fn record(zone: &dyn WritableZone, host: &str, value: &str) -> TxtRecord {
    TxtRecord {
        zone: zone.zone().into(),
        name: format!("_acme-challenge.{host}.{}", zone.zone()),
        value: value.into(),
        ttl: Duration::from_secs(60),
    }
}

async fn add(zone: &dyn WritableZone, record: &TxtRecord) {
    let added = zone.provider().add_txt(&ctx(), record).await;
    added.unwrap_or_else(|e| panic!("adding {record:?}: {e}"));
}

async fn remove(zone: &dyn WritableZone, record: &TxtRecord) {
    let removed = zone.provider().remove_txt(&ctx(), record).await;
    removed.unwrap_or_else(|e| panic!("removing {record:?}: {e}"));
}

async fn values(zone: &dyn WritableZone, record: &TxtRecord) -> Vec<String> {
    let mut values = zone.txt(&record.name).await;
    values.sort();
    values
}

/// A name holds every value added to it: a wildcard certificate and one
/// for the name itself are proven at the same name.
pub async fn values_are_added_beside_each_other(zone: Arc<dyn WritableZone>) {
    let first = record(&*zone, "laptop", "first");
    let second = record(&*zone, "laptop", "second");
    let elsewhere = record(&*zone, "phone", "third");
    for record in [&first, &second, &elsewhere] {
        add(&*zone, record).await;
    }
    assert_eq!(values(&*zone, &first).await, ["first", "second"]);
    assert_eq!(values(&*zone, &elsewhere).await, ["third"]);
}

/// Adding a value that is there succeeds and changes nothing: it is still
/// one value, which one removal takes away.
pub async fn a_value_can_be_added_twice(zone: Arc<dyn WritableZone>) {
    let record = record(&*zone, "laptop", "value");
    add(&*zone, &record).await;
    add(&*zone, &record).await;
    assert_eq!(values(&*zone, &record).await, ["value"]);
    remove(&*zone, &record).await;
    assert!(values(&*zone, &record).await.is_empty());
}

/// Removing a value leaves the others at its name, and the same value at
/// another name.
pub async fn a_value_is_removed_alone(zone: Arc<dyn WritableZone>) {
    let gone = record(&*zone, "laptop", "gone");
    let kept = record(&*zone, "laptop", "kept");
    let elsewhere = record(&*zone, "phone", "gone");
    for record in [&gone, &kept, &elsewhere] {
        add(&*zone, record).await;
    }
    remove(&*zone, &gone).await;
    assert_eq!(values(&*zone, &kept).await, ["kept"]);
    assert_eq!(values(&*zone, &elsewhere).await, ["gone"]);
}

/// Removing succeeds when the value is not there, whether it was removed
/// before, the name holds others, or the name holds nothing.
pub async fn a_value_that_is_not_there_can_be_removed(zone: Arc<dyn WritableZone>) {
    let value = record(&*zone, "laptop", "value");
    let other = record(&*zone, "laptop", "other");
    remove(&*zone, &value).await;
    add(&*zone, &value).await;
    remove(&*zone, &other).await;
    assert_eq!(values(&*zone, &value).await, ["value"]);
    remove(&*zone, &value).await;
    remove(&*zone, &value).await;
    assert!(values(&*zone, &value).await.is_empty());
}

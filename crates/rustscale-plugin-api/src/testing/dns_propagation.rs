//! What every [`DnsPropagation`] must do.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::{Ctx, DnsPropagation, PublicRecord, RequestId, async_trait};

/// A look at the public DNS, and a zone in it the suite can add records
/// to. The zone holds only what a zone must have at first.
#[async_trait]
pub trait PublicZone: Send + Sync {
    fn propagation(&self) -> &dyn DnsPropagation;
    /// The zone's name, without a trailing dot.
    fn zone(&self) -> &str;
    async fn add_txt(&self, name: &str, value: &str);
    async fn add_address(&self, name: &str, address: IpAddr);
}

/// Holds a [`DnsPropagation`] to everything in this module: one test per
/// case. The argument makes an `Arc<dyn PublicZone>` and may await; an
/// attribute after it, such as `#[ignore]`, goes to every test.
#[macro_export]
macro_rules! dns_propagation_tests {
    ($($plugin:tt)+) => {
        $crate::plugin_tests! {
            dns_propagation: $crate::testing::dns_propagation::PublicZone = $($plugin)+;
            a_value_is_waited_for_until_it_is_served,
            waiting_ends_at_the_deadline,
            what_a_name_holds_is_told,
            a_name_nobody_uses_holds_nothing,
        }
    };
}

fn ctx() -> Ctx {
    Ctx::start(RequestId(0))
}

/// Waiting goes on while the name holds another value, and ends well
/// before the deadline once the value is served.
pub async fn a_value_is_waited_for_until_it_is_served(zone: Arc<dyn PublicZone>) {
    let name = format!("_acme-challenge.laptop.{}", zone.zone());
    zone.add_txt(&name, "other").await;
    let ctx = ctx().until(Instant::now() + Duration::from_secs(60));
    let waiting = zone.propagation().wait_for_txt(&ctx, &name, "value");
    let mut waiting = std::pin::pin!(waiting);
    let early = tokio::time::timeout(Duration::from_secs(2), &mut waiting).await;
    assert!(early.is_err(), "a value nobody serves was seen: {early:?}");
    zone.add_txt(&name, "value").await;
    tokio::time::timeout(Duration::from_secs(30), waiting)
        .await
        .expect("a value that is served was not seen in 30 seconds")
        .expect("waiting for a value that is served");
}

/// A value that never shows is a failure once the deadline has passed,
/// not a success and not a wait without end.
pub async fn waiting_ends_at_the_deadline(zone: Arc<dyn PublicZone>) {
    let name = format!("_acme-challenge.laptop.{}", zone.zone());
    zone.add_txt(&name, "other").await;
    let ctx = ctx().until(Instant::now() + Duration::from_secs(3));
    let waiting = zone.propagation().wait_for_txt(&ctx, &name, "value");
    tokio::time::timeout(Duration::from_secs(20), waiting)
        .await
        .expect("still waiting long after the deadline")
        .expect_err("a value nobody serves was seen");
}

/// A name in use is never told to be free: not a host, not a name with
/// records of another type, and not one that only has names below it.
pub async fn what_a_name_holds_is_told(zone: Arc<dyn PublicZone>) {
    let address: IpAddr = "192.0.2.80".parse().expect("an address");
    let host = format!("www.{}", zone.zone());
    zone.add_address(&host, address).await;
    let text = format!("text.{}", zone.zone());
    zone.add_txt(&text, "value").await;
    let below = format!("host.above.{}", zone.zone());
    zone.add_address(&below, address).await;

    let held = async |name: &str| {
        let held = zone.propagation().records_at(&ctx(), name).await;
        held.unwrap_or_else(|e| panic!("asking what {name} holds: {e}"))
    };
    assert_eq!(held(&host).await, [PublicRecord::Address(address)]);
    assert_ne!(held(&text).await, []);
    assert_ne!(held(&format!("above.{}", zone.zone())).await, []);
}

/// Nothing at the name or below it is an empty answer, not a failure,
/// also beside names that are in use.
pub async fn a_name_nobody_uses_holds_nothing(zone: Arc<dyn PublicZone>) {
    let address: IpAddr = "192.0.2.80".parse().expect("an address");
    zone.add_address(&format!("www.{}", zone.zone()), address)
        .await;
    let free = format!("laptop.{}", zone.zone());
    let held = zone.propagation().records_at(&ctx(), &free).await;
    assert_eq!(held.expect("asking what a free name holds"), []);
}

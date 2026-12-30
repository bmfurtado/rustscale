use std::time::Duration;

use crate::{Ctx, PluginResult, async_trait};

/// A TXT record in a public DNS zone.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TxtRecord {
    /// The zone the record belongs to, without a trailing dot, in lower
    /// case: `example.com`.
    pub zone: String,
    /// The record's full name, inside `zone`, without a trailing dot, in
    /// lower case: `_acme-challenge.laptop.example.com`.
    pub name: String,
    pub value: String,
    pub ttl: Duration,
}

/// Writes records into a public DNS zone, so that a node can prove to a
/// certificate authority that it holds its name (ACME's DNS-01
/// challenge). See `docs/decisions/0018-node-certificates.md`.
///
/// A name may hold several values at once: a wildcard certificate is
/// proven by two. So a provider adds and removes single values and never
/// replaces what a name holds.
#[async_trait]
pub trait DnsProvider: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    /// Add `record` beside whatever its name already holds. Adding a
    /// value that is already there succeeds.
    async fn add_txt(&self, ctx: &Ctx, record: &TxtRecord) -> PluginResult<()>;

    /// Remove this one value of `record`'s name and leave the others.
    /// Removing a value that is not there succeeds.
    async fn remove_txt(&self, ctx: &Ctx, record: &TxtRecord) -> PluginResult<()>;
}

/// Tells when the world can see a record a [`DnsProvider`] wrote.
///
/// A provider's answer means the record was accepted, not that every
/// nameserver of the zone serves it yet, and a certificate authority that
/// looks too early counts the attempt as failed.
#[async_trait]
pub trait DnsPropagation: Send + Sync + std::fmt::Debug {
    /// Wait until every authoritative nameserver of the zone holding
    /// `name` answers its TXT lookup with `value`, or fail once the
    /// context's deadline has passed.
    async fn wait_for_txt(&self, ctx: &Ctx, name: &str, value: &str) -> PluginResult<()>;
}

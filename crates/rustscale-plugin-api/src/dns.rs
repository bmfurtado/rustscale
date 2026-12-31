use std::net::IpAddr;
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
    ///
    /// Fail with [`PluginError::Unchanged`](crate::PluginError::Unchanged)
    /// when the record was certainly not written. After any other error
    /// the core takes it that it may have been, and has it removed.
    async fn add_txt(&self, ctx: &Ctx, record: &TxtRecord) -> PluginResult<()>;

    /// Remove this one value of `record`'s name and leave the others.
    /// Removing a value that is not there succeeds.
    async fn remove_txt(&self, ctx: &Ctx, record: &TxtRecord) -> PluginResult<()>;
}

/// A record the public DNS holds at a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicRecord {
    /// An A or AAAA record.
    Address(IpAddr),
    /// A record of any other type, by the type's name: `CNAME`, `MX`.
    Other(String),
    /// None of the above, but the name exists: it holds records of
    /// types that were not asked for, or there are names below it.
    Exists,
}

/// Looks at the public DNS, as the rest of the world sees it.
///
/// It tells when a record a [`DnsProvider`] wrote can be seen. A
/// provider's answer means the record was accepted, not that every
/// nameserver of the zone serves it yet, and a certificate authority that
/// looks too early counts the attempt as failed.
///
/// It also tells what a name already holds. A node picks its own name,
/// and a certificate for a name that is someone's web or mail server
/// would let the node pass for it.
#[async_trait]
pub trait DnsPropagation: Send + Sync + std::fmt::Debug {
    /// Wait until every authoritative nameserver of the zone holding
    /// `name` answers its TXT lookup with `value`, or fail once the
    /// context's deadline has passed.
    async fn wait_for_txt(&self, ctx: &Ctx, name: &str, value: &str) -> PluginResult<()>;

    /// What the zone's own nameservers serve at `name`, including what
    /// a wildcard makes up for it. Empty only when they say that
    /// nothing exists at the name or below it. A failure to find out is
    /// an error, never an empty answer.
    async fn records_at(&self, ctx: &Ctx, name: &str) -> PluginResult<Vec<PublicRecord>>;
}

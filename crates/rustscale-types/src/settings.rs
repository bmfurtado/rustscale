//! Settings of the tailnet that an administrator changes while the
//! server runs.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::DnsChoices;

/// What an administrator has chosen for the whole tailnet. A tailnet
/// nobody has set anything for has the defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TailnetSettings {
    /// Whether a device that registers for the first time waits for an
    /// administrator's approval before it is part of the tailnet. It
    /// says nothing about devices already registered: see
    /// `Node::approved`.
    pub device_approval: bool,
    /// The DNS settings chosen while the server runs. One the
    /// configuration file gives as well is kept here but not used.
    pub dns: DnsChoices,
    /// The DNS zones devices can be placed in (`Node::zone`), each a DNS
    /// label: the subdomain of the base domain its devices are named
    /// under.
    pub zones: BTreeSet<String>,
}

//! DNS settings an administrator chooses for the tailnet.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// A DNS server clients are told to send queries to. As text it is the
/// address or the URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum Resolver {
    /// Plain DNS on port 53 of this address.
    Ip(IpAddr),
    /// DNS over HTTPS at this `https://` URL.
    Https(String),
}

impl fmt::Display for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Https(url) => url.fmt(f),
        }
    }
}

impl From<Resolver> for String {
    fn from(resolver: Resolver) -> Self {
        resolver.to_string()
    }
}

/// Reads back what `Display` wrote. It does not check that a URL is one:
/// whoever takes a resolver from a person does.
impl From<String> for Resolver {
    fn from(text: String) -> Self {
        match text.parse() {
            Ok(ip) => Self::Ip(ip),
            Err(_) => Self::Https(text),
        }
    }
}

/// The DNS settings somebody has chosen, in the configuration file or
/// while the server runs. `None` is a setting left open, which is not
/// the same as one chosen to be empty. Domains are lowercase and carry
/// no trailing dot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsChoices {
    /// Whether clients are told to resolve node names themselves.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_dns: Option<bool>,
    /// Resolvers for every name no other rule covers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nameservers: Option<Vec<Resolver>>,
    /// Whether `nameservers` replace the resolvers a device already has,
    /// or are only used by devices that have none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub override_local_dns: Option<bool>,
    /// Resolvers for the names under one domain (split DNS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split: Option<BTreeMap<String, Vec<Resolver>>>,
    /// Domains bare names are tried under, after the base domain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_domains: Option<Vec<String>>,
}

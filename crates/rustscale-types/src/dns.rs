//! DNS settings an administrator chooses for the tailnet.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Where a DNS server is asked. As text it is the address or the URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResolverAddr {
    /// Plain DNS on port 53 of this address.
    Ip(IpAddr),
    /// DNS over HTTPS at this `https://` URL.
    Https(String),
}

impl fmt::Display for ResolverAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Https(url) => url.fmt(f),
        }
    }
}

/// Reads back what `Display` wrote. It does not check that a URL is one:
/// whoever takes a resolver from a person does.
impl From<String> for ResolverAddr {
    fn from(text: String) -> Self {
        match text.parse() {
            Ok(ip) => Self::Ip(ip),
            Err(_) => Self::Https(text),
        }
    }
}

/// A DNS server clients are told to send queries to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "StoredResolver", into = "StoredResolver")]
pub struct Resolver {
    pub addr: ResolverAddr,
    /// Whether a device that uses an exit node asks this server all the
    /// same. Otherwise it asks the exit node instead.
    pub use_with_exit_node: bool,
}

/// One without the mark is stored as the text alone, as all were before
/// there was one.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum StoredResolver {
    Plain(String),
    Marked {
        address: String,
        use_with_exit_node: bool,
    },
}

impl From<Resolver> for StoredResolver {
    fn from(resolver: Resolver) -> Self {
        let address = resolver.addr.to_string();
        match resolver.use_with_exit_node {
            false => Self::Plain(address),
            true => Self::Marked {
                address,
                use_with_exit_node: true,
            },
        }
    }
}

impl From<StoredResolver> for Resolver {
    fn from(stored: StoredResolver) -> Self {
        match stored {
            StoredResolver::Plain(address) => address.into(),
            StoredResolver::Marked {
                address,
                use_with_exit_node,
            } => Self {
                addr: address.into(),
                use_with_exit_node,
            },
        }
    }
}

/// As with [`ResolverAddr`], without the mark.
impl From<String> for Resolver {
    fn from(text: String) -> Self {
        ResolverAddr::from(text).into()
    }
}

/// A resolver without the mark.
impl From<ResolverAddr> for Resolver {
    fn from(addr: ResolverAddr) -> Self {
        Self {
            addr,
            use_with_exit_node: false,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolvers_are_stored_with_their_mark_and_read_from_before_there_was_one() {
        let plain = Resolver::from(ResolverAddr::from("9.9.9.9".to_owned()));
        let marked = Resolver {
            addr: ResolverAddr::from("https://dns.example.net/q".to_owned()),
            use_with_exit_node: true,
        };
        let list = vec![plain, marked];
        let text = serde_json::to_string(&list).unwrap();
        assert_eq!(
            text,
            r#"["9.9.9.9",{"address":"https://dns.example.net/q","use_with_exit_node":true}]"#
        );
        assert_eq!(serde_json::from_str::<Vec<Resolver>>(&text).unwrap(), list);
    }
}

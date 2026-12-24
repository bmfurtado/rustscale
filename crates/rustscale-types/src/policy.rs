//! Compiled packet-filter rules, the output of a policy engine.
//!
//! The shapes mirror what Tailscale's control plane sends in
//! `MapResponse.PacketFilter`, so a rule can say exactly what Tailscale
//! would: `*`, a bare address, a prefix or an address range.

use std::fmt;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// An inclusive port range. `PortRange::ANY` matches every port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    pub const ANY: PortRange = PortRange {
        first: 0,
        last: u16::MAX,
    };

    pub const fn single(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }

    pub const fn contains(&self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }
}

/// A set of addresses named in a filter rule. Displays in the form
/// Tailscale clients parse: `*`, `100.64.0.1`, `10.0.0.0/8` or
/// `100.64.0.0-100.115.91.255`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FilterAddr {
    /// Every address of both families.
    Any,
    Addr(IpAddr),
    Net(IpNet),
    /// Inclusive range; both ends are of the same family.
    Range(IpAddr, IpAddr),
}

impl FilterAddr {
    /// A prefix, written as a bare address when it covers exactly one.
    pub fn from_net(net: IpNet) -> Self {
        if net.prefix_len() == net.max_prefix_len() {
            Self::Addr(net.addr())
        } else {
            Self::Net(net.trunc())
        }
    }
}

impl fmt::Display for FilterAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Addr(addr) => write!(f, "{addr}"),
            Self::Net(net) => write!(f, "{net}"),
            Self::Range(first, last) => write!(f, "{first}-{last}"),
        }
    }
}

/// One destination of a filter rule: addresses and the ports open on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FilterDest {
    pub addr: FilterAddr,
    pub ports: PortRange,
}

/// One allow rule delivered to a node: traffic from any of `sources` to any
/// of `destinations` is accepted. Tailscale's filter is default-deny.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRule {
    pub sources: Vec<FilterAddr>,
    pub destinations: Vec<FilterDest>,
    /// IANA protocol numbers the rule is limited to. Empty means the
    /// client's default set: TCP, UDP, ICMP and ICMPv6.
    pub protocols: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_range_bounds_are_inclusive() {
        let r = PortRange {
            first: 80,
            last: 443,
        };
        assert!(r.contains(80) && r.contains(443));
        assert!(!r.contains(79) && !r.contains(444));
        assert!(PortRange::ANY.contains(0) && PortRange::single(22).contains(22));
    }

    #[test]
    fn filter_addresses_display_as_tailscale_writes_them() {
        let net = |s: &str| s.parse::<IpNet>().unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(FilterAddr::Any.to_string(), "*");
        assert_eq!(
            FilterAddr::from_net(net("100.64.0.1/32")).to_string(),
            "100.64.0.1"
        );
        assert_eq!(
            FilterAddr::from_net(net("fd7a:115c:a1e0::1/128")).to_string(),
            "fd7a:115c:a1e0::1"
        );
        assert_eq!(
            FilterAddr::from_net(net("10.0.0.0/8")).to_string(),
            "10.0.0.0/8"
        );
        assert_eq!(
            FilterAddr::Range(ip("100.64.0.0"), ip("100.115.91.255")).to_string(),
            "100.64.0.0-100.115.91.255"
        );
    }
}

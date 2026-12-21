//! Compiled packet-filter rules, the output of a policy engine.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// An inclusive port range. `PortRange::ANY` matches every port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

/// One allow rule delivered to a node: traffic from any of `sources` to any
/// of `destinations` is accepted. Tailscale's filter is default-deny.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRule {
    pub sources: Vec<IpNet>,
    pub destinations: Vec<(IpNet, PortRange)>,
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
}

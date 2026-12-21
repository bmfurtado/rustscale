//! Sequential address allocation from the tailnet prefixes.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use rustscale_types::Node;

/// Tailscale's MagicDNS resolver address; never handed to a node.
const QUAD100: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// Lowest free IPv4 address in `prefix`, skipping the network and broadcast
/// addresses and 100.100.100.100.
pub(crate) fn next_v4(prefix: Ipv4Net, nodes: &[Node]) -> Option<Ipv4Addr> {
    let taken: HashSet<Ipv4Addr> = nodes.iter().filter_map(|n| n.ipv4).collect();
    prefix
        .hosts()
        .find(|ip| *ip != QUAD100 && !taken.contains(ip))
}

/// Lowest free IPv6 address in `prefix`, starting at `::1` of the prefix.
pub(crate) fn next_v6(prefix: Ipv6Net, nodes: &[Node]) -> Option<Ipv6Addr> {
    let taken: HashSet<Ipv6Addr> = nodes.iter().filter_map(|n| n.ipv6).collect();
    prefix.hosts().skip(1).find(|ip| !taken.contains(ip))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::SystemTime;

    use rustscale_types::{MachineKey, NodeId, NodeKey, UserId};

    use super::*;

    fn node(v4: &str, v6: &str) -> Node {
        Node {
            id: NodeId(1),
            user: UserId(1),
            hostname: "n".into(),
            machine_key: MachineKey::from_bytes([0; 32]),
            node_key: NodeKey::from_bytes([0; 32]),
            disco_key: None,
            ipv4: Some(v4.parse().unwrap()),
            ipv6: Some(v6.parse().unwrap()),
            tags: BTreeSet::new(),
            endpoints: vec![],
            hostinfo: None,
            ephemeral: false,
            created_at: SystemTime::UNIX_EPOCH,
            key_expiry: None,
        }
    }

    #[test]
    fn allocates_lowest_free_addresses() {
        let v4: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        let v6: Ipv6Net = "fd7a:115c:a1e0::/48".parse().unwrap();
        assert_eq!(next_v4(v4, &[]), Some("100.64.0.1".parse().unwrap()));
        assert_eq!(next_v6(v6, &[]), Some("fd7a:115c:a1e0::1".parse().unwrap()));
        let used = [
            node("100.64.0.1", "fd7a:115c:a1e0::1"),
            node("100.64.0.3", "fd7a:115c:a1e0::2"),
        ];
        assert_eq!(next_v4(v4, &used), Some("100.64.0.2".parse().unwrap()));
        assert_eq!(
            next_v6(v6, &used),
            Some("fd7a:115c:a1e0::3".parse().unwrap())
        );
    }

    #[test]
    fn skips_quad100_and_reports_exhaustion() {
        let v4: Ipv4Net = "100.100.100.100/31".parse().unwrap();
        assert_eq!(next_v4(v4, &[]), Some("100.100.100.101".parse().unwrap()));
        let tiny: Ipv4Net = "10.0.0.0/30".parse().unwrap();
        let used = [node("10.0.0.1", "fd00::1"), node("10.0.0.2", "fd00::2")];
        assert_eq!(next_v4(tiny, &used), None);
    }
}

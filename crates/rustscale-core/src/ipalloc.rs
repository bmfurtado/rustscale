//! Sequential address allocation from the tailnet prefixes.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use rustscale_types::Node;

/// Tailscale's MagicDNS resolver addresses; never handed to a node.
const QUAD100: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const SERVICE_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

/// 100.115.92.0/23, which ChromeOS uses for its VMs. Tailscale keeps it out
/// of tailnets, and `*` in a policy does not cover it.
fn chromeos_vm_range(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    (a, b) == (100, 115) && (c == 92 || c == 93)
}

/// Lowest free IPv4 address in `prefix`, skipping the network and broadcast
/// addresses, 100.100.100.100 and the ChromeOS VM range.
pub(crate) fn next_v4(prefix: Ipv4Net, nodes: &[Node]) -> Option<Ipv4Addr> {
    let taken: HashSet<Ipv4Addr> = nodes.iter().filter_map(|n| n.ipv4).collect();
    prefix
        .hosts()
        .find(|ip| *ip != QUAD100 && !chromeos_vm_range(*ip) && !taken.contains(ip))
}

/// Lowest free IPv6 address in `prefix`, starting at `::1` of the prefix and
/// skipping fd7a:115c:a1e0::53.
pub(crate) fn next_v6(prefix: Ipv6Net, nodes: &[Node]) -> Option<Ipv6Addr> {
    let taken: HashSet<Ipv6Addr> = nodes.iter().filter_map(|n| n.ipv6).collect();
    prefix
        .hosts()
        .skip(1)
        .find(|ip| *ip != SERVICE_V6 && !taken.contains(ip))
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
            given_name: "n".into(),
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
            approved_routes: Vec::new(),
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

    #[test]
    fn skips_addresses_tailscale_reserves() {
        let inside: Ipv4Net = "100.115.92.0/23".parse().unwrap();
        assert_eq!(next_v4(inside, &[]), None);
        // 100.115.92.0/22 is the VM range followed by 100.115.94.0/23.
        let across: Ipv4Net = "100.115.92.0/22".parse().unwrap();
        assert_eq!(next_v4(across, &[]), Some("100.115.94.0".parse().unwrap()));

        let v6: Ipv6Net = "fd7a:115c:a1e0::50/124".parse().unwrap();
        let used: Vec<Node> = ["51", "52"]
            .iter()
            .map(|last| node("100.64.0.1", &format!("fd7a:115c:a1e0::{last}")))
            .collect();
        assert_eq!(
            next_v6(v6, &used),
            Some("fd7a:115c:a1e0::54".parse().unwrap())
        );
    }
}

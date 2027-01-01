//! Address allocation from the tailnet prefixes: the lowest free address,
//! or one picked at random.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use rustscale_types::Node;

/// Tailscale's MagicDNS resolver addresses; never handed to a node.
const QUAD100: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const SERVICE_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

/// fd7a:115c:a1e0:b1a::/64, where Tailscale maps IPv4 subnets behind a
/// router into IPv6 (4via6). Clients route it to subnet routers, so it is
/// never a node's own address.
fn via_range(ip: Ipv6Addr) -> bool {
    ip.segments()[..4] == [0xfd7a, 0x115c, 0xa1e0, 0xb1a]
}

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
/// skipping fd7a:115c:a1e0::53 and the 4via6 range.
pub(crate) fn next_v6(prefix: Ipv6Net, nodes: &[Node]) -> Option<Ipv6Addr> {
    let taken: HashSet<Ipv6Addr> = nodes.iter().filter_map(|n| n.ipv6).collect();
    let last = u128::from(prefix.broadcast());
    let mut next = u128::from(prefix.network()).checked_add(1)?;
    while next <= last {
        let ip = Ipv6Addr::from(next);
        if via_range(ip) {
            // Step over the whole range at once: it has 2^64 addresses.
            next = (next | u128::from(u64::MAX)).checked_add(1)?;
        } else if ip != SERVICE_V6 && !taken.contains(&ip) {
            return Some(ip);
        } else {
            next = next.checked_add(1)?;
        }
    }
    None
}

/// How a new node's addresses are chosen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IpAllocation {
    /// The lowest free address of each prefix.
    #[default]
    Sequential,
    /// A free address picked at random, so that addresses do not show the
    /// order nodes joined in or how many there are.
    Random,
}

impl IpAllocation {
    /// A free IPv4 address in `prefix` for a node joining `nodes`.
    pub(crate) fn v4(self, prefix: Ipv4Net, nodes: &[Node]) -> Option<Ipv4Addr> {
        match self {
            Self::Sequential => next_v4(prefix, nodes),
            Self::Random => random_v4(prefix, nodes, random_or_lowest),
        }
    }

    /// A free IPv6 address in `prefix` for a node joining `nodes`.
    pub(crate) fn v6(self, prefix: Ipv6Net, nodes: &[Node]) -> Option<Ipv6Addr> {
        match self {
            Self::Sequential => next_v6(prefix, nodes),
            Self::Random => random_v6(prefix, nodes, random_or_lowest),
        }
    }
}

/// A random pick, or zero where the operating system gives no randomness:
/// the lowest free address is then as good as any.
fn random_or_lowest() -> u128 {
    os_random().unwrap_or_default()
}

/// How many random picks are tried before taking the lowest free address
/// instead. Picks only keep missing in a prefix that is nearly full.
const RANDOM_PICKS: usize = 64;

/// Random bits from the operating system.
fn os_random() -> Result<u128, rustscale_secrets::NoRandomness> {
    Ok(u128::from_be_bytes(rustscale_secrets::random()?))
}

/// A free IPv4 address in `prefix` picked with `random`, under the rules
/// of [`next_v4`].
fn random_v4(
    prefix: Ipv4Net,
    nodes: &[Node],
    mut random: impl FnMut() -> u128,
) -> Option<Ipv4Addr> {
    let taken: HashSet<Ipv4Addr> = nodes.iter().filter_map(|n| n.ipv4).collect();
    let (network, hostmask) = (u32::from(prefix.network()), u32::from(prefix.hostmask()));
    // What `hosts()` leaves out: a /31 and a /32 have no network or
    // broadcast address.
    let reserved = |ip: Ipv4Addr| {
        prefix.prefix_len() < 31 && (ip == prefix.network() || ip == prefix.broadcast())
    };
    for _ in 0..RANDOM_PICKS {
        // The low bits of the pick: every address is as likely as another.
        let ip = Ipv4Addr::from(network | (random() as u32 & hostmask));
        if !reserved(ip) && ip != QUAD100 && !chromeos_vm_range(ip) && !taken.contains(&ip) {
            return Some(ip);
        }
    }
    next_v4(prefix, nodes)
}

/// A free IPv6 address in `prefix` picked with `random`, under the rules
/// of [`next_v6`].
fn random_v6(
    prefix: Ipv6Net,
    nodes: &[Node],
    mut random: impl FnMut() -> u128,
) -> Option<Ipv6Addr> {
    let taken: HashSet<Ipv6Addr> = nodes.iter().filter_map(|n| n.ipv6).collect();
    let (network, hostmask) = (u128::from(prefix.network()), u128::from(prefix.hostmask()));
    for _ in 0..RANDOM_PICKS {
        let ip = Ipv6Addr::from(network | (random() & hostmask));
        if ip != prefix.network() && ip != SERVICE_V6 && !via_range(ip) && !taken.contains(&ip) {
            return Some(ip);
        }
    }
    next_v6(prefix, nodes)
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
            user: Some(UserId(1)),
            hostname: "n".into(),
            given_name: "n".into(),
            zone: None,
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
            paused_key_expiry: None,
            approved_routes: Vec::new(),
            name_chosen: false,
            tags_given: false,
            approved: true,
            cap_version: None,
            last_seen: None,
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

    /// Picks that count up from `start`, so a test knows what comes next.
    fn counting(start: u128) -> impl FnMut() -> u128 {
        let mut next = start;
        move || {
            next += 1;
            next - 1
        }
    }

    #[test]
    fn random_allocation_picks_inside_the_prefix_and_skips_what_is_not_free() {
        let v4: Ipv4Net = "100.64.0.0/24".parse().unwrap();
        // The pick's low bits choose the address; the rest is ignored.
        assert_eq!(
            random_v4(v4, &[], counting(0xffff_ff07)),
            Some("100.64.0.7".parse().unwrap())
        );
        // The network address, a taken address and the broadcast address
        // are picked again.
        let used = [node("100.64.0.1", "fd7a:115c:a1e0::1")];
        assert_eq!(
            random_v4(v4, &used, counting(0)),
            Some("100.64.0.2".parse().unwrap())
        );
        assert_eq!(
            random_v4(v4, &[], counting(255)),
            Some("100.64.0.1".parse().unwrap()),
            "255 is the broadcast address, 256 the network address"
        );
        let quad: Ipv4Net = "100.100.100.100/31".parse().unwrap();
        assert_eq!(
            random_v4(quad, &[], counting(0)),
            Some("100.100.100.101".parse().unwrap())
        );
        let vms: Ipv4Net = "100.115.92.0/22".parse().unwrap();
        assert_eq!(
            random_v4(vms, &[], counting(0x1ff)),
            Some("100.115.94.0".parse().unwrap())
        );

        let v6: Ipv6Net = "fd7a:115c:a1e0::/48".parse().unwrap();
        assert_eq!(
            random_v6(v6, &[], counting(u128::MAX << 80 | 0xabcd)),
            Some("fd7a:115c:a1e0::abcd".parse().unwrap())
        );
        // The prefix's first address, a taken one and the resolver's.
        assert_eq!(
            random_v6(v6, &used, counting(0)),
            Some("fd7a:115c:a1e0::2".parse().unwrap())
        );
        assert_eq!(
            random_v6(v6, &[], counting(0x53)),
            Some("fd7a:115c:a1e0::54".parse().unwrap())
        );
        // The 4via6 range belongs to subnet routers: every pick in it is
        // made again, here until the picks leave it.
        let last_via = (0xb1a_u128 << 64) | u128::from(u64::MAX);
        assert_eq!(
            random_v6(v6, &[], counting(last_via - 2)),
            Some("fd7a:115c:a1e0:b1b::".parse().unwrap())
        );
        // A prefix that is nothing but that range has no address to give.
        let via: Ipv6Net = "fd7a:115c:a1e0:b1a::/64".parse().unwrap();
        assert_eq!(random_v6(via, &[], counting(1)), None);
        assert_eq!(next_v6(via, &[]), None);
        // Sequential allocation steps over the range without walking it.
        let across: Ipv6Net = "fd7a:115c:a1e0:b1a::/63".parse().unwrap();
        assert_eq!(
            next_v6(across, &[]),
            Some("fd7a:115c:a1e0:b1b::".parse().unwrap())
        );
    }

    #[test]
    fn random_allocation_falls_back_to_the_lowest_free_address() {
        // Picks that always land on a taken address.
        let v4: Ipv4Net = "100.64.0.0/24".parse().unwrap();
        let v6: Ipv6Net = "fd7a:115c:a1e0::/48".parse().unwrap();
        let used = [node("100.64.0.9", "fd7a:115c:a1e0::9")];
        assert_eq!(
            random_v4(v4, &used, || 9),
            Some("100.64.0.1".parse().unwrap())
        );
        assert_eq!(
            random_v6(v6, &used, || 9),
            Some("fd7a:115c:a1e0::1".parse().unwrap())
        );
        // And reports a full prefix.
        let tiny: Ipv4Net = "10.0.0.0/30".parse().unwrap();
        let full = [node("10.0.0.1", "fd00::1"), node("10.0.0.2", "fd00::2")];
        assert_eq!(random_v4(tiny, &full, os_random_or_zero), None);
    }

    fn os_random_or_zero() -> u128 {
        os_random().unwrap_or(0)
    }

    #[test]
    fn random_allocation_spreads_over_the_prefix() {
        let v4: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        let v6: Ipv6Net = "fd7a:115c:a1e0::/48".parse().unwrap();
        let mut nodes = Vec::new();
        for _ in 0..50 {
            let ipv4 = random_v4(v4, &nodes, os_random_or_zero).unwrap();
            let ipv6 = random_v6(v6, &nodes, os_random_or_zero).unwrap();
            assert!(v4.contains(&ipv4) && v6.contains(&ipv6));
            nodes.push(node(&ipv4.to_string(), &ipv6.to_string()));
        }
        let distinct: HashSet<_> = nodes.iter().map(|n| (n.ipv4, n.ipv6)).collect();
        assert_eq!(distinct.len(), 50);
        // Fifty sequential addresses would all be in the first /24.
        let first: Ipv4Net = "100.64.0.0/24".parse().unwrap();
        assert!(nodes.iter().any(|n| !first.contains(&n.ipv4.unwrap())));
    }
}

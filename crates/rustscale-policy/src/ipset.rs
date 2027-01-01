//! A set of IP addresses kept as sorted, merged ranges.
//!
//! Tailscale's control plane describes rule sources as the smallest list of
//! addresses, prefixes and `first-last` ranges covering a set, so adjacent
//! addresses collapse into one entry. This type reproduces that form.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// An inclusive range within one address family. IPv4 sorts before IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Range {
    v6: bool,
    from: u128,
    to: u128,
}

impl Range {
    fn family_max(v6: bool) -> u128 {
        if v6 { u128::MAX } else { u128::from(u32::MAX) }
    }

    fn bits(v6: bool) -> u8 {
        if v6 { 128 } else { 32 }
    }

    fn of_net(net: IpNet) -> Self {
        Self {
            v6: matches!(net, IpNet::V6(_)),
            from: addr_value(net.network()),
            to: addr_value(net.broadcast()),
        }
    }

    fn of_addr(addr: IpAddr) -> Self {
        let value = addr_value(addr);
        Self {
            v6: addr.is_ipv6(),
            from: value,
            to: value,
        }
    }

    fn overlaps(&self, other: &Range) -> bool {
        self.v6 == other.v6 && self.from <= other.to && other.from <= self.to
    }

    /// The prefix length if this range is exactly one CIDR block.
    fn as_prefix_len(&self) -> Option<u8> {
        let size_minus_one = self.to - self.from;
        // A block covers 2^k addresses and starts on a multiple of 2^k.
        if size_minus_one & size_minus_one.wrapping_add(1) != 0 {
            return None;
        }
        if self.from & size_minus_one != 0 {
            return None;
        }
        let host_bits = (u128::BITS - size_minus_one.leading_zeros()) as u8;
        Some(Self::bits(self.v6) - host_bits)
    }
}

fn addr_value(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn value_addr(v6: bool, value: u128) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from(value))
    } else {
        IpAddr::V4(Ipv4Addr::from(
            u32::try_from(value).expect("IPv4 range values fit in 32 bits"),
        ))
    }
}

fn net(v6: bool, value: u128, prefix_len: u8) -> IpNet {
    match value_addr(v6, value) {
        IpAddr::V4(addr) => {
            IpNet::V4(Ipv4Net::new(addr, prefix_len).expect("prefix length is at most 32"))
        }
        IpAddr::V6(addr) => {
            IpNet::V6(Ipv6Net::new(addr, prefix_len).expect("prefix length is at most 128"))
        }
    }
}

/// A set of IPv4 and IPv6 addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpSet {
    /// Sorted, non-overlapping and non-adjacent.
    ranges: Vec<Range>,
}

impl IpSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_net(net: IpNet) -> Self {
        let mut set = Self::new();
        set.add_net(net);
        set
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn add_addr(&mut self, addr: IpAddr) {
        self.insert(Range::of_addr(addr));
    }

    /// Adds every address of `net`; host bits in `net` are ignored.
    pub fn add_net(&mut self, net: IpNet) {
        self.insert(Range::of_net(net));
    }

    pub fn add_set(&mut self, other: &IpSet) {
        self.ranges.extend_from_slice(&other.ranges);
        self.normalize();
    }

    pub fn remove_net(&mut self, net: IpNet) {
        let cut = Range::of_net(net);
        let mut kept = Vec::with_capacity(self.ranges.len() + 1);
        for range in &self.ranges {
            if !range.overlaps(&cut) {
                kept.push(*range);
                continue;
            }
            if range.from < cut.from {
                kept.push(Range {
                    to: cut.from - 1,
                    ..*range
                });
            }
            if range.to > cut.to {
                kept.push(Range {
                    from: cut.to + 1,
                    ..*range
                });
            }
        }
        self.ranges = kept;
    }

    /// Adds one range to the sorted ones, merged with those it overlaps
    /// or is adjacent to.
    fn insert(&mut self, mut range: Range) {
        // `saturating_add` as in `normalize`.
        let first = self
            .ranges
            .partition_point(|r| (r.v6, r.to.saturating_add(1)) < (range.v6, range.from));
        let touched = self.ranges[first..]
            .partition_point(|r| r.v6 == range.v6 && r.from <= range.to.saturating_add(1));
        for r in &self.ranges[first..first + touched] {
            range.from = range.from.min(r.from);
            range.to = range.to.max(r.to);
        }
        self.ranges.splice(first..first + touched, [range]);
    }

    fn normalize(&mut self) {
        self.ranges.sort_unstable();
        let mut merged: Vec<Range> = Vec::with_capacity(self.ranges.len());
        for range in self.ranges.drain(..) {
            match merged.last_mut() {
                // `saturating_add` keeps the top of the address space from
                // wrapping; a range ending there absorbs anything after it.
                Some(last) if last.v6 == range.v6 && range.from <= last.to.saturating_add(1) => {
                    last.to = last.to.max(range.to);
                }
                _ => merged.push(range),
            }
        }
        self.ranges = merged;
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        let probe = Range::of_addr(addr);
        self.ranges.iter().any(|range| range.overlaps(&probe))
    }

    /// The lowest address of `net`, after its network address, that is
    /// not in the set.
    pub fn first_free_in(&self, net: IpNet) -> Option<IpAddr> {
        let within = Range::of_net(net);
        let mut free = within.from.checked_add(1)?;
        // Sorted, so one pass passes over every range in the way.
        for range in self.ranges.iter().filter(|range| range.v6 == within.v6) {
            if range.from <= free && free <= range.to {
                free = range.to.checked_add(1)?;
            }
        }
        (free <= within.to).then(|| value_addr(within.v6, free))
    }

    /// Whether any address of `net` is in the set.
    pub fn overlaps_net(&self, net: IpNet) -> bool {
        let probe = Range::of_net(net);
        self.ranges.iter().any(|range| range.overlaps(&probe))
    }

    /// The set as the fewest CIDR blocks, IPv4 first, ascending.
    pub fn prefixes(&self) -> Vec<IpNet> {
        let mut out = Vec::new();
        for range in &self.ranges {
            let bits = Range::bits(range.v6);
            let mut from = range.from;
            loop {
                // The largest block that starts at `from` and fits.
                let align = if from == 0 {
                    u32::from(bits)
                } else {
                    from.trailing_zeros().min(u32::from(bits))
                };
                let span = range.to - from;
                let fit = if span == Range::family_max(range.v6) {
                    u32::from(bits)
                } else {
                    u128::BITS - 1 - (span + 1).leading_zeros()
                };
                let host_bits = align.min(fit) as u8;
                out.push(net(range.v6, from, bits - host_bits));

                let last = if u32::from(host_bits) == u128::BITS {
                    u128::MAX
                } else {
                    from + ((1u128 << host_bits) - 1)
                };
                if last >= range.to {
                    break;
                }
                from = last + 1;
            }
        }
        out
    }

    /// Whether the two sets share an address.
    pub fn overlaps_set(&self, other: &IpSet) -> bool {
        // Both lists are sorted, so one pass over each is enough.
        let (mut a, mut b) = (
            self.ranges.iter().peekable(),
            other.ranges.iter().peekable(),
        );
        while let (Some(x), Some(y)) = (a.peek(), b.peek()) {
            if x.overlaps(y) {
                return true;
            }
            if (x.v6, x.to) < (y.v6, y.to) {
                a.next();
            } else {
                b.next();
            }
        }
        false
    }

    /// Every address of the set, IPv4 first, ascending. Meant for sets of
    /// device addresses; a set holding a wide prefix yields every address
    /// in it.
    pub fn addrs(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.ranges.iter().flat_map(|range| {
            let v6 = range.v6;
            (range.from..=range.to).map(move |value| value_addr(v6, value))
        })
    }

    /// Reads one entry of a packet-filter rule: `*`, a bare address, a
    /// CIDR prefix or a `first-last` range. `None` if it is none of those.
    pub fn parse(text: &str) -> Option<Self> {
        let mut set = Self::new();
        if text == "*" {
            set.add_net("0.0.0.0/0".parse().ok()?);
            set.add_net("::/0".parse().ok()?);
        } else if let Ok(addr) = text.parse::<IpAddr>() {
            set.add_addr(addr);
        } else if let Ok(net) = text.parse::<IpNet>() {
            set.add_net(net);
        } else {
            let (first, last) = text.split_once('-')?;
            let (first, last): (IpAddr, IpAddr) = (first.parse().ok()?, last.parse().ok()?);
            if first.is_ipv6() != last.is_ipv6() || first > last {
                return None;
            }
            set.ranges.push(Range {
                v6: first.is_ipv6(),
                from: addr_value(first),
                to: addr_value(last),
            });
        }
        Some(set)
    }

    /// One `first-last` string per merged range, also where a range is a
    /// single CIDR block.
    pub fn range_strings(&self) -> Vec<String> {
        self.ranges
            .iter()
            .map(|range| {
                format!(
                    "{}-{}",
                    value_addr(range.v6, range.from),
                    value_addr(range.v6, range.to)
                )
            })
            .collect()
    }

    /// One string per merged range: a bare address, a CIDR prefix, or
    /// `first-last` when the range is not a single block.
    pub fn strings(&self) -> Vec<String> {
        self.ranges
            .iter()
            .map(|range| {
                let from = value_addr(range.v6, range.from);
                if range.from == range.to {
                    return from.to_string();
                }
                match range.as_prefix_len() {
                    Some(len) => format!("{from}/{len}"),
                    None => format!("{from}-{}", value_addr(range.v6, range.to)),
                }
            })
            .collect()
    }
}

/// Renders a prefix the way packet-filter rules do: host prefixes lose
/// their `/32` or `/128`.
pub fn net_string(net: IpNet) -> String {
    if net.prefix_len() == net.max_prefix_len() {
        net.addr().to_string()
    } else {
        net.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(entries: &[&str]) -> IpSet {
        let mut set = IpSet::new();
        for entry in entries {
            match entry.parse::<IpNet>() {
                Ok(net) => set.add_net(net),
                Err(_) => set.add_addr(entry.parse().unwrap()),
            }
        }
        set
    }

    fn nets(set: &IpSet) -> Vec<String> {
        set.prefixes().iter().map(ToString::to_string).collect()
    }

    #[test]
    fn single_addresses_and_blocks_keep_their_form() {
        let s = set(&["100.64.0.1", "10.0.0.0/8", "fd7a:115c:a1e0::1"]);
        assert_eq!(
            s.strings(),
            ["10.0.0.0/8", "100.64.0.1", "fd7a:115c:a1e0::1"]
        );
    }

    #[test]
    fn adjacent_addresses_merge_into_a_prefix_or_a_range() {
        assert_eq!(
            set(&["100.64.0.2", "100.64.0.3"]).strings(),
            ["100.64.0.2/31"]
        );
        assert_eq!(
            set(&["100.64.0.1", "100.64.0.2"]).strings(),
            ["100.64.0.1-100.64.0.2"]
        );
        assert_eq!(
            nets(&set(&["100.64.0.1", "100.64.0.2"])),
            ["100.64.0.1/32", "100.64.0.2/32"]
        );
    }

    #[test]
    fn entries_make_the_same_set_in_any_order() {
        let entries = [
            "0.0.0.0",
            "0.0.0.1",
            "0.0.0.2/31",
            "0.0.0.5",
            "0.0.0.0/29",
            "255.255.255.255",
            "::",
            "::1",
            "::2/127",
            "::5",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ];
        let range = |entry: &str| match entry.parse::<IpNet>() {
            Ok(net) => Range::of_net(net),
            Err(_) => Range::of_addr(entry.parse().unwrap()),
        };
        for a in entries {
            for b in entries {
                for c in entries {
                    for d in entries {
                        let mut at_once = IpSet {
                            ranges: [a, b, c, d].map(range).to_vec(),
                        };
                        at_once.normalize();
                        assert_eq!(set(&[a, b, c, d]), at_once, "{a} {b} {c} {d}");
                    }
                }
            }
        }
    }

    #[test]
    fn overlapping_entries_are_absorbed() {
        let s = set(&["10.0.0.0/8", "10.33.0.0/16", "10.255.255.255"]);
        assert_eq!(s.strings(), ["10.0.0.0/8"]);
    }

    #[test]
    fn removing_a_block_splits_a_range() {
        // Tailscale's address space without the ChromeOS VM range.
        let mut s = set(&["100.64.0.0/10"]);
        s.remove_net("100.115.92.0/23".parse().unwrap());
        assert_eq!(
            s.strings(),
            ["100.64.0.0-100.115.91.255", "100.115.94.0-100.127.255.255"]
        );
        assert!(s.contains("100.115.91.255".parse().unwrap()));
        assert!(!s.contains("100.115.92.0".parse().unwrap()));
        assert!(!s.contains("100.115.93.255".parse().unwrap()));
        assert!(s.contains("100.115.94.0".parse().unwrap()));
    }

    #[test]
    fn ranges_decompose_into_minimal_prefixes() {
        let mut s = set(&["100.64.0.0/10"]);
        s.remove_net("100.115.92.0/23".parse().unwrap());
        let prefixes = s.prefixes();
        // The decomposition covers exactly the same addresses.
        let mut rebuilt = IpSet::new();
        for prefix in &prefixes {
            rebuilt.add_net(*prefix);
        }
        assert_eq!(rebuilt, s);
        assert_eq!(prefixes.first().unwrap().to_string(), "100.64.0.0/11");
        assert_eq!(prefixes.last().unwrap().to_string(), "100.120.0.0/13");
        assert_eq!(
            nets(&set(&["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"])),
            ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/32"]
        );
    }

    #[test]
    fn whole_address_families_are_representable() {
        let s = set(&["0.0.0.0/0", "::/0"]);
        assert_eq!(s.strings(), ["0.0.0.0/0", "::/0"]);
        assert_eq!(nets(&s), ["0.0.0.0/0", "::/0"]);
        assert!(s.contains("255.255.255.255".parse().unwrap()));
        assert!(s.contains("ffff::1".parse().unwrap()));

        // Nothing wraps at the top of either family.
        let top = set(&[
            "255.255.255.255",
            "255.255.255.254",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ]);
        assert_eq!(
            top.strings(),
            [
                "255.255.255.254/31",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            ]
        );
    }

    #[test]
    fn families_never_merge_or_match_each_other() {
        // 0.0.0.1 and ::1 share a numeric value but not a family.
        let s = set(&["0.0.0.1"]);
        assert!(!s.contains("::1".parse().unwrap()));
        assert!(!s.overlaps_net("::/0".parse().unwrap()));
        assert!(s.overlaps_net("0.0.0.0/0".parse().unwrap()));
    }

    #[test]
    fn overlap_and_removal_respect_boundaries() {
        let mut s = set(&["192.168.1.0/24"]);
        assert!(s.overlaps_net("192.168.0.0/16".parse().unwrap()));
        assert!(s.overlaps_net("192.168.1.128/25".parse().unwrap()));
        assert!(!s.overlaps_net("192.168.2.0/24".parse().unwrap()));
        s.remove_net("192.168.1.0/25".parse().unwrap());
        assert_eq!(s.strings(), ["192.168.1.128/25"]);
        s.remove_net("192.168.0.0/16".parse().unwrap());
        assert!(s.is_empty());
    }

    #[test]
    fn host_prefixes_render_without_a_length() {
        assert_eq!(net_string("100.64.0.1/32".parse().unwrap()), "100.64.0.1");
        assert_eq!(net_string("fd7a::1/128".parse().unwrap()), "fd7a::1");
        assert_eq!(net_string("10.0.0.0/8".parse().unwrap()), "10.0.0.0/8");
    }

    #[test]
    fn a_range_runs_upwards_in_one_family() {
        for refused in [
            "10.0.0.2-10.0.0.1",
            "10.0.0.1-fd7a::1",
            "10.0.0.1-",
            "10.0.0.1",
        ] {
            let read = IpSet::parse(refused);
            assert_eq!(read.is_some(), !refused.contains('-'), "{refused}");
        }
        assert_eq!(IpSet::parse("10.0.0.1-10.0.0.1"), IpSet::parse("10.0.0.1"));
    }

    #[test]
    fn the_first_free_address_may_be_below_what_is_taken() {
        let net = "10.0.0.0/29".parse().unwrap();
        let free = |taken: &[&str]| set(taken).first_free_in(net).map(|ip| ip.to_string());
        assert_eq!(free(&["10.0.0.3"]).as_deref(), Some("10.0.0.1"));
        assert_eq!(
            free(&["10.0.0.0/31", "10.0.0.3"]).as_deref(),
            Some("10.0.0.2")
        );
        assert_eq!(free(&["10.0.0.0/29"]), None);
    }
}

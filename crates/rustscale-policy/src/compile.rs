//! Turns a policy and a snapshot of the tailnet into packet filters and
//! peer lists.
//!
//! The output is meant to equal what Tailscale's hosted control plane
//! sends for the same policy and tailnet. The rules below were worked out
//! from captures of that control plane (see `conformance/tailscale-captures`),
//! which the tests replay:
//!
//! - Each `acls` entry becomes one rule; `autogroup:self` destinations
//!   become one more rule per source entry and user, limited to that
//!   user's own untagged devices.
//! - Rules with the same sources and protocols are merged into the first
//!   of them.
//! - A node is sent only the destinations it serves: its own addresses and
//!   the routes approved for it.
//! - Two nodes see each other when either may reach the other.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use rustscale_types::{FilterAddr, FilterDest, FilterRule, PortRange};

use crate::policy::{Acl, Destination, Owner, Policy, Source, Target};

/// A user, as far as policy is concerned.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotUser {
    pub id: u64,
    /// Login name, e.g. `alice` or `alice@example.com`.
    pub name: String,
}

/// A node, as far as policy is concerned.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotNode {
    pub id: u64,
    pub user: u64,
    /// A tagged node is owned by its tags, not by `user`.
    pub tags: BTreeSet<String>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// Subnet and exit routes the node advertises that have been approved.
    pub approved_routes: Vec<IpNet>,
}

impl SnapshotNode {
    fn addrs(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.ipv4
            .map(IpAddr::V4)
            .into_iter()
            .chain(self.ipv6.map(IpAddr::V6))
    }

    fn is_tagged(&self) -> bool {
        !self.tags.is_empty()
    }

    /// Approved routes other than the default routes of an exit node.
    fn subnet_routes(&self) -> impl Iterator<Item = &IpNet> {
        self.approved_routes.iter().filter(|r| r.prefix_len() > 0)
    }

    fn is_exit_node(&self) -> bool {
        self.approved_routes.iter().any(|r| r.prefix_len() == 0)
    }
}

/// The tailnet at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Snapshot {
    pub users: Vec<SnapshotUser>,
    pub nodes: Vec<SnapshotNode>,
}

/// What `*` stands for as a source: the address space nodes live in.
/// Approved subnet routes are added to it when a policy is compiled.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Wildcard(pub Vec<FilterAddr>);

impl Wildcard {
    /// The space for the given node prefixes. For Tailscale's own CGNAT
    /// range this is what Tailscale sends: the range without
    /// 100.115.92.0/23, which ChromeOS uses for its virtual machines.
    pub fn for_prefixes(v4: ipnet::Ipv4Net, v6: ipnet::Ipv6Net) -> Self {
        let tailscale_v4: ipnet::Ipv4Net = "100.64.0.0/10".parse().expect("valid prefix");
        let v4 = if v4 == tailscale_v4 {
            vec![
                FilterAddr::Range(
                    Ipv4Addr::new(100, 64, 0, 0).into(),
                    Ipv4Addr::new(100, 115, 91, 255).into(),
                ),
                FilterAddr::Range(
                    Ipv4Addr::new(100, 115, 94, 0).into(),
                    Ipv4Addr::new(100, 127, 255, 255).into(),
                ),
            ]
        } else {
            vec![FilterAddr::from_net(v4.into())]
        };
        let mut addrs = v4;
        addrs.push(FilterAddr::from_net(v6.into()));
        Self(addrs)
    }
}

impl Default for Wildcard {
    /// Tailscale's address space.
    fn default() -> Self {
        Self::for_prefixes(
            "100.64.0.0/10".parse().expect("valid prefix"),
            "fd7a:115c:a1e0::/48".parse().expect("valid prefix"),
        )
    }
}

/// An inclusive range of addresses of one family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    first: IpAddr,
    last: IpAddr,
}

impl Span {
    fn of_net(net: &IpNet) -> Self {
        Self {
            first: net.network(),
            last: net.broadcast(),
        }
    }

    /// `None` for `*`, which is every address of both families.
    fn of(addr: &FilterAddr) -> Option<Self> {
        match addr {
            FilterAddr::Any => None,
            FilterAddr::Addr(a) => Some(Self {
                first: *a,
                last: *a,
            }),
            FilterAddr::Net(net) => Some(Self::of_net(net)),
            FilterAddr::Range(first, last) => Some(Self {
                first: *first,
                last: *last,
            }),
        }
    }

    fn contains(&self, addr: IpAddr) -> bool {
        self.first.is_ipv4() == addr.is_ipv4() && self.first <= addr && addr <= self.last
    }

    fn overlaps(&self, other: &Span) -> bool {
        self.first.is_ipv4() == other.first.is_ipv4()
            && self.first <= other.last
            && other.first <= self.last
    }

    fn within(&self, other: &Span) -> bool {
        self.first.is_ipv4() == other.first.is_ipv4()
            && other.first <= self.first
            && self.last <= other.last
    }

    /// Whether any address in the span is on the public internet, the
    /// traffic an exit node carries. Private, link-local and Tailscale
    /// ranges are not.
    fn reaches_internet(&self) -> bool {
        const NOT_INTERNET_V4: [&str; 5] = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
        ];
        if self.first.is_ipv4() {
            // The excluded prefixes are not adjacent, so a span avoids the
            // internet only by lying inside one of them.
            !NOT_INTERNET_V4.iter().any(|p| {
                let net: IpNet = p.parse().expect("valid prefix");
                self.within(&Span::of_net(&net))
            })
        } else {
            let global: IpNet = "2000::/3".parse().expect("valid prefix");
            self.overlaps(&Span::of_net(&global))
        }
    }
}

fn addr_contains(addr: &FilterAddr, ip: IpAddr) -> bool {
    Span::of(addr).is_none_or(|s| s.contains(ip))
}

fn addr_overlaps(addr: &FilterAddr, net: &IpNet) -> bool {
    Span::of(addr).is_none_or(|s| s.overlaps(&Span::of_net(net)))
}

fn addr_reaches_internet(addr: &FilterAddr) -> bool {
    Span::of(addr).is_none_or(|s| s.reaches_internet())
}

/// A rule before it is cut down to one node.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    sources: BTreeSet<FilterAddr>,
    destinations: Vec<FilterDest>,
    protocols: Vec<u8>,
    /// The rule names `autogroup:internet`. Exit nodes are sent no filter
    /// entry for it, but it makes them visible to the sources.
    internet: bool,
}

/// A policy compiled against one snapshot of the tailnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    rules: Vec<Rule>,
}

/// What applies when no policy has been set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefaultPolicy {
    /// Every node may reach every other, as with Tailscale's default
    /// policy and with Headscale.
    #[default]
    AllowAll,
    /// Nothing is allowed until a policy is set.
    DenyAll,
}

impl Compiled {
    /// Compile `policy`, or the default when there is none.
    pub fn new(
        policy: Option<&Policy>,
        default: DefaultPolicy,
        snapshot: &Snapshot,
        wildcard: &Wildcard,
    ) -> Self {
        let resolver = Resolver {
            policy: policy.unwrap_or(&EMPTY_POLICY),
            snapshot,
            wildcard,
        };
        let acls = match policy {
            Some(policy) => policy.acls.as_deref(),
            None => match default {
                DefaultPolicy::AllowAll => None,
                DefaultPolicy::DenyAll => Some(&[][..]),
            },
        };
        let rules = match acls {
            // A policy without an `acls` section allows everything.
            None => vec![Rule {
                sources: resolver.wildcard_sources(),
                destinations: vec![FilterDest {
                    addr: FilterAddr::Any,
                    ports: PortRange::ANY,
                }],
                protocols: Vec::new(),
                internet: false,
            }],
            Some(acls) => acls.iter().flat_map(|acl| resolver.rules(acl)).collect(),
        };
        Self {
            rules: merge(rules),
        }
    }

    /// The packet filter to send to `node`.
    pub fn filter_for(&self, node: &SnapshotNode) -> Vec<FilterRule> {
        let addrs: Vec<IpAddr> = node.addrs().collect();
        self.rules
            .iter()
            .filter_map(|rule| {
                let destinations: Vec<FilterDest> = rule
                    .destinations
                    .iter()
                    .filter(|dest| {
                        addrs.iter().any(|ip| addr_contains(&dest.addr, *ip))
                            || node
                                .approved_routes
                                .iter()
                                .any(|route| addr_overlaps(&dest.addr, route))
                    })
                    .copied()
                    .collect();
                (!destinations.is_empty()).then(|| FilterRule {
                    sources: rule.sources.iter().copied().collect(),
                    destinations,
                    protocols: rule.protocols.clone(),
                })
            })
            .collect()
    }

    /// Whether traffic from `from` to `to` is allowed by some rule.
    pub fn can_access(&self, from: &SnapshotNode, to: &SnapshotNode) -> bool {
        self.rules.iter().any(|rule| {
            let from_matches = rule.sources.iter().any(|src| {
                from.addrs().any(|ip| addr_contains(src, ip))
                    || from.subnet_routes().any(|route| addr_overlaps(src, route))
            });
            from_matches
                && (rule.destinations.iter().any(|dest| {
                    to.addrs().any(|ip| addr_contains(&dest.addr, ip))
                        || to
                            .subnet_routes()
                            .any(|route| addr_overlaps(&dest.addr, route))
                }) || (to.is_exit_node()
                    && (rule.internet
                        || rule
                            .destinations
                            .iter()
                            .any(|dest| addr_reaches_internet(&dest.addr)))))
        })
    }

    /// The ids of the nodes `node` should see: those it may reach and
    /// those that may reach it.
    pub fn visible_peers(&self, snapshot: &Snapshot, node: &SnapshotNode) -> Vec<u64> {
        snapshot
            .nodes
            .iter()
            .filter(|peer| {
                peer.id != node.id
                    && (self.can_access(node, peer) || self.can_access(peer, node))
            })
            .map(|peer| peer.id)
            .collect()
    }
}

static EMPTY_POLICY: Policy = Policy {
    groups: BTreeMap::new(),
    hosts: BTreeMap::new(),
    tag_owners: BTreeMap::new(),
    acls: None,
    unsupported: Vec::new(),
};

/// Merge rules that share sources and protocols into the first of them,
/// keeping every destination in order.
fn merge(rules: Vec<Rule>) -> Vec<Rule> {
    let mut merged: Vec<Rule> = Vec::new();
    for rule in rules {
        match merged
            .iter_mut()
            .find(|m| m.sources == rule.sources && m.protocols == rule.protocols)
        {
            Some(existing) => {
                existing.destinations.extend(rule.destinations);
                existing.internet |= rule.internet;
            }
            None => merged.push(rule),
        }
    }
    merged
}

struct Resolver<'a> {
    policy: &'a Policy,
    snapshot: &'a Snapshot,
    wildcard: &'a Wildcard,
}

impl Resolver<'_> {
    /// The user a login names. `alice@` names the user `alice`, as in
    /// Headscale; anything else must equal the user's name.
    fn user_id(&self, login: &str) -> Option<u64> {
        let name = login.strip_suffix('@').unwrap_or(login);
        self.snapshot
            .users
            .iter()
            .find(|u| u.name == name)
            .map(|u| u.id)
    }

    fn group_user_ids(&self, group: &str) -> Vec<u64> {
        self.policy
            .groups
            .get(group)
            .into_iter()
            .flatten()
            .filter_map(|login| self.user_id(login))
            .collect()
    }

    fn untagged_nodes_of(&self, users: &[u64]) -> Vec<&SnapshotNode> {
        self.snapshot
            .nodes
            .iter()
            .filter(|n| !n.is_tagged() && users.contains(&n.user))
            .collect()
    }

    fn nodes_where(&self, keep: impl Fn(&SnapshotNode) -> bool) -> Vec<&SnapshotNode> {
        self.snapshot.nodes.iter().filter(|n| keep(n)).collect()
    }

    fn wildcard_sources(&self) -> BTreeSet<FilterAddr> {
        let mut sources: BTreeSet<FilterAddr> = self.wildcard.0.iter().copied().collect();
        for node in &self.snapshot.nodes {
            sources.extend(node.subnet_routes().map(|r| FilterAddr::from_net(*r)));
        }
        sources
    }

    /// The nodes a source names, or `None` if it names addresses instead.
    fn source_nodes(&self, source: &Source) -> Option<Vec<&SnapshotNode>> {
        Some(match source {
            Source::User(login) => {
                self.untagged_nodes_of(&self.user_id(login).into_iter().collect::<Vec<_>>())
            }
            Source::Group(group) => self.untagged_nodes_of(&self.group_user_ids(group)),
            Source::Tag(tag) => self.nodes_where(|n| n.tags.contains(tag)),
            Source::Member => self.nodes_where(|n| !n.is_tagged()),
            Source::Tagged => self.nodes_where(SnapshotNode::is_tagged),
            Source::Any | Source::Addr(_) => return None,
        })
    }

    fn source_addrs(&self, source: &Source) -> BTreeSet<FilterAddr> {
        match source {
            Source::Any => self.wildcard_sources(),
            Source::Addr(addr) => BTreeSet::from([*addr]),
            other => node_addrs(&self.source_nodes(other).unwrap_or_default()),
        }
    }

    fn target_addrs(&self, target: &Target) -> Vec<FilterAddr> {
        let nodes = match target {
            Target::Any => return vec![FilterAddr::Any],
            Target::Addr(addr) => return vec![*addr],
            // Handled by the callers: neither is a fixed set of addresses.
            Target::SelfDevices | Target::Internet => return Vec::new(),
            Target::User(login) => {
                self.untagged_nodes_of(&self.user_id(login).into_iter().collect::<Vec<_>>())
            }
            Target::Group(group) => self.untagged_nodes_of(&self.group_user_ids(group)),
            Target::Tag(tag) => self.nodes_where(|n| n.tags.contains(tag)),
            Target::Member => self.nodes_where(|n| !n.is_tagged()),
            Target::Tagged => self.nodes_where(SnapshotNode::is_tagged),
        };
        node_addrs(&nodes).into_iter().collect()
    }

    /// The rules of one `acls` entry: one per destination, which
    /// [`merge`] then joins where their sources are the same.
    ///
    /// The order follows Headscale's `aclToGrants` (BSD-3-Clause), which
    /// matched it to Tailscale: an entry whose destinations are all
    /// autogroups keeps them in the order written; any other entry puts
    /// its `autogroup:self` destinations last.
    fn rules(&self, acl: &Acl) -> Vec<Rule> {
        let sources: BTreeSet<FilterAddr> = acl
            .sources
            .iter()
            .flat_map(|s| self.source_addrs(s))
            .collect();

        let is_autogroup = |target: &Target| {
            matches!(
                target,
                Target::Member | Target::Tagged | Target::SelfDevices | Target::Internet
            )
        };
        let is_self = |dest: &&Destination| dest.target == Target::SelfDevices;
        let ordered: Vec<&Destination> =
            if acl.destinations.iter().all(|d| is_autogroup(&d.target)) {
                acl.destinations.iter().collect()
            } else {
                acl.destinations
                    .iter()
                    .filter(|d| !is_self(d))
                    .chain(acl.destinations.iter().filter(is_self))
                    .collect()
            };

        let mut rules = Vec::new();
        for dest in ordered {
            if dest.target == Target::SelfDevices {
                rules.extend(self.self_rules(acl, &dest.ports));
                continue;
            }
            let internet = dest.target == Target::Internet;
            let destinations: Vec<FilterDest> = self
                .target_addrs(&dest.target)
                .into_iter()
                .flat_map(|addr| {
                    dest.ports
                        .iter()
                        .map(move |ports| FilterDest { addr, ports: *ports })
                })
                .collect();
            if !sources.is_empty() && (!destinations.is_empty() || internet) {
                rules.push(Rule {
                    sources: sources.clone(),
                    destinations,
                    protocols: acl.protocols.clone(),
                    internet,
                });
            }
        }
        rules
    }

    /// `autogroup:self` rules: for each user, one rule per source entry
    /// that names some of the user's own untagged devices, from those
    /// devices to all of the user's untagged devices.
    fn self_rules(&self, acl: &Acl, ports: &[PortRange]) -> Vec<Rule> {
        let mut rules = Vec::new();
        for user in &self.snapshot.users {
            let devices = self.untagged_nodes_of(&[user.id]);
            if devices.is_empty() {
                continue;
            }
            let destinations: Vec<FilterDest> = devices
                .iter()
                .flat_map(|device| device.addrs())
                .flat_map(|addr| {
                    ports.iter().map(move |ports| FilterDest {
                        addr: FilterAddr::Addr(addr),
                        ports: *ports,
                    })
                })
                .collect();
            for source in &acl.sources {
                // `*` reaches a user's devices only from that user's own
                // devices. Address sources are refused with
                // `autogroup:self` when the policy is read.
                let allowed: Vec<&SnapshotNode> = match self.source_nodes(source) {
                    Some(nodes) => devices
                        .iter()
                        .filter(|d| nodes.iter().any(|n| n.id == d.id))
                        .copied()
                        .collect(),
                    None if *source == Source::Any => devices.clone(),
                    None => Vec::new(),
                };
                if allowed.is_empty() {
                    continue;
                }
                rules.push(Rule {
                    sources: node_addrs(&allowed),
                    destinations: destinations.clone(),
                    protocols: acl.protocols.clone(),
                    internet: false,
                });
            }
        }
        rules
    }
}

fn node_addrs(nodes: &[&SnapshotNode]) -> BTreeSet<FilterAddr> {
    nodes
        .iter()
        .flat_map(|n| n.addrs())
        .map(FilterAddr::Addr)
        .collect()
}

/// Whether `user` may give a node `tag` under `policy`.
///
/// `as_admin` says the request comes from an administrator, which is what
/// `autogroup:admin` and the other role autogroups ask for.
pub fn may_assign_tag(
    policy: &Policy,
    snapshot: &Snapshot,
    user: u64,
    as_admin: bool,
    tag: &str,
) -> bool {
    let resolver = Resolver {
        policy,
        snapshot,
        wildcard: &Wildcard(Vec::new()),
    };
    let mut seen = BTreeSet::new();
    owns(&resolver, user, as_admin, tag, &mut seen)
}

fn owns<'a>(
    resolver: &Resolver<'a>,
    user: u64,
    as_admin: bool,
    tag: &'a str,
    seen: &mut BTreeSet<&'a str>,
) -> bool {
    // Tags may own each other in a cycle; each is looked at once.
    if !seen.insert(tag) {
        return false;
    }
    let Some(owners) = resolver.policy.tag_owners.get(tag) else {
        return false;
    };
    owners.iter().any(|owner| match owner {
        Owner::User(login) => resolver.user_id(login) == Some(user),
        Owner::Group(group) => resolver.group_user_ids(group).contains(&user),
        Owner::Member => true,
        Owner::Admin => as_admin,
        Owner::Tag(other) => owns(resolver, user, as_admin, other, seen),
    })
}

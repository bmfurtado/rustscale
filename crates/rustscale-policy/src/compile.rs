//! Turns a policy and the current tailnet into the packet filter and the
//! peer list of every node.
//!
//! The rule shapes (which sources are listed how, where rules merge, what
//! a subnet router or exit node is sent, who is told about whom) are the
//! ones Tailscale's hosted control plane produces. The algorithm follows
//! Headscale's `hscontrol/policy/v2`, `hscontrol/policy/policyutil` and
//! `hscontrol/policy/matcher` (BSD-3-Clause, Copyright (c) 2020 Juan
//! Font), which reverse-engineered them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::rc::Rc;

use ipnet::IpNet;
use rustscale_types::{FilterRule, NetPortRange, PortRange, SshRule};

use crate::ipset::IpSet;
use crate::model::{Acl, Alias, AutoGroup, Policy};

/// A user as the policy sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyUser {
    pub id: u64,
    /// The name the user has on this server, never one they chose
    /// elsewhere. A policy refers to it as `name@`, or as `name` itself
    /// when it already contains an `@`.
    pub name: String,
    /// A policy may also name the user by this address, unless it is
    /// another user's `name`.
    pub email: Option<String>,
}

/// A device as the policy sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyNode {
    pub id: u64,
    /// The owning user. Ignored for tagged devices, which belong to their
    /// tags.
    pub user: Option<u64>,
    pub tags: BTreeSet<String>,
    /// The device's tailnet addresses.
    pub ips: Vec<IpAddr>,
    /// Routes the device advertises that have been approved, including the
    /// exit routes `0.0.0.0/0` and `::/0`.
    pub approved_routes: Vec<IpNet>,
}

impl PolicyNode {
    fn is_tagged(&self) -> bool {
        !self.tags.is_empty()
    }

    /// The owning user of an untagged device.
    fn owner(&self) -> Option<u64> {
        if self.is_tagged() { None } else { self.user }
    }

    fn subnet_routes(&self) -> impl Iterator<Item = IpNet> {
        self.approved_routes
            .iter()
            .copied()
            .filter(|route| route.prefix_len() != 0)
    }

    fn is_exit_node(&self) -> bool {
        self.approved_routes
            .iter()
            .any(|route| route.prefix_len() == 0)
    }

    fn add_ips_to(&self, set: &mut IpSet) {
        for ip in &self.ips {
            set.add_addr(*ip);
        }
    }

    pub(crate) fn in_set(&self, set: &IpSet) -> bool {
        self.ips.iter().any(|ip| set.contains(*ip))
    }
}

/// The users and devices a policy is evaluated against.
#[derive(Debug, Clone, Copy)]
pub struct Tailnet<'a> {
    pub users: &'a [PolicyUser],
    pub nodes: &'a [PolicyNode],
}

fn net(text: &str) -> IpNet {
    text.parse().expect("a valid constant prefix")
}

/// `*`: Tailscale's CGNAT and ULA ranges, without the block ChromeOS
/// reserves for its VMs.
fn tailnet_addresses() -> IpSet {
    let mut set = IpSet::new();
    set.add_net(net("100.64.0.0/10"));
    set.add_net(net("fd7a:115c:a1e0::/48"));
    set.remove_net(net("100.115.92.0/23"));
    set
}

/// `autogroup:internet`: globally routable space, i.e. everything outside
/// the private, link-local and Tailscale ranges.
fn internet() -> IpSet {
    let mut set = IpSet::new();
    set.add_net(net("2000::/3"));
    set.add_net(net("0.0.0.0/0"));
    for private in [
        "fc00::/7",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fd7a:115c:a1e0::/48",
        "100.64.0.0/10",
        "fe80::/10",
        "169.254.0.0/16",
    ] {
        set.remove_net(net(private));
    }
    set
}

/// What an alias stands for.
#[derive(Debug, Clone)]
pub(crate) struct Resolved {
    pub(crate) set: IpSet,
    /// How the alias is written in a rule when that is not the set's
    /// merged ranges.
    wire: Option<Vec<String>>,
}

impl Resolved {
    /// Addresses written as the fewest addresses, prefixes and ranges.
    fn merged(set: IpSet) -> Self {
        Self { set, wire: None }
    }

    /// The addresses of the devices an alias names. Tailscale writes each
    /// on its own, never merged into a range with its neighbours.
    fn devices(set: IpSet) -> Self {
        let wire = set.addrs().map(|addr| addr.to_string()).collect();
        Self {
            set,
            wire: Some(wire),
        }
    }

    fn strings(&self) -> Vec<String> {
        match &self.wire {
            Some(wire) => wire.clone(),
            None => self.set.strings(),
        }
    }
}

impl Policy {
    fn user_id(&self, tailnet: Tailnet<'_>, name: &str) -> Option<u64> {
        // A name that fits two users identifies neither.
        fn only<'a>(mut matches: impl Iterator<Item = &'a PolicyUser>) -> Option<Option<u64>> {
            let found = matches.next()?;
            Some(matches.next().is_none().then_some(found.id))
        }
        // Names are given out by the administrator and come first: someone
        // whose address at an identity provider equals another user's name
        // must not make that name ambiguous by logging in.
        only(tailnet.users.iter().filter(|user| user.name == name))
            .or_else(|| {
                only(
                    tailnet
                        .users
                        .iter()
                        .filter(|user| user.email.as_deref() == Some(name)),
                )
            })
            .flatten()
    }

    fn user_devices(&self, tailnet: Tailnet<'_>, name: &str, into: &mut IpSet) {
        // A policy may name users who have not logged in yet; they simply
        // have no devices.
        let Some(id) = self.user_id(tailnet, name) else {
            return;
        };
        for node in tailnet.nodes.iter().filter(|n| n.owner() == Some(id)) {
            node.add_ips_to(into);
        }
    }

    /// The addresses an alias stands for. `autogroup:self` depends on the
    /// device being compiled for and is handled by the caller; here it is
    /// empty.
    pub(crate) fn resolve(&self, tailnet: Tailnet<'_>, alias: &Alias) -> Resolved {
        let mut set = IpSet::new();
        match alias {
            Alias::Wildcard => return Resolved::merged(tailnet_addresses()),
            Alias::User(name) => self.user_devices(tailnet, name, &mut set),
            Alias::Group(group) => {
                for member in self.groups.get(group).into_iter().flatten() {
                    self.user_devices(tailnet, member, &mut set);
                }
            }
            Alias::Tag(tag) => {
                for node in tailnet.nodes.iter().filter(|n| n.tags.contains(tag)) {
                    node.add_ips_to(&mut set);
                }
            }
            // Address aliases are exactly the address written: naming one
            // of a device's addresses does not bring in its other one.
            Alias::Host(host) => {
                if let Some(net) = self.hosts.get(host) {
                    set.add_net(*net);
                }
                return Resolved::merged(set);
            }
            Alias::Prefix(net) => return Resolved::merged(IpSet::from_net(*net)),
            Alias::AutoGroup(AutoGroup::Member) => {
                for node in tailnet.nodes.iter().filter(|n| !n.is_tagged()) {
                    node.add_ips_to(&mut set);
                }
            }
            Alias::AutoGroup(AutoGroup::Tagged) => {
                for node in tailnet.nodes.iter().filter(|n| n.is_tagged()) {
                    node.add_ips_to(&mut set);
                }
            }
            Alias::AutoGroup(AutoGroup::Internet) => {
                // One range per span, also where a span is a prefix.
                let set = internet();
                let wire = set.range_strings();
                return Resolved {
                    set,
                    wire: Some(wire),
                };
            }
            Alias::AutoGroup(AutoGroup::DangerAll) => {
                set.add_net(net("0.0.0.0/0"));
                set.add_net(net("::/0"));
                return Resolved::merged(set);
            }
            Alias::AutoGroup(AutoGroup::SelfDevices) => return Resolved::merged(set),
        }
        Resolved::devices(set)
    }

    /// Works out what every device of `tailnet` is told under this policy.
    pub fn evaluate(&self, tailnet: Tailnet<'_>) -> Evaluation {
        // Untagged devices by owner, for autogroup:self.
        let mut by_owner: BTreeMap<u64, Vec<&PolicyNode>> = BTreeMap::new();
        for node in tailnet.nodes {
            if let Some(owner) = node.owner() {
                by_owner.entry(owner).or_default().push(node);
            }
        }

        let grants: Vec<Compiled> = self
            .acls
            .iter()
            .flat_map(|acl| {
                let sources = Rc::new(Sources::resolve(self, tailnet, &acl.sources));
                accesses_of(acl, sources)
            })
            .map(|access| self.compile(tailnet, &access, &by_owner))
            .collect();

        let owners = Owners::new(&by_owner);
        let filters = tailnet
            .nodes
            .iter()
            .map(|node| (node.id, reduce(node, rules_for(&grants, node, &owners))))
            .collect();

        Evaluation {
            filters,
            peers: peers(tailnet, &grants, &by_owner, &owners),
            ssh: self.compile_ssh(tailnet),
        }
    }

    /// Resolves one access. Everything that does not depend on the
    /// receiving device is worked out here, once.
    fn compile(
        &self,
        tailnet: Tailnet<'_>,
        access: &Access<'_>,
        by_owner: &BTreeMap<u64, Vec<&PolicyNode>>,
    ) -> Compiled {
        let is_self = |alias: &&Alias| **alias == Alias::AutoGroup(AutoGroup::SelfDevices);
        let sources = &access.sources;

        let mut rules = Vec::new();
        if !sources.strings.is_empty() {
            for ip in &access.ip {
                let dst_ports: Vec<NetPortRange> = access
                    .destinations
                    .iter()
                    .filter(|alias| !is_self(alias))
                    .flat_map(|alias| self.destination_ports(tailnet, alias, &ip.ports))
                    .collect();
                if !dst_ports.is_empty() {
                    rules.push(Rule::new(
                        sources.strings.clone(),
                        dst_ports,
                        ip.proto,
                        Rc::clone(&sources.covered),
                    ));
                }
            }
        }

        let mut to_self = BTreeMap::new();
        if access.destinations.iter().any(is_self) {
            for (owner, devices) in by_owner {
                to_self.insert(*owner, self_rules(sources, &access.ip, devices));
            }
        }
        Compiled { rules, to_self }
    }

    fn destination_ports(
        &self,
        tailnet: Tailnet<'_>,
        alias: &Alias,
        ports: &[PortRange],
    ) -> Vec<NetPortRange> {
        // `*` as a destination stays a literal `*`: it is not narrowed to
        // the tailnet's address ranges the way a source is.
        let ips: Vec<String> = if *alias == Alias::Wildcard {
            vec!["*".to_owned()]
        } else {
            self.resolve(tailnet, alias).strings()
        };
        ips.iter()
            .flat_map(|ip| {
                ports.iter().map(|ports| NetPortRange {
                    ip: ip.clone(),
                    ports: *ports,
                })
            })
            .collect()
    }
}

/// What a policy means for one tailnet: the result of [`Policy::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    filters: BTreeMap<u64, Vec<FilterRule>>,
    peers: BTreeMap<u64, BTreeSet<u64>>,
    ssh: BTreeMap<u64, Vec<SshRule>>,
}

impl Evaluation {
    /// The Tailscale SSH rules to send to `node`, in the order its SSH
    /// server tries them. Empty for a device no rule opens.
    pub fn ssh(&self, node: u64) -> &[SshRule] {
        self.ssh.get(&node).map_or(&[], Vec::as_slice)
    }

    /// The packet filter to send to `node`: every rule with a destination
    /// that device serves, cut down to those destinations. Empty for a
    /// device that was not in the tailnet.
    pub fn filter(&self, node: u64) -> &[FilterRule] {
        self.filters.get(&node).map_or(&[], Vec::as_slice)
    }

    /// The devices `node` is told about. Mostly that is mutual: the devices
    /// it may send to and those that may send to it. A device can also be
    /// told about one that is not told about it.
    pub fn peers(&self, node: u64) -> impl Iterator<Item = u64> + '_ {
        self.peers.get(&node).into_iter().flatten().copied()
    }
}

/// Ports under one protocol.
#[derive(Debug, Clone)]
struct ProtocolPorts {
    /// IANA protocol number, or `None` for the client's default set.
    proto: Option<u8>,
    ports: Vec<PortRange>,
}

/// One grant of access: these sources may reach these destinations on
/// these ports. An ACL is one of these per destination.
struct Access<'p> {
    sources: Rc<Sources>,
    destinations: Vec<&'p Alias>,
    ip: Vec<ProtocolPorts>,
}

/// An ACL as accesses, in the order their rules are emitted. With only
/// autogroup destinations that is the written order; otherwise
/// `autogroup:self` destinations come last. A destination and port range
/// the ACL repeats is written once.
fn accesses_of(acl: &Acl, sources: Rc<Sources>) -> Vec<Access<'_>> {
    let mut seen: Vec<(&Alias, PortRange)> = Vec::new();
    let mut destinations: Vec<(&Alias, Vec<PortRange>)> = Vec::new();
    for destination in &acl.destinations {
        let mut ports = Vec::new();
        for range in &destination.ports {
            if !seen.contains(&(&destination.alias, *range)) {
                seen.push((&destination.alias, *range));
                ports.push(*range);
            }
        }
        if !ports.is_empty() {
            destinations.push((&destination.alias, ports));
        }
    }

    let is_self = |alias: &Alias| *alias == Alias::AutoGroup(AutoGroup::SelfDevices);
    let only_autogroups = destinations
        .iter()
        .all(|(alias, _)| matches!(alias, Alias::AutoGroup(_)));
    if !only_autogroups {
        // A stable sort: everything else first, then the self entries.
        destinations.sort_by_key(|(alias, _)| is_self(alias));
    }
    destinations
        .into_iter()
        .map(|(alias, ports)| Access {
            sources: Rc::clone(&sources),
            destinations: vec![alias],
            ip: vec![ProtocolPorts {
                proto: acl.proto,
                ports,
            }],
        })
        .collect()
}

/// A rule before it is cut down to one device, with what merging and peer
/// visibility need to know about it.
#[derive(Debug, Clone)]
struct Rule {
    rule: FilterRule,
    /// Rules with equal keys merge into the first of them.
    key: String,
    /// The addresses `src_ips` stand for.
    sources: Rc<IpSet>,
    /// The addresses `dst_ports` stand for.
    destinations: Rc<IpSet>,
    /// Whether a destination lies outside every private range, which is
    /// what an exit node carries.
    to_internet: bool,
}

impl Rule {
    fn new(
        src_ips: Vec<String>,
        dst_ports: Vec<NetPortRange>,
        proto: Option<u8>,
        sources: Rc<IpSet>,
    ) -> Self {
        let mut destinations = IpSet::new();
        let mut last = "";
        for dst in &dst_ports {
            // Entries for the same address follow each other.
            if dst.ip != last
                && let Some(set) = IpSet::parse(&dst.ip)
            {
                destinations.add_set(&set);
            }
            last = &dst.ip;
        }
        let ip_proto: Vec<u8> = proto.into_iter().collect();
        Self {
            key: format!("{}|{ip_proto:?}", src_ips.join(",")),
            to_internet: destinations.overlaps_set(&internet()),
            destinations: Rc::new(destinations),
            sources,
            rule: FilterRule {
                src_ips,
                dst_ports,
                ip_proto,
            },
        }
    }
}

/// An access with its aliases resolved.
struct Compiled {
    /// The rules every device is offered, before reduction.
    rules: Vec<Rule>,
    /// For an `autogroup:self` destination, each user's rules to their own
    /// devices. Empty without such a destination.
    to_self: BTreeMap<u64, Vec<Rule>>,
}

/// The sources of one rule of the policy, resolved once.
struct Sources {
    /// One entry per source alias, for per-user narrowing.
    aliases: Vec<Resolved>,
    /// `SrcIPs` for rules that are not narrowed.
    strings: Vec<String>,
    /// The addresses `strings` stand for.
    covered: Rc<IpSet>,
}

impl Sources {
    /// Writes sources as Tailscale does: each alias on its own, then all of
    /// them together without repeats. `*` also covers traffic arriving
    /// through approved subnet routes, which are listed one by one rather
    /// than merged into the ranges next to them.
    fn resolve(policy: &Policy, tailnet: Tailnet<'_>, sources: &[Alias]) -> Self {
        let aliases: Vec<Resolved> = sources
            .iter()
            .map(|alias| policy.resolve(tailnet, alias))
            .collect();

        let mut strings: Vec<String> = aliases.iter().flat_map(Resolved::strings).collect();
        if strings.is_empty() {
            return Self {
                aliases,
                strings,
                covered: Rc::new(IpSet::new()),
            };
        }
        if sources.contains(&Alias::AutoGroup(AutoGroup::DangerAll)) {
            strings = vec!["*".to_owned()];
        } else {
            if sources.contains(&Alias::Wildcard) {
                strings.extend(
                    tailnet
                        .nodes
                        .iter()
                        .flat_map(PolicyNode::subnet_routes)
                        .map(|route| route.to_string()),
                );
            }
            strings.sort_unstable();
            strings.dedup();
        }

        let mut covered = IpSet::new();
        for entry in &strings {
            if let Some(set) = IpSet::parse(entry) {
                covered.add_set(&set);
            }
        }
        Self {
            aliases,
            strings,
            covered: Rc::new(covered),
        }
    }
}

/// The `autogroup:self` rules of one user: for each source alias, that
/// user's devices it names may reach all of that user's devices.
fn self_rules(sources: &Sources, ip: &[ProtocolPorts], devices: &[&PolicyNode]) -> Vec<Rule> {
    let named: Vec<Resolved> = sources
        .aliases
        .iter()
        .filter_map(|alias| {
            let mut set = IpSet::new();
            for device in devices.iter().filter(|d| d.in_set(&alias.set)) {
                device.add_ips_to(&mut set);
            }
            (!set.is_empty()).then(|| Resolved::devices(set))
        })
        .collect();

    let mut rules = Vec::new();
    for ip in ip {
        let dst_ports: Vec<NetPortRange> = devices
            .iter()
            .flat_map(|device| {
                ip.ports.iter().flat_map(|ports| {
                    device.ips.iter().map(|ip| NetPortRange {
                        ip: ip.to_string(),
                        ports: *ports,
                    })
                })
            })
            .collect();
        if dst_ports.is_empty() {
            continue;
        }
        for source in &named {
            // In the order every other rule writes its sources, or a rule
            // with the same sources would not merge with this one.
            let mut src_ips = source.strings();
            src_ips.sort();
            rules.push(Rule::new(
                src_ips,
                dst_ports.clone(),
                ip.proto,
                Rc::new(source.set.clone()),
            ));
        }
    }
    rules
}

/// Who owns which address, to find the users a route covers.
struct Owners {
    /// Every untagged device's addresses with its user and id, sorted.
    addresses: Vec<(IpAddr, u64, u64)>,
    /// Per address family (IPv4, IPv6), the users with a device in it.
    families: [BTreeSet<u64>; 2],
}

impl Owners {
    fn new(by_owner: &BTreeMap<u64, Vec<&PolicyNode>>) -> Self {
        let mut addresses = Vec::new();
        let mut families = [BTreeSet::new(), BTreeSet::new()];
        for (owner, devices) in by_owner {
            for device in devices {
                for ip in &device.ips {
                    addresses.push((*ip, *owner, device.id));
                    families[usize::from(ip.is_ipv6())].insert(*owner);
                }
            }
        }
        addresses.sort_unstable();
        Self {
            addresses,
            families,
        }
    }

    /// The (user, device) of every owned address inside `route`.
    fn within(&self, route: IpNet) -> impl Iterator<Item = (u64, u64)> + '_ {
        let start = self
            .addresses
            .partition_point(|(ip, _, _)| *ip < route.network());
        self.addresses[start..]
            .iter()
            .take_while(move |(ip, _, _)| route.contains(ip))
            .map(|(_, owner, device)| (*owner, *device))
    }

    /// The users whose `autogroup:self` rules `node` is sent: its own
    /// user's and those of every user with a device one of its approved
    /// routes covers, which for an exit route is every user with an
    /// address of that family.
    fn users_served_by(&self, node: &PolicyNode) -> BTreeSet<u64> {
        let mut users: BTreeSet<u64> = node.owner().into_iter().collect();
        for route in &node.approved_routes {
            if route.prefix_len() == 0 {
                users.extend(&self.families[usize::from(route.addr().is_ipv6())]);
            } else {
                users.extend(self.within(*route).map(|(owner, _)| owner));
            }
        }
        users
    }
}

/// The rules `node` is offered, merged but not yet cut down to it.
fn rules_for(grants: &[Compiled], node: &PolicyNode, owners: &Owners) -> Vec<FilterRule> {
    let users = owners.users_served_by(node);
    let rules = grants.iter().flat_map(|grant| {
        grant.rules.iter().chain(
            users
                .iter()
                .filter_map(|user| grant.to_self.get(user))
                .flatten(),
        )
    });

    // Rules with the same sources and protocols join into the first of
    // them, as Tailscale does.
    let mut merged: Vec<FilterRule> = Vec::new();
    let mut index: BTreeMap<&str, usize> = BTreeMap::new();
    for rule in rules {
        match index.get(rule.key.as_str()) {
            Some(at) => merged[*at]
                .dst_ports
                .extend(rule.rule.dst_ports.iter().cloned()),
            None => {
                index.insert(&rule.key, merged.len());
                merged.push(rule.rule.clone());
            }
        }
    }
    merged
}

/// Keeps the destinations `node` receives traffic for: its own addresses
/// and its approved routes. An exit node's routes cover everything, so it
/// keeps every destination. A destination that cannot be read is dropped.
fn reduce(node: &PolicyNode, rules: Vec<FilterRule>) -> Vec<FilterRule> {
    rules
        .into_iter()
        .filter_map(|mut rule| {
            rule.dst_ports.retain(|dst| {
                IpSet::parse(&dst.ip).is_some_and(|set| {
                    node.in_set(&set)
                        || node
                            .approved_routes
                            .iter()
                            .any(|route| set.overlaps_net(*route))
                })
            });
            (!rule.dst_ports.is_empty()).then_some(rule)
        })
        .collect()
}

/// Who is told about whom.
///
/// Two devices see each other when a rule lets either send to the other,
/// where a subnet router also stands for the addresses behind it and an
/// exit node for the internet.
///
/// Tailscale also lists a user's own devices to each other whatever the
/// rules say. That is not done here: a policy that keeps one user's
/// devices apart keeps them from learning of each other too.
fn peers(
    tailnet: Tailnet<'_>,
    grants: &[Compiled],
    by_owner: &BTreeMap<u64, Vec<&PolicyNode>>,
    owners: &Owners,
) -> BTreeMap<u64, BTreeSet<u64>> {
    let mut peers: BTreeMap<u64, BTreeSet<u64>> = tailnet
        .nodes
        .iter()
        .map(|n| (n.id, BTreeSet::new()))
        .collect();
    let mut link = |a: u64, b: u64| {
        if a != b {
            peers.entry(a).or_default().insert(b);
            peers.entry(b).or_default().insert(a);
        }
    };

    let routes: Vec<IpSet> = tailnet
        .nodes
        .iter()
        .map(|node| {
            let mut set = IpSet::new();
            for route in node.subnet_routes() {
                set.add_net(route);
            }
            set
        })
        .collect();

    // A rule every device is offered links any of its sources with any of
    // its destinations. A rule to a user's own devices is only on the
    // devices of that user, so it links a pair only if one of the two is
    // theirs.
    let global = grants
        .iter()
        .flat_map(|grant| &grant.rules)
        .map(|rule| (None, rule));
    let to_self = grants.iter().flat_map(|grant| {
        grant
            .to_self
            .iter()
            .flat_map(|(owner, rules)| rules.iter().map(move |rule| (Some(*owner), rule)))
    });
    for (owner, rule) in global.chain(to_self) {
        let sends: Vec<&PolicyNode> = tailnet
            .nodes
            .iter()
            .zip(&routes)
            .filter(|(node, routes)| {
                node.in_set(&rule.sources) || rule.sources.overlaps_set(routes)
            })
            .map(|(node, _)| node)
            .collect();
        if sends.is_empty() {
            continue;
        }
        let receives = tailnet.nodes.iter().zip(&routes).filter(|(node, routes)| {
            node.in_set(&rule.destinations)
                || rule.destinations.overlaps_set(routes)
                || (rule.to_internet && node.is_exit_node())
        });
        for (to, _) in receives {
            for from in &sends {
                if owner.is_none() || from.owner() == owner || to.owner() == owner {
                    link(from.id, to.id);
                }
            }
        }
    }

    // One case is not mutual. When a user's device routes an address of
    // another user's device, and that device is a source of its own
    // user's autogroup:self rules, every device of the router's user is
    // told about it; it is told about the router alone.
    let has_self = grants.iter().any(|grant| !grant.to_self.is_empty());
    for router in tailnet.nodes.iter().filter(|_| has_self) {
        let Some(user) = router.owner() else {
            continue;
        };
        for route in router.subnet_routes() {
            for (owner, device) in owners.within(route) {
                if owner == user {
                    continue;
                }
                let Some(routed) = tailnet.nodes.iter().find(|n| n.id == device) else {
                    continue;
                };
                let is_self_source = grants
                    .iter()
                    .filter_map(|grant| grant.to_self.get(&owner))
                    .flatten()
                    .any(|rule| routed.in_set(&rule.sources));
                if is_self_source {
                    for viewer in by_owner.get(&user).into_iter().flatten() {
                        if viewer.id != device {
                            peers.entry(viewer.id).or_default().insert(device);
                        }
                    }
                }
            }
        }
    }

    peers
}

#[cfg(test)]
mod tests {
    //! Behaviour the Tailscale captures do not reach. Everything they do
    //! cover is tested in `tests/tailscale_captures.rs`.

    use super::*;

    fn user(id: u64, name: &str) -> PolicyUser {
        PolicyUser {
            id,
            name: name.to_owned(),
            email: None,
        }
    }

    fn node(id: u64, user: u64, tags: &[&str], routes: &[&str]) -> PolicyNode {
        PolicyNode {
            id,
            user: Some(user),
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            ips: vec![
                format!("100.64.0.{id}").parse().unwrap(),
                format!("fd7a:115c:a1e0::{id}").parse().unwrap(),
            ],
            approved_routes: routes.iter().map(|r| r.parse().unwrap()).collect(),
        }
    }

    fn evaluate(acls: &str, users: &[PolicyUser], nodes: &[PolicyNode]) -> Evaluation {
        let policy = Policy::parse(&format!(
            r#"{{"tagOwners": {{"tag:exit": [], "tag:web": []}},
                 "groups": {{"group:both": ["alice@", "bob@"]}},
                 "acls": [{acls}]}}"#
        ))
        .unwrap();
        policy.evaluate(Tailnet { users, nodes })
    }

    fn peers(evaluation: &Evaluation, node: u64) -> Vec<u64> {
        evaluation.peers(node).collect()
    }

    fn sources(evaluation: &Evaluation, node: u64) -> Vec<Vec<String>> {
        evaluation
            .filter(node)
            .iter()
            .map(|rule| rule.src_ips.clone())
            .collect()
    }

    fn destinations(rule: &FilterRule) -> Vec<&str> {
        rule.dst_ports.iter().map(|d| d.ip.as_str()).collect()
    }

    #[test]
    fn a_policy_without_rules_denies_everything() {
        let users = [user(1, "alice")];
        let nodes = [node(1, 1, &[], &[]), node(2, 1, &[], &[])];
        let evaluation = evaluate("", &users, &nodes);
        assert!(evaluation.filter(1).is_empty());
        assert!(peers(&evaluation, 1).is_empty());
        // A device outside the tailnet has nothing either.
        assert!(evaluation.filter(99).is_empty());
        assert!(peers(&evaluation, 99).is_empty());
    }

    #[test]
    fn users_are_named_by_login_or_email() {
        let users = [
            user(1, "alice"),
            PolicyUser {
                id: 2,
                name: "bob".to_owned(),
                email: Some("bob@example.com".to_owned()),
            },
        ];
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 2, &[], &[]),
            node(3, 1, &["tag:web"], &[]),
        ];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["alice@"], "dst": ["tag:web:80"]},
               {"action": "accept", "src": ["bob@example.com"], "dst": ["tag:web:81"]},
               {"action": "accept", "src": ["bob@"], "dst": ["tag:web:82"]},
               {"action": "accept", "src": ["carol@"], "dst": ["tag:web:83"]}"#,
            &users,
            &nodes,
        );
        assert_eq!(
            sources(&evaluation, 3),
            [
                vec!["100.64.0.1", "fd7a:115c:a1e0::1"],
                // Both spellings of bob are the same sources, so the two
                // rules merge; carol has no devices and produces no rule.
                vec!["100.64.0.2", "fd7a:115c:a1e0::2"],
            ]
        );
        let ports: Vec<u16> = evaluation.filter(3)[1]
            .dst_ports
            .iter()
            .map(|d| d.ports.first)
            .collect();
        assert_eq!(ports, [81, 81, 82, 82]);
    }

    #[test]
    fn a_tagged_device_does_not_count_as_its_users() {
        let users = [user(1, "alice")];
        let nodes = [node(1, 1, &[], &[]), node(2, 1, &["tag:web"], &[])];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["alice@"], "dst": ["alice@:*"]},
               {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}"#,
            &users,
            &nodes,
        );
        // Alice's own device is reachable from itself only; the tagged
        // device she registered is neither a source nor a destination.
        assert_eq!(
            sources(&evaluation, 1),
            [["100.64.0.1", "fd7a:115c:a1e0::1"]]
        );
        assert!(evaluation.filter(2).is_empty());
        assert!(peers(&evaluation, 1).is_empty());
        assert!(peers(&evaluation, 2).is_empty());
    }

    #[test]
    fn a_name_matching_two_users_matches_neither() {
        let web = r#"{"action": "accept", "src": ["sam@"], "dst": ["tag:web:*"]}"#;
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 2, &[], &[]),
            node(3, 1, &["tag:web"], &[]),
        ];
        let with_email = |id, name: &str| PolicyUser {
            id,
            name: name.to_owned(),
            email: Some("sam".to_owned()),
        };
        // Two users called the same, or two with the same address.
        for users in [
            [user(1, "sam"), user(2, "sam")],
            [with_email(1, "one"), with_email(2, "other")],
        ] {
            assert!(evaluate(web, &users, &nodes).filter(3).is_empty());
        }
    }

    #[test]
    fn a_name_is_not_made_ambiguous_by_someone_elses_address() {
        let users = [
            user(1, "sam"),
            PolicyUser {
                id: 2,
                name: "other".to_owned(),
                email: Some("sam".to_owned()),
            },
        ];
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 2, &[], &[]),
            node(3, 1, &["tag:web"], &[]),
        ];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["sam@"], "dst": ["tag:web:*"]}"#,
            &users,
            &nodes,
        );
        assert_eq!(
            sources(&evaluation, 3),
            [["100.64.0.1", "fd7a:115c:a1e0::1"]]
        );
    }

    #[test]
    fn autogroup_self_keeps_users_apart() {
        let users = [user(1, "alice"), user(2, "bob")];
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 1, &[], &[]),
            node(3, 2, &[], &[]),
        ];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["group:both"], "dst": ["autogroup:self:22"]}"#,
            &users,
            &nodes,
        );
        // Alice's two devices have neighbouring addresses, which are still
        // listed one by one.
        assert_eq!(
            sources(&evaluation, 1),
            [[
                "100.64.0.1",
                "100.64.0.2",
                "fd7a:115c:a1e0::1",
                "fd7a:115c:a1e0::2"
            ]]
        );
        assert_eq!(
            sources(&evaluation, 3),
            [["100.64.0.3", "fd7a:115c:a1e0::3"]]
        );
        assert_eq!(peers(&evaluation, 1), [2]);
        assert_eq!(peers(&evaluation, 2), [1]);
        assert!(peers(&evaluation, 3).is_empty());
        assert_eq!(
            destinations(&evaluation.filter(3)[0]),
            ["100.64.0.3", "fd7a:115c:a1e0::3"]
        );
    }

    #[test]
    fn an_exit_node_is_sent_every_rule() {
        let users = [user(1, "alice"), user(2, "bob")];
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 2, &[], &[]),
            node(3, 1, &["tag:web"], &[]),
            node(4, 1, &["tag:exit"], &["0.0.0.0/0", "::/0"]),
        ];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["alice@"], "dst": ["tag:web:80", "autogroup:internet:443"]},
               {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}"#,
            &users,
            &nodes,
        );

        let exit = evaluation.filter(4);
        // The rule for alice keeps tag:web's addresses as well as the
        // internet ranges, because exit routes cover every address. Her
        // rule to her own devices has the same sources and joins it.
        let first = destinations(&exit[0]);
        assert!(first.contains(&"100.64.0.3"), "{first:?}");
        assert!(first.contains(&"0.0.0.0-9.255.255.255"), "{first:?}");
        assert!(!first.iter().any(|ip| ip.starts_with("10.")), "{first:?}");
        assert!(first.contains(&"100.64.0.1"), "{first:?}");
        // Then every other user's rule to themselves, in user order.
        assert_eq!(
            sources(&evaluation, 4),
            [
                vec!["100.64.0.1", "fd7a:115c:a1e0::1"],
                vec!["100.64.0.2", "fd7a:115c:a1e0::2"],
            ]
        );
        assert_eq!(destinations(&exit[1]), ["100.64.0.2", "fd7a:115c:a1e0::2"]);

        // A device that is not an exit node gets only what targets it.
        assert_eq!(evaluation.filter(3).len(), 1);
        assert_eq!(
            destinations(&evaluation.filter(3)[0]),
            ["100.64.0.3", "fd7a:115c:a1e0::3"]
        );
        // Whoever may reach the internet sees the exit node. Carrying a
        // user's rule to themselves makes it no peer of that user.
        assert_eq!(peers(&evaluation, 4), [1]);
        assert!(peers(&evaluation, 2).is_empty());
    }

    #[test]
    fn a_destination_an_acl_repeats_is_sent_once() {
        let users = [user(1, "alice")];
        let nodes = [node(1, 1, &[], &[]), node(2, 1, &["tag:web"], &[])];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["alice@"],
                "dst": ["tag:web:22,80", "tag:web:22", "tag:web:443"]}"#,
            &users,
            &nodes,
        );
        let ports: Vec<u16> = evaluation.filter(2)[0]
            .dst_ports
            .iter()
            .filter(|d| d.ip == "100.64.0.2")
            .map(|d| d.ports.first)
            .collect();
        assert_eq!(ports, [22, 80, 443]);
    }

    #[test]
    fn a_router_is_sent_the_self_rules_of_the_users_it_routes() {
        let users = [user(1, "alice"), user(2, "bob")];
        // Bob's device routes alice's address.
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 2, &[], &["100.64.0.1/32"]),
            node(3, 2, &[], &[]),
        ];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}"#,
            &users,
            &nodes,
        );
        // Alice's rule comes first, then bob's own.
        assert_eq!(
            sources(&evaluation, 2),
            [
                vec!["100.64.0.1", "fd7a:115c:a1e0::1"],
                vec![
                    "100.64.0.2",
                    "100.64.0.3",
                    "fd7a:115c:a1e0::2",
                    "fd7a:115c:a1e0::3"
                ],
            ]
        );
        assert_eq!(destinations(&evaluation.filter(2)[0]), ["100.64.0.1"]);
        // The router and the routed device see each other. Bob's other
        // device is told about alice's, which is not told about it. Bob's
        // two devices see each other through his own rule.
        assert_eq!(peers(&evaluation, 1), [2]);
        assert_eq!(peers(&evaluation, 2), [1, 3]);
        assert_eq!(peers(&evaluation, 3), [1, 2]);
    }

    #[test]
    fn a_users_own_rule_joins_their_other_rule_whatever_their_addresses() {
        let users = [user(1, "alice")];
        // As text, 100.64.0.10 sorts before 100.64.0.2.
        let nodes = [node(2, 1, &[], &[]), node(10, 1, &[], &[])];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["alice@"],
                "dst": ["100.64.0.0/10:80", "autogroup:self:22"]}"#,
            &users,
            &nodes,
        );
        assert_eq!(
            sources(&evaluation, 2),
            [vec![
                "100.64.0.10",
                "100.64.0.2",
                "fd7a:115c:a1e0::10",
                "fd7a:115c:a1e0::2"
            ]]
        );
        assert_eq!(evaluation.filter(2)[0].dst_ports.len(), 3);
    }

    #[test]
    fn danger_all_is_sent_as_a_wildcard_source() {
        let users = [user(1, "alice")];
        let nodes = [node(1, 1, &[], &[]), node(2, 1, &["tag:web"], &[])];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["autogroup:danger-all"], "dst": ["tag:web:443"]}"#,
            &users,
            &nodes,
        );
        assert_eq!(sources(&evaluation, 2), [["*"]]);
        assert_eq!(peers(&evaluation, 2), [1]);
    }

    #[test]
    fn protocols_split_otherwise_equal_rules() {
        let users = [user(1, "alice")];
        let nodes = [node(1, 1, &[], &[]), node(2, 1, &["tag:web"], &[])];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["alice@"], "dst": ["tag:web:53"]},
               {"action": "accept", "proto": "udp", "src": ["alice@"], "dst": ["tag:web:53"]},
               {"action": "accept", "proto": "17", "src": ["alice@"], "dst": ["tag:web:54"]}"#,
            &users,
            &nodes,
        );
        let rules = evaluation.filter(2);
        assert_eq!(rules.len(), 2);
        assert!(rules[0].ip_proto.is_empty());
        assert_eq!(rules[1].ip_proto, [17]);
        assert_eq!(rules[1].dst_ports.len(), 4);
    }
}

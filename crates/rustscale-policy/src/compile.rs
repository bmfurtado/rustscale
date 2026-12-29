//! Turns a policy and the current tailnet into the packet filter of one
//! node.
//!
//! The rule shapes (which sources are listed how, where rules merge, what
//! a subnet router or exit node is sent) are the ones Tailscale's hosted
//! control plane produces. The algorithm follows Headscale's
//! `hscontrol/policy/v2` and `hscontrol/policy/policyutil` (BSD-3-Clause,
//! Copyright (c) 2020 Juan Font), which reverse-engineered them.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::rc::Rc;

use ipnet::IpNet;
use rustscale_types::{FilterRule, NetPortRange, PortRange, Role};

use crate::ipset::{IpSet, net_string};
use crate::model::{Acl, Alias, AutoGroup, Owner, Policy, role_autogroup};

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
    /// Decides which role autogroup the user is in, and whether they may
    /// apply tags they do not own.
    pub role: Role,
}

/// Why tags may not be given to a device.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TagsRefused {
    #[error("{0} is not defined in the policy's tagOwners")]
    Undefined(String),
    /// Worded as Tailscale words it to the client.
    #[error("requested tags [{}] are invalid or not permitted", .0.join(" "))]
    NotPermitted(Vec<String>),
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

    fn in_set(&self, set: &IpSet) -> bool {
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

impl Policy {
    /// Whether the user with id `by`, or the server's administrator when
    /// there is none, may give a device `tags`.
    ///
    /// Every tag has to be defined in `tagOwners`, whoever asks. The
    /// administrator and the roles that apply any tag need nothing more.
    /// Anyone else has to own each tag: be listed for it, be in a group
    /// or hold a role that is, or own a tag that is. A user who is not
    /// among `users` owns nothing.
    pub fn check_tags(
        &self,
        users: &[PolicyUser],
        by: Option<u64>,
        tags: &BTreeSet<String>,
    ) -> Result<(), TagsRefused> {
        if let Some(tag) = tags.iter().find(|tag| !self.tag_owners.contains_key(*tag)) {
            return Err(TagsRefused::Undefined(tag.clone()));
        }
        let Some(id) = by else {
            return Ok(());
        };
        let user = users.iter().find(|user| user.id == id);
        let refused: Vec<String> = match user {
            Some(user) if user.role.applies_any_tag() => Vec::new(),
            Some(user) => tags
                .iter()
                .filter(|tag| !self.owns(users, user, tag, &mut BTreeSet::new()))
                .cloned()
                .collect(),
            None => tags.iter().cloned().collect(),
        };
        if refused.is_empty() {
            Ok(())
        } else {
            Err(TagsRefused::NotPermitted(refused))
        }
    }

    /// Whether `user` owns `tag`. `seen` holds the tags already being
    /// asked about, so tags that own each other in a circle end the
    /// search instead of prolonging it.
    fn owns<'a>(
        &'a self,
        users: &[PolicyUser],
        user: &PolicyUser,
        tag: &'a str,
        seen: &mut BTreeSet<&'a str>,
    ) -> bool {
        if !seen.insert(tag) {
            return false;
        }
        let tailnet = Tailnet { users, nodes: &[] };
        let is_user = |name: &str| self.user_id(tailnet, name) == Some(user.id);
        self.tag_owners
            .get(tag)
            .into_iter()
            .flatten()
            .any(|owner| match owner {
                Owner::User(name) => is_user(name),
                Owner::Group(group) => self
                    .groups
                    .get(group)
                    .into_iter()
                    .flatten()
                    .any(|member| is_user(member)),
                Owner::Tag(owning) => self.owns(users, user, owning, seen),
                Owner::AutoGroup(group) => {
                    group == "autogroup:member" || role_autogroup(group) == Some(user.role)
                }
            })
    }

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
    fn resolve(&self, tailnet: Tailnet<'_>, alias: &Alias) -> IpSet {
        let mut set = IpSet::new();
        match alias {
            Alias::Wildcard => return tailnet_addresses(),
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
            }
            Alias::Prefix(net) => set.add_net(*net),
            Alias::AutoGroup(AutoGroup::Member) => {
                for node in tailnet.nodes.iter().filter(|n| !n.is_tagged()) {
                    node.add_ips_to(&mut set);
                }
            }
            Alias::AutoGroup(AutoGroup::Role(role)) => {
                let holds = |id| {
                    tailnet
                        .users
                        .iter()
                        .any(|user| user.id == id && user.role == *role)
                };
                for node in tailnet
                    .nodes
                    .iter()
                    .filter(|n| n.owner().is_some_and(holds))
                {
                    node.add_ips_to(&mut set);
                }
            }
            Alias::AutoGroup(AutoGroup::Tagged) => {
                for node in tailnet.nodes.iter().filter(|n| n.is_tagged()) {
                    node.add_ips_to(&mut set);
                }
            }
            Alias::AutoGroup(AutoGroup::Internet) => return internet(),
            Alias::AutoGroup(AutoGroup::DangerAll) => {
                set.add_net(net("0.0.0.0/0"));
                set.add_net(net("::/0"));
            }
            Alias::AutoGroup(AutoGroup::SelfDevices) => {}
        }
        set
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

        // Everything that does not depend on the receiving device.
        let mut steps = Vec::new();
        for acl in &self.acls {
            let sources = Rc::new(Sources::resolve(self, tailnet, acl));
            for destination in ordered_destinations(acl) {
                if destination.alias == Alias::AutoGroup(AutoGroup::SelfDevices) {
                    steps.push(Step::ToSelf {
                        acl,
                        sources: Rc::clone(&sources),
                        ports: &destination.ports,
                    });
                    continue;
                }
                let dst_ports = self.destination_ports(tailnet, destination);
                if !dst_ports.is_empty() && !sources.strings.is_empty() {
                    steps.push(Step::Rule(Compiled {
                        rule: FilterRule {
                            src_ips: sources.strings.clone(),
                            dst_ports,
                            ip_proto: acl.proto.into_iter().collect(),
                        },
                        sources: sources.covered.clone(),
                    }));
                }
            }
        }

        let mut filters: BTreeMap<u64, Vec<Compiled>> = BTreeMap::new();
        for node in tailnet.nodes {
            let mut rules = Vec::new();
            let mut for_exit_node = Vec::new();
            for step in &steps {
                match step {
                    Step::Rule(compiled) => rules.push(compiled.clone()),
                    Step::ToSelf {
                        acl,
                        sources,
                        ports,
                    } => {
                        if let Some(owner) = node.owner() {
                            let devices = by_owner.get(&owner).map_or(&[][..], Vec::as_slice);
                            rules.extend(self_rule(acl, sources, ports, devices));
                        }
                        // An exit node forwards for everyone, so it is also
                        // sent every other user's rule to themselves.
                        if node.is_exit_node() {
                            for (owner, devices) in &by_owner {
                                if node.owner() != Some(*owner) {
                                    for_exit_node.extend(self_rule(acl, sources, ports, devices));
                                }
                            }
                        }
                    }
                }
            }
            let mut rules = merge(rules);
            rules.extend(for_exit_node);
            filters.insert(node.id, reduce(node, rules));
        }

        // Two devices see each other when either may send to the other. A
        // subnet router also sends on behalf of the addresses behind it.
        let mut peers: BTreeMap<u64, BTreeSet<u64>> = tailnet
            .nodes
            .iter()
            .map(|n| (n.id, BTreeSet::new()))
            .collect();
        for to in tailnet.nodes {
            let rules = &filters[&to.id];
            for from in tailnet.nodes.iter().filter(|from| from.id != to.id) {
                let sends = |sources: &IpSet| {
                    from.in_set(sources)
                        || from
                            .subnet_routes()
                            .any(|route| sources.overlaps_net(route))
                };
                if rules.iter().any(|rule| sends(&rule.sources)) {
                    peers.entry(from.id).or_default().insert(to.id);
                    peers.entry(to.id).or_default().insert(from.id);
                }
            }
        }

        Evaluation {
            filters: filters
                .into_iter()
                .map(|(id, rules)| (id, rules.into_iter().map(|c| c.rule).collect()))
                .collect(),
            peers,
        }
    }

    fn destination_ports(
        &self,
        tailnet: Tailnet<'_>,
        destination: &crate::model::Destination,
    ) -> Vec<NetPortRange> {
        // `*` as a destination stays a literal `*`: it is not narrowed to
        // the tailnet's address ranges the way a source is.
        let ips: Vec<String> = if destination.alias == Alias::Wildcard {
            vec!["*".to_owned()]
        } else {
            self.resolve(tailnet, &destination.alias)
                .prefixes()
                .into_iter()
                .map(net_string)
                .collect()
        };
        ips.iter()
            .flat_map(|ip| {
                destination.ports.iter().map(|ports| NetPortRange {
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
}

impl Evaluation {
    /// The packet filter to send to `node`: every rule with a destination
    /// that device serves, cut down to those destinations. Empty for a
    /// device that was not in the tailnet.
    pub fn filter(&self, node: u64) -> &[FilterRule] {
        self.filters.get(&node).map_or(&[], Vec::as_slice)
    }

    /// The devices `node` is told about: those it may send to and those
    /// that may send to it.
    pub fn peers(&self, node: u64) -> impl Iterator<Item = u64> + '_ {
        self.peers.get(&node).into_iter().flatten().copied()
    }
}

/// A rule together with the addresses its `src_ips` stand for.
#[derive(Debug, Clone)]
struct Compiled {
    rule: FilterRule,
    sources: IpSet,
}

/// One rule-producing piece of an ACL.
enum Step<'p> {
    /// The same rule for every device, before reduction.
    Rule(Compiled),
    /// An `autogroup:self` destination, which becomes a different rule for
    /// each user's devices.
    ToSelf {
        acl: &'p Acl,
        sources: Rc<Sources>,
        ports: &'p [PortRange],
    },
}

/// The sources of one ACL, resolved once.
struct Sources {
    /// One set per source alias, for per-user narrowing.
    sets: Vec<IpSet>,
    /// `SrcIPs` for rules that are not narrowed.
    strings: Vec<String>,
    /// The addresses `strings` stand for.
    covered: IpSet,
}

impl Sources {
    fn resolve(policy: &Policy, tailnet: Tailnet<'_>, acl: &Acl) -> Self {
        let sets: Vec<IpSet> = acl
            .sources
            .iter()
            .map(|alias| policy.resolve(tailnet, alias))
            .collect();

        let mut covered = IpSet::new();
        for set in &sets {
            covered.add_set(set);
        }
        if covered.is_empty() {
            return Self {
                sets,
                strings: Vec::new(),
                covered,
            };
        }
        if acl
            .sources
            .contains(&Alias::AutoGroup(AutoGroup::DangerAll))
        {
            return Self {
                sets,
                strings: vec!["*".to_owned()],
                covered,
            };
        }

        let mut strings = covered.strings();
        if acl.sources.contains(&Alias::Wildcard) {
            // `*` also covers traffic arriving through approved subnet
            // routes. Those are listed one by one rather than merged, and
            // so is every other source the rule names next to `*`.
            let mut seen: HashSet<String> = HashSet::new();
            for route in tailnet.nodes.iter().flat_map(PolicyNode::subnet_routes) {
                covered.add_net(route);
                let route = route.to_string();
                if seen.insert(route.clone()) {
                    strings.push(route);
                }
            }
            seen.extend(strings.iter().cloned());
            for (alias, set) in acl.sources.iter().zip(&sets) {
                if *alias == Alias::Wildcard {
                    continue;
                }
                for entry in set.strings() {
                    if seen.insert(entry.clone()) {
                        strings.push(entry);
                    }
                }
            }
        }
        Self {
            sets,
            strings,
            covered,
        }
    }
}

/// An ACL's destinations in the order their rules are emitted. With only
/// autogroup destinations that is the written order; otherwise
/// `autogroup:self` destinations come last.
fn ordered_destinations(acl: &Acl) -> Vec<&crate::model::Destination> {
    let is_self =
        |d: &&crate::model::Destination| d.alias == Alias::AutoGroup(AutoGroup::SelfDevices);
    let only_autogroups = acl
        .destinations
        .iter()
        .all(|d| matches!(d.alias, Alias::AutoGroup(_)));
    if only_autogroups {
        return acl.destinations.iter().collect();
    }
    let mut ordered: Vec<_> = acl.destinations.iter().filter(|d| !is_self(d)).collect();
    ordered.extend(acl.destinations.iter().filter(is_self));
    ordered
}

/// The `autogroup:self` rule for one user: that user's devices among the
/// rule's sources may reach all of that user's devices.
fn self_rule(
    acl: &Acl,
    sources: &Sources,
    ports: &[PortRange],
    devices: &[&PolicyNode],
) -> Option<Compiled> {
    let mut allowed = IpSet::new();
    for set in &sources.sets {
        for device in devices.iter().filter(|d| d.in_set(set)) {
            device.add_ips_to(&mut allowed);
        }
    }
    if allowed.is_empty() {
        return None;
    }

    let dst_ports: Vec<NetPortRange> = devices
        .iter()
        .flat_map(|device| {
            ports.iter().flat_map(|ports| {
                device.ips.iter().map(|ip| NetPortRange {
                    ip: ip.to_string(),
                    ports: *ports,
                })
            })
        })
        .collect();
    if dst_ports.is_empty() {
        return None;
    }
    Some(Compiled {
        rule: FilterRule {
            src_ips: allowed.strings(),
            dst_ports,
            ip_proto: acl.proto.into_iter().collect(),
        },
        sources: allowed,
    })
}

/// Joins rules with the same sources and protocols into the first of them,
/// as Tailscale does.
fn merge(rules: Vec<Compiled>) -> Vec<Compiled> {
    let mut merged: Vec<Compiled> = Vec::with_capacity(rules.len());
    let mut index: BTreeMap<(Vec<String>, Vec<u8>), usize> = BTreeMap::new();
    for compiled in rules {
        let key = (
            compiled.rule.src_ips.clone(),
            compiled.rule.ip_proto.clone(),
        );
        match index.get(&key) {
            Some(at) => merged[*at].rule.dst_ports.extend(compiled.rule.dst_ports),
            None => {
                index.insert(key, merged.len());
                merged.push(compiled);
            }
        }
    }
    merged
}

/// The addresses a rule destination covers; `None` if it cannot be read,
/// in which case the destination is dropped.
fn destination_set(ip: &str) -> Option<IpSet> {
    let mut set = IpSet::new();
    if ip == "*" {
        set.add_net(net("0.0.0.0/0"));
        set.add_net(net("::/0"));
    } else if let Ok(addr) = ip.parse::<IpAddr>() {
        set.add_addr(addr);
    } else {
        set.add_net(ip.parse::<IpNet>().ok()?);
    }
    Some(set)
}

/// Keeps the destinations `node` receives traffic for: its own addresses
/// and its approved routes. An exit node's routes cover everything, so it
/// keeps every destination.
fn reduce(node: &PolicyNode, rules: Vec<Compiled>) -> Vec<Compiled> {
    rules
        .into_iter()
        .filter_map(|mut compiled| {
            compiled.rule.dst_ports.retain(|dst| {
                destination_set(&dst.ip).is_some_and(|set| {
                    node.in_set(&set)
                        || node
                            .approved_routes
                            .iter()
                            .any(|route| set.overlaps_net(*route))
                })
            });
            (!compiled.rule.dst_ports.is_empty()).then_some(compiled)
        })
        .collect()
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
            role: Role::Member,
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
                role: Role::Member,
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
            role: Role::Member,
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
                role: Role::Member,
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
        // Alice's two devices have neighbouring addresses, which are sent
        // as one range.
        assert_eq!(
            sources(&evaluation, 1),
            [[
                "100.64.0.1-100.64.0.2",
                "fd7a:115c:a1e0::1-fd7a:115c:a1e0::2"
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
        // The merged rule for alice keeps tag:web's addresses as well as
        // the internet ranges, because exit routes cover every address.
        let first = destinations(&exit[0]);
        assert!(first.contains(&"100.64.0.3"), "{first:?}");
        assert!(first.contains(&"8.0.0.0/7"), "{first:?}");
        assert!(!first.iter().any(|ip| ip.starts_with("10.")), "{first:?}");
        // Then each user's rule to themselves, in user order.
        assert_eq!(
            sources(&evaluation, 4)[1..],
            [
                vec!["100.64.0.1", "fd7a:115c:a1e0::1"],
                vec!["100.64.0.2", "fd7a:115c:a1e0::2"],
            ]
        );
        assert_eq!(destinations(&exit[2]), ["100.64.0.2", "fd7a:115c:a1e0::2"]);

        // A device that is not an exit node gets only what targets it.
        assert_eq!(evaluation.filter(3).len(), 1);
        assert_eq!(
            destinations(&evaluation.filter(3)[0]),
            ["100.64.0.3", "fd7a:115c:a1e0::3"]
        );
        // Everyone who is a source of some rule sees the exit node.
        assert_eq!(peers(&evaluation, 4), [1, 2]);
        assert_eq!(peers(&evaluation, 2), [4]);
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

    fn with_role(id: u64, name: &str, role: Role) -> PolicyUser {
        PolicyUser {
            role,
            ..user(id, name)
        }
    }

    fn tags(tags: &[&str]) -> BTreeSet<String> {
        tags.iter().map(|t| (*t).to_owned()).collect()
    }

    const OWNERS: &str = r#"{
        "groups": {"group:ops": ["bob@", "carol@example.com"]},
        "tagOwners": {
            "tag:alice":   ["alice@"],
            "tag:ops":     ["group:ops"],
            "tag:via-ops": ["tag:ops"],
            "tag:deeper":  ["tag:via-ops"],
            "tag:it":      ["autogroup:it-admin"],
            "tag:anyone":  ["autogroup:member"],
            "tag:nobody":  [],
            "tag:loop-a":  ["tag:loop-b"],
            "tag:loop-b":  ["tag:loop-a"],
            "tag:devices": ["autogroup:tagged"],
        },
    }"#;

    /// Which of the tags in `OWNERS` a user may hand out.
    fn may_apply(users: &[PolicyUser], by: Option<u64>) -> Vec<String> {
        let policy = Policy::parse(OWNERS).unwrap();
        policy
            .tag_owners
            .keys()
            .filter(|tag| policy.check_tags(users, by, &tags(&[tag])).is_ok())
            .map(|tag| tag.strip_prefix("tag:").unwrap().to_owned())
            .collect()
    }

    #[test]
    fn a_tag_is_handed_out_only_by_its_owners() {
        let users = [
            user(1, "alice"),
            user(2, "bob"),
            PolicyUser {
                email: Some("carol@example.com".into()),
                ..user(3, "https://idp.example#carol")
            },
            with_role(4, "dave", Role::ItAdmin),
            with_role(5, "erin", Role::Auditor),
        ];
        // Listed by name.
        assert_eq!(may_apply(&users, Some(1)), ["alice", "anyone"]);
        // Through a group, and through tags owned by a tag the group owns.
        let through_ops = ["anyone", "deeper", "ops", "via-ops"];
        assert_eq!(may_apply(&users, Some(2)), through_ops);
        // A user from an identity provider is in the group by e-mail.
        assert_eq!(may_apply(&users, Some(3)), through_ops);
        // Through the role autogroup of exactly their role.
        assert_eq!(may_apply(&users, Some(4)), ["anyone", "it"]);
        assert_eq!(may_apply(&users, Some(5)), ["anyone"]);
        // Someone who is not a user of the tailnet owns nothing, not
        // even what every member owns.
        assert!(may_apply(&users, Some(9)).is_empty());
    }

    #[test]
    fn the_administrator_and_three_roles_apply_any_defined_tag() {
        let every_tag = Policy::parse(OWNERS).unwrap().tag_owners.len();
        assert_eq!(may_apply(&[], None).len(), every_tag);
        for role in Role::ALL {
            let users = [with_role(1, "zed", role)];
            let all = may_apply(&users, Some(1)).len() == every_tag;
            let expected = matches!(role, Role::Owner | Role::Admin | Role::NetworkAdmin);
            assert_eq!(all, expected, "{role}");
        }

        // Defined is still required, of everyone.
        let policy = Policy::parse(OWNERS).unwrap();
        let users = [with_role(1, "zed", Role::Owner)];
        for by in [None, Some(1)] {
            assert_eq!(
                policy.check_tags(&users, by, &tags(&["tag:alice", "tag:missing"])),
                Err(TagsRefused::Undefined("tag:missing".into()))
            );
        }
    }

    #[test]
    fn a_refusal_names_the_tags_as_tailscale_does() {
        let policy = Policy::parse(OWNERS).unwrap();
        let users = [user(1, "alice")];
        let err = policy
            .check_tags(
                &users,
                Some(1),
                &tags(&["tag:alice", "tag:ops", "tag:nobody"]),
            )
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "requested tags [tag:nobody tag:ops] are invalid or not permitted"
        );
        // No tags, nothing to refuse.
        assert_eq!(policy.check_tags(&users, Some(1), &tags(&[])), Ok(()));
        assert_eq!(policy.check_tags(&users, Some(9), &tags(&[])), Ok(()));
    }

    #[test]
    fn role_autogroups_are_the_untagged_devices_of_exactly_that_role() {
        let users = [
            with_role(1, "owner", Role::Owner),
            with_role(2, "admin", Role::Admin),
            with_role(3, "netadmin", Role::NetworkAdmin),
            user(4, "member"),
        ];
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 2, &[], &[]),
            node(3, 3, &[], &[]),
            node(4, 4, &[], &[]),
            // Registered by the admin, but it belongs to its tag.
            node(5, 2, &["tag:web"], &[]),
        ];
        let from = |group: &str| {
            let rule =
                format!(r#"{{"action": "accept", "src": ["{group}"], "dst": ["tag:web:*"]}}"#);
            let evaluation = evaluate(&rule, &users, &nodes);
            // Who the web server is told about.
            peers(&evaluation, 5)
        };
        assert_eq!(from("autogroup:owner"), [1]);
        // Not the Owner, and not the admin's tagged device.
        assert_eq!(from("autogroup:admin"), [2]);
        assert_eq!(from("autogroup:network-admin"), [3]);
        assert_eq!(from("autogroup:it-admin"), Vec::<u64>::new());
        assert_eq!(from("autogroup:auditor"), Vec::<u64>::new());
        assert_eq!(from("autogroup:billing-admin"), Vec::<u64>::new());
        // Every user is a member, whatever else they are.
        assert_eq!(from("autogroup:member"), [1, 2, 3, 4]);
    }

    #[test]
    fn role_autogroups_are_destinations_and_reach_their_own_devices() {
        let users = [with_role(1, "admin", Role::Admin), user(2, "member")];
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 1, &[], &[]),
            node(3, 2, &[], &[]),
        ];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["member@"], "dst": ["autogroup:admin:22"]},
               {"action": "accept", "src": ["autogroup:admin"], "dst": ["autogroup:self:*"]}"#,
            &users,
            &nodes,
        );
        assert_eq!(peers(&evaluation, 3), [1, 2]);
        assert_eq!(peers(&evaluation, 1), [2, 3]);
        assert!(evaluation.filter(3).is_empty());
        assert!(
            Policy::parse(
                r#"{"acls": [{"action": "accept", "src": ["autogroup:root"], "dst": ["*:*"]}]}"#
            )
            .is_err()
        );
    }
}

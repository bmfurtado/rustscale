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
use std::sync::Arc;

use ipnet::IpNet;
use rustscale_types::{
    CapGrant, CapMap, FilterRule, NetPortRange, PortRange, ProviderIdentity, Role, SshRule,
    without_local,
};

use crate::ipset::{IpSet, net_string};
use crate::model::{Acl, Alias, AutoGroup, Grant, Owner, Policy};

/// A user as the policy sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyUser {
    pub id: u64,
    /// The name the user has on this server, never one they chose
    /// elsewhere. A policy refers to it as `name@`, or as `name` itself
    /// when it already contains an `@`.
    pub name: String,
    /// A local user, whom a policy may also name `<name>@local`.
    pub local: bool,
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
    /// The DNS zone the device is in, if any.
    pub zone: Option<String>,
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
    pub(crate) fn owner(&self) -> Option<u64> {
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

    pub(crate) fn add_ips_to(&self, set: &mut IpSet) {
        for ip in &self.ips {
            set.add_addr(*ip);
        }
    }

    pub(crate) fn in_set(&self, set: &IpSet) -> bool {
        self.ips.iter().any(|ip| set.contains(*ip))
    }
}

/// The attribute `randomizeClientPort` stands for.
const RANDOMIZE_CLIENT_PORT: &str = "randomize-client-port";

/// The users and devices a policy is evaluated against.
#[derive(Debug, Clone, Copy)]
pub struct Tailnet<'a> {
    pub users: &'a [PolicyUser],
    pub nodes: &'a [PolicyNode],
}

impl<'a> Tailnet<'a> {
    /// The devices in the DNS zone `zone`.
    pub(crate) fn in_zone(self, zone: &str) -> impl Iterator<Item = &'a PolicyNode> {
        let nodes = self.nodes.iter();
        nodes.filter(move |node| node.zone.as_deref() == Some(zone))
    }

    /// Every DNS zone with a device in it, as a policy names it.
    pub(crate) fn zones(self) -> Vec<Alias> {
        let zones: BTreeSet<&str> = self
            .nodes
            .iter()
            .filter_map(|n| n.zone.as_deref())
            .collect();
        zones
            .into_iter()
            .map(|zone| Alias::Zone(zone.to_owned()))
            .collect()
    }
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

/// Untagged devices by owner, for `autogroup:self`.
fn by_owner<'a>(tailnet: Tailnet<'a>) -> BTreeMap<u64, Vec<&'a PolicyNode>> {
    let mut by_owner: BTreeMap<u64, Vec<&PolicyNode>> = BTreeMap::new();
    for node in tailnet.nodes {
        if let Some(owner) = node.owner() {
            by_owner.entry(owner).or_default().push(node);
        }
    }
    by_owner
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
    /// Whether the user with id `by`, or the server's administrator when
    /// there is none, may give a device `tags`.
    ///
    /// Every tag has to be defined in `tagOwners`, whoever asks. The
    /// administrator and the roles that apply any tag need nothing more.
    /// Anyone else has to own each tag: be listed for it, or be in a
    /// group or hold a role that is. A user who is not among `users`
    /// owns nothing.
    pub fn check_tags(
        &self,
        users: &[PolicyUser],
        by: Option<u64>,
        tags: &BTreeSet<String>,
    ) -> Result<(), TagsRefused> {
        let undefined = || {
            let tag = tags.iter().find(|tag| !self.tag_owners.contains_key(*tag));
            tag.map_or(Ok(()), |tag| Err(TagsRefused::Undefined(tag.clone())))
        };
        let Some(id) = by else {
            return undefined();
        };
        let user = users.iter().find(|user| user.id == id);
        // To someone who has to own a tag, one that is not defined is one
        // more they do not own, and is named with the others.
        let refused: Vec<String> = match user {
            Some(user) if user.role.applies_any_tag() => return undefined(),
            Some(user) => tags
                .iter()
                .filter(|tag| !self.owns_tag(users, user, tag))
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

    /// Whether someone who holds the tags `held`, and is nobody else,
    /// may give a device `tags`: each has to be one they hold or one
    /// whose `tagOwners` entry lists a tag they hold or
    /// `autogroup:tagged`, which is any tag, and each has to be defined. That is how Tailscale judges an OAuth client.
    pub fn check_tags_held(
        &self,
        held: &BTreeSet<String>,
        tags: &BTreeSet<String>,
    ) -> Result<(), TagsRefused> {
        // A tag the policy no longer defines makes its holder nobody.
        let tagged = held.iter().any(|tag| self.tag_owners.contains_key(tag));
        let gives = |tag: &String| {
            self.tag_owners.get(tag).is_some_and(|owners| {
                held.contains(tag)
                    || owners.iter().any(|owner| match owner {
                        Owner::Tag(by) => held.contains(by),
                        Owner::AutoGroup(AutoGroup::Tagged) => tagged,
                        _ => false,
                    })
            })
        };
        let refused: Vec<String> = tags.iter().filter(|tag| !gives(tag)).cloned().collect();
        if refused.is_empty() {
            Ok(())
        } else {
            Err(TagsRefused::NotPermitted(refused))
        }
    }

    /// Whether `user` owns `tag`.
    ///
    /// A tag listed as an owner stands for the devices carrying it, not
    /// for the people who own it: owning `tag:ci` does not give a user
    /// the tags `tag:ci` owns. That is how Tailscale reads it, and
    /// Headscale after it. `autogroup:tagged` stands for every tag, so
    /// it gives a user nothing either.
    fn owns_tag(&self, users: &[PolicyUser], user: &PolicyUser, tag: &str) -> bool {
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
                Owner::Tag(_) => false,
                Owner::AutoGroup(AutoGroup::Member) => true,
                Owner::AutoGroup(AutoGroup::Role(group)) => in_role_group(*group, user.role),
                Owner::AutoGroup(_) => false,
            })
    }

    pub(crate) fn user_id(&self, tailnet: Tailnet<'_>, name: &str) -> Option<u64> {
        // A name that fits two users identifies neither.
        fn only<'a>(mut matches: impl Iterator<Item = &'a PolicyUser>) -> Option<Option<u64>> {
            let found = matches.next()?;
            Some(matches.next().is_none().then_some(found.id))
        }
        // Names are given out by the administrator and come first: someone
        // whose address at an identity provider equals another user's name
        // must not make that name ambiguous by logging in.
        // A local user's name and their login name count alike: a name that
        // is one user's name and another's login name fits both.
        let bare = without_local(name);
        only(
            (tailnet.users.iter())
                .filter(|user| user.name == name || user.local && bare == Some(&*user.name)),
        )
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

    /// Whether `owner` covers `node`: the user it belongs to, a group
    /// that user is in, or a tag it carries. A tagged device belongs to
    /// its tags, not to a user.
    fn owns(&self, tailnet: Tailnet<'_>, owner: &Owner, node: &PolicyNode) -> bool {
        let is_user =
            |name: &String| node.owner().is_some() && node.owner() == self.user_id(tailnet, name);
        match owner {
            Owner::User(name) => is_user(name),
            Owner::Group(group) => self.groups.get(group).into_iter().flatten().any(is_user),
            Owner::Tag(tag) => node.tags.contains(tag),
            Owner::AutoGroup(AutoGroup::Member) => !node.is_tagged(),
            Owner::AutoGroup(AutoGroup::Tagged) => node.is_tagged(),
            // The groups by role: the devices of the users who are in
            // that group today.
            Owner::AutoGroup(AutoGroup::Role(group)) => {
                let user = |id| tailnet.users.iter().find(|user| user.id == id);
                node.owner()
                    .and_then(user)
                    .is_some_and(|user| in_role_group(*group, user.role))
            }
            // Refused when the policy is read.
            Owner::AutoGroup(_) => false,
        }
    }

    /// Whether `autoApprovers` approves `route` for `node` when it
    /// advertises it.
    ///
    /// An exit route is approved by `exitNode` alone. Any other route is
    /// approved by an entry of `routes` for the route itself or for a
    /// prefix containing it; an entry for `0.0.0.0/0` so approves every
    /// IPv4 subnet, but no exit node.
    pub fn auto_approves(&self, tailnet: Tailnet<'_>, node: &PolicyNode, route: IpNet) -> bool {
        let approvers = &self.auto_approvers;
        let any = |owners: &[Owner]| owners.iter().any(|owner| self.owns(tailnet, owner, node));
        if route.prefix_len() == 0 {
            return any(&approvers.exit_node);
        }
        approvers
            .routes
            .iter()
            .any(|(covering, owners)| covering.contains(&route) && any(owners))
    }

    /// The addresses an alias stands for. `autogroup:self` depends on the
    /// device being compiled for, and `autogroup:self-zone` on the source.
    /// Both are handled by the caller; here they are empty.
    pub(crate) fn resolve(&self, tailnet: Tailnet<'_>, alias: &Alias) -> Resolved {
        let mut set = IpSet::new();
        match alias {
            Alias::Wildcard => return Resolved::merged(tailnet_addresses()),
            Alias::User(name) => self.user_devices(tailnet, name, &mut set),
            Alias::UserDomain(domain) => {
                let in_domain = |user: &&PolicyUser| {
                    if user.local {
                        return domain.eq_ignore_ascii_case(ProviderIdentity::LOCAL);
                    }
                    user.email
                        .as_deref()
                        .and_then(|email| email.rsplit_once('@'))
                        .is_some_and(|(_, theirs)| theirs.eq_ignore_ascii_case(domain))
                };
                for user in tailnet.users.iter().filter(in_domain) {
                    for node in tailnet.nodes.iter().filter(|n| n.owner() == Some(user.id)) {
                        node.add_ips_to(&mut set);
                    }
                }
            }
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
            Alias::Zone(zone) => {
                for node in tailnet.in_zone(zone) {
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
            Alias::AutoGroup(AutoGroup::Role(role)) => {
                let holds = |id| {
                    tailnet
                        .users
                        .iter()
                        .any(|user| user.id == id && in_role_group(*role, user.role))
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
            Alias::AutoGroup(AutoGroup::SelfDevices | AutoGroup::SelfZone) => {
                return Resolved::merged(set);
            }
        }
        Resolved::devices(set)
    }

    /// Every access the policy gives, with its aliases resolved against
    /// `tailnet`.
    fn compiled(
        &self,
        tailnet: Tailnet<'_>,
        by_owner: &BTreeMap<u64, Vec<&PolicyNode>>,
    ) -> Vec<Compiled> {
        let zones = tailnet.zones();
        // Grants come before ACLs, whatever order the file has them in.
        let from_grants = self.grants.iter().flat_map(|grant| {
            let sources = Rc::new(Sources::resolve(self, tailnet, &grant.sources));
            accesses_of_grant(grant, sources)
        });
        let from_acls = self.acls.iter().flat_map(|acl| {
            let sources = Rc::new(Sources::resolve(self, tailnet, &acl.sources));
            accesses_of(acl, sources)
        });
        from_grants
            .chain(from_acls)
            .flat_map(|access| access.for_each_zone(tailnet, &zones))
            .map(|access| self.compile(tailnet, &access, by_owner))
            .collect()
    }

    /// The rules every device is offered, before each is cut down to what
    /// concerns one device. Leaves out what depends on the receiving
    /// device: `autogroup:self` destinations and access through routers.
    pub(crate) fn shared_rules(&self, tailnet: Tailnet<'_>) -> Vec<FilterRule> {
        self.compiled(tailnet, &by_owner(tailnet))
            .into_iter()
            .flat_map(|compiled| compiled.rules)
            .map(|rule| rule.rule)
            .collect()
    }

    /// Works out what every device of `tailnet` is told under this policy.
    pub fn evaluate(&self, tailnet: Tailnet<'_>) -> Evaluation {
        let by_owner = by_owner(tailnet);
        let grants = self.compiled(tailnet, &by_owner);

        let owners = Owners::new(&by_owner);
        let filters = tailnet
            .nodes
            .iter()
            .map(|node| (node.id, reduce(node, rules_for(&grants, node, &owners))))
            .collect();

        // The rules as each device holds them when it asks which routes
        // it may use: those every device is offered, kept once, and its
        // own user's rules to themselves.
        let matches = |rules: &mut dyn Iterator<Item = &Rule>| -> Arc<Vec<Match>> {
            Arc::new(rules.map(Match::of).collect())
        };
        let offered = matches(&mut grants.iter().flat_map(|grant| &grant.rules));
        let to_self: BTreeMap<u64, Arc<Vec<Match>>> = by_owner
            .keys()
            .map(|owner| {
                let own = grants.iter().filter_map(|grant| grant.to_self.get(owner));
                (*owner, matches(&mut own.flatten()))
            })
            .collect();
        let steered: Arc<Vec<Steer>> = Arc::new(
            grants
                .iter()
                .filter_map(|grant| grant.via.as_ref())
                .map(Steer::of)
                .collect(),
        );
        let viewers = tailnet
            .nodes
            .iter()
            .map(|node| {
                // What the device is sent as a router of such grants.
                let carried = grants
                    .iter()
                    .filter_map(|grant| grant.via.as_ref())
                    .flat_map(|via| via.rules_on(node))
                    .map(|rule| Match::of(&rule))
                    .collect();
                let viewer = Viewer {
                    carried,
                    tags: node.tags.clone(),
                    steered: Arc::clone(&steered),
                    ips: node.ips.clone(),
                    subnet_routes: node.subnet_routes().collect(),
                    is_exit_node: node.is_exit_node(),
                    offered: Arc::clone(&offered),
                    to_self: node.owner().and_then(|owner| to_self.get(&owner).cloned()),
                };
                (node.id, viewer)
            })
            .collect();

        Evaluation {
            filters,
            peers: peers(tailnet, &grants, &by_owner, &owners),
            ssh: self.compile_ssh(tailnet),
            viewers,
            attributes: self.attributes(tailnet),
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
        let mut compiled = Compiled {
            rules: Vec::new(),
            to_self: BTreeMap::new(),
            via: None,
        };
        if sources.aliases.is_empty() || access.destinations.is_empty() {
            return compiled;
        }

        if !access.via.is_empty() {
            if !sources.strings.is_empty() {
                compiled.via = Some(self.compile_via(tailnet, access));
            }
            return compiled;
        }

        let others: Vec<&Alias> = access
            .destinations
            .iter()
            .copied()
            .filter(|alias| !is_self(alias))
            .collect();
        if !sources.strings.is_empty() {
            for ip in &access.ip {
                let dst_ports: Vec<NetPortRange> = others
                    .iter()
                    .flat_map(|alias| self.destination_ports(tailnet, alias, &ip.ports))
                    .collect();
                if !dst_ports.is_empty() {
                    compiled.rules.push(Rule::ports(
                        sources.strings.clone(),
                        dst_ports,
                        ip.proto,
                        Rc::clone(&sources.covered),
                    ));
                }
            }
        }

        // Capabilities are granted even when the sources name no device
        // yet; the rule then has no sources.
        if let Some(app) = access.app {
            let routes = subnet_routes(tailnet);
            let mut cap_grants = Vec::new();
            let mut destinations = Vec::new();
            for (index, alias) in others.iter().enumerate() {
                // A destination the grant repeats is written once.
                if others[..index].contains(alias) {
                    continue;
                }
                let resolved = self.resolve(tailnet, alias);
                let mut prefixes = resolved.set.prefixes();
                // `*` takes in every approved subnet route, as it does in
                // a source.
                if **alias == Alias::Wildcard {
                    prefixes.extend(&routes);
                }
                cap_grants.push(CapGrant {
                    dsts: prefixes.iter().map(IpNet::to_string).collect(),
                    cap_map: app.clone(),
                });
                destinations.extend(resolved.strings());
            }
            if !cap_grants.is_empty() {
                compiled
                    .rules
                    .push(Rule::caps(sources.strings.clone(), cap_grants));
                if others.contains(&&Alias::Wildcard) {
                    destinations.extend(routes.iter().map(IpNet::to_string));
                }
                compiled
                    .rules
                    .extend(companion_rules(&destinations, &sources.prefixes(), app));
            }
        }

        if access.destinations.iter().any(is_self) {
            for (owner, devices) in by_owner {
                compiled
                    .to_self
                    .insert(*owner, self_rules(sources, &access.ip, access.app, devices));
            }
        }
        compiled
    }

    /// Network access that must go through routers: nothing is offered to
    /// every device, and what a router is sent depends on its tags and
    /// routes.
    fn compile_via(&self, tailnet: Tailnet<'_>, access: &Access<'_>) -> Via {
        let mut destinations = Vec::new();
        let mut internet = false;
        for alias in &access.destinations {
            if **alias == Alias::AutoGroup(AutoGroup::Internet) {
                internet = true;
            } else {
                destinations.extend(self.resolve(tailnet, alias).set.prefixes());
            }
        }
        Via {
            tags: access.via.to_vec(),
            destinations,
            internet,
            ip: access.ip.clone(),
            sources: Rc::clone(&access.sources),
        }
    }

    /// The attributes `nodeAttrs` gives each device.
    fn attributes(&self, tailnet: Tailnet<'_>) -> BTreeMap<u64, BTreeSet<String>> {
        let mut attributes: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
        if self.randomize_client_port {
            for node in tailnet.nodes {
                attributes
                    .entry(node.id)
                    .or_default()
                    .insert(RANDOMIZE_CLIENT_PORT.to_owned());
            }
        }
        for entry in &self.node_attrs {
            let mut targets = IpSet::new();
            for target in &entry.targets {
                targets.add_set(&self.resolve(tailnet, target).set);
            }
            for node in tailnet.nodes.iter().filter(|node| node.in_set(&targets)) {
                attributes
                    .entry(node.id)
                    .or_default()
                    .extend(entry.attrs.iter().cloned());
            }
        }
        attributes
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
    /// Per device, what [`Evaluation::peer_routes`] judges by.
    viewers: BTreeMap<u64, Viewer>,
    attributes: BTreeMap<u64, BTreeSet<String>>,
}

/// What a router can hand to its peers now, as the core tells the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Router {
    pub id: u64,
    /// The subnet routes it was chosen to serve, and its exit routes.
    pub serving: Vec<IpNet>,
    /// The subnet routes it could serve as well as the router chosen
    /// for them.
    pub standby: Vec<IpNet>,
}

/// A device as a user of other devices' routes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Viewer {
    tags: BTreeSet<String>,
    /// The grants that go through routers. Shared between all devices.
    steered: Arc<Vec<Steer>>,
    /// The rules it is sent because it carries such a grant's traffic.
    carried: Vec<Match>,
    ips: Vec<IpAddr>,
    subnet_routes: Vec<IpNet>,
    is_exit_node: bool,
    /// The rules every device is offered, before any is cut down to what
    /// one device serves. Shared between all devices.
    offered: Arc<Vec<Match>>,
    /// Its user's `autogroup:self` rules, shared between their devices.
    to_self: Option<Arc<Vec<Match>>>,
}

/// A grant with `via` as it decides which router a source is given a
/// route on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Steer {
    tags: Vec<String>,
    sources: IpSet,
    /// The destinations other than `autogroup:internet`.
    destinations: Vec<IpNet>,
    /// Whether `autogroup:internet` is a destination.
    internet: bool,
}

impl Steer {
    fn of(via: &Via) -> Steer {
        Steer {
            tags: via.tags.clone(),
            sources: (*via.sources.covered).clone(),
            destinations: via.destinations.clone(),
            internet: via.internet,
        }
    }

    /// Whether the grant speaks of the subnet `route`: a destination
    /// overlaps it, or it is a public subnet and the internet is a
    /// destination.
    fn covers(&self, route: &IpNet, internet: &IpSet) -> bool {
        self.destinations.iter().any(|dst| overlap(dst, route))
            || (self.internet && internet.overlaps_net(*route))
    }

    fn goes_through(&self, tags: &BTreeSet<String>) -> bool {
        self.tags.iter().any(|tag| tags.contains(tag))
    }
}

/// One device's rules, with whether it sends and receives under each.
struct Judge<'a> {
    viewer: &'a Viewer,
    rules: Vec<(&'a Match, bool, bool)>,
}

impl<'a> Judge<'a> {
    fn new(viewer: &'a Viewer) -> Self {
        let mut judge = Judge {
            viewer,
            rules: Vec::new(),
        };
        judge.rules = viewer
            .offered
            .iter()
            .chain(viewer.to_self.iter().flat_map(|own| own.iter()))
            .chain(&viewer.carried)
            .map(|rule| {
                let sends = judge.stands_for(&rule.sources);
                let receives = judge.stands_for(&rule.destinations)
                    || (viewer.is_exit_node && rule.to_internet);
                (rule, sends, receives)
            })
            .collect();
        judge
    }

    /// Whether `set` names the device or part of a subnet it routes.
    fn stands_for(&self, set: &IpSet) -> bool {
        self.viewer.ips.iter().any(|ip| set.contains(*ip))
            || self
                .viewer
                .subnet_routes
                .iter()
                .any(|own| set.overlaps_net(*own))
    }

    /// The rules the device sends under.
    fn sent_under(&self) -> impl Iterator<Item = &'a Match> + '_ {
        self.rules
            .iter()
            .filter(|(_, sends, _)| *sends)
            .map(|(rule, _, _)| *rule)
    }

    /// Those of them that go straight to their destinations, not
    /// through the device as a router.
    fn sent_under_directly(&self) -> impl Iterator<Item = &'a Match> + '_ {
        let direct = self.rules.len() - self.viewer.carried.len();
        self.rules[..direct]
            .iter()
            .filter(|(_, sends, _)| *sends)
            .map(|(rule, _, _)| *rule)
    }

    /// Those of `routes` the device's rules let it use.
    fn usable<'s>(
        &'s self,
        routes: impl Iterator<Item = IpNet> + 's,
    ) -> impl Iterator<Item = IpNet> + 's {
        routes.filter(|route| {
            if route.prefix_len() == 0 {
                return self.sent_under().any(|rule| rule.to_internet);
            }
            self.viewer.subnet_routes.contains(route)
                || self.rules.iter().any(|(rule, sends, receives)| {
                    (*sends && rule.destinations.overlaps_net(*route))
                        || (*receives && rule.sources.overlaps_net(*route))
                })
        })
    }
}

/// The addresses one rule lets send, and those it lets them send to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Match {
    sources: IpSet,
    destinations: IpSet,
    /// Whether a destination lies outside every private range.
    to_internet: bool,
}

impl Match {
    fn of(rule: &Rule) -> Match {
        Match {
            sources: (*rule.sources).clone(),
            destinations: (*rule.destinations).clone(),
            to_internet: rule.to_internet,
        }
    }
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

    /// The routes the device `viewer` is told each of its peers carries,
    /// given what every router serves now. Routers it is told nothing of
    /// are left out.
    ///
    /// A subnet route is one a rule lets the device send to or be sent
    /// to from, itself or on behalf of a subnet it routes, or one it
    /// routes too, so that a router standing by knows who serves its
    /// subnet. As a receiver an exit node also stands for the internet.
    ///
    /// The exit routes cover every address, so they go by another test:
    /// a rule must let the device send to the internet.
    ///
    /// A grant with `via` gives its sources a route on the routers
    /// carrying one of its tags and on no other: on the one of them
    /// chosen to serve the route, or else the first, even while a router
    /// without the tag serves the route for everyone else. Where another
    /// rule lets the device reach the route as well, without `via`, the
    /// route stays with the router chosen for everyone.
    ///
    /// Ported from Headscale's `ViaRoutesForPeer` and `RoutesForPeer`
    /// (BSD-3-Clause, Copyright (c) 2020, Juan Font).
    pub fn peer_routes(&self, viewer: u64, routers: &[Router]) -> BTreeMap<u64, Vec<IpNet>> {
        let Some(device) = self.viewers.get(&viewer) else {
            return BTreeMap::new();
        };
        let judge = Judge::new(device);
        let steered: Vec<&Steer> = device
            .steered
            .iter()
            .filter(|steer| judge.stands_for(&steer.sources))
            .collect();
        let internet = internet();
        routers
            .iter()
            .filter(|router| router.id != viewer)
            .filter_map(|router| {
                let routes = if steered.is_empty() {
                    judge.usable(router.serving.iter().copied()).collect()
                } else {
                    self.steered_routes(&judge, &steered, &internet, router, routers)
                };
                (!routes.is_empty()).then_some((router.id, routes))
            })
            .collect()
    }

    /// The routes of `router` for a device that is a source of the
    /// `steered` grants.
    fn steered_routes(
        &self,
        judge: &Judge<'_>,
        steered: &[&Steer],
        internet: &IpSet,
        router: &Router,
        routers: &[Router],
    ) -> Vec<IpNet> {
        let is_exit = |route: &IpNet| route.prefix_len() == 0;
        let carries = |steer: &Steer, id: u64| {
            self.viewers
                .get(&id)
                .is_some_and(|device| steer.goes_through(&device.tags))
        };
        let can_serve = |router: &Router, route: &IpNet| {
            router.serving.contains(route) || router.standby.contains(route)
        };

        // Per grant, the routes of this router it speaks of: given to
        // the device here if the router carries a tag of the grant, and
        // kept from it here if not.
        let (mut given, mut kept_back) = (BTreeSet::new(), BTreeSet::new());
        for steer in steered {
            let subnets = router
                .serving
                .iter()
                .chain(&router.standby)
                .filter(|route| !is_exit(route))
                .filter(|route| steer.covers(route, internet));
            let to_internet = steer.internet
                || steer
                    .destinations
                    .iter()
                    .any(|dst| internet.overlaps_net(*dst));
            let exit = router
                .serving
                .iter()
                .filter(|route| is_exit(route) && to_internet);
            let matched = subnets.chain(exit).copied();
            if carries(steer, router.id) {
                given.extend(matched);
            } else {
                kept_back.extend(matched);
            }
        }
        if given.is_empty() && kept_back.is_empty() {
            return judge.usable(router.serving.iter().copied()).collect();
        }

        // Of several routers a subnet route could be given on, one is
        // picked: the one serving it for everyone if it is among them,
        // or else the first. Exit nodes are all given, for the device to
        // pick from.
        for route in given.clone().into_iter().filter(|route| !is_exit(route)) {
            let mut candidates = routers.iter().filter(|other| {
                can_serve(other, &route)
                    && steered
                        .iter()
                        .any(|steer| steer.covers(&route, internet) && carries(steer, other.id))
            });
            let picked = candidates
                .clone()
                .find(|other| other.serving.contains(&route))
                .or_else(|| candidates.next());
            if picked.is_some_and(|picked| picked.id != router.id) {
                given.remove(&route);
                kept_back.insert(route);
            }
        }

        // A rule without `via` that lets the device reach a route leaves
        // it with the router chosen for everyone, and one that lets it
        // reach the internet leaves it every exit node.
        let mut with_everyone: BTreeSet<IpNet> = BTreeSet::new();
        for rule in judge.sent_under_directly() {
            with_everyone.extend(
                given
                    .iter()
                    .filter(|route| !is_exit(route) && rule.destinations.overlaps_net(**route))
                    .copied(),
            );
            kept_back.retain(|route| {
                if is_exit(route) {
                    !rule.to_internet
                } else {
                    !rule.destinations.overlaps_net(*route)
                }
            });
        }

        let offered = router
            .serving
            .iter()
            .copied()
            .filter(|route| !kept_back.contains(route));
        let mut told: BTreeSet<IpNet> = judge.usable(offered).collect();
        told.extend(
            given
                .iter()
                .filter(|route| router.serving.contains(route) || !with_everyone.contains(route)),
        );
        // A router standing by for a subnet is told who serves it,
        // whatever the grants say.
        told.extend(
            router
                .serving
                .iter()
                .filter(|route| judge.viewer.subnet_routes.contains(route)),
        );
        told.into_iter().collect()
    }

    /// The devices `node` is told about. Mostly that is mutual: the devices
    /// it may send to and those that may send to it. A device can also be
    /// told about one that is not told about it.
    pub fn peers(&self, node: u64) -> impl Iterator<Item = u64> + '_ {
        self.peers.get(&node).into_iter().flatten().copied()
    }

    /// The attributes the policy's `nodeAttrs` give each device, by
    /// device. A device that is given none is left out.
    pub fn attributes(&self) -> &BTreeMap<u64, BTreeSet<String>> {
        &self.attributes
    }
}

/// Ports under one protocol.
#[derive(Debug, Clone)]
struct Ports {
    /// IANA protocol number, or `None` for the client's default set.
    proto: Option<u8>,
    ports: Vec<PortRange>,
}

/// One grant of access: these sources may reach these destinations on
/// these ports, or hold these capabilities towards them. An ACL is one of
/// these per destination.
struct Access<'p> {
    sources: Rc<Sources>,
    destinations: Vec<&'p Alias>,
    ip: Vec<Ports>,
    app: Option<&'p CapMap>,
    /// Tags of the routers the network access goes through; empty when it
    /// goes straight to the destinations.
    via: &'p [String],
}

impl<'p> Access<'p> {
    /// Writes out `autogroup:self-zone`: for each of `zones` its devices
    /// among the sources may reach all of it. Devices in no zone are in
    /// none of them. What else the access reaches stays as it was, and so
    /// does an access without that destination.
    fn for_each_zone(mut self, tailnet: Tailnet<'_>, zones: &'p [Alias]) -> Vec<Self> {
        let own_zone = |alias: &&Alias| **alias == Alias::AutoGroup(AutoGroup::SelfZone);
        if !self.destinations.iter().any(own_zone) {
            return vec![self];
        }
        self.destinations.retain(|alias| !own_zone(alias));
        let mut all = Vec::new();
        for alias in zones {
            let Alias::Zone(zone) = alias else { continue };
            let sources = self.sources.within(tailnet, zone);
            if !sources.strings.is_empty() {
                all.push(Access {
                    sources: Rc::new(sources),
                    destinations: vec![alias],
                    ip: self.ip.clone(),
                    app: self.app,
                    via: self.via,
                });
            }
        }
        if !self.destinations.is_empty() {
            all.insert(0, self);
        }
        all
    }
}

/// A grant as accesses. `via` steers only the network access, so a grant
/// with `via` that also grants capabilities counts as two: its network
/// access through the routers, then its capabilities without them.
fn accesses_of_grant(grant: &Grant, sources: Rc<Sources>) -> Vec<Access<'_>> {
    let network = || {
        grant
            .ip
            .iter()
            .map(|ip| Ports {
                proto: ip.proto,
                ports: vec![ip.ports],
            })
            .collect()
    };
    let destinations = || grant.destinations.iter().collect();
    if !grant.has_via() {
        return vec![Access {
            sources,
            destinations: destinations(),
            ip: network(),
            app: grant.app.as_ref(),
            via: &[],
        }];
    }
    let mut accesses = vec![Access {
        sources: Rc::clone(&sources),
        destinations: destinations(),
        ip: network(),
        app: None,
        via: &grant.via,
    }];
    if let Some(app) = grant.app.as_ref().filter(|app| !app.is_empty()) {
        accesses.push(Access {
            sources,
            destinations: destinations(),
            ip: Vec::new(),
            app: Some(app),
            via: &[],
        });
    }
    accesses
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
            ip: vec![Ports {
                proto: acl.proto,
                ports,
            }],
            app: None,
            via: &[],
        })
        .collect()
}

/// A rule before it is cut down to one device, with what merging and peer
/// visibility need to know about it.
#[derive(Debug, Clone)]
struct Rule {
    rule: FilterRule,
    /// Rules with equal keys merge into the first of them. A rule that
    /// grants capabilities has none and never merges.
    key: Option<String>,
    /// The addresses `src_ips` stand for.
    sources: Rc<IpSet>,
    /// The addresses the rule's destinations stand for.
    destinations: Rc<IpSet>,
    /// Whether traffic is let through to an address outside every private
    /// range, which is what an exit node carries.
    to_internet: bool,
    /// Whether a capability is held towards such an address. It carries
    /// no traffic, so it makes nobody a user of an exit node.
    caps_to_internet: bool,
}

/// The addresses a list of rule entries stands for. An entry that cannot
/// be read adds nothing.
fn parse_set<'a>(entries: impl IntoIterator<Item = &'a str>) -> IpSet {
    let mut all = IpSet::new();
    let mut last = "";
    for entry in entries {
        // Entries for the same address tend to follow each other.
        if entry != last
            && let Some(set) = IpSet::parse(entry)
        {
            all.add_set(&set);
        }
        last = entry;
    }
    all
}

impl Rule {
    /// A rule about traffic.
    fn ports(
        src_ips: Vec<String>,
        dst_ports: Vec<NetPortRange>,
        proto: Option<u8>,
        sources: Rc<IpSet>,
    ) -> Self {
        let destinations = parse_set(dst_ports.iter().map(|dst| dst.ip.as_str()));
        let ip_proto: Vec<u8> = proto.into_iter().collect();
        Self {
            key: Some(format!("{}|{ip_proto:?}", src_ips.join(","))),
            to_internet: destinations.overlaps_set(&internet()),
            caps_to_internet: false,
            destinations: Rc::new(destinations),
            sources,
            rule: FilterRule {
                src_ips,
                dst_ports,
                ip_proto,
                cap_grant: Vec::new(),
            },
        }
    }

    /// A rule that grants capabilities.
    fn caps(src_ips: Vec<String>, cap_grant: Vec<CapGrant>) -> Self {
        let destinations = parse_set(
            cap_grant
                .iter()
                .flat_map(|grant| grant.dsts.iter().map(String::as_str)),
        );
        Self {
            key: None,
            to_internet: false,
            caps_to_internet: destinations.overlaps_set(&internet()),
            destinations: Rc::new(destinations),
            sources: Rc::new(parse_set(src_ips.iter().map(String::as_str))),
            rule: FilterRule {
                src_ips,
                dst_ports: Vec::new(),
                ip_proto: Vec::new(),
                cap_grant,
            },
        }
    }
}

/// Some of Tailscale's own capabilities come in pairs: granting the first
/// to the sources also tells the destinations who may use it, with a rule
/// in the other direction that carries the second and no values.
const COMPANION_CAPS: &[(&str, &str)] = &[
    ("tailscale.com/cap/drive", "tailscale.com/cap/drive-sharer"),
    ("tailscale.com/cap/relay", "tailscale.com/cap/relay-target"),
];

/// The reversed rules for the paired capabilities in `app`: from the
/// grant's destinations to its sources.
fn companion_rules(destinations: &[String], sources: &[IpNet], app: &CapMap) -> Vec<Rule> {
    COMPANION_CAPS
        .iter()
        .filter(|(granted, _)| app.contains_key(*granted))
        .map(|(_, companion)| {
            Rule::caps(
                destinations.to_vec(),
                vec![CapGrant {
                    dsts: sources.iter().map(IpNet::to_string).collect(),
                    cap_map: CapMap::from([((*companion).to_owned(), None)]),
                }],
            )
        })
        .collect()
}

/// Every approved subnet route of the tailnet once, sorted as text.
fn subnet_routes(tailnet: Tailnet<'_>) -> Vec<IpNet> {
    let mut routes: Vec<IpNet> = tailnet
        .nodes
        .iter()
        .flat_map(PolicyNode::subnet_routes)
        .collect();
    routes.sort_by_key(IpNet::to_string);
    routes.dedup();
    routes
}

/// An access with its aliases resolved.
struct Compiled {
    /// The rules every device is offered, before reduction.
    rules: Vec<Rule>,
    /// For an `autogroup:self` destination, each user's rules to their own
    /// devices. Empty without such a destination.
    to_self: BTreeMap<u64, Vec<Rule>>,
    /// Set for network access that goes through routers.
    via: Option<Via>,
}

/// Network access steered through the routers carrying one of `tags`.
struct Via {
    tags: Vec<String>,
    /// The destinations other than `autogroup:internet`.
    destinations: Vec<IpNet>,
    /// Whether `autogroup:internet` is a destination.
    internet: bool,
    ip: Vec<Ports>,
    sources: Rc<Sources>,
}

impl Via {
    /// The destinations `node` carries for this grant: none unless it has
    /// one of the tags, then those an approved route of its overlaps, and
    /// the internet if it is an exit node. A destination wider or narrower
    /// than the route counts, and is sent as the policy wrote it.
    fn destinations_on(&self, node: &PolicyNode) -> (Vec<IpNet>, bool) {
        if !self.tags.iter().any(|tag| node.tags.contains(tag)) {
            return (Vec::new(), false);
        }
        let destinations = self
            .destinations
            .iter()
            .copied()
            .filter(|dst| node.approved_routes.iter().any(|route| overlap(dst, route)))
            .collect();
        (destinations, self.internet && node.is_exit_node())
    }

    /// Whether `node` carries the sources' traffic, which makes it their
    /// peer: through a subnet route for any destination, through an exit
    /// route only for one on the internet.
    fn served_by(&self, node: &PolicyNode) -> bool {
        let (destinations, to_internet) = self.destinations_on(node);
        to_internet
            || destinations.iter().any(|dst| {
                node.subnet_routes().any(|route| overlap(dst, &route))
                    || internet().overlaps_net(*dst)
            })
    }

    /// The rules `node` is sent for this grant.
    fn rules_on(&self, node: &PolicyNode) -> Vec<Rule> {
        let (destinations, to_internet) = self.destinations_on(node);
        let mut ips: Vec<String> = destinations.into_iter().map(net_string).collect();
        if to_internet {
            ips.extend(internet().range_strings());
        }
        if ips.is_empty() {
            return Vec::new();
        }
        self.ip
            .iter()
            .map(|ip| {
                let dst_ports = ips
                    .iter()
                    .flat_map(|dst| {
                        ip.ports.iter().map(|ports| NetPortRange {
                            ip: dst.clone(),
                            ports: *ports,
                        })
                    })
                    .collect();
                let mut rule = Rule::ports(
                    self.sources.strings.clone(),
                    dst_ports,
                    ip.proto,
                    Rc::clone(&self.sources.covered),
                );
                // A rule through routers merges only with rules through
                // the same routers.
                rule.key = rule.key.map(|key| format!("via:{:?}|{key}", self.tags));
                rule
            })
            .collect()
    }
}

fn overlap(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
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
    /// Those of the sources that are addresses of devices in `zone`.
    fn within(&self, tailnet: Tailnet<'_>, zone: &str) -> Self {
        let mut covered = IpSet::new();
        for ip in tailnet.in_zone(zone).flat_map(|node| &node.ips) {
            if self.covered.contains(*ip) {
                covered.add_addr(*ip);
            }
        }
        let inside = Resolved::devices(covered.clone());
        let mut strings = inside.strings();
        strings.sort_unstable();
        Self {
            aliases: vec![inside],
            strings,
            covered: Rc::new(covered),
        }
    }

    /// Every alias as prefixes, one alias after the other.
    fn prefixes(&self) -> Vec<IpNet> {
        self.aliases
            .iter()
            .flat_map(|alias| alias.set.prefixes())
            .collect()
    }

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
                strings.extend(subnet_routes(tailnet).iter().map(IpNet::to_string));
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
/// Capabilities are granted once, to all the devices the sources name.
fn self_rules(
    sources: &Sources,
    ip: &[Ports],
    app: Option<&CapMap>,
    devices: &[&PolicyNode],
) -> Vec<Rule> {
    let mut all = IpSet::new();
    let named: Vec<Resolved> = sources
        .aliases
        .iter()
        .filter_map(|alias| {
            let mut set = IpSet::new();
            for device in devices.iter().filter(|d| d.in_set(&alias.set)) {
                device.add_ips_to(&mut set);
            }
            all.add_set(&set);
            (!set.is_empty()).then(|| Resolved::devices(set))
        })
        .collect();
    if named.is_empty() {
        return Vec::new();
    }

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
            rules.push(Rule::ports(
                src_ips,
                dst_ports.clone(),
                ip.proto,
                Rc::new(source.set.clone()),
            ));
        }
    }

    if let Some(app) = app {
        let all = Resolved::devices(all);
        let cap_grants: Vec<CapGrant> = devices
            .iter()
            .map(|device| CapGrant {
                dsts: device
                    .ips
                    .iter()
                    .map(|ip| IpNet::from(*ip).to_string())
                    .collect(),
                cap_map: app.clone(),
            })
            .collect();
        if !cap_grants.is_empty() {
            let destinations: Vec<String> = devices
                .iter()
                .flat_map(|device| device.ips.iter().map(IpAddr::to_string))
                .collect();
            rules.push(Rule::caps(all.strings(), cap_grants));
            rules.extend(companion_rules(&destinations, &all.set.prefixes(), app));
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
    let via: Vec<Vec<Rule>> = grants
        .iter()
        .map(|grant| {
            grant
                .via
                .as_ref()
                .map_or_else(Vec::new, |via| via.rules_on(node))
        })
        .collect();
    let rules = grants.iter().zip(&via).flat_map(|(grant, via)| {
        grant
            .rules
            .iter()
            .chain(
                users
                    .iter()
                    .filter_map(|user| grant.to_self.get(user))
                    .flatten(),
            )
            .chain(via)
    });

    // Rules with the same sources and protocols join into the first of
    // them, as Tailscale does.
    let mut merged: Vec<FilterRule> = Vec::new();
    let mut index: BTreeMap<&str, usize> = BTreeMap::new();
    for rule in rules {
        let Some(key) = &rule.key else {
            merged.push(rule.rule.clone());
            continue;
        };
        match index.get(key.as_str()) {
            Some(at) => merged[*at]
                .dst_ports
                .extend(rule.rule.dst_ports.iter().cloned()),
            None => {
                index.insert(key, merged.len());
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
            if !rule.cap_grant.is_empty() {
                return reduce_caps(node, rule);
            }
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

/// Keeps the capabilities held towards `node` itself, each narrowed to the
/// node's own addresses. A destination the node only routes does not
/// count: a router is sent no capability for its subnet.
fn reduce_caps(node: &PolicyNode, mut rule: FilterRule) -> Option<FilterRule> {
    rule.cap_grant.retain_mut(|grant| {
        let mut own: Vec<IpAddr> = node
            .ips
            .iter()
            .copied()
            .filter(|ip| {
                grant
                    .dsts
                    .iter()
                    .filter_map(|dst| dst.parse::<IpNet>().ok())
                    .any(|dst| dst.contains(ip))
            })
            .collect();
        own.sort_unstable();
        own.dedup();
        grant.dsts = own
            .into_iter()
            .map(|ip| IpNet::from(ip).to_string())
            .collect();
        !grant.dsts.is_empty()
    });
    (!rule.cap_grant.is_empty()).then_some(rule)
}

/// Who is told about whom.
///
/// Two devices see each other when a rule lets either send to the other,
/// where a subnet router also stands for the addresses behind it and an
/// exit node for the internet.
///
/// A user's own untagged devices also see each other whatever the rules
/// say, as on Tailscale.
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
    // Devices told about another that is not told about them, as
    // (viewer, peer). See the end of this function.
    let mut one_sided: Vec<(u64, u64)> = Vec::new();
    let mut cap_sources: BTreeSet<u64> = BTreeSet::new();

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

    // One user's own devices are listed to each other whatever the rules
    // say, as on Tailscale. Listing opens nothing: what they may send
    // each other is still only what the rules allow. Tagged devices
    // belong to their tags and are not part of this.
    for devices in by_owner.values() {
        for (index, a) in devices.iter().enumerate() {
            for b in &devices[index + 1..] {
                link(a.id, b.id);
            }
        }
    }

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
        if rule.caps_to_internet {
            cap_sources.extend(sends.iter().map(|node| node.id));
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

    // A router that carries a grant's traffic sees the grant's sources,
    // and they see it; nothing else is linked by such a grant.
    for via in grants.iter().filter_map(|grant| grant.via.as_ref()) {
        let sources = &via.sources.covered;
        for router in tailnet.nodes.iter().filter(|node| via.served_by(node)) {
            for (node, routes) in tailnet.nodes.iter().zip(&routes) {
                if node.in_set(sources) || sources.overlaps_set(routes) {
                    link(router.id, node.id);
                    continue;
                }
                // A device approved as an exit node for one address family
                // only is offered to nobody as one; its route counts as a
                // route over the sources it covers.
                let exit: Vec<&IpNet> = node
                    .approved_routes
                    .iter()
                    .filter(|route| route.prefix_len() == 0)
                    .collect();
                if exit.len() == 1 && sources.overlaps_net(*exit[0]) {
                    one_sided.push((router.id, node.id));
                }
            }
        }
    }

    // An exit node is told about whoever holds a capability towards an
    // address on the internet. The capability carries no traffic, so the
    // holder is not told about the exit node.
    for exit in tailnet.nodes.iter().filter(|node| node.is_exit_node()) {
        one_sided.extend(cap_sources.iter().map(|source| (exit.id, *source)));
    }

    // When a user's device routes an address of another user's device, and
    // that device is a source of its own user's autogroup:self rules,
    // every device of the router's user is told about it; it is told about
    // the router alone.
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
                        one_sided.push((viewer.id, device));
                    }
                }
            }
        }
    }

    for (viewer, peer) in one_sided {
        if viewer != peer {
            peers.entry(viewer).or_default().insert(peer);
        }
    }
    peers
}

/// Whether a user with `role` is in the autogroup named after `group`.
/// Each group holds the users with its own role, and `autogroup:admin`
/// holds the Owners as well, as on Tailscale.
fn in_role_group(group: Role, role: Role) -> bool {
    group == role || (group == Role::Admin && role == Role::Owner)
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
            local: true,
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
            zone: None,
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
    fn a_policy_with_an_empty_rule_list_denies_everything() {
        let users = [user(1, "alice"), user(2, "bob")];
        let nodes = [node(1, 1, &[], &[]), node(2, 2, &[], &[])];
        let evaluation = evaluate("", &users, &nodes);
        assert!(evaluation.filter(1).is_empty());
        assert!(peers(&evaluation, 1).is_empty());
        // A device outside the tailnet has nothing either.
        assert!(evaluation.filter(99).is_empty());
        assert!(peers(&evaluation, 99).is_empty());
    }

    #[test]
    fn a_users_own_devices_are_listed_to_each_other_without_a_rule() {
        let users = [user(1, "alice"), user(2, "bob")];
        // Alice has two devices of her own and one she tagged.
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 1, &[], &[]),
            node(3, 1, &["tag:web"], &[]),
            node(4, 2, &[], &[]),
        ];
        let evaluation = evaluate("", &users, &nodes);
        assert_eq!(peers(&evaluation, 1), [2]);
        assert_eq!(peers(&evaluation, 2), [1]);
        // A tagged device belongs to its tag, and bob is someone else.
        assert!(peers(&evaluation, 3).is_empty());
        assert!(peers(&evaluation, 4).is_empty());
        // Being listed opens nothing.
        for id in 1..=4 {
            assert!(evaluation.filter(id).is_empty());
        }
    }

    #[test]
    fn a_policy_that_states_no_rules_allows_the_tailnet_everything() {
        let users = [user(1, "alice"), user(2, "bob")];
        let nodes = [node(1, 1, &[], &[]), node(2, 2, &[], &["10.0.0.0/8"])];
        let policy = Policy::parse(r#"{"tagOwners": {"tag:web": []}}"#).unwrap();
        let evaluation = policy.evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        // From the tailnet's addresses and approved routes, not from
        // anywhere: a host behind an exit node is no member.
        assert_eq!(
            sources(&evaluation, 1),
            [vec![
                "10.0.0.0/8",
                "100.115.94.0-100.127.255.255",
                "100.64.0.0-100.115.91.255",
                "fd7a:115c:a1e0::/48"
            ]]
        );
        assert_eq!(destinations(&evaluation.filter(1)[0]), ["*"]);
        assert_eq!(peers(&evaluation, 1), [2]);
        assert_eq!(peers(&evaluation, 2), [1]);
    }

    #[test]
    fn users_are_named_by_login_or_email() {
        let users = [
            user(1, "alice"),
            PolicyUser {
                id: 2,
                name: "bob".to_owned(),
                local: false,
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
            local: false,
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
                local: false,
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
    fn routers_of_one_device_are_no_peers_by_its_users_own_rule() {
        let users = [user(1, "alice")];
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 1, &["tag:web"], &["100.64.0.1/32"]),
            node(3, 1, &["tag:exit"], &["100.64.0.1/32"]),
        ];
        let evaluation = evaluate(
            r#"{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}"#,
            &users,
            &nodes,
        );
        // Each carries alice's traffic to her device and back, and
        // neither is hers.
        assert_eq!(peers(&evaluation, 1), [2, 3]);
        assert_eq!(peers(&evaluation, 2), [1]);
        assert_eq!(peers(&evaluation, 3), [1]);
    }

    fn evaluate_grants(grants: &str, users: &[PolicyUser], nodes: &[PolicyNode]) -> Evaluation {
        let policy = Policy::parse(&format!(
            r#"{{"tagOwners": {{"tag:router": [], "tag:web": []}}, "grants": [{grants}]}}"#
        ))
        .unwrap();
        policy.evaluate(Tailnet { users, nodes })
    }

    #[test]
    fn capabilities_reach_the_destination_and_open_no_port() {
        let users = [user(1, "alice")];
        let nodes = [node(1, 1, &[], &[]), node(2, 1, &["tag:web"], &[])];
        let evaluation = evaluate_grants(
            r#"{"src": ["alice@"], "dst": ["tag:web"], "app": {"example.com/cap/notes": [{}]}}"#,
            &users,
            &nodes,
        );
        let rules = evaluation.filter(2);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].src_ips, ["100.64.0.1", "fd7a:115c:a1e0::1"]);
        assert!(rules[0].dst_ports.is_empty());
        assert_eq!(
            rules[0].cap_grant[0].dsts,
            ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"]
        );
        assert!(
            rules[0].cap_grant[0]
                .cap_map
                .contains_key("example.com/cap/notes")
        );
        // The holder is sent nothing, and the two see each other.
        assert!(evaluation.filter(1).is_empty());
        assert_eq!(peers(&evaluation, 1), [2]);
    }

    #[test]
    fn granting_relay_use_tells_the_relay_who_may_use_it() {
        let users = [user(1, "alice")];
        let nodes = [node(1, 1, &[], &[]), node(2, 1, &["tag:web"], &[])];
        let evaluation = evaluate_grants(
            r#"{"src": ["alice@"], "dst": ["tag:web"], "app": {"tailscale.com/cap/relay": []}}"#,
            &users,
            &nodes,
        );
        // The relay learns alice may use it; alice's device learns which
        // peer is a relay for it, through the paired capability.
        assert!(
            evaluation.filter(2)[0].cap_grant[0]
                .cap_map
                .contains_key("tailscale.com/cap/relay")
        );
        let back = &evaluation.filter(1)[0];
        assert_eq!(back.src_ips, ["100.64.0.2", "fd7a:115c:a1e0::2"]);
        assert_eq!(
            back.cap_grant[0].cap_map,
            CapMap::from([("tailscale.com/cap/relay-target".to_owned(), None)])
        );
    }

    #[test]
    fn access_through_routers_exists_only_on_a_named_router_with_the_route() {
        let users = [user(1, "alice")];
        let grant = r#"{"src": ["alice@"], "dst": ["10.0.0.0/8"], "ip": ["tcp:443"],
                        "via": ["tag:router"]}"#;
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 1, &["tag:router"], &["10.0.0.0/8"]),
            // Routes the same prefix but is not named by the grant.
            node(3, 1, &["tag:web"], &["10.0.0.0/8"]),
            // Named, but has no such route.
            node(4, 1, &["tag:router"], &[]),
        ];
        let evaluation = evaluate_grants(grant, &users, &nodes);
        assert_eq!(destinations(&evaluation.filter(2)[0]), ["10.0.0.0/8"]);
        assert!(evaluation.filter(3).is_empty());
        assert!(evaluation.filter(4).is_empty());
        assert_eq!(peers(&evaluation, 1), [2]);
        assert!(peers(&evaluation, 3).is_empty());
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
            "tag:it":      ["autogroup:it-admin"],
            "tag:anyone":  ["autogroup:member"],
            "tag:nobody":  [],
            "tag:mixed":   ["tag:ops", "alice@"],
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
                local: false,
                email: Some("carol@example.com".into()),
                ..user(3, "https://idp.example#carol")
            },
            with_role(4, "dave", Role::ItAdmin),
            with_role(5, "erin", Role::Auditor),
        ];
        // Listed by name.
        assert_eq!(may_apply(&users, Some(1)), ["alice", "anyone", "mixed"]);
        // Through a group. A tag owned by `tag:ops` is for devices that
        // carry `tag:ops`, not for the people who own it.
        let through_ops = ["anyone", "ops"];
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

    /// One who holds tags and is nobody else, such as an OAuth client
    /// of the API, gives the tags it holds and the tags that name one
    /// of them as an owner. It owns nothing the way a person does.
    #[test]
    fn a_holder_of_tags_hands_out_those_and_the_tags_they_own() {
        let policy = Policy::parse(OWNERS).unwrap();
        let gives = |held: &[&str]| -> Vec<String> {
            let held = tags(held);
            policy
                .tag_owners
                .keys()
                .filter(|tag| policy.check_tags_held(&held, &tags(&[tag])).is_ok())
                .map(|tag| tag.strip_prefix("tag:").unwrap().to_owned())
                .collect()
        };
        assert!(gives(&[]).is_empty());
        // `autogroup:tagged` owns `tag:devices`, and is whoever holds any
        // tag that the policy defines.
        assert!(gives(&["tag:undefined"]).is_empty());
        assert_eq!(gives(&["tag:ops"]), ["devices", "mixed", "ops", "via-ops"]);
        // Owning is not passed on: what `tag:via-ops` would own is not
        // given by a holder of `tag:ops`.
        assert_eq!(gives(&["tag:via-ops"]), ["devices", "via-ops"]);
        assert_eq!(
            gives(&["tag:alice", "tag:nobody"]),
            ["alice", "devices", "nobody"]
        );
        // Not what every member owns.
        assert_eq!(gives(&["tag:it"]), ["devices", "it"]);
        // A tag the policy does not define is given by nobody, not even
        // by one who holds it.
        let undefined = tags(&["tag:undefined"]);
        assert!(policy.check_tags_held(&undefined, &undefined).is_err());
        // Every tag asked for has to pass.
        let held = tags(&["tag:ops"]);
        assert!(
            policy
                .check_tags_held(&held, &tags(&["tag:ops", "tag:via-ops"]))
                .is_ok()
        );
        assert!(
            policy
                .check_tags_held(&held, &tags(&["tag:ops", "tag:alice"]))
                .is_err()
        );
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
    fn role_autogroups_are_the_untagged_devices_of_that_role_and_owners_are_admins() {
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
        // The Owner is among the admins, as on Tailscale. The admin's
        // tagged device is not.
        assert_eq!(from("autogroup:admin"), [1, 2]);
        assert_eq!(from("autogroup:network-admin"), [3]);
        assert_eq!(from("autogroup:it-admin"), Vec::<u64>::new());
        assert_eq!(from("autogroup:auditor"), Vec::<u64>::new());
        assert_eq!(from("autogroup:billing-admin"), Vec::<u64>::new());
        // Every user is a member, whatever else they are.
        assert_eq!(from("autogroup:member"), [1, 2, 3, 4]);
    }

    #[test]
    fn role_autogroups_approve_routes_for_the_devices_of_that_role() {
        let policy = Policy::parse(
            r#"{
                "tagOwners": {"tag:router": ["autogroup:admin"]},
                "autoApprovers": {
                    "routes": {"10.0.0.0/8": ["autogroup:network-admin"]},
                    "exitNode": ["autogroup:admin"],
                },
            }"#,
        )
        .unwrap();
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
            // The admin's tagged router belongs to its tag, not to them.
            node(5, 2, &["tag:router"], &[]),
        ];
        let tailnet = Tailnet {
            users: &users,
            nodes: &nodes,
        };
        let approved = |route: &str| -> Vec<u64> {
            let route = route.parse().unwrap();
            let approves = |node: &&PolicyNode| policy.auto_approves(tailnet, node, route);
            nodes.iter().filter(approves).map(|node| node.id).collect()
        };
        // The role named, and the Owner among the admins: not the admin
        // for the network admins.
        assert_eq!(approved("10.1.0.0/16"), [3]);
        assert_eq!(approved("0.0.0.0/0"), [1, 2]);
        assert_eq!(approved("192.168.0.0/24"), Vec::<u64>::new());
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

    #[test]
    fn routes_are_approved_for_their_approvers_only() {
        let policy = Policy::parse(
            r#"{
                "groups": {"group:net": ["alice@"]},
                "tagOwners": {"tag:router": [], "tag:exit": []},
                "autoApprovers": {
                    "routes": {
                        "10.0.0.0/8": ["tag:router"],
                        "192.168.0.0/16": ["group:net", "bob@", "gone@"],
                        "0.0.0.0/0": ["autogroup:member"],
                    },
                    "exitNode": ["tag:exit"],
                },
            }"#,
        )
        .unwrap();
        let users = [user(1, "alice"), user(2, "bob"), user(3, "carol")];
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 2, &[], &[]),
            node(3, 3, &[], &[]),
            node(4, 1, &["tag:router"], &[]),
            node(5, 1, &["tag:exit"], &[]),
        ];
        let tailnet = Tailnet {
            users: &users,
            nodes: &nodes,
        };
        let approves = |node: usize, route: &str| {
            policy.auto_approves(tailnet, &nodes[node - 1], route.parse().unwrap())
        };

        // The route itself or one inside it, not one that merely overlaps.
        assert!(approves(4, "10.0.0.0/8") && approves(4, "10.1.2.0/24"));
        assert!(!approves(4, "8.0.0.0/6") && !approves(4, "11.0.0.0/8"));
        // By tag, by group and by user. A tagged device is not its
        // user's: alice's tagged router gets nothing as alice, nor as
        // `gone@`, who is no user just as the router has none.
        assert!(approves(1, "192.168.1.0/24") && approves(2, "192.168.1.0/24"));
        assert!(!approves(4, "192.168.1.0/24") && !approves(5, "192.168.1.0/24"));
        // An entry for everything approves any IPv4 subnet, for carol too,
        // but neither an exit node nor an IPv6 route.
        assert!(approves(3, "192.168.1.0/24") && approves(3, "172.16.0.0/12"));
        assert!(!approves(3, "0.0.0.0/0") && !approves(3, "::/0"));
        assert!(!approves(3, "fd00::/64"));
        // Exit routes go by `exitNode` alone.
        assert!(approves(5, "0.0.0.0/0") && approves(5, "::/0"));
        assert!(!approves(4, "0.0.0.0/0") && !approves(5, "10.0.0.0/8"));

        // No section, no approval.
        let none = Policy::parse(r#"{"acls": []}"#).unwrap();
        assert!(!none.auto_approves(tailnet, &nodes[3], "10.0.0.0/8".parse().unwrap()));
    }

    /// What `viewer` is told of each router, as (router, routes).
    fn told(evaluation: &Evaluation, viewer: u64, routers: &[Router]) -> Vec<(u64, Vec<String>)> {
        evaluation
            .peer_routes(viewer, routers)
            .into_iter()
            .map(|(router, routes)| (router, routes.iter().map(ToString::to_string).collect()))
            .collect()
    }

    fn router(id: u64, serving: &[&str], standby: &[&str]) -> Router {
        let nets = |routes: &[&str]| routes.iter().map(|r| r.parse().unwrap()).collect();
        Router {
            id,
            serving: nets(serving),
            standby: nets(standby),
        }
    }

    #[test]
    fn a_grant_through_routers_gives_the_route_on_them_and_on_no_other() {
        let users = [user(1, "alice"), user(2, "bob"), user(3, "carol")];
        let lan = "10.1.0.0/16";
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 2, &[], &[]),
            node(3, 3, &[], &[]),
            // Serves the LAN for everyone, and is not named by the grant.
            node(4, 1, &["tag:web"], &[lan]),
            // Named by the grant, standing by.
            node(5, 1, &["tag:router"], &[lan]),
            node(6, 1, &["tag:router"], &[lan]),
        ];
        let evaluation = evaluate_grants(
            r#"{"src": ["alice@"], "dst": ["10.1.0.0/16"], "ip": ["*"], "via": ["tag:router"]},
               {"src": ["bob@"], "dst": ["10.1.0.0/16"], "ip": ["*"]},
               {"src": ["carol@"], "dst": ["10.1.0.0/16"], "ip": ["*"], "via": ["tag:router"]},
               {"src": ["carol@"], "dst": ["10.1.2.0/24"], "ip": ["tcp:443"]}"#,
            &users,
            &nodes,
        );
        let routers = [
            router(4, &[lan], &[]),
            router(5, &[], &[lan]),
            router(6, &[], &[lan]),
        ];
        let on = |router: u64| vec![(router, vec![lan.to_owned()])];

        // Alice goes through the first of the routers the grant names,
        // though another serves the LAN for everyone else.
        assert_eq!(told(&evaluation, 1, &routers), on(5));
        // Bob's rule names no router: he uses the one serving the LAN.
        assert_eq!(told(&evaluation, 2, &routers), on(4));
        // Carol has both kinds of rule, so the route stays where it is
        // served for everyone, and that router carries none of the
        // grant's tags: she is told of the route there under her own
        // rule.
        assert_eq!(told(&evaluation, 3, &routers), on(4));
        // The routers standing by are told who serves the LAN.
        assert_eq!(told(&evaluation, 5, &routers), on(4));

        // When a named router serves the LAN, that is the one Alice gets,
        // not the first named.
        let routers = [
            router(4, &[], &[lan]),
            router(5, &[], &[lan]),
            router(6, &[lan], &[]),
        ];
        assert_eq!(told(&evaluation, 1, &routers), on(6));
        assert_eq!(told(&evaluation, 2, &routers), on(6));
        assert_eq!(told(&evaluation, 3, &routers), on(6));

        // With no named router able to carry it, Alice has no way there.
        assert_eq!(told(&evaluation, 1, &[router(4, &[lan], &[])]), vec![]);
    }

    #[test]
    fn a_grant_through_exit_nodes_offers_only_those_it_names() {
        let users = [user(1, "alice"), user(2, "bob")];
        let exit = ["0.0.0.0/0", "::/0"];
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 2, &[], &[]),
            node(3, 1, &["tag:router"], &exit),
            node(4, 1, &["tag:web"], &exit),
        ];
        let evaluation = evaluate_grants(
            r#"{"src": ["alice@"], "dst": ["autogroup:internet"], "ip": ["*"], "via": ["tag:router"]},
               {"src": ["bob@"], "dst": ["autogroup:internet"], "ip": ["*"]}"#,
            &users,
            &nodes,
        );
        let routers = [router(3, &exit, &[]), router(4, &exit, &[])];
        let both: Vec<String> = exit.iter().map(|r| (*r).to_owned()).collect();
        assert_eq!(told(&evaluation, 1, &routers), vec![(3, both.clone())]);
        assert_eq!(
            told(&evaluation, 2, &routers),
            vec![(3, both.clone()), (4, both)]
        );

        // A public subnet two named routers have is given on one of
        // them, like any other subnet: here the one serving it.
        let public = "8.8.8.0/24";
        let nodes = [
            node(1, 1, &[], &[]),
            node(2, 1, &["tag:router"], &[public]),
            node(3, 1, &["tag:router"], &[public]),
        ];
        let evaluation = evaluate_grants(
            r#"{"src": ["alice@"], "dst": ["autogroup:internet"], "ip": ["*"], "via": ["tag:router"]}"#,
            &users,
            &nodes,
        );
        let routers = [router(2, &[], &[public]), router(3, &[public], &[])];
        assert_eq!(
            told(&evaluation, 1, &routers),
            vec![(3, vec![public.to_owned()])]
        );
    }
}

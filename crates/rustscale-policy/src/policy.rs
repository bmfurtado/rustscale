//! The policy file as a validated tree, and the reader that builds it.
//!
//! Reading reports every problem it finds, each with the position of the
//! value at fault. Where Tailscale's hosted control plane rejects the same
//! input, the message is worded the same way, so an admin moving a policy
//! over sees errors they can search for.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use ipnet::IpNet;
use rustscale_types::{FilterAddr, PortRange};

use crate::hujson::{self, Kind, Member, Pos, Value};

/// One thing wrong with a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub pos: Pos,
    pub message: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.pos, self.message)
    }
}

/// Everything wrong with a policy; never empty.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct PolicyError {
    pub problems: Vec<Problem>,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, problem) in self.problems.iter().enumerate() {
            if i > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{problem}")?;
        }
        Ok(())
    }
}

/// Who a rule's `src` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `*`
    Any,
    /// A login such as `alice@example.com`.
    User(String),
    /// `group:name`, with the prefix.
    Group(String),
    /// `tag:name`, with the prefix.
    Tag(String),
    /// `autogroup:member`: every untagged device.
    Member,
    /// `autogroup:tagged`: every tagged device.
    Tagged,
    /// An address, prefix or range, written directly or through `hosts`.
    Addr(FilterAddr),
}

/// What a rule's `dst` names, before the ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Any,
    User(String),
    Group(String),
    Tag(String),
    Member,
    Tagged,
    /// `autogroup:self`: the source user's own devices.
    SelfDevices,
    /// `autogroup:internet`: traffic leaving through an exit node.
    Internet,
    Addr(FilterAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub target: Target,
    /// As written, minus repeats of what the rule already names.
    pub ports: Vec<PortRange>,
}

/// One `acls` entry. The only action is `accept`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acl {
    pub pos: Pos,
    /// IANA protocol numbers; empty when the rule has no `proto`.
    pub protocols: Vec<u8>,
    pub sources: Vec<Source>,
    pub destinations: Vec<Destination>,
}

/// Who may give a device a tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    User(String),
    Group(String),
    /// Whoever owns this other tag.
    Tag(String),
    /// `autogroup:member`: any user.
    Member,
    /// `autogroup:admin` and the other administrator roles.
    Admin,
}

/// A policy section that is recognised but not enforced yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported {
    pub section: String,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policy {
    /// `group:name` to its members' logins.
    pub groups: BTreeMap<String, Vec<String>>,
    pub hosts: BTreeMap<String, IpNet>,
    /// `tag:name` to who may assign it.
    pub tag_owners: BTreeMap<String, Vec<Owner>>,
    /// `None` when the policy has no `acls` key at all, which Tailscale
    /// treats as allow-all; an empty list allows nothing.
    pub acls: Option<Vec<Acl>>,
    /// Sections present in the file that rustscale does not enforce.
    pub unsupported: Vec<Unsupported>,
}

/// Sections of a Tailscale policy file that rustscale knows of but does not
/// enforce. `autoApprovers` is validated before it is listed here.
const UNSUPPORTED_SECTIONS: &[&str] = &[
    "grants",
    "ssh",
    "sshTests",
    "tests",
    "nodeAttrs",
    "postures",
    "defaultSrcPosture",
    "ipsets",
    "derpMap",
    "disableIPv4",
    "randomizeClientPort",
    "oneCGNATRoute",
];

const ADMIN_ROLES: &[&str] = &[
    "autogroup:admin",
    "autogroup:owner",
    "autogroup:it-admin",
    "autogroup:network-admin",
];

impl Policy {
    /// Read and validate a policy.
    ///
    /// Sections rustscale does not enforce yet are accepted here and listed
    /// in [`Policy::unsupported`]; call [`Policy::ensure_supported`] before
    /// enforcing the policy, so that no rule an admin wrote is silently
    /// left out.
    pub fn parse(text: &str) -> Result<Policy, PolicyError> {
        let root = hujson::parse(text).map_err(|e| PolicyError {
            problems: vec![Problem {
                pos: e.pos,
                message: e.message,
            }],
        })?;
        let mut reader = PolicyReader::default();
        reader.read(&root);
        if reader.problems.is_empty() {
            Ok(reader.policy)
        } else {
            Err(PolicyError {
                problems: reader.problems,
            })
        }
    }

    /// Fail if the policy uses a section rustscale does not enforce.
    pub fn ensure_supported(&self) -> Result<(), PolicyError> {
        if self.unsupported.is_empty() {
            return Ok(());
        }
        Err(PolicyError {
            problems: self
                .unsupported
                .iter()
                .map(|u| Problem {
                    pos: u.pos,
                    message: format!(
                        "{:?} is not supported by rustscale yet; remove it to use this policy",
                        u.section
                    ),
                })
                .collect(),
        })
    }

    /// [`Policy::parse`] followed by [`Policy::ensure_supported`].
    pub fn parse_enforceable(text: &str) -> Result<Policy, PolicyError> {
        let policy = Policy::parse(text)?;
        policy.ensure_supported()?;
        Ok(policy)
    }
}

#[derive(Default)]
struct PolicyReader {
    policy: Policy,
    problems: Vec<Problem>,
}

impl PolicyReader {
    fn problem(&mut self, pos: Pos, message: impl Into<String>) {
        self.problems.push(Problem {
            pos,
            message: message.into(),
        });
    }

    fn object<'v>(&mut self, value: &'v Value, what: &str) -> Option<&'v [Member]> {
        match &value.kind {
            Kind::Object(members) => Some(members),
            _ => {
                self.problem(
                    value.pos,
                    format!("{what} must be an object, found {}", value.describe()),
                );
                None
            }
        }
    }

    fn list<'v>(&mut self, value: &'v Value, what: &str) -> Option<&'v [Value]> {
        match &value.kind {
            Kind::Array(items) => Some(items),
            _ => {
                self.problem(
                    value.pos,
                    format!("{what} must be a list, found {}", value.describe()),
                );
                None
            }
        }
    }

    fn string<'v>(&mut self, value: &'v Value, what: &str) -> Option<&'v str> {
        match &value.kind {
            Kind::String(s) => Some(s),
            _ => {
                self.problem(
                    value.pos,
                    format!("{what} must be a string, found {}", value.describe()),
                );
                None
            }
        }
    }

    fn strings<'v>(&mut self, value: &'v Value, what: &str) -> Vec<(&'v str, Pos)> {
        let Some(items) = self.list(value, what) else {
            return Vec::new();
        };
        items
            .iter()
            .filter_map(|item| self.string(item, what).map(|s| (s, item.pos)))
            .collect()
    }

    fn read(&mut self, root: &Value) {
        let Some(members) = self.object(root, "the policy") else {
            return;
        };
        let find = |name: &str| members.iter().find(|m| m.key == name);

        // Sections that others refer to are read first, whatever their
        // order in the file.
        if let Some(m) = find("groups") {
            self.groups(&m.value);
        }
        if let Some(m) = find("hosts") {
            self.hosts(&m.value);
        }
        if let Some(m) = find("tagOwners") {
            self.tag_owners(&m.value);
        }
        if let Some(m) = find("acls") {
            self.acls(&m.value);
        }
        if let Some(m) = find("autoApprovers") {
            self.auto_approvers(&m.value);
            self.policy.unsupported.push(Unsupported {
                section: m.key.clone(),
                pos: m.key_pos,
            });
        }
        for m in members {
            match m.key.as_str() {
                "groups" | "hosts" | "tagOwners" | "acls" | "autoApprovers" => {}
                key if UNSUPPORTED_SECTIONS.contains(&key) => {
                    self.policy.unsupported.push(Unsupported {
                        section: m.key.clone(),
                        pos: m.key_pos,
                    });
                }
                key => self.problem(m.key_pos, format!("unknown policy section {key:?}")),
            }
        }
    }

    fn groups(&mut self, value: &Value) {
        let Some(members) = self.object(value, "groups") else {
            return;
        };
        for m in members {
            let name = &m.key;
            if !name.starts_with("group:") || name.len() == "group:".len() {
                self.problem(
                    m.key_pos,
                    format!("groups[{name:?}]: group names must start with \"group:\""),
                );
                continue;
            }
            let mut users = Vec::new();
            for (member, pos) in self.strings(&m.value, &format!("groups[{name:?}]")) {
                if is_login(member) {
                    users.push(member.to_owned());
                } else {
                    self.problem(
                        pos,
                        format!("groups[{name:?}]: {member:?}: invalid group member type"),
                    );
                }
            }
            self.policy.groups.insert(name.clone(), users);
        }
    }

    fn hosts(&mut self, value: &Value) {
        let Some(members) = self.object(value, "hosts") else {
            return;
        };
        for m in members {
            let name = &m.key;
            if name.is_empty() || name.contains(['@', ':', '*', '/']) || parse_net(name).is_some()
            {
                self.problem(
                    m.key_pos,
                    format!("hosts[{name:?}]: not usable as a host name"),
                );
                continue;
            }
            let Some(text) = self.string(&m.value, &format!("hosts[{name:?}]")) else {
                continue;
            };
            match parse_net(text) {
                Some(net) if net == net.trunc() => {
                    self.policy.hosts.insert(name.clone(), net);
                }
                Some(net) => self.problem(
                    m.value.pos,
                    format!(
                        "hosts[{name:?}]: {text:?} has non-address bits set; expected {}",
                        net.trunc()
                    ),
                ),
                None => self.problem(
                    m.value.pos,
                    format!("hosts[{name:?}]: {text:?} is not an IP address or CIDR prefix"),
                ),
            }
        }
    }

    fn tag_owners(&mut self, value: &Value) {
        let Some(members) = self.object(value, "tagOwners") else {
            return;
        };
        let defined: Vec<&str> = members.iter().map(|m| m.key.as_str()).collect();
        for m in members {
            let tag = &m.key;
            if !is_tag(tag) {
                self.problem(
                    m.key_pos,
                    format!("tagOwners[{tag:?}]: tag names must start with \"tag:\""),
                );
                continue;
            }
            let mut owners = Vec::new();
            for (owner, pos) in self.strings(&m.value, &format!("tagOwners[{tag:?}]")) {
                let parsed = if owner == "autogroup:member" {
                    Some(Owner::Member)
                } else if ADMIN_ROLES.contains(&owner) {
                    Some(Owner::Admin)
                } else if owner.starts_with("group:") {
                    self.policy
                        .groups
                        .contains_key(owner)
                        .then(|| Owner::Group(owner.to_owned()))
                } else if owner.starts_with("tag:") {
                    defined
                        .contains(&owner)
                        .then(|| Owner::Tag(owner.to_owned()))
                } else if is_login(owner) {
                    Some(Owner::User(owner.to_owned()))
                } else {
                    self.problem(
                        pos,
                        format!("tagOwners[{tag:?}]: {owner:?}: invalid tag owner"),
                    );
                    continue;
                };
                match parsed {
                    Some(owner) => owners.push(owner),
                    None => self.problem(
                        pos,
                        format!("tagOwners[{tag:?}]: {owner:?}: does not exist"),
                    ),
                }
            }
            self.policy.tag_owners.insert(tag.clone(), owners);
        }
    }

    fn acls(&mut self, value: &Value) {
        // `"acls": null` is the same as leaving the key out.
        if value.kind == Kind::Null {
            return;
        }
        let Some(items) = self.list(value, "acls") else {
            return;
        };
        let mut acls = Vec::new();
        for item in items {
            if let Some(acl) = self.acl(item) {
                acls.push(acl);
            }
        }
        self.policy.acls = Some(acls);
    }

    fn acl(&mut self, value: &Value) -> Option<Acl> {
        let members = self.object(value, "an acls entry")?;
        let before = self.problems.len();
        let mut action = None;
        let mut sources = None;
        let mut destinations = None;
        let mut protocols = Vec::new();
        let mut any_port_only = None;

        for m in members {
            match m.key.as_str() {
                "action" => action = self.string(&m.value, "action").map(|a| (a, m.value.pos)),
                "src" => sources = Some(self.sources(&m.value)),
                "dst" => destinations = Some(self.destinations(&m.value)),
                "proto" => {
                    let text = match &m.value.kind {
                        Kind::String(s) => s.clone(),
                        Kind::Number(n) => n.clone(),
                        _ => {
                            self.problem(
                                m.value.pos,
                                format!(
                                    "proto must be a protocol name or number, found {}",
                                    m.value.describe()
                                ),
                            );
                            continue;
                        }
                    };
                    match protocol(&text) {
                        Some((numbers, has_ports)) => {
                            protocols = numbers;
                            if !has_ports {
                                any_port_only = Some((text, m.value.pos));
                            }
                        }
                        None => self.problem(
                            m.value.pos,
                            format!("proto={text:?}: unknown protocol"),
                        ),
                    }
                }
                "srcPosture" => self.policy.unsupported.push(Unsupported {
                    section: "acls srcPosture".into(),
                    pos: m.key_pos,
                }),
                key => self.problem(m.key_pos, format!("unknown acls field {key:?}")),
            }
        }

        match action {
            Some(("accept", _)) => {}
            Some((other, pos)) => self.problem(pos, format!("action={other:?} is not supported")),
            None => self.problem(value.pos, "acls entry has no \"action\""),
        }
        if sources.is_none() {
            self.problem(value.pos, "acls entry has no \"src\"");
        }
        if destinations.is_none() {
            self.problem(value.pos, "acls entry has no \"dst\"");
        }
        let sources = sources.unwrap_or_default();
        let destinations = destinations.unwrap_or_default();

        if destinations
            .iter()
            .any(|d| d.target == Target::SelfDevices)
            && sources.iter().any(|s| {
                !matches!(
                    s,
                    Source::Any | Source::User(_) | Source::Group(_) | Source::Member
                )
            })
        {
            self.problem(
                value.pos,
                "autogroup:self can only be used with users, groups, or supported autogroups",
            );
        }
        if let Some((name, pos)) = any_port_only
            && destinations
                .iter()
                .any(|d| d.ports.as_slice() != [PortRange::ANY])
        {
            self.problem(
                pos,
                format!("proto={name:?} has no ports; its destinations must use \"*\" as the port"),
            );
        }

        (self.problems.len() == before).then_some(Acl {
            pos: value.pos,
            protocols,
            sources,
            destinations,
        })
    }

    fn sources(&mut self, value: &Value) -> Vec<Source> {
        let mut out = Vec::new();
        for (text, pos) in self.strings(value, "src") {
            match self.source(text) {
                Ok(source) => out.push(source),
                Err(message) => self.problem(pos, message),
            }
        }
        out
    }

    fn source(&self, text: &str) -> Result<Source, String> {
        if text == "*" {
            return Ok(Source::Any);
        }
        if let Some(name) = text.strip_prefix("autogroup:") {
            return match name {
                "member" => Ok(Source::Member),
                "tagged" => Ok(Source::Tagged),
                "self" | "internet" => {
                    Err(format!("{text:?} not valid on the src side of a rule"))
                }
                _ => Err(format!("src={text:?}: this autogroup is not supported")),
            };
        }
        if text.starts_with("group:") {
            return if self.policy.groups.contains_key(text) {
                Ok(Source::Group(text.to_owned()))
            } else {
                Err(format!("group not found: {text:?}"))
            };
        }
        if text.starts_with("tag:") {
            return if self.policy.tag_owners.contains_key(text) {
                Ok(Source::Tag(text.to_owned()))
            } else {
                Err(format!("src=tag not found: {text:?}"))
            };
        }
        if is_login(text) {
            return Ok(Source::User(text.to_owned()));
        }
        match self.address(text) {
            Some(Ok(addr)) => Ok(Source::Addr(addr)),
            Some(Err(message)) => Err(format!("src={text:?}: {message}")),
            None => Err(format!(
                "src={text:?}: not a user, group, tag, autogroup, host or address"
            )),
        }
    }

    fn destinations(&mut self, value: &Value) -> Vec<Destination> {
        let mut out: Vec<Destination> = Vec::new();
        for (text, pos) in self.strings(value, "dst") {
            match self.destination(text) {
                Ok(mut destination) => {
                    // Tailscale writes a destination and port range named
                    // twice in one rule only once.
                    destination.ports.retain(|ports| {
                        !out.iter()
                            .any(|d| d.target == destination.target && d.ports.contains(ports))
                    });
                    if !destination.ports.is_empty() {
                        out.push(destination);
                    }
                }
                Err(message) => self.problem(pos, message),
            }
        }
        out
    }

    fn destination(&self, text: &str) -> Result<Destination, String> {
        let Some((alias, port_text)) = text.rsplit_once(':') else {
            return Err(format!(
                "dst={text:?}: missing the port part; write \"{text}:*\" for every port"
            ));
        };
        let ports = ports(port_text).map_err(|message| format!("dst={text:?}: {message}"))?;
        // An IPv6 address may be bracketed to set it apart from the port.
        let alias = alias
            .strip_prefix('[')
            .and_then(|a| a.strip_suffix(']'))
            .unwrap_or(alias);

        let target = if alias == "*" {
            Target::Any
        } else if let Some(name) = alias.strip_prefix("autogroup:") {
            match name {
                "member" => Target::Member,
                "tagged" => Target::Tagged,
                "self" => Target::SelfDevices,
                "internet" => Target::Internet,
                _ => return Err(format!("dst={alias:?}: this autogroup is not supported")),
            }
        } else if alias.starts_with("group:") {
            if !self.policy.groups.contains_key(alias) {
                return Err(format!("dst={alias:?}: group not found: {alias:?}"));
            }
            Target::Group(alias.to_owned())
        } else if alias.starts_with("tag:") {
            if !self.policy.tag_owners.contains_key(alias) {
                return Err(format!("dst={alias:?}: tag not found: {alias:?}"));
            }
            Target::Tag(alias.to_owned())
        } else if is_login(alias) {
            Target::User(alias.to_owned())
        } else {
            match alias {
                "0.0.0.0/0" => {
                    return Err(format!(
                        "dst={text:?}: to allow all IP addresses, use *:port, not 0.0.0.0/0:port"
                    ));
                }
                "::/0" => {
                    return Err(format!(
                        "dst={text:?}: to allow all IP addresses, use \"*\" or \"autogroup:internet\""
                    ));
                }
                _ => {}
            }
            match self.address(alias) {
                Some(Ok(addr)) => Target::Addr(addr),
                Some(Err(message)) => return Err(format!("dst={alias:?}: {message}")),
                None => {
                    return Err(format!(
                        "dst={alias:?}: not a user, group, tag, autogroup, host or address"
                    ));
                }
            }
        };
        Ok(Destination { target, ports })
    }

    /// An address, prefix, range or `hosts` name. `None` if it is none of
    /// those.
    fn address(&self, text: &str) -> Option<Result<FilterAddr, String>> {
        if let Some(net) = self.policy.hosts.get(text) {
            return Some(Ok(FilterAddr::from_net(*net)));
        }
        if let Ok(addr) = text.parse::<IpAddr>() {
            return Some(Ok(FilterAddr::Addr(addr)));
        }
        if text.contains('/') {
            return Some(match text.parse::<IpNet>() {
                Ok(net) if net == net.trunc() => Ok(FilterAddr::from_net(net)),
                Ok(net) => Err(format!(
                    "has non-address bits set; expected {}",
                    net.trunc()
                )),
                Err(_) => Err("not a valid CIDR prefix".into()),
            });
        }
        if let Some((first, last)) = text.split_once('-')
            && let (Ok(first), Ok(last)) = (first.parse::<IpAddr>(), last.parse::<IpAddr>())
        {
            return Some(if first.is_ipv4() != last.is_ipv4() {
                Err("an address range must stay within one IP family".into())
            } else if first > last {
                Err("an address range must run from low to high".into())
            } else if first == last {
                Ok(FilterAddr::Addr(first))
            } else {
                Ok(FilterAddr::Range(first, last))
            });
        }
        None
    }

    /// `autoApprovers` is checked for well-formedness so its mistakes are
    /// reported, but route approval itself is not implemented.
    fn auto_approvers(&mut self, value: &Value) {
        let Some(members) = self.object(value, "autoApprovers") else {
            return;
        };
        for m in members {
            match m.key.as_str() {
                "routes" => {
                    let Some(routes) = self.object(&m.value, "autoApprovers.routes") else {
                        continue;
                    };
                    for route in routes {
                        let key = &route.key;
                        match key.parse::<IpNet>() {
                            Ok(net) if net == net.trunc() => {}
                            Ok(net) => self.problem(
                                route.key_pos,
                                format!(
                                    "autoApprovers.routes[{key:?}]: has non-address bits set; expected {}",
                                    net.trunc()
                                ),
                            ),
                            Err(_) => self.problem(
                                route.key_pos,
                                format!("autoApprovers.routes[{key:?}]: not a valid CIDR prefix"),
                            ),
                        }
                        self.strings(&route.value, &format!("autoApprovers.routes[{key:?}]"));
                    }
                }
                "exitNode" => {
                    self.strings(&m.value, "autoApprovers.exitNode");
                }
                key => self.problem(m.key_pos, format!("unknown autoApprovers field {key:?}")),
            }
        }
    }
}

/// A login such as `alice@example.com` or, as Headscale allows, `alice@`.
fn is_login(text: &str) -> bool {
    text.contains('@') && !text.contains([':', '*', ' ', '/']) && !text.starts_with('@')
}

fn is_tag(text: &str) -> bool {
    text.strip_prefix("tag:").is_some_and(|name| !name.is_empty())
}

fn parse_net(text: &str) -> Option<IpNet> {
    if let Ok(addr) = text.parse::<IpAddr>() {
        return Some(IpNet::from(addr));
    }
    text.parse::<IpNet>().ok()
}

/// The ports part of a destination: `*`, `22`, `80-443` or a comma list.
fn ports(text: &str) -> Result<Vec<PortRange>, String> {
    if text == "*" {
        return Ok(vec![PortRange::ANY]);
    }
    let mut out: Vec<PortRange> = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let first: u16 = first
            .parse()
            .map_err(|_| format!("port range {part:?}: invalid first integer"))?;
        let last: u16 = last
            .parse()
            .map_err(|_| format!("port range {part:?}: invalid last integer"))?;
        if first > last {
            return Err(format!(
                "port range {part:?}: first port is greater than last port"
            ));
        }
        let range = PortRange { first, last };
        if !out.contains(&range) {
            out.push(range);
        }
    }
    Ok(out)
}

/// Protocol numbers for a `proto` value, and whether the protocol has
/// ports. Names are the ones Tailscale documents.
fn protocol(text: &str) -> Option<(Vec<u8>, bool)> {
    let number = match text {
        "igmp" => 2,
        "ipv4" | "ip-in-ip" => 4,
        "tcp" => 6,
        "egp" => 8,
        "igp" => 9,
        "udp" => 17,
        "gre" => 47,
        "esp" => 50,
        "ah" => 51,
        "sctp" => 132,
        "icmp" => return Some((vec![1], false)),
        "ipv6-icmp" => return Some((vec![58], false)),
        other => match other.parse::<u8>() {
            Ok(n) if n > 0 => n,
            _ => return None,
        },
    };
    Some((vec![number], matches!(number, 6 | 17 | 132)))
}

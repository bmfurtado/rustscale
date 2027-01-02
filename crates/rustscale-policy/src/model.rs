//! The policy file as written: parsing and the checks Tailscale applies
//! before it accepts one.
//!
//! The alias grammar and the validation rules follow Headscale's
//! `hscontrol/policy/v2` (BSD-3-Clause, Copyright (c) 2020 Juan Font),
//! and error texts match the ones Tailscale's hosted control plane returns
//! where those are known.

use std::collections::BTreeMap;
use std::net::IpAddr;

use ipnet::IpNet;
use rustscale_types::{CapMap, PortRange, Role};
use serde_json::Value;
use thiserror::Error;

use crate::hujson;
use crate::relays::Relays;
use crate::ssh::{Ssh, parse_ssh};
use crate::ssh_tests::SshTest;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    /// The text is not HuJSON, or a value has the wrong JSON type.
    #[error("policy syntax: {0}")]
    Syntax(String),
    /// A section Tailscale accepts but this engine does not enforce yet.
    /// Accepting it silently would leave rules the operator wrote without
    /// effect.
    #[error("policy section \"{0}\" is not supported yet")]
    Unsupported(String),
    /// A node attribute Tailscale accepts but this server cannot make
    /// work. Handing it out would leave a node claiming a feature that
    /// does nothing.
    #[error("nodeAttrs: {0} is not supported yet")]
    UnsupportedAttribute(String),
    /// The policy is well-formed but breaks a rule.
    #[error("{0}")]
    Invalid(String),
}

pub(crate) fn invalid<T>(message: impl Into<String>) -> Result<T, PolicyError> {
    Err(PolicyError::Invalid(message.into()))
}

pub(crate) fn syntax<T>(message: impl Into<String>) -> Result<T, PolicyError> {
    Err(PolicyError::Syntax(message.into()))
}

/// A set of devices defined by the tailnet itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoGroup {
    /// Addresses outside every private, link-local and Tailscale range.
    Internet,
    /// Every device that is not tagged.
    Member,
    /// Every tagged device.
    Tagged,
    /// The devices of the same user as the destination device.
    SelfDevices,
    /// The devices in the same DNS zone as the source. Ours, not
    /// Tailscale's, which has no zones.
    SelfZone,
    /// Every address, including ones outside the tailnet.
    DangerAll,
    /// The untagged devices of the users holding a role:
    /// `autogroup:admin` and the like. Owners count as admins too.
    Role(Role),
}

impl AutoGroup {
    fn parse(text: &str) -> Result<Self, PolicyError> {
        Ok(match text {
            "autogroup:internet" => Self::Internet,
            "autogroup:member" => Self::Member,
            "autogroup:tagged" => Self::Tagged,
            "autogroup:self" => Self::SelfDevices,
            "autogroup:self-zone" => Self::SelfZone,
            "autogroup:danger-all" => Self::DangerAll,
            other => match role_autogroup(other) {
                Some(role) => Self::Role(role),
                None => return invalid(format!("unknown autogroup {other:?}")),
            },
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Internet => "autogroup:internet",
            Self::Member => "autogroup:member",
            Self::Tagged => "autogroup:tagged",
            Self::SelfDevices => "autogroup:self",
            Self::SelfZone => "autogroup:self-zone",
            Self::DangerAll => "autogroup:danger-all",
            Self::Role(Role::Owner) => "autogroup:owner",
            Self::Role(Role::Admin) => "autogroup:admin",
            Self::Role(Role::NetworkAdmin) => "autogroup:network-admin",
            Self::Role(Role::ItAdmin) => "autogroup:it-admin",
            Self::Role(Role::BillingAdmin) => "autogroup:billing-admin",
            Self::Role(Role::Auditor) => "autogroup:auditor",
            Self::Role(Role::Member) => "autogroup:member",
        }
    }
}

/// The role an autogroup such as `autogroup:it-admin` stands for.
/// `autogroup:member` is not one of them: it is every user.
pub(crate) fn role_autogroup(text: &str) -> Option<Role> {
    text.strip_prefix("autogroup:")?
        .parse()
        .ok()
        .filter(|role| *role != Role::Member)
}

/// Something a rule can name as a source or destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alias {
    /// `*`: every tailnet address.
    Wildcard,
    /// A user, written with an `@` (`alice@example.com`, or `alice@` for a
    /// login name without a domain). Stored without a trailing `@`.
    User(String),
    /// `user:*@example.com`: every user whose e-mail address is in that
    /// domain. Holds the domain.
    UserDomain(String),
    /// `group:name`.
    Group(String),
    /// `tag:name`.
    Tag(String),
    /// `zone:name`: the devices in a DNS zone. Holds the zone's name.
    /// Not Tailscale's, which has no zones.
    Zone(String),
    /// A name from the `hosts` section.
    Host(String),
    /// A literal address or CIDR prefix.
    Prefix(IpNet),
    AutoGroup(AutoGroup),
}

impl Alias {
    pub(crate) fn parse(text: &str) -> Result<Self, PolicyError> {
        if let Some(net) = parse_prefix(text) {
            return Ok(Self::Prefix(net));
        }
        if text == "*" {
            Ok(Self::Wildcard)
        } else if let Some(domain) = text.strip_prefix("user:*@") {
            Ok(Self::UserDomain(domain.to_owned()))
        } else if text.contains('@') {
            Ok(Self::User(user_name(text)))
        } else if text.starts_with("group:") {
            Ok(Self::Group(text.to_owned()))
        } else if text.starts_with("tag:") {
            Ok(Self::Tag(text.to_owned()))
        } else if let Some(zone) = text.strip_prefix("zone:")
            && !zone.is_empty()
        {
            Ok(Self::Zone(zone.to_owned()))
        } else if text.starts_with("autogroup:") {
            AutoGroup::parse(text).map(Self::AutoGroup)
        } else if !text.is_empty() && !text.contains(':') {
            Ok(Self::Host(text.to_owned()))
        } else {
            invalid(format!("invalid alias {text:?}"))
        }
    }
}

/// A user reference without the trailing `@` that marks a bare login name.
fn user_name(text: &str) -> String {
    text.strip_suffix('@').unwrap_or(text).to_owned()
}

/// An address or prefix; host bits of a prefix are dropped.
fn parse_prefix(text: &str) -> Option<IpNet> {
    if let Ok(addr) = text.parse::<IpAddr>() {
        return Some(IpNet::from(addr));
    }
    text.parse::<IpNet>().ok().map(|net| net.trunc())
}

/// Who may apply a tag or approve a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    User(String),
    Group(String),
    Tag(String),
    /// `autogroup:member`, `autogroup:tagged` or the group of a role.
    AutoGroup(AutoGroup),
}

impl Owner {
    /// Refuses what could be written here but names nobody who can own
    /// anything: the author would not learn why no tag is given and no
    /// route approved.
    fn parse(text: &str) -> Result<Self, PolicyError> {
        if text.starts_with("user:") || text.starts_with("localpart:") {
            invalid(format!(
                "invalid owner {text:?}: name a user by their login name, or a group"
            ))
        } else if text.starts_with("group:") {
            Ok(Self::Group(text.to_owned()))
        } else if text.starts_with("tag:") {
            Ok(Self::Tag(text.to_owned()))
        } else if text.starts_with("autogroup:") {
            match AutoGroup::parse(text)? {
                group @ (AutoGroup::Member | AutoGroup::Tagged | AutoGroup::Role(_)) => {
                    Ok(Self::AutoGroup(group))
                }
                AutoGroup::Internet
                | AutoGroup::SelfDevices
                | AutoGroup::SelfZone
                | AutoGroup::DangerAll => invalid(format!("{text:?} not valid as an owner")),
            }
        } else if text.contains('@') {
            Ok(Self::User(user_name(text)))
        } else {
            invalid(format!(
                "invalid owner {text:?}: must be a user, group, tag or autogroup"
            ))
        }
    }
}

/// One destination of an ACL rule with the ports it opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub alias: Alias,
    pub ports: Vec<PortRange>,
}

/// One `acls` entry. Only `accept` rules exist; anything not accepted is
/// denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acl {
    /// IANA protocol number, or `None` for the client's default set
    /// (TCP, UDP and ICMP).
    pub proto: Option<u8>,
    pub sources: Vec<Alias>,
    pub destinations: Vec<Destination>,
}

/// Ports of one protocol a grant opens: one entry of its `ip` list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolPorts {
    /// IANA protocol number, or `None` for the client's default set
    /// (TCP, UDP and ICMP).
    pub proto: Option<u8>,
    pub ports: PortRange,
}

/// One `grants` entry: what its sources may do to its destinations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub sources: Vec<Alias>,
    pub destinations: Vec<Alias>,
    /// Network access.
    pub ip: Vec<ProtocolPorts>,
    /// Application capabilities, handed to the destinations for their
    /// applications to read. `None` when the grant has no `app` field.
    pub app: Option<CapMap>,
    /// Tags of the routers the network access must go through. Empty for
    /// a grant that does not say.
    pub via: Vec<String>,
}

impl Grant {
    /// Whether the network access is steered through routers. `via` says
    /// nothing about capabilities.
    pub(crate) fn has_via(&self) -> bool {
        !self.via.is_empty() && !self.ip.is_empty()
    }
}

/// The `autoApprovers` section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoApprovers {
    pub routes: BTreeMap<IpNet, Vec<Owner>>,
    pub exit_node: Vec<Owner>,
}

/// One `nodeAttrs` entry: every device among `targets` is given `attrs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAttr {
    pub targets: Vec<Alias>,
    /// Attribute names, passed to the device as they are written. Most
    /// switch a client feature on or off; the client decides what a name
    /// means, and ignores one it does not know.
    pub attrs: Vec<String>,
}

/// A parsed and validated policy file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Group name (with `group:`) to member user names.
    pub groups: BTreeMap<String, Vec<String>>,
    pub hosts: BTreeMap<String, IpNet>,
    /// Tag name (with `tag:`) to who may apply it.
    pub tag_owners: BTreeMap<String, Vec<Owner>>,
    /// The rules of `acls`. A policy with neither `acls` nor `grants`
    /// holds the one rule that allows everything.
    pub acls: Vec<Acl>,
    pub grants: Vec<Grant>,
    /// Tailscale SSH rules, in the order written.
    pub ssh: Vec<Ssh>,
    pub auto_approvers: AutoApprovers,
    /// What the policy's author expects it to allow and refuse. See
    /// [`Policy::run_tests`].
    pub tests: Vec<PolicyTest>,
    pub node_attrs: Vec<NodeAttr>,
    /// `randomizeClientPort`: every device picks a random port for
    /// WireGuard instead of 41641. The same as giving every device the
    /// `randomize-client-port` attribute.
    pub randomize_client_port: bool,
    /// SSH logins the policy's author expects the `ssh` rules to allow
    /// and refuse. See [`Policy::run_ssh_tests`].
    pub ssh_tests: Vec<SshTest>,
    /// `derpMap`: what the policy changes about the relays the server is
    /// configured with.
    pub relays: Relays,
    /// Whether the text had neither `acls` nor `grants`, so that `acls`
    /// holds the default rule and not anything the author wrote.
    access_unstated: bool,
}

/// One entry of the `tests` section: connections from `src` that the
/// policy must allow (`accept`) or must not allow (`deny`).
///
/// Kept as written. An entry that makes no sense is reported when the
/// tests run, next to the ones that fail, as Tailscale does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyTest {
    pub src: String,
    /// The protocol the connections use; TCP when not set.
    pub proto: Option<String>,
    /// Destinations as `host:port`.
    pub accept: Vec<String>,
    pub deny: Vec<String>,
}

/// Sections of a Tailscale policy file this engine does not act on, in
/// lower case.
const UNSUPPORTED_SECTIONS: &[&str] = &["postures", "ipsets", "disableipv4", "onecgnatroute"];

impl Policy {
    /// Parses and validates a policy file. An accepted policy has no
    /// dangling references: every tag, group and host a rule names exists.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        Self::parse_with(text, &mut None)
    }

    /// Whether the policy has neither an `acls` nor a `grants` section
    /// and so allows everything in the tailnet to reach everything. An
    /// operator is told, since a policy written only for its tag owners
    /// or SSH rules may not be meant to open the tailnet.
    pub fn states_no_access_rules(&self) -> bool {
        self.access_unstated
    }

    /// Parses a policy that is already in force. Forms that were accepted
    /// before Tailscale's refusal of them was known are still read, with
    /// the meaning they had, so that a policy accepted once keeps
    /// loading. Returns what [`Policy::parse`] would have said about each.
    pub fn parse_stored(text: &str) -> Result<(Self, Vec<String>), PolicyError> {
        let mut tolerated = Some(Vec::new());
        let policy = Self::parse_with(text, &mut tolerated)?;
        Ok((policy, tolerated.unwrap_or_default()))
    }

    fn parse_with(text: &str, tolerated: &mut Tolerated) -> Result<Self, PolicyError> {
        let parsed = hujson::parse(text).map_err(|e| PolicyError::Syntax(e.to_string()))?;
        let Value::Object(top) = parsed.value else {
            return syntax("the policy must be an object");
        };
        // Only the last one counts, so whatever the others say would be
        // without effect. Accepted before that was noticed.
        for repeated in &parsed.repeated {
            refuse(tolerated, repeated.to_string())?;
        }

        let mut policy = Policy::default();
        let mut acls = None;
        let mut grants = None;
        let mut node_attrs = None;
        let mut ssh = None;
        for (name, (key, value)) in fields(&top, "the policy", &[])? {
            match name.as_str() {
                "groups" => policy.groups = parse_groups(value, tolerated)?,
                "hosts" => policy.hosts = parse_hosts(value)?,
                "tagowners" => policy.tag_owners = parse_tag_owners(value, tolerated)?,
                "autoapprovers" => {
                    policy.auto_approvers = parse_auto_approvers(value, tolerated)?;
                }
                "tests" => policy.tests = parse_tests(value)?,
                "sshtests" => policy.ssh_tests = parse_ssh_tests(value)?,
                // Parsed after the loop: rules refer to the other sections.
                "acls" => acls = Some(value),
                "grants" => grants = Some(value),
                // While these two were not supported, any empty value
                // of either was accepted, and may be in a stored policy.
                "nodeattrs" | "randomizeclientport" if is_empty(value) => {}
                "nodeattrs" => node_attrs = Some(value),
                "randomizeclientport" => {
                    policy.randomize_client_port = match value {
                        Value::Bool(on) => *on,
                        _ => return syntax("randomizeClientPort must be true or false"),
                    };
                }
                "ssh" => ssh = Some(value),
                // While the section was not supported, an empty array or
                // `false` was accepted for it, and may be in a stored
                // policy. Neither is a relay map.
                "derpmap"
                    if matches!(value, Value::Array(_) | Value::Bool(false)) && is_empty(value) =>
                {
                    refuse(tolerated, "derpMap must be an object".to_owned())?;
                }
                "derpmap" => policy.relays = Relays::parse(value, tolerated)?,
                "$schema" => {}
                section if UNSUPPORTED_SECTIONS.contains(&section) => {
                    if !is_empty(value) {
                        return Err(PolicyError::Unsupported(key.to_owned()));
                    }
                }
                _ => return invalid(format!("unknown policy section {key:?}")),
            }
        }
        if let Some(value) = acls {
            policy.acls = array(value, "acls")?
                .iter()
                .map(|acl| parse_acl(acl, tolerated))
                .collect::<Result<_, _>>()?;
        }
        if let Some(value) = grants {
            policy.grants = array(value, "grants")?
                .iter()
                .map(parse_grant)
                .collect::<Result<_, _>>()?;
        }
        // A policy that has neither section says nothing about access,
        // which Tailscale reads as its default rule: everything in the
        // tailnet may reach everything. Either section, even empty, is a
        // statement, and then only what it lists is allowed.
        let unstated = |section: Option<&Value>| section.is_none_or(Value::is_null);
        if unstated(acls) && unstated(grants) {
            policy.access_unstated = true;
            policy.acls = vec![Acl {
                proto: None,
                sources: vec![Alias::Wildcard],
                destinations: vec![Destination {
                    alias: Alias::Wildcard,
                    ports: vec![PortRange::ANY],
                }],
            }];
        }
        if let Some(value) = ssh {
            policy.ssh = array(value, "ssh")?
                .iter()
                .map(parse_ssh)
                .collect::<Result<_, _>>()?;
        }

        if let Some(value) = node_attrs {
            policy.node_attrs = array(value, "nodeAttrs")?
                .iter()
                .map(parse_node_attr)
                .collect::<Result<_, _>>()?;
        }

        policy.validate()?;
        Ok(policy)
    }

    fn validate(&self) -> Result<(), PolicyError> {
        for (tag, owners) in &self.tag_owners {
            for owner in owners {
                self.check_owner(owner, &format!("tagOwners[{tag:?}]"))?;
            }
        }
        for (route, owners) in &self.auto_approvers.routes {
            for owner in owners {
                self.check_owner(owner, &format!("autoApprovers.routes[\"{route}\"]"))?;
            }
        }
        for owner in &self.auto_approvers.exit_node {
            self.check_owner(owner, "autoApprovers.exitNode")?;
        }
        for acl in &self.acls {
            self.validate_acl(acl)?;
        }
        for grant in &self.grants {
            self.validate_grant(grant)?;
        }
        for entry in &self.node_attrs {
            self.validate_node_attr(entry)?;
        }
        for rule in &self.ssh {
            self.validate_ssh(rule)?;
        }
        for test in &self.ssh_tests {
            self.validate_ssh_test(test)?;
        }
        Ok(())
    }

    fn validate_node_attr(&self, entry: &NodeAttr) -> Result<(), PolicyError> {
        for target in &entry.targets {
            match target {
                Alias::Tag(tag) if !self.tag_owners.contains_key(tag) => {
                    return invalid(format!("tag not found: {tag:?}"));
                }
                Alias::Group(group) if !self.groups.contains_key(group) => {
                    return invalid(format!("group not found: {group:?}"));
                }
                Alias::Host(host) if !self.hosts.contains_key(host) => {
                    return invalid(format!("{host:?}: invalid address"));
                }
                Alias::AutoGroup(
                    group @ (AutoGroup::SelfDevices
                    | AutoGroup::SelfZone
                    | AutoGroup::Internet
                    | AutoGroup::DangerAll),
                ) => {
                    return invalid(format!(
                        "{:?} not valid as a nodeAttrs target",
                        group.as_str()
                    ));
                }
                _ => {}
            }
        }
        for attr in &entry.attrs {
            // These are the server's to give: who may send files, who is
            // an administrator. An attribute must not hand them out past
            // the rules the server gives them by.
            if attr.starts_with("https://tailscale.com/cap/") {
                return invalid(format!(
                    "nodeAttrs: {attr:?} is a capability the server decides, not an attribute"
                ));
            }
            if let Some(what) = unsupported_attribute(attr) {
                return Err(PolicyError::UnsupportedAttribute(what.to_owned()));
            }
        }
        Ok(())
    }

    fn validate_grant(&self, grant: &Grant) -> Result<(), PolicyError> {
        let has_app = grant.app.as_ref().is_some_and(|app| !app.is_empty());
        if grant.ip.is_empty() && !has_app {
            return invalid("ip and app can not both be empty");
        }
        for name in grant.app.iter().flat_map(BTreeMap::keys) {
            check_capability_name(name)?;
        }
        if has_app
            && grant
                .destinations
                .contains(&Alias::AutoGroup(AutoGroup::Internet))
        {
            return invalid("cannot use app grants with autogroup:internet");
        }
        for destination in &grant.destinations {
            if let Alias::Prefix(net) = destination
                && net.prefix_len() == 0
            {
                return invalid(format!(
                    "dst \"{net}\": to allow all IP addresses, use \"*\" or \"autogroup:internet\""
                ));
            }
        }

        for source in &grant.sources {
            match source {
                Alias::Tag(tag) if !self.tag_owners.contains_key(tag) => {
                    return invalid(format!("src=tag not found: {tag:?}"));
                }
                Alias::Group(group) if !self.groups.contains_key(group) => {
                    return invalid(format!("group not found: {group:?}"));
                }
                Alias::Host(host) if !self.hosts.contains_key(host) => {
                    return invalid(format!("src=host not found: {host:?}"));
                }
                Alias::AutoGroup(
                    group @ (AutoGroup::SelfDevices | AutoGroup::SelfZone | AutoGroup::Internet),
                ) => {
                    return invalid(format!(
                        "{:?} not valid on the src side of a rule",
                        group.as_str()
                    ));
                }
                _ => {}
            }
        }
        for destination in &grant.destinations {
            match destination {
                Alias::Tag(tag) if !self.tag_owners.contains_key(tag) => {
                    return invalid(format!("tag not found: {tag:?}"));
                }
                Alias::Group(group) if !self.groups.contains_key(group) => {
                    return invalid(format!("group not found: {group:?}"));
                }
                Alias::Host(host) if !self.hosts.contains_key(host) => {
                    return invalid(format!("dst={host:?}: host not found: {host:?}"));
                }
                Alias::AutoGroup(AutoGroup::DangerAll) => {
                    return invalid("cannot use autogroup:danger-all as a dst");
                }
                _ => {}
            }
        }

        for tag in &grant.via {
            if !self.tag_owners.contains_key(tag) {
                return invalid(format!("tag {tag:?} not found"));
            }
        }
        if !grant.via.is_empty() {
            self.check_via_destinations(&grant.destinations)?;
        }

        // Stricter than for an ACL: `*` takes in tagged devices, which
        // have no user to be the same as.
        let to_self = grant
            .destinations
            .contains(&Alias::AutoGroup(AutoGroup::SelfDevices));
        let sources_are_users = grant.sources.iter().all(|source| {
            matches!(
                source,
                Alias::User(_)
                    | Alias::UserDomain(_)
                    | Alias::Group(_)
                    | Alias::AutoGroup(AutoGroup::Member | AutoGroup::Role(_))
            )
        });
        if to_self && !sources_are_users {
            return invalid(
                "autogroup:self can only be used with users, groups, or supported autogroups",
            );
        }
        Ok(())
    }

    /// Only what a router can carry may be steered through one: prefixes
    /// outside the tailnet's own ranges, and `autogroup:internet`. The
    /// 4via6 range is the one part of Tailscale's ranges a router serves.
    fn check_via_destinations(&self, destinations: &[Alias]) -> Result<(), PolicyError> {
        let via_range: IpNet = "fd7a:115c:a1e0:b1a::/64"
            .parse()
            .expect("a valid constant prefix");
        let tailscale: [IpNet; 2] = [
            "100.64.0.0/10".parse().expect("a valid constant prefix"),
            "fd7a:115c:a1e0::/48"
                .parse()
                .expect("a valid constant prefix"),
        ];
        let overlaps = |a: &IpNet, b: &IpNet| a.contains(&b.network()) || b.contains(&a.network());
        for destination in destinations {
            let net = match destination {
                Alias::Prefix(net) => *net,
                Alias::Host(host) => match self.hosts.get(host) {
                    Some(net) => *net,
                    None => continue,
                },
                Alias::AutoGroup(AutoGroup::Internet) => continue,
                _ => return invalid("cannot use via with non-IP dsts"),
            };
            if via_range.contains(&net) {
                continue;
            }
            if tailscale.iter().any(|range| overlaps(range, &net)) {
                return invalid("cannot use via with tailscale IPs");
            }
        }
        Ok(())
    }

    fn check_owner(&self, owner: &Owner, at: &str) -> Result<(), PolicyError> {
        match owner {
            Owner::Group(group) if !self.groups.contains_key(group) => {
                invalid(format!("{at}: group not found: {group:?}"))
            }
            Owner::Tag(tag) if !self.tag_owners.contains_key(tag) => {
                invalid(format!("{at}: {tag:?}: does not exist"))
            }
            _ => Ok(()),
        }
    }

    fn validate_acl(&self, acl: &Acl) -> Result<(), PolicyError> {
        for source in &acl.sources {
            match source {
                Alias::Tag(tag) if !self.tag_owners.contains_key(tag) => {
                    return invalid(format!("src=tag not found: {tag:?}"));
                }
                Alias::Group(group) if !self.groups.contains_key(group) => {
                    return invalid(format!("group not found: {group:?}"));
                }
                Alias::Host(host) if !self.hosts.contains_key(host) => {
                    return invalid(format!("src=host not found: {host:?}"));
                }
                Alias::AutoGroup(
                    group @ (AutoGroup::SelfDevices | AutoGroup::SelfZone | AutoGroup::Internet),
                ) => {
                    return invalid(format!(
                        "{:?} not valid on the src side of a rule",
                        group.as_str()
                    ));
                }
                _ => {}
            }
        }

        for destination in &acl.destinations {
            match &destination.alias {
                Alias::Tag(tag) if !self.tag_owners.contains_key(tag) => {
                    return invalid(format!("dst={tag:?}: tag not found: {tag:?}"));
                }
                Alias::Group(group) if !self.groups.contains_key(group) => {
                    return invalid(format!("group not found: {group:?}"));
                }
                Alias::Host(host) if !self.hosts.contains_key(host) => {
                    return invalid(format!("dst={host:?}: host not found: {host:?}"));
                }
                Alias::AutoGroup(AutoGroup::DangerAll) => {
                    return invalid("\"autogroup:danger-all\" not valid on the dst side of a rule");
                }
                _ => {}
            }
        }

        // Only TCP, UDP and SCTP have ports to restrict.
        if let Some(proto) = acl.proto
            && !matches!(proto, 6 | 17 | 132)
            && acl
                .destinations
                .iter()
                .flat_map(|d| &d.ports)
                .any(|ports| *ports != PortRange::ANY)
        {
            return invalid(format!(
                "protocol {proto} does not have ports; only \"*\" is allowed as the port"
            ));
        }

        // autogroup:self is "the destination device's own user", which only
        // means something for sources that are users.
        let to_self = acl
            .destinations
            .iter()
            .any(|d| d.alias == Alias::AutoGroup(AutoGroup::SelfDevices));
        let sources_are_users = acl.sources.iter().all(|source| {
            matches!(
                source,
                Alias::User(_)
                    | Alias::UserDomain(_)
                    | Alias::Group(_)
                    | Alias::Wildcard
                    | Alias::AutoGroup(AutoGroup::Member | AutoGroup::Role(_))
            )
        });
        if to_self && !sources_are_users {
            return invalid(
                "autogroup:self can only be used with users, groups, or supported autogroups",
            );
        }
        Ok(())
    }
}

/// Capability names are `{domain}/{path}`, and of Tailscale's own only the
/// ones meant to be granted by a policy may be.
fn check_capability_name(name: &str) -> Result<(), PolicyError> {
    const GRANTABLE: &[&str] = &[
        "tailscale.com/cap/drive",
        "tailscale.com/cap/relay",
        "tailscale.com/cap/webui",
        "tailscale.com/cap/kubernetes",
        "tailscale.com/cap/tsidp",
        "tailscale.com/cap/secrets",
        "tailscale.com/cap/tailsql",
    ];
    if name.contains("://") {
        return invalid("capability name must have the form {domain}/{path}");
    }
    if name.starts_with("tailscale.com/") && !GRANTABLE.contains(&name) {
        return invalid("capability name must not be in the tailscale.com domain");
    }
    Ok(())
}

/// Why `attr` is refused, if it is: attributes that only work with a
/// part of the control server this one does not have.
fn unsupported_attribute(attr: &str) -> Option<&'static str> {
    if attr == "funnel" {
        // Funnel needs Tailscale's public ingress relays.
        Some("\"funnel\"")
    } else {
        None
    }
}

fn parse_node_attr(value: &Value) -> Result<NodeAttr, PolicyError> {
    let Some(entry_fields) = object(value, "a nodeAttrs entry")? else {
        return syntax("a nodeAttrs entry must be an object");
    };
    let mut entry = NodeAttr {
        targets: Vec::new(),
        attrs: Vec::new(),
    };
    for (name, (key, value)) in fields(entry_fields, "a nodeAttrs entry", &[])? {
        match name.as_str() {
            "target" => {
                entry.targets = array(value, "nodeAttrs target")?
                    .iter()
                    .map(|target| Alias::parse(string(target, "a nodeAttrs target")?))
                    .collect::<Result<_, _>>()?;
            }
            "attr" => {
                entry.attrs = array(value, "nodeAttrs attr")?
                    .iter()
                    .map(|attr| string(attr, "a nodeAttrs attr").map(str::to_owned))
                    .collect::<Result<_, _>>()?;
            }
            // Addresses are not handed out from per-group pools.
            "ippool" => {
                if !is_empty(value) {
                    return Err(PolicyError::UnsupportedAttribute("ipPool".to_owned()));
                }
            }
            _ => return invalid(format!("unknown nodeAttrs field {key:?}")),
        }
    }
    Ok(entry)
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}

pub(crate) fn array<'a>(value: &'a Value, what: &str) -> Result<&'a [Value], PolicyError> {
    match value {
        Value::Array(items) => Ok(items),
        Value::Null => Ok(&[]),
        _ => syntax(format!("{what} must be an array")),
    }
}

fn object<'a>(
    value: &'a Value,
    what: &str,
) -> Result<Option<&'a serde_json::Map<String, Value>>, PolicyError> {
    match value {
        Value::Object(fields) => Ok(Some(fields)),
        Value::Null => Ok(None),
        _ => syntax(format!("{what} must be an object")),
    }
}

/// The fields of an object by their names in lower case, each with the
/// name as it was written. Tailscale takes field names in any letter case
/// (`ACLs`, `TagOwners`), as Go's JSON decoder does. `older` maps the names
/// Tailscale once gave some fields, and still takes, to the present ones.
///
/// Refuses an object that gives one field twice under different names:
/// which of the two counts would be a guess.
pub(crate) fn fields<'a>(
    object: &'a serde_json::Map<String, Value>,
    what: &str,
    older: &[(&str, &str)],
) -> Result<BTreeMap<String, (&'a str, &'a Value)>, PolicyError> {
    fields_tolerating(object, what, older, &mut None)
}

/// [`fields`], but when reading a stored policy a field given twice is
/// noted and the later one counts, for a section that was read so before
/// it was refused.
pub(crate) fn fields_tolerating<'a>(
    object: &'a serde_json::Map<String, Value>,
    what: &str,
    older: &[(&str, &str)],
    tolerated: &mut Tolerated,
) -> Result<BTreeMap<String, (&'a str, &'a Value)>, PolicyError> {
    let mut fields = BTreeMap::new();
    for (key, value) in object {
        let mut name = key.to_ascii_lowercase();
        if let Some((_, present)) = older.iter().find(|(old, _)| *old == name) {
            name = (*present).to_owned();
        }
        if let Some((earlier, _)) = fields.insert(name, (key.as_str(), value)) {
            refuse(
                tolerated,
                format!("{what} gives the same field twice, as {earlier:?} and {key:?}"),
            )?;
        }
    }
    Ok(fields)
}

pub(crate) fn string<'a>(value: &'a Value, what: &str) -> Result<&'a str, PolicyError> {
    value
        .as_str()
        .ok_or_else(|| PolicyError::Syntax(format!("{what} must be a string")))
}

/// Where to note a form that [`Policy::parse_stored`] still reads; `None`
/// when such a form is refused.
pub(crate) type Tolerated = Option<Vec<String>>;

/// Refuses with `message`, or notes it when reading a stored policy.
fn refuse(tolerated: &mut Tolerated, message: String) -> Result<(), PolicyError> {
    match tolerated {
        Some(notes) => {
            notes.push(message);
            Ok(())
        }
        None => invalid(message),
    }
}

fn parse_groups(
    value: &Value,
    tolerated: &mut Tolerated,
) -> Result<BTreeMap<String, Vec<String>>, PolicyError> {
    let mut groups = BTreeMap::new();
    for (name, members) in object(value, "groups")?.into_iter().flatten() {
        if name.strip_prefix("group:").is_none_or(str::is_empty) {
            return invalid(format!("group name {name:?} must start with \"group:\""));
        }
        let at = format!("groups[{name:?}]");
        let mut users = Vec::new();
        for member in array(members, &at)? {
            let member = string(member, &format!("a member of {at}"))?;
            if member.starts_with("group:") {
                // Tailscale reports the innermost of two nested levels.
                let nested = value.get(member).and_then(|inner| {
                    let inner = inner.as_array()?.iter().filter_map(Value::as_str);
                    Some((member, inner.into_iter().find(|m| m.starts_with("group:"))?))
                });
                return invalid(match nested {
                    Some((group, member)) => {
                        format!("groups[{group:?}]: {member:?}: group members cannot be recursive")
                    }
                    None => format!("{at}: {member:?}: group members cannot be recursive"),
                });
            }
            if member.starts_with("user:*@") {
                // Read as before: a user by that name, which nobody has.
                refuse(
                    tolerated,
                    format!("{at}: {member:?}: invalid group member type"),
                )?;
            }
            if !member.contains('@') {
                return invalid(format!(
                    "{at}: {member:?}: a group member must be a user, written with an \"@\""
                ));
            }
            users.push(user_name(member));
        }
        groups.insert(name.clone(), users);
    }
    Ok(groups)
}

fn parse_hosts(value: &Value) -> Result<BTreeMap<String, IpNet>, PolicyError> {
    let mut hosts = BTreeMap::new();
    for (name, address) in object(value, "hosts")?.into_iter().flatten() {
        if name.is_empty() || name.contains(':') || name.contains('@') {
            return invalid(format!("invalid host name {name:?}"));
        }
        let address = string(address, &format!("hosts[{name:?}]"))?;
        let Some(net) = parse_prefix(address) else {
            return invalid(format!(
                "hosts[{name:?}]: {address:?} is not an IP address or prefix"
            ));
        };
        hosts.insert(name.clone(), net);
    }
    Ok(hosts)
}

fn parse_owners(value: &Value, at: &str) -> Result<Vec<Owner>, PolicyError> {
    array(value, at)?
        .iter()
        .map(|owner| {
            let owner = string(owner, &format!("an entry of {at}"))?;
            Owner::parse(owner).map_err(|e| PolicyError::Invalid(format!("{at}: {e}")))
        })
        .collect()
}

fn parse_tag_owners(
    value: &Value,
    tolerated: &mut Tolerated,
) -> Result<BTreeMap<String, Vec<Owner>>, PolicyError> {
    let mut tags = BTreeMap::new();
    for (tag, owners) in object(value, "tagOwners")?.into_iter().flatten() {
        if tag.strip_prefix("tag:").is_none_or(str::is_empty) {
            return invalid(format!("tag name {tag:?} must start with \"tag:\""));
        }
        if !tag["tag:".len()..].starts_with(|first: char| first.is_ascii_alphabetic()) {
            // Refused only since the engine follows Tailscale here; a
            // stored policy may hold such a tag with devices carrying it.
            refuse(
                tolerated,
                format!("tagOwners[{tag:?}]: tag names must start with a letter, after 'tag:'"),
            )?;
        }
        tags.insert(
            tag.clone(),
            parse_owners(owners, &format!("tagOwners[{tag:?}]"))?,
        );
    }
    Ok(tags)
}

fn parse_auto_approvers(
    value: &Value,
    tolerated: &mut Tolerated,
) -> Result<AutoApprovers, PolicyError> {
    let mut approvers = AutoApprovers::default();
    let Some(sections) = object(value, "autoApprovers")? else {
        return Ok(approvers);
    };
    for (name, (key, value)) in fields(sections, "autoApprovers", &[])? {
        match name.as_str() {
            "routes" => {
                let mut written = BTreeMap::new();
                for (route, owners) in object(value, "autoApprovers.routes")?.into_iter().flatten()
                {
                    let Ok(net) = route.parse::<IpNet>() else {
                        return invalid(format!(
                            "autoApprovers.routes: {route:?} is not a CIDR prefix"
                        ));
                    };
                    if net != net.trunc() {
                        refuse(
                            tolerated,
                            format!(
                                "autoApprovers.routes[{route:?}]: has non-address bits set; \
                                 expected {}",
                                net.trunc()
                            ),
                        )?;
                    }
                    // `fd00::/8` and `fd00:0::/8` are one prefix.
                    // The object is walked in sorted order, so in a stored
                    // policy the spelling that sorts last counts.
                    if let Some(earlier) = written.insert(net.trunc(), route) {
                        refuse(
                            tolerated,
                            format!(
                                "autoApprovers.routes gives the same route twice, as \
                                 {earlier:?} and {route:?}"
                            ),
                        )?;
                    }
                    approvers.routes.insert(
                        net.trunc(),
                        parse_owners(owners, &format!("autoApprovers.routes[{route:?}]"))?,
                    );
                }
            }
            "exitnode" => approvers.exit_node = parse_owners(value, "autoApprovers.exitNode")?,
            _ => return invalid(format!("unknown autoApprovers field {key:?}")),
        }
    }
    Ok(approvers)
}

/// What Tailscale called a policy test's `src` and `accept` first.
const OLDER_TEST_FIELDS: &[(&str, &str)] = &[("user", "src"), ("allow", "accept")];

fn parse_tests(value: &Value) -> Result<Vec<PolicyTest>, PolicyError> {
    let strings = |value: Option<&Value>, what: &str| match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(value) => array(value, what)?
            .iter()
            .map(|entry| string(entry, what).map(str::to_owned))
            .collect(),
    };
    let text = |value: Option<&Value>, what: &str| match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => string(value, what).map(|text| Some(text.to_owned())),
    };
    array(value, "tests")?
        .iter()
        .map(|entry| {
            let Some(entry) = object(entry, "tests entry")? else {
                return Ok(PolicyTest::default());
            };
            let entry = fields(entry, "a tests entry", OLDER_TEST_FIELDS)?;
            // A field that is not read would be an expectation nobody
            // checks.
            for (name, (key, _)) in &entry {
                match name.as_str() {
                    "src" | "proto" | "accept" | "deny" => {}
                    "srcpostureattrs" => {
                        return Err(PolicyError::Unsupported("tests.srcPostureAttrs".to_owned()));
                    }
                    _ => return invalid(format!("unknown tests field {key:?}")),
                }
            }
            let get = |name: &str| entry.get(name).map(|(_, value)| *value);
            Ok(PolicyTest {
                src: text(get("src"), "tests src")?.unwrap_or_default(),
                proto: text(get("proto"), "tests proto")?.filter(|proto| !proto.is_empty()),
                accept: strings(get("accept"), "tests accept")?,
                deny: strings(get("deny"), "tests deny")?,
            })
        })
        .collect()
}

fn parse_ssh_tests(value: &Value) -> Result<Vec<SshTest>, PolicyError> {
    let strings = |value: Option<&Value>, what: &str| match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(value) => array(value, what)?
            .iter()
            .map(|entry| string(entry, what).map(str::to_owned))
            .collect(),
    };
    array(value, "sshTests")?
        .iter()
        .map(|entry| {
            let Some(entry) = object(entry, "sshTests entry")? else {
                return Ok(SshTest::default());
            };
            let entry = fields(entry, "a sshTests entry", &[])?;
            // A field that is not read would be an expectation nobody
            // checks.
            for (name, (key, _)) in &entry {
                match name.as_str() {
                    "src" | "dst" | "accept" | "deny" | "check" => {}
                    _ => return invalid(format!("unknown sshTests field {key:?}")),
                }
            }
            let get = |name: &str| entry.get(name).map(|(_, value)| *value);
            let src = match get("src") {
                None | Some(Value::Null) => String::new(),
                Some(src) => string(src, "sshTests src")?.to_owned(),
            };
            Ok(SshTest {
                src,
                dst: strings(get("dst"), "sshTests dst")?,
                accept: strings(get("accept"), "sshTests accept")?,
                deny: strings(get("deny"), "sshTests deny")?,
                check: strings(get("check"), "sshTests check")?,
            })
        })
        .collect()
}

/// What Tailscale called an ACL's `src` and `dst` first.
const OLDER_ACL_FIELDS: &[(&str, &str)] = &[("users", "src"), ("ports", "dst")];

fn parse_acl(value: &Value, tolerated: &mut Tolerated) -> Result<Acl, PolicyError> {
    let Value::Object(entry) = value else {
        return syntax("an acls entry must be an object");
    };

    let mut action = None;
    let mut proto = None;
    let mut sources = Vec::new();
    let mut destinations = Vec::new();
    for (name, (key, value)) in fields(entry, "an acls entry", OLDER_ACL_FIELDS)? {
        match name.as_str() {
            "action" => action = Some(string(value, "acl action")?),
            "proto" => proto = parse_proto(string(value, "acl proto")?)?,
            "src" => {
                for source in array(value, "acl src")? {
                    sources.push(Alias::parse(string(source, "an acl src entry")?)?);
                }
            }
            "dst" => {
                for destination in array(value, "acl dst")? {
                    destinations.push(parse_destination(
                        string(destination, "an acl dst entry")?,
                        tolerated,
                    )?);
                }
            }
            _ => return invalid(format!("unknown acl field {key:?}")),
        }
    }

    match action {
        Some("accept") => {}
        Some(other) => return invalid(format!("action={other:?} is not supported")),
        None => return invalid("an acl must have action=\"accept\""),
    }
    Ok(Acl {
        proto,
        sources,
        destinations,
    })
}

fn parse_grant(value: &Value) -> Result<Grant, PolicyError> {
    let Value::Object(entry) = value else {
        return syntax("a grants entry must be an object");
    };

    let mut grant = Grant {
        sources: Vec::new(),
        destinations: Vec::new(),
        ip: Vec::new(),
        app: None,
        via: Vec::new(),
    };
    for (name, (key, value)) in fields(entry, "a grants entry", &[])? {
        match name.as_str() {
            "src" => {
                for source in array(value, "grant src")? {
                    grant
                        .sources
                        .push(Alias::parse(string(source, "a grant src entry")?)?);
                }
            }
            "dst" => {
                for destination in array(value, "grant dst")? {
                    grant
                        .destinations
                        .push(Alias::parse(string(destination, "a grant dst entry")?)?);
                }
            }
            "ip" => {
                for entry in array(value, "grant ip")? {
                    grant
                        .ip
                        .push(parse_protocol_ports(string(entry, "a grant ip entry")?)?);
                }
            }
            "app" => {
                let Some(caps) = object(value, "grant app")? else {
                    continue;
                };
                let mut app = CapMap::new();
                for (name, values) in caps {
                    let values = match values {
                        Value::Null => None,
                        Value::Array(values) => Some(values.clone()),
                        _ => {
                            return syntax(format!("grant app[{name:?}] must be an array"));
                        }
                    };
                    app.insert(name.clone(), values);
                }
                grant.app = Some(app);
            }
            "via" => {
                for tag in array(value, "grant via")? {
                    let tag = string(tag, "a grant via entry")?;
                    if !tag.starts_with("tag:") {
                        return invalid("via can only be a tag");
                    }
                    grant.via.push(tag.to_owned());
                }
            }
            _ => return invalid(format!("unknown grant field {key:?}")),
        }
    }
    Ok(grant)
}

/// One entry of a grant's `ip` list: `*`, ports alone for any protocol, or
/// `proto:ports`. Unlike an ACL destination it takes one port range; a
/// list goes in entries of its own.
fn parse_protocol_ports(text: &str) -> Result<ProtocolPorts, PolicyError> {
    let (proto, ports) = match text.split_once(':') {
        Some((_, ports)) if ports.contains(':') => {
            return invalid(format!("ip={text:?}: must be written as proto:ports"));
        }
        Some(("*", _)) => {
            return invalid(format!(
                "ip={text:?}: \"*\" is not a protocol; write the ports alone for any protocol"
            ));
        }
        Some((proto, ports)) => (parse_proto(proto)?, ports),
        None => (None, text),
    };
    let ranges = parse_ports(ports)
        .map_err(|why| PolicyError::Invalid(format!("port range {ports:?}: {why}")))?;
    match ranges.as_slice() {
        [range] => Ok(ProtocolPorts {
            proto,
            ports: *range,
        }),
        _ => invalid("only one port range allowed"),
    }
}

/// Splits `alias:ports`. IPv6 destinations may be bracketed
/// (`[fd7a::1]:80`, `[fd7a::]/64:80`); without brackets the last colon
/// separates the ports.
fn parse_destination(text: &str, tolerated: &mut Tolerated) -> Result<Destination, PolicyError> {
    let unbracketed;
    let mut rest = text;
    if let Some(inner) = text.strip_prefix('[') {
        let bracketed = inner.split_once(']').filter(|(host, tail)| {
            host.parse::<std::net::Ipv6Addr>().is_ok()
                && (tail.starts_with(':') || tail.starts_with('/'))
        });
        let Some((host, tail)) = bracketed else {
            return invalid(format!(
                "dst={text:?}: square brackets are only valid around IPv6 addresses"
            ));
        };
        unbracketed = format!("{host}{tail}");
        rest = &unbracketed;
    }

    let Some((alias, ports)) = rest.rsplit_once(':') else {
        return invalid(format!("dst={text:?}: missing \":\" and ports"));
    };
    if alias.is_empty() || ports.is_empty() {
        return invalid(format!("dst={text:?}: must be written as alias:ports"));
    }
    let ports = parse_ports(ports).map_err(|why| {
        PolicyError::Invalid(format!("dst={text:?}: port range {ports:?}: {why}"))
    })?;
    let alias = Alias::parse(alias)?;
    // Tailscale refuses the default routes as a destination and says what
    // to write instead.
    match alias {
        Alias::Prefix(IpNet::V4(net)) if net.prefix_len() == 0 => refuse(
            tolerated,
            format!("dst={text:?}: to allow all IP addresses, use *:port, not 0.0.0.0/0:port"),
        )?,
        Alias::Prefix(IpNet::V6(net)) if net.prefix_len() == 0 => refuse(
            tolerated,
            format!("dst={text:?}: to allow all IP addresses, use \"*\" or \"autogroup:internet\""),
        )?,
        _ => {}
    }
    Ok(Destination { alias, ports })
}

/// `*`, or a comma-separated list of ports and `first-last` ranges.
fn parse_ports(text: &str) -> Result<Vec<PortRange>, &'static str> {
    if text == "*" {
        return Ok(vec![PortRange::ANY]);
    }
    fn port(text: &str) -> Result<u16, &'static str> {
        // Tailscale reports every malformed port with this text.
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid first integer");
        }
        let number: u32 = text.parse().map_err(|_| "port number out of range")?;
        u16::try_from(number).map_err(|_| "port number out of range")
    }

    let mut ranges = Vec::new();
    for part in text.split(',') {
        let range = match part.split_once('-') {
            Some((first, last)) => {
                let (first, last) = (port(first)?, port(last)?);
                if first > last {
                    return Err("first port is greater than last port");
                }
                PortRange { first, last }
            }
            None => {
                let single = port(part)?;
                if single == 0 {
                    return Err("first port must be >0, or use '*' for wildcard");
                }
                PortRange::single(single)
            }
        };
        ranges.push(range);
    }
    Ok(ranges)
}

/// A protocol name or IANA number. An empty string means "not set".
pub(crate) fn parse_proto(text: &str) -> Result<Option<u8>, PolicyError> {
    let lower = text.to_ascii_lowercase();
    let number = match lower.as_str() {
        "" => return Ok(None),
        "icmp" => 1,
        "igmp" => 2,
        "ipv4" | "ip-in-ip" => 4,
        "tcp" => 6,
        "egp" => 8,
        "igp" => 9,
        "udp" => 17,
        "gre" => 47,
        "esp" => 50,
        "ah" => 51,
        "ipv6-icmp" => 58,
        "sctp" => 132,
        "fc" => 133,
        other => {
            let plain_digits = !other.is_empty()
                && other.bytes().all(|b| b.is_ascii_digit())
                && !other.starts_with('0');
            match other.parse::<u8>() {
                Ok(number) if plain_digits => number,
                _ => {
                    return invalid(format!(
                        "proto name {text:?} not known; use protocol number 1-255 or protocol \
                         name (icmp, tcp, udp, etc.)"
                    ));
                }
            }
        }
    };
    Ok(Some(number))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(acls: &str) -> Result<Policy, PolicyError> {
        Policy::parse(&format!(
            r#"{{
                // Shared fixtures for the rule under test.
                "groups": {{"group:dev": ["alice@example.com", "bob@"], "group:empty": []}},
                "hosts": {{"db": "10.0.0.5", "lan": "192.168.1.7/24"}},
                "tagOwners": {{"tag:web": ["group:dev"], "tag:ci": ["tag:web", "autogroup:admin"]}},
                "acls": [{acls}],
            }}"#
        ))
    }

    fn rejected(acls: &str) -> String {
        match policy(acls) {
            Err(PolicyError::Invalid(message)) => message,
            other => panic!("expected the policy to be rejected, got {other:?}"),
        }
    }

    #[test]
    fn every_alias_kind_is_recognised() {
        let parsed = policy(
            r#"{"action": "accept",
                "src": ["*", "alice@example.com", "bob@", "group:dev", "tag:web", "db",
                        "100.64.0.1", "fd7a:115c:a1e0::/48", "autogroup:member"],
                "dst": ["tag:web:80,443", "lan:*", "autogroup:internet:1000-2000"]}"#,
        )
        .unwrap();
        let acl = &parsed.acls[0];
        assert_eq!(
            acl.sources,
            [
                Alias::Wildcard,
                Alias::User("alice@example.com".into()),
                Alias::User("bob".into()),
                Alias::Group("group:dev".into()),
                Alias::Tag("tag:web".into()),
                Alias::Host("db".into()),
                Alias::Prefix("100.64.0.1/32".parse().unwrap()),
                Alias::Prefix("fd7a:115c:a1e0::/48".parse().unwrap()),
                Alias::AutoGroup(AutoGroup::Member),
            ]
        );
        assert_eq!(
            acl.destinations,
            [
                Destination {
                    alias: Alias::Tag("tag:web".into()),
                    ports: vec![PortRange::single(80), PortRange::single(443)],
                },
                Destination {
                    alias: Alias::Host("lan".into()),
                    ports: vec![PortRange::ANY],
                },
                Destination {
                    alias: Alias::AutoGroup(AutoGroup::Internet),
                    ports: vec![PortRange {
                        first: 1000,
                        last: 2000
                    }],
                },
            ]
        );
        assert_eq!(acl.proto, None);
        // Host bits of a hosts entry are dropped; group members lose the
        // trailing "@".
        assert_eq!(parsed.hosts["lan"], "192.168.1.0/24".parse().unwrap());
        assert_eq!(parsed.groups["group:dev"], ["alice@example.com", "bob"]);
        assert_eq!(
            parsed.tag_owners["tag:ci"],
            [
                Owner::Tag("tag:web".into()),
                Owner::AutoGroup(AutoGroup::Role(Role::Admin))
            ]
        );
    }

    #[test]
    fn ipv6_destinations_split_at_the_last_colon_or_brackets() {
        let parsed = policy(
            r#"{"action": "accept", "src": ["*"],
                "dst": ["fd7a:115c:a1e0::1:22", "[fd7a:115c:a1e0::1]:80", "[fd7a:115c:a1e0::]/64:443"]}"#,
        )
        .unwrap();
        let aliases: Vec<_> = parsed.acls[0]
            .destinations
            .iter()
            .map(|d| d.alias.clone())
            .collect();
        assert_eq!(
            aliases,
            [
                Alias::Prefix("fd7a:115c:a1e0::1/128".parse().unwrap()),
                Alias::Prefix("fd7a:115c:a1e0::1/128".parse().unwrap()),
                Alias::Prefix("fd7a:115c:a1e0::/64".parse().unwrap()),
            ]
        );
        assert!(
            rejected(r#"{"action":"accept","src":["*"],"dst":["[10.0.0.1]:80"]}"#)
                .contains("square brackets")
        );
    }

    #[test]
    fn only_accept_rules_exist() {
        assert_eq!(
            rejected(r#"{"action": "deny", "src": ["*"], "dst": ["*:*"]}"#),
            "action=\"deny\" is not supported"
        );
        assert!(rejected(r#"{"src": ["*"], "dst": ["*:*"]}"#).contains("action"));
    }

    #[test]
    fn dangling_references_are_rejected() {
        assert_eq!(
            rejected(r#"{"action":"accept","src":["tag:nope"],"dst":["*:*"]}"#),
            "src=tag not found: \"tag:nope\""
        );
        assert_eq!(
            rejected(r#"{"action":"accept","src":["*"],"dst":["tag:nope:22"]}"#),
            "dst=\"tag:nope\": tag not found: \"tag:nope\""
        );
        assert!(
            rejected(r#"{"action":"accept","src":["group:nope"],"dst":["*:*"]}"#)
                .contains("group not found")
        );
        assert!(
            rejected(r#"{"action":"accept","src":["*"],"dst":["group:nope:*"]}"#)
                .contains("group not found")
        );
        assert!(
            rejected(r#"{"action":"accept","src":["nohost"],"dst":["*:*"]}"#)
                .contains("host not found")
        );
        assert!(
            rejected(r#"{"action":"accept","src":["*"],"dst":["nohost:*"]}"#)
                .contains("host not found")
        );
    }

    #[test]
    fn dangling_owners_are_rejected() {
        let err = Policy::parse(r#"{"tagOwners": {"tag:a": ["group:missing"]}}"#).unwrap_err();
        assert!(err.to_string().contains("group not found"), "{err}");
        let err = Policy::parse(r#"{"tagOwners": {"tag:a": ["tag:missing"]}}"#).unwrap_err();
        assert_eq!(
            err.to_string(),
            "tagOwners[\"tag:a\"]: \"tag:missing\": does not exist"
        );
        let err = Policy::parse(r#"{"autoApprovers": {"exitNode": ["tag:missing"]}}"#).unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");
        let err = Policy::parse(r#"{"tagOwners": {"tag:a": ["web"]}}"#).unwrap_err();
        assert!(err.to_string().contains("invalid owner"), "{err}");
    }

    /// Who Tailscale's documentation lets own a tag and approve a route,
    /// and no one else: an owner that can never match is a mistake.
    #[test]
    fn owners_that_can_never_match_are_refused_by_name() {
        let places = [
            ("tagOwners[\"tag:a\"]", r#""tagOwners": {"tag:a": [OWNER]}"#),
            (
                "autoApprovers.routes[\"10.0.0.0/8\"]",
                r#""autoApprovers": {"routes": {"10.0.0.0/8": [OWNER]}}"#,
            ),
            (
                "autoApprovers.exitNode",
                r#""autoApprovers": {"exitNode": [OWNER]}"#,
            ),
        ];
        let parse = |section: &str, owner: &str| {
            let section = section.replace("OWNER", &format!("{owner:?}"));
            Policy::parse(&format!(r#"{{"groups": {{"group:ops": []}}, {section}}}"#))
        };
        for (at, section) in places {
            for owner in [
                "alice@",
                "alice@example.com",
                "https://idp.example#alice@example.com",
                "group:ops",
                "autogroup:member",
                "autogroup:tagged",
                "autogroup:owner",
                "autogroup:admin",
                "autogroup:network-admin",
                "autogroup:it-admin",
                "autogroup:billing-admin",
                "autogroup:auditor",
            ] {
                assert!(parse(section, owner).is_ok(), "{at}: {owner}");
            }
            for (owner, why) in [
                ("autogroup:admins", "unknown autogroup \"autogroup:admins\""),
                ("autogroup:self", "\"autogroup:self\" not valid as an owner"),
                (
                    "autogroup:internet",
                    "\"autogroup:internet\" not valid as an owner",
                ),
                (
                    "autogroup:danger-all",
                    "\"autogroup:danger-all\" not valid as an owner",
                ),
                (
                    "user:*@example.com",
                    "invalid owner \"user:*@example.com\": name a user by their login name, or \
                     a group",
                ),
                (
                    "*",
                    "invalid owner \"*\": must be a user, group, tag or autogroup",
                ),
            ] {
                assert_eq!(
                    parse(section, owner),
                    Err(PolicyError::Invalid(format!("{at}: {why}"))),
                );
            }
        }
    }

    #[test]
    fn autogroups_are_restricted_by_side() {
        assert_eq!(
            rejected(r#"{"action":"accept","src":["autogroup:self"],"dst":["*:*"]}"#),
            "\"autogroup:self\" not valid on the src side of a rule"
        );
        assert!(
            rejected(r#"{"action":"accept","src":["autogroup:internet"],"dst":["*:*"]}"#)
                .contains("not valid on the src side")
        );
        assert!(
            rejected(r#"{"action":"accept","src":["*"],"dst":["autogroup:danger-all:*"]}"#)
                .contains("not valid on the dst side")
        );
        assert!(
            rejected(r#"{"action":"accept","src":["autogroup:nope"],"dst":["*:*"]}"#)
                .contains("unknown autogroup")
        );
    }

    #[test]
    fn autogroup_self_needs_user_sources() {
        let wrong = "autogroup:self can only be used with users, groups, or supported autogroups";
        for source in ["tag:web", "db", "100.64.0.1", "autogroup:tagged"] {
            let acl = format!(
                r#"{{"action":"accept","src":["alice@example.com", "{source}"],"dst":["autogroup:self:*"]}}"#
            );
            assert_eq!(rejected(&acl), wrong, "{source}");
        }
        for source in [
            "*",
            "alice@example.com",
            "group:dev",
            "autogroup:member",
            "autogroup:admin",
            "autogroup:it-admin",
        ] {
            let acl =
                format!(r#"{{"action":"accept","src":["{source}"],"dst":["autogroup:self:*"]}}"#);
            assert!(policy(&acl).is_ok(), "{source}");
        }
    }

    #[test]
    fn malformed_ports_are_rejected() {
        assert_eq!(
            rejected(r#"{"action":"accept","src":["*"],"dst":["autogroup:self"]}"#),
            "dst=\"autogroup:self\": port range \"self\": invalid first integer"
        );
        assert_eq!(
            rejected(r#"{"action":"accept","src":["*"],"dst":["tag:web:ssh"]}"#),
            "dst=\"tag:web:ssh\": port range \"ssh\": invalid first integer"
        );
        for ports in ["0", "70000", "443-80", "80,", "-5", "1-2-3", "+80"] {
            let acl = format!(r#"{{"action":"accept","src":["*"],"dst":["tag:web:{ports}"]}}"#);
            assert!(rejected(&acl).contains("port range"), "{ports}");
        }
        assert!(rejected(r#"{"action":"accept","src":["*"],"dst":["db"]}"#).contains("ports"));
        // Port 0 is only reachable through a range, as in Tailscale.
        assert!(policy(r#"{"action":"accept","src":["*"],"dst":["tag:web:0-10"]}"#).is_ok());
    }

    #[test]
    fn protocols_are_names_or_numbers() {
        let proto = |p: &str| {
            policy(&format!(
                r#"{{"action":"accept","proto":"{p}","src":["*"],"dst":["*:*"]}}"#
            ))
            .map(|parsed| parsed.acls[0].proto)
        };
        assert_eq!(proto("tcp"), Ok(Some(6)));
        assert_eq!(proto("UDP"), Ok(Some(17)));
        assert_eq!(proto("ipv6-icmp"), Ok(Some(58)));
        assert_eq!(proto("1"), Ok(Some(1)));
        assert_eq!(proto("255"), Ok(Some(255)));
        assert_eq!(proto(""), Ok(None));
        for bad in ["*", "0", "06", "256", "-1", "+6", "tcpp"] {
            assert!(proto(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ports_need_a_protocol_that_has_them() {
        let with = |proto: &str, dst: &str| {
            policy(&format!(
                r#"{{"action":"accept","proto":"{proto}","src":["*"],"dst":["{dst}"]}}"#
            ))
        };
        assert!(with("icmp", "tag:web:*").is_ok());
        assert!(with("icmp", "tag:web:80").is_err());
        assert!(with("sctp", "tag:web:80").is_ok());
        assert!(with("132", "tag:web:80").is_ok());
        assert!(with("gre", "tag:web:1-65535").is_err());
    }

    #[test]
    fn group_members_must_be_users() {
        let err = Policy::parse(r#"{"groups": {"group:a": [], "group:b": ["group:a"]}}"#);
        assert!(
            err.unwrap_err()
                .to_string()
                .contains("group members cannot be recursive")
        );
        let err = Policy::parse(r#"{"groups": {"group:a": ["alice"]}}"#);
        assert!(err.unwrap_err().to_string().contains("must be a user"));
        let err = Policy::parse(r#"{"groups": {"admins": []}}"#);
        assert!(err.unwrap_err().to_string().contains("must start with"));
        let err = Policy::parse(r#"{"groups": {"group:a": ["user:*@example.com"]}}"#);
        assert_eq!(
            err.unwrap_err().to_string(),
            "groups[\"group:a\"]: \"user:*@example.com\": invalid group member type"
        );
    }

    #[test]
    fn sections_that_are_not_enforced_are_refused_unless_empty() {
        for section in ["postures", "ipsets"] {
            let text = format!(r#"{{"{section}": [{{"x": 1}}]}}"#);
            assert_eq!(
                Policy::parse(&text),
                Err(PolicyError::Unsupported(section.to_owned())),
            );
            assert!(Policy::parse(&format!(r#"{{"{section}": []}}"#)).is_ok());
        }
        assert_eq!(
            Policy::parse(r#"{"disableIPv4": true}"#),
            Err(PolicyError::Unsupported("disableIPv4".into()))
        );
        assert!(Policy::parse(r#"{"disableIPv4": false}"#).is_ok());
        assert!(matches!(
            Policy::parse(r#"{"acl": []}"#),
            Err(PolicyError::Invalid(message)) if message.contains("unknown policy section")
        ));
    }

    #[test]
    fn field_names_are_taken_in_any_letter_case() {
        let usual = r#"{
            "groups": {"group:Ops": ["alice@"]},
            "tagOwners": {"tag:web": ["group:Ops"]},
            "hosts": {"Db": "10.0.0.1"},
            "autoApprovers": {"routes": {"10.0.0.0/8": ["tag:web"]}, "exitNode": ["tag:web"]},
            "acls": [{"action": "accept", "proto": "tcp", "src": ["group:Ops"], "dst": ["Db:22"]}],
            "grants": [{"src": ["*"], "dst": ["tag:web"], "ip": ["443"],
                        "app": {"example.com/Cap": [{"Key": "v"}]}},
                       {"src": ["*"], "dst": ["10.0.0.0/8"], "ip": ["*"], "via": ["tag:web"]}],
            "ssh": [{"action": "check", "src": ["group:Ops"], "dst": ["tag:web"], "users": ["root"],
                     "checkPeriod": "1h", "acceptEnv": ["LANG"]}],
            "nodeAttrs": [{"target": ["*"], "attr": ["Funnel"], "ipPool": []}],
            "tests": [{"src": "alice@", "proto": "tcp", "accept": ["Db:22"], "deny": ["Db:23"]}],
            "sshTests": [{"src": "alice@", "dst": ["tag:web"], "accept": [], "deny": ["bob"],
                          "check": ["root"]}],
            "randomizeClientPort": true,
            "derpMap": {"Regions": {"900": {"RegionID": 900, "RegionCode": "own", "Nodes": [
                {"Name": "a", "RegionID": 900, "HostName": "derp.example.com"}]}}},
            "disableIPv4": false
        }"#;
        // Names that are the policy's own, not the format's, keep theirs.
        let own = [
            "group:Ops",
            "tag:web",
            "Db",
            "10.0.0.0/8",
            "example.com/Cap",
            "Key",
        ];
        let respelled = |spell: fn(&str) -> String| {
            let mut parts: Vec<String> = usual.split('"').map(str::to_owned).collect();
            for at in (1..parts.len()).step_by(2) {
                if parts[at + 1].starts_with(':') && !own.contains(&parts[at].as_str()) {
                    parts[at] = spell(&parts[at]);
                }
            }
            parts.join("\"")
        };
        let expected = Policy::parse(usual).unwrap();
        let upper = respelled(str::to_uppercase);
        assert!(upper.contains("\"TAGOWNERS\"") && upper.contains("\"CHECKPERIOD\""));
        assert_eq!(Policy::parse(&upper).unwrap(), expected);
        assert_eq!(
            Policy::parse(&respelled(str::to_lowercase)).unwrap(),
            expected
        );
    }

    #[test]
    fn a_grant_names_only_groups_the_policy_defines() {
        for ends in [
            r#""src": ["group:gone"], "dst": ["*"]"#,
            r#""src": ["*"], "dst": ["group:gone"]"#,
        ] {
            let policy = format!(r#"{{"grants": [{{{ends}, "ip": ["*"]}}]}}"#);
            let refused = Policy::parse(&policy).unwrap_err().to_string();
            assert!(refused.contains("group:gone"), "{refused}");
        }
    }

    #[test]
    fn a_policy_may_name_its_json_schema() {
        let named = r#"{"$schema": "https://example.com/policy.json", "acls": []}"#;
        assert!(Policy::parse(named).is_ok());
    }

    #[test]
    fn the_older_field_names_of_acls_and_tests_are_taken() {
        assert_eq!(
            Policy::parse(
                r#"{"ACLs": [{"Action": "accept", "Users": ["alice@"], "Ports": ["10.0.0.1:22"]}],
                    "Tests": [{"User": "alice@", "Allow": ["10.0.0.1:22"]}]}"#
            )
            .unwrap(),
            Policy::parse(
                r#"{"acls": [{"action": "accept", "src": ["alice@"], "dst": ["10.0.0.1:22"]}],
                    "tests": [{"src": "alice@", "accept": ["10.0.0.1:22"]}]}"#
            )
            .unwrap(),
        );
        // An SSH rule's `users` are the logins, not its sources.
        assert!(
            Policy::parse(r#"{"ssh": [{"action": "accept", "users": ["root"], "ports": []}]}"#)
                .is_err()
        );
    }

    /// Before a field given twice was refused, `derpMap` alone took any
    /// letter case and the later spelling counted.
    #[test]
    fn a_stored_policy_with_a_relay_field_given_twice_still_loads() {
        let region = |id: u32, extra: &str| {
            format!(
                r#""{id}": {{"RegionID": {id}, "RegionCode": "r{id}", {extra} "Nodes": [
                    {{"Name": "a", "RegionID": {id}, "HostName": "x", "hostname": "h{id}"}}]}}"#
            )
        };
        let twice = format!(
            r#"{{"derpMap": {{"Regions": {{{}}}, "regions": {{{}}},
                "HomeParams": {{}}, "homeParams": {{"RegionScore": {{}}, "regionScore": {{}}}}}}}}"#,
            region(900, ""),
            region(901, r#""regionCode": "own","#),
        );
        assert!(Policy::parse(&twice).is_err());
        let (stored, notes) = Policy::parse_stored(&twice).unwrap();
        // The top level, `HomeParams`, the region and its node.
        assert_eq!(notes.len(), 5, "{notes:?}");
        let once = r#"{"derpMap": {"Regions": {"901": {"RegionID": 901, "RegionCode": "own",
            "Nodes": [{"Name": "a", "RegionID": 901, "HostName": "h901"}]}}}}"#;
        assert_eq!(stored, Policy::parse(once).unwrap());
    }

    #[test]
    fn a_field_given_under_two_names_is_refused() {
        for (text, message) in [
            (
                r#"{"ACLs": [], "acls": []}"#,
                r#"the policy gives the same field twice, as "ACLs" and "acls""#,
            ),
            (
                r#"{"acls": [{"action": "accept", "src": ["*"], "users": ["*"], "dst": ["*:*"]}]}"#,
                r#"an acls entry gives the same field twice, as "src" and "users""#,
            ),
            (
                r#"{"derpMap": {"Regions": {}, "regions": {"1": null}}}"#,
                r#"derpMap gives the same field twice, as "Regions" and "regions""#,
            ),
            (
                r#"{"tests": [{"src": "*", "Deny": [], "deny": ["*:22"]}]}"#,
                r#"a tests entry gives the same field twice, as "Deny" and "deny""#,
            ),
        ] {
            assert_eq!(
                Policy::parse(text),
                Err(PolicyError::Invalid(message.to_owned())),
                "{text}"
            );
        }
    }

    #[test]
    fn a_key_given_twice_is_refused_and_still_loads_from_the_store() {
        for (text, message, last) in [
            (
                r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}], "acls": []}"#,
                r#"the policy gives "acls" more than once"#,
                r#"{"acls": []}"#,
            ),
            (
                r#"{"tagOwners": {"tag:web": ["alice@"], "tag:web": ["bob@"]}}"#,
                r#"tagOwners gives "tag:web" more than once"#,
                r#"{"tagOwners": {"tag:web": ["bob@"]}}"#,
            ),
            (
                r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:22"], "dst": ["*:80"]}]}"#,
                r#"acls[0] gives "dst" more than once"#,
                r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:80"]}]}"#,
            ),
            (
                r#"{"autoApprovers": {"routes": {"fd00:0::/8": ["alice@"], "fd00::/8": ["bob@"]}}}"#,
                r#"autoApprovers.routes gives the same route twice, as "fd00:0::/8" and "fd00::/8""#,
                r#"{"autoApprovers": {"routes": {"fd00::/8": ["bob@"]}}}"#,
            ),
        ] {
            assert_eq!(
                Policy::parse(text),
                Err(PolicyError::Invalid(message.to_owned())),
                "{text}"
            );
            // In force since before it was refused: it keeps its meaning.
            let (stored, notes) = Policy::parse_stored(text).unwrap();
            assert_eq!(notes, [message]);
            assert_eq!(stored, Policy::parse(last).unwrap(), "{text}");
        }
    }

    #[test]
    fn the_default_routes_are_refused_as_a_destination() {
        assert_eq!(
            rejected(r#"{"action":"accept","src":["*"],"dst":["0.0.0.0/0:443"]}"#),
            "dst=\"0.0.0.0/0:443\": to allow all IP addresses, use *:port, not 0.0.0.0/0:port"
        );
        assert!(
            rejected(r#"{"action":"accept","src":["*"],"dst":["[::]/0:*"]}"#)
                .contains("use \"*\" or \"autogroup:internet\"")
        );
        // As a source they are an address range like any other.
        assert!(policy(r#"{"action":"accept","src":["0.0.0.0/0"],"dst":["tag:web:*"]}"#).is_ok());
    }

    #[test]
    fn an_auto_approved_route_must_be_written_without_host_bits() {
        let err = Policy::parse(r#"{"autoApprovers": {"routes": {"10.9.0.1/24": []}}}"#);
        assert_eq!(
            err.unwrap_err().to_string(),
            "autoApprovers.routes[\"10.9.0.1/24\"]: has non-address bits set; expected 10.9.0.0/24"
        );
        assert!(Policy::parse(r#"{"autoApprovers": {"routes": {"10.9.0.0/24": []}}}"#).is_ok());
    }

    fn grants(grants: &str) -> Result<Policy, PolicyError> {
        Policy::parse(&format!(
            r#"{{
                "groups": {{"group:dev": ["alice@example.com"]}},
                "hosts": {{"lan": "192.168.1.0/24", "peer": "100.64.0.9"}},
                "tagOwners": {{"tag:web": [], "tag:router": []}},
                "grants": [{grants}],
            }}"#
        ))
    }

    fn grant_rejected(grant: &str) -> String {
        match grants(grant) {
            Err(PolicyError::Invalid(message)) => message,
            other => panic!("expected the policy to be rejected, got {other:?}"),
        }
    }

    #[test]
    fn a_host_name_that_could_be_read_as_something_else_is_refused() {
        for name in ["", "db:22", "alice@"] {
            let err = Policy::parse(&format!(r#"{{"hosts": {{"{name}": "10.0.0.1"}}}}"#));
            assert_eq!(
                err.unwrap_err().to_string(),
                format!("invalid host name {name:?}")
            );
        }
    }

    #[test]
    fn a_destination_needs_both_an_alias_and_ports() {
        for dst in [":22", "*:"] {
            let acl = format!(r#"{{"action": "accept", "src": ["*"], "dst": ["{dst}"]}}"#);
            assert_eq!(
                rejected(&acl),
                format!("dst={dst:?}: must be written as alias:ports")
            );
        }
    }

    #[test]
    fn a_grant_has_network_access_capabilities_or_both() {
        let parsed = grants(
            r#"{"src": ["group:dev", "user:*@example.com"], "dst": ["10.0.0.0/8", "lan"],
                "ip": ["*", "443", "tcp:8000-8010", "udp:*", "17:53"],
                "app": {"example.com/cap/notes": [{"role": "reader"}, 7]},
                "via": ["tag:router"]},
               {"src": ["*"], "dst": ["tag:web"], "app": {"example.com/cap/x": null}}"#,
        )
        .unwrap();
        let grant = &parsed.grants[0];
        assert_eq!(
            grant.sources,
            [
                Alias::Group("group:dev".into()),
                Alias::UserDomain("example.com".into())
            ]
        );
        assert_eq!(
            grant.destinations,
            [
                Alias::Prefix("10.0.0.0/8".parse().unwrap()),
                Alias::Host("lan".into())
            ]
        );
        let ip = |proto, first, last| ProtocolPorts {
            proto,
            ports: PortRange { first, last },
        };
        assert_eq!(
            grant.ip,
            [
                ip(None, 0, 65535),
                ip(None, 443, 443),
                ip(Some(6), 8000, 8010),
                ip(Some(17), 0, 65535),
                ip(Some(17), 53, 53),
            ]
        );
        assert_eq!(
            grant.app.as_ref().unwrap()["example.com/cap/notes"],
            Some(vec![serde_json::json!({"role": "reader"}), 7.into()])
        );
        assert_eq!(grant.via, ["tag:router"]);
        assert!(grant.has_via());

        let caps_only = &parsed.grants[1];
        assert!(caps_only.ip.is_empty() && caps_only.via.is_empty());
        assert_eq!(caps_only.app.as_ref().unwrap()["example.com/cap/x"], None);
    }

    #[test]
    fn a_grant_must_grant_something() {
        let nothing = "ip and app can not both be empty";
        assert_eq!(grant_rejected(r#"{"src": ["*"], "dst": ["*"]}"#), nothing);
        assert_eq!(
            grant_rejected(r#"{"src": ["*"], "dst": ["*"], "ip": [], "app": {}}"#),
            nothing
        );
    }

    #[test]
    fn a_grants_ip_entries_take_one_port_range_each() {
        let ip =
            |ip: &str| grant_rejected(&format!(r#"{{"src":["*"],"dst":["*"],"ip":["{ip}"]}}"#));
        assert_eq!(ip("tcp:80,443"), "only one port range allowed");
        assert_eq!(ip("icmp"), "port range \"icmp\": invalid first integer");
        assert_eq!(
            ip("0"),
            "port range \"0\": first port must be >0, or use '*' for wildcard"
        );
        assert!(ip("tcpp:80").contains("proto name"));
        assert!(ip("*:80").contains("not a protocol"));
        assert!(ip("tcp:80:90").contains("proto:ports"));
    }

    #[test]
    fn capability_names_are_checked() {
        let app = |name: &str| {
            grants(&format!(
                r#"{{"src": ["*"], "dst": ["tag:web"], "app": {{"{name}": [{{}}]}}}}"#
            ))
        };
        assert!(app("example.com/cap/notes").is_ok());
        // Tailscale's own are grantable only where they are meant to be.
        assert!(app("tailscale.com/cap/relay").is_ok());
        assert!(app("tailscale.com/cap/drive").is_ok());
        for name in [
            "tailscale.com/cap/relay-target",
            "tailscale.com/cap/drive-sharer",
            "tailscale.com/cap/ingress",
            "tailscale.com/anything",
        ] {
            assert_eq!(
                app(name),
                Err(PolicyError::Invalid(
                    "capability name must not be in the tailscale.com domain".into()
                )),
                "{name}"
            );
        }
        assert_eq!(
            app("https://example.com/cap"),
            Err(PolicyError::Invalid(
                "capability name must have the form {domain}/{path}".into()
            ))
        );
        assert_eq!(
            grant_rejected(
                r#"{"src": ["*"], "dst": ["autogroup:internet"], "app": {"example.com/c": [{}]}}"#
            ),
            "cannot use app grants with autogroup:internet"
        );
    }

    #[test]
    fn a_grants_aliases_must_exist_and_fit_their_side() {
        let with = |src: &str, dst: &str| {
            grant_rejected(&format!(
                r#"{{"src":["{src}"],"dst":["{dst}"],"ip":["*"]}}"#
            ))
        };
        assert_eq!(with("tag:nope", "*"), "src=tag not found: \"tag:nope\"");
        assert_eq!(with("*", "tag:nope"), "tag not found: \"tag:nope\"");
        assert_eq!(with("group:nope", "*"), "group not found: \"group:nope\"");
        assert!(with("nohost", "*").contains("host not found"));
        assert!(with("*", "nohost").contains("host not found"));
        assert_eq!(
            with("autogroup:self", "*"),
            "\"autogroup:self\" not valid on the src side of a rule"
        );
        assert_eq!(
            with("*", "autogroup:danger-all"),
            "cannot use autogroup:danger-all as a dst"
        );
        assert_eq!(
            with("*", "0.0.0.0/0"),
            "dst \"0.0.0.0/0\": to allow all IP addresses, use \"*\" or \"autogroup:internet\""
        );
        // Unlike in an ACL, `*` may not be a source next to autogroup:self.
        let to_self = "autogroup:self can only be used with users, groups, or supported autogroups";
        for src in ["*", "tag:web", "100.64.0.1", "autogroup:tagged"] {
            assert_eq!(with(src, "autogroup:self"), to_self, "{src}");
        }
        for src in [
            "alice@",
            "group:dev",
            "autogroup:member",
            // The holders of a role are users, as members are. Tailscale's
            // captures hold no case of this either way.
            "autogroup:admin",
            "autogroup:owner",
            "user:*@example.com",
        ] {
            let grant = format!(r#"{{"src":["{src}"],"dst":["autogroup:self"],"ip":["*"]}}"#);
            assert!(grants(&grant).is_ok(), "{src}");
        }
    }

    #[test]
    fn via_takes_tags_and_destinations_a_router_can_carry() {
        let via = |dst: &str, via: &str| {
            grants(&format!(
                r#"{{"src":["*"],"dst":["{dst}"],"ip":["*"],"via":["{via}"]}}"#
            ))
        };
        for dst in [
            "10.0.0.0/8",
            "lan",
            "autogroup:internet",
            "fd7a:115c:a1e0:b1a::/64",
        ] {
            assert!(via(dst, "tag:router").is_ok(), "{dst}");
        }
        let rejected = |dst: &str, tag: &str| match via(dst, tag) {
            Err(PolicyError::Invalid(message)) => message,
            other => panic!("expected {dst} via {tag} to be rejected, got {other:?}"),
        };
        assert_eq!(rejected("10.0.0.0/8", "alice@"), "via can only be a tag");
        assert_eq!(
            rejected("10.0.0.0/8", "tag:nope"),
            "tag \"tag:nope\" not found"
        );
        for dst in ["tag:web", "*", "group:dev", "autogroup:member"] {
            assert_eq!(
                rejected(dst, "tag:router"),
                "cannot use via with non-IP dsts",
                "{dst}"
            );
        }
        for dst in ["100.64.0.0/10", "peer", "fd7a:115c:a1e0::1"] {
            assert_eq!(
                rejected(dst, "tag:router"),
                "cannot use via with tailscale IPs",
                "{dst}"
            );
        }
    }

    #[test]
    fn a_stored_policy_keeps_forms_that_are_now_refused() {
        let text = r#"{
            "groups": {"group:a": ["user:*@example.com"]},
            "tagOwners": {"tag:1web": []},
            "autoApprovers": {"routes": {"10.9.0.1/24": []}},
            "acls": [{"action": "accept", "src": ["group:a"],
                      "dst": ["0.0.0.0/0:443", "::/0:*", "tag:1web:22"]}],
        }"#;
        assert!(Policy::parse(text).is_err());
        let (policy, notes) = Policy::parse_stored(text).unwrap();
        assert_eq!(
            notes,
            [
                "autoApprovers.routes[\"10.9.0.1/24\"]: has non-address bits set; expected \
                 10.9.0.0/24",
                "groups[\"group:a\"]: \"user:*@example.com\": invalid group member type",
                "tagOwners[\"tag:1web\"]: tag names must start with a letter, after 'tag:'",
                "dst=\"0.0.0.0/0:443\": to allow all IP addresses, use *:port, not 0.0.0.0/0:port",
                "dst=\"::/0:*\": to allow all IP addresses, use \"*\" or \"autogroup:internet\"",
            ]
        );
        // They mean what they meant: the route without its host bits, a
        // member nobody is, the tag as named, and the prefixes as written.
        assert!(
            policy
                .auto_approvers
                .routes
                .contains_key(&"10.9.0.0/24".parse().unwrap())
        );
        assert_eq!(policy.groups["group:a"], ["user:*@example.com"]);
        assert_eq!(policy.acls[0].destinations.len(), 3);
        assert!(policy.tag_owners.contains_key("tag:1web"));
        // An empty `derpMap` of the wrong type was accepted while the
        // section was not read, and changes no relays.
        for empty in ["[]", "false"] {
            let text = format!(r#"{{"derpMap": {empty}}}"#);
            assert_eq!(
                Policy::parse(&text).unwrap_err().to_string(),
                "derpMap must be an object"
            );
            let (policy, notes) = Policy::parse_stored(&text).unwrap();
            assert_eq!(notes, ["derpMap must be an object"]);
            assert!(policy.relays.is_empty());
        }
        // Everything else is refused as for a new policy, and a policy
        // without such forms has nothing noted.
        assert!(Policy::parse_stored(r#"{"ssh": [{"action": "accept"}]}"#).is_err());
        assert_eq!(Policy::parse_stored(r#"{"acls": []}"#).unwrap().1, [""; 0]);
    }

    #[test]
    fn a_tests_entry_is_read_in_full_or_refused() {
        let policy = Policy::parse(
            r#"{"tests": [
                {"src": "alice@", "proto": "udp", "accept": ["a:1"], "deny": ["b:2", "c:3"]},
                {"proto": ""},
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            policy.tests,
            [
                PolicyTest {
                    src: "alice@".to_owned(),
                    proto: Some("udp".to_owned()),
                    accept: vec!["a:1".to_owned()],
                    deny: vec!["b:2".to_owned(), "c:3".to_owned()],
                },
                PolicyTest::default(),
            ]
        );
        // A misspelt field would be an expectation nobody checks.
        assert_eq!(
            Policy::parse(r#"{"tests": [{"src": "alice@", "dney": ["b:2"]}]}"#)
                .unwrap_err()
                .to_string(),
            "unknown tests field \"dney\""
        );
        assert_eq!(
            Policy::parse(r#"{"tests": [{"src": "alice@", "srcPostureAttrs": {}}]}"#),
            Err(PolicyError::Unsupported("tests.srcPostureAttrs".to_owned()))
        );
        assert!(matches!(
            Policy::parse(r#"{"tests": [{"src": "alice@", "accept": "a:1"}]}"#),
            Err(PolicyError::Syntax(_))
        ));
    }

    #[test]
    fn empty_node_attribute_sections_of_any_form_are_still_read() {
        for text in [
            r#"{"nodeAttrs": {}}"#,
            r#"{"nodeAttrs": false}"#,
            r#"{"nodeAttrs": null}"#,
            r#"{"randomizeClientPort": []}"#,
            r#"{"randomizeClientPort": {}}"#,
        ] {
            let (policy, notes) = Policy::parse_stored(text).unwrap();
            assert!(policy.node_attrs.is_empty() && !policy.randomize_client_port);
            assert!(notes.is_empty(), "{text}");
            assert!(Policy::parse(text).is_ok(), "{text}");
        }
        assert!(matches!(
            Policy::parse(r#"{"randomizeClientPort": "yes"}"#),
            Err(PolicyError::Syntax(_))
        ));
    }

    #[test]
    fn node_attributes_that_cannot_work_here_are_refused() {
        let with = |entry: &str| Policy::parse(&format!(r#"{{"nodeAttrs": [{entry}]}}"#));
        let refused = |what: &str| Err(PolicyError::UnsupportedAttribute(what.to_owned()));
        assert_eq!(
            with(r#"{"target": ["*"], "attr": ["funnel"]}"#),
            refused("\"funnel\"")
        );
        // Certificates are the server's to offer, but the attribute
        // itself is a name like any other.
        assert!(with(r#"{"target": ["*"], "attr": ["https"]}"#).is_ok());
        assert_eq!(
            with(r#"{"target": ["*"], "ipPool": ["100.81.0.0/16"]}"#),
            refused("ipPool")
        );
        // Capabilities the server decides are not attributes to hand out.
        for name in [
            "https://tailscale.com/cap/file-sharing",
            "https://tailscale.com/cap/is-admin",
        ] {
            assert!(
                matches!(
                    with(&format!(r#"{{"target": ["autogroup:tagged"], "attr": ["{name}"]}}"#)),
                    Err(PolicyError::Invalid(message)) if message.contains("the server decides")
                ),
                "{name}"
            );
        }
        // Any other name goes to the client, which knows what it means.
        let policy = with(r#"{"target": ["*"], "attr": ["drive:share", "custom:x"]}"#).unwrap();
        assert_eq!(policy.node_attrs[0].attrs, ["drive:share", "custom:x"]);
        assert_eq!(policy.node_attrs[0].targets, [Alias::Wildcard]);
    }

    #[test]
    fn node_attribute_targets_must_exist_and_be_devices() {
        let with = |target: &str| {
            Policy::parse(&format!(
                r#"{{"groups": {{"group:dev": []}}, "tagOwners": {{"tag:web": []}},
                    "hosts": {{"box": "100.64.0.1"}},
                    "nodeAttrs": [{{"target": ["{target}"], "attr": ["drive:share"]}}]}}"#
            ))
        };
        for target in [
            "*",
            "alice@",
            "group:dev",
            "tag:web",
            "box",
            "100.64.0.0/24",
            "autogroup:member",
            "autogroup:tagged",
        ] {
            assert!(with(target).is_ok(), "{target}");
        }
        for target in [
            "group:none",
            "tag:none",
            "nowhere",
            "autogroup:self",
            "autogroup:internet",
        ] {
            assert!(
                matches!(with(target), Err(PolicyError::Invalid(_))),
                "{target}"
            );
        }
    }

    #[test]
    fn syntax_errors_are_reported_as_such() {
        assert!(matches!(Policy::parse("{"), Err(PolicyError::Syntax(_))));
        assert!(matches!(Policy::parse("[]"), Err(PolicyError::Syntax(_))));
        assert!(matches!(
            Policy::parse(r#"{"acls": {}}"#),
            Err(PolicyError::Syntax(_))
        ));
        assert!(matches!(
            Policy::parse(r#"{"acls": [{"action": "accept", "src": "*"}]}"#),
            Err(PolicyError::Syntax(_))
        ));
    }

    #[test]
    fn a_policy_that_states_no_access_rules_has_the_default_one() {
        let allow_all = [Acl {
            proto: None,
            sources: vec![Alias::Wildcard],
            destinations: vec![Destination {
                alias: Alias::Wildcard,
                ports: vec![PortRange::ANY],
            }],
        }];
        for unstated in [
            "{}",
            r#"{"acls": null}"#,
            r#"{"tagOwners": {"tag:web": []}, "ssh": []}"#,
        ] {
            let policy = Policy::parse(unstated).unwrap();
            assert_eq!(policy.acls, allow_all, "{unstated}");
            assert!(policy.grants.is_empty());
        }
        // Either section, even empty, is the whole statement.
        for stated in [
            r#"{"acls": []}"#,
            r#"{"grants": []}"#,
            r#"{"acls": [], "grants": null}"#,
        ] {
            let policy = Policy::parse(stated).unwrap();
            assert!(
                policy.acls.is_empty() && policy.grants.is_empty(),
                "{stated}"
            );
        }
        for (text, unstated) in [
            (r#"{"tagOwners": {}}"#, true),
            (r#"{"acls": null}"#, true),
            (r#"{"acls": []}"#, false),
            (r#"{"grants": []}"#, false),
        ] {
            let policy = Policy::parse(text).unwrap();
            assert_eq!(policy.states_no_access_rules(), unstated, "{text}");
        }
    }
}

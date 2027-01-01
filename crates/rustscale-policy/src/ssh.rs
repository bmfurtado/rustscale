//! The policy file's `ssh` section: who may open a Tailscale SSH session
//! to which devices, and as which local user.
//!
//! The checks, the shape of the rules each device is sent and the order
//! they are sent in follow Headscale's `hscontrol/policy/v2`
//! (BSD-3-Clause, Copyright (c) 2020 Juan Font), which worked them out
//! from Tailscale's hosted control plane. Error texts are Tailscale's
//! where the captures record them.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use rustscale_types::{SshAction, SshRule, without_local};
use serde_json::Value;

use crate::compile::{PolicyNode, Tailnet};
use crate::ipset::IpSet;
use crate::model::{Alias, AutoGroup, Policy, PolicyError, array, fields, invalid, string, syntax};

/// The longest a `checkPeriod` may be.
const CHECK_PERIOD_MAX: Duration = Duration::from_secs(168 * 60 * 60);

/// How often a `check` rule asks the person connecting to prove who they
/// are again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckPeriod {
    /// On every connection.
    Always,
    /// Once this long has passed since the last time.
    Every(Duration),
}

/// One entry of the `ssh` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssh {
    pub action: SshAction,
    pub sources: Vec<Alias>,
    pub destinations: Vec<Alias>,
    /// Local users the rule lets a connection log in as: literal names,
    /// `autogroup:nonroot`, or `localpart:*@<domain>`.
    pub users: Vec<String>,
    /// Only on `check` rules. `None` leaves it to the server's default.
    pub check_period: Option<CheckPeriod>,
    pub accept_env: Vec<String>,
}

const NON_ROOT: &str = "autogroup:nonroot";

/// Names of accounts with user id zero: `root` everywhere, and `toor`,
/// its twin on the BSDs.
const SUPERUSERS: &[&str] = &["root", "toor"];

/// Whether `name` can only be read as the name of a local user other
/// than a superuser: a letter or underscore, then letters, digits, `_`,
/// `.` and `-`. Anything else may be read as a number or an option by
/// the device looking the user up. A superuser's name is refused in any
/// case of its letters, because some systems (macOS) look users up
/// without regard to case.
///
/// The server cannot see a device's accounts, so an account with user
/// id zero under another name is beyond this.
fn is_plain_user_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    !SUPERUSERS
        .iter()
        .any(|superuser| name.eq_ignore_ascii_case(superuser))
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// The domain of a `localpart:*@<domain>` user entry. Anything else that
/// starts with `localpart:` is an ordinary, if odd, user name.
fn localpart_domain(user: &str) -> Option<&str> {
    let (local, domain) = user.strip_prefix("localpart:")?.rsplit_once('@')?;
    (local == "*" && !domain.is_empty()).then_some(domain)
}

pub(crate) fn parse_ssh(value: &Value) -> Result<Ssh, PolicyError> {
    let Value::Object(entry) = value else {
        return syntax("an ssh entry must be an object");
    };

    let mut action = None;
    let mut sources = Vec::new();
    let mut destinations = Vec::new();
    let mut users = Vec::new();
    let mut check_period = None;
    let mut accept_env = Vec::new();
    for (name, (key, value)) in fields(entry, "an ssh entry", &[])? {
        match name.as_str() {
            "action" => {
                action = match string(value, "ssh action")?.trim() {
                    "" => None,
                    "accept" => Some(SshAction::Accept),
                    "check" => Some(SshAction::Check),
                    other => return invalid(format!("{other:?} is not a valid action")),
                }
            }
            "src" => {
                for source in array(value, "ssh src")? {
                    let text = string(source, "an ssh src entry")?.trim();
                    sources.push(Alias::parse(text)?);
                }
            }
            "dst" => {
                for destination in array(value, "ssh dst")? {
                    destinations.push(Alias::parse(
                        string(destination, "an ssh dst entry")?.trim(),
                    )?);
                }
            }
            "users" => {
                for user in array(value, "ssh users")? {
                    users.push(string(user, "an ssh users entry")?.trim().to_owned());
                }
            }
            "checkperiod" => {
                check_period = match value {
                    Value::Null => None,
                    value => Some(match string(value, "ssh checkPeriod")? {
                        "always" => CheckPeriod::Always,
                        text => parse_check_period(text)?,
                    }),
                }
            }
            "acceptenv" => {
                for name in array(value, "ssh acceptEnv")? {
                    accept_env.push(string(name, "an ssh acceptEnv entry")?.to_owned());
                }
            }
            _ => return invalid(format!("json: unknown field {key:?}")),
        }
    }

    let Some(action) = action else {
        return invalid("action must be specified");
    };
    if users.is_empty() {
        return invalid("users must be specified");
    }
    if let Some(user) = users.iter().find(|user| matches!(user.as_str(), "" | "*")) {
        return invalid(format!("user {user:?} is not valid"));
    }
    if accept_env.iter().any(String::is_empty) {
        return invalid("acceptEnv values cannot be empty");
    }
    if check_period.is_some() && action != SshAction::Check {
        return invalid("\"checkPeriod\" can only be specified for the \"check\" action");
    }
    Ok(Ssh {
        action,
        sources,
        destinations,
        users,
        check_period,
        accept_env,
    })
}

impl Ssh {
    /// Devices that belong to nobody have no business on a user's own
    /// devices. Tailscale takes a rule that puts `autogroup:tagged` among
    /// the sources of one, and sends no device anything for it, not even
    /// for its other destinations.
    fn opens_nothing(&self) -> bool {
        let from_tagged = self
            .sources
            .iter()
            .any(|source| matches!(source, Alias::Tag(_) | Alias::AutoGroup(AutoGroup::Tagged)));
        let to_a_users_own = self.destinations.iter().any(|destination| {
            matches!(
                destination,
                Alias::User(_) | Alias::AutoGroup(AutoGroup::SelfDevices)
            )
        });
        from_tagged && to_a_users_own
    }

    /// Writes out `autogroup:self-zone`: a rule for each of `zones`, from
    /// its devices among the sources to all of it, next to what else the
    /// rule opens. With each comes the zone its sources are to be in.
    fn for_each_zone<'z>(&self, zones: &'z [Alias]) -> Vec<(Cow<'_, Ssh>, Option<&'z str>)> {
        let own_zone = Alias::AutoGroup(AutoGroup::SelfZone);
        if !self.destinations.contains(&own_zone) {
            return vec![(Cow::Borrowed(self), None)];
        }
        let to = |destinations: Vec<Alias>| {
            Cow::Owned(Ssh {
                destinations,
                ..self.clone()
            })
        };
        let mut others = self.destinations.clone();
        others.retain(|alias| *alias != own_zone);
        let mut all = Vec::new();
        if !others.is_empty() {
            all.push((to(others), None));
        }
        for alias in zones {
            if let Alias::Zone(zone) = alias {
                all.push((to(vec![alias.clone()]), Some(zone.as_str())));
            }
        }
        all
    }
}

fn parse_check_period(text: &str) -> Result<CheckPeriod, PolicyError> {
    let nanos = go_duration::parse(text).map_err(PolicyError::Invalid)?;
    if nanos < 0 {
        return invalid(format!(
            "checkPeriod {} must be a positive duration",
            go_duration::format(nanos)
        ));
    }
    let period = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
    if period > CHECK_PERIOD_MAX {
        // Tailscale quotes a period that is too long as it was written,
        // and a negative one as Go prints it.
        return invalid(format!("checkPeriod {text} is above the max (168h)"));
    }
    Ok(CheckPeriod::Every(period))
}

impl Policy {
    /// Refuses what Tailscale refuses in an ssh rule, in its words.
    pub(crate) fn validate_ssh(&self, rule: &Ssh) -> Result<(), PolicyError> {
        // An address as its author most likely wrote it.
        let written = |net: &ipnet::IpNet| {
            if net.prefix_len() == net.max_prefix_len() {
                net.addr().to_string()
            } else {
                net.to_string()
            }
        };
        // Who the rule lets in: the users it names, one by one or
        // through a group, whether it takes in every user, and the tags
        // it names.
        // `alice@` and `alice@local` are the same user.
        let bare = |name| without_local(name).unwrap_or(name);
        let mut from_users: BTreeSet<&str> = BTreeSet::new();
        let mut from_every_user = false;
        let mut from_tag = None;
        let mut from_tagged = false;
        let mut from_zone = None;
        for source in &rule.sources {
            match source {
                Alias::User(user) => {
                    from_users.insert(bare(user));
                }
                Alias::Group(group) => match self.groups.get(group) {
                    Some(members) => {
                        from_users.extend(members.iter().map(|m| bare(m.trim_end_matches('@'))));
                    }
                    None => return invalid(format!("group not found: {group:?}")),
                },
                Alias::UserDomain(_) | Alias::AutoGroup(AutoGroup::Member) => {
                    from_every_user = true;
                }
                Alias::Tag(tag) if !self.tag_owners.contains_key(tag) => {
                    return invalid(format!("[ssh] tag not found: {tag:?}"));
                }
                Alias::Tag(tag) => {
                    from_tag.get_or_insert(tag);
                    from_tagged = true;
                }
                Alias::AutoGroup(AutoGroup::Tagged) => from_tagged = true,
                Alias::AutoGroup(group) => {
                    return invalid(format!("[ssh] {:?} is not allowed in src", group.as_str()));
                }
                // Ours, not Tailscale's. Anyone's device can be in a zone.
                // Its tagged devices take no part in a check, rather
                // than refuse the rule: see `CompiledSsh::new`.
                Alias::Zone(zone) => {
                    from_zone.get_or_insert(zone);
                    from_every_user = true;
                }
                Alias::Wildcard => return invalid("[ssh] \"*\" is not allowed"),
                Alias::Host(name) => {
                    return invalid(format!("[ssh] {name:?}: hosts are not allowed"));
                }
                Alias::Prefix(net) => {
                    return invalid(format!(
                        "[ssh] {:?}: IPs and CIDRs are not allowed",
                        written(net)
                    ));
                }
            }
        }
        // A check asks the person behind the source to prove who they
        // are, and a tagged device has nobody behind it.
        if rule.action == SshAction::Check && from_tagged {
            return invalid("[ssh] \"check\" action does not support tags in src");
        }

        for destination in &rule.destinations {
            match destination {
                Alias::User(_)
                | Alias::AutoGroup(
                    AutoGroup::Tagged | AutoGroup::SelfDevices | AutoGroup::SelfZone,
                ) => {}
                Alias::Tag(tag) if !self.tag_owners.contains_key(tag) => {
                    return invalid(format!("tag not found: {tag:?}"));
                }
                Alias::Tag(_) | Alias::Zone(_) => {}
                Alias::Group(_) => return invalid("groups are not allowed dst"),
                Alias::AutoGroup(group) => {
                    return invalid(format!("invalid dst {:?}", group.as_str()));
                }
                Alias::Wildcard => return invalid("invalid dst \"*\""),
                Alias::Host(name) => return invalid(format!("invalid dst {name:?}")),
                Alias::Prefix(net) => return invalid(format!("invalid dst {:?}", written(net))),
                Alias::UserDomain(domain) => {
                    return invalid(format!("invalid dst \"user:*@{domain}\""));
                }
            }
        }
        // A user's own devices are opened only to that user. Devices
        // that belong to nobody may stand next to the user in the
        // source as `autogroup:tagged`, as on Tailscale; a tag named
        // outright may not.
        for destination in &rule.destinations {
            match destination {
                Alias::User(user) => {
                    let only_them = from_users.len() == 1 && from_users.contains(bare(user));
                    if !only_them || from_every_user || from_tag.is_some() {
                        return invalid("users in dst are only allowed from the same user");
                    }
                }
                Alias::AutoGroup(AutoGroup::SelfDevices) => {
                    if let Some(tag) = from_tag {
                        return invalid(format!(
                            "{tag:?} is not allowed in src for autogroup:self"
                        ));
                    }
                    // As in `acls`.
                    if let Some(zone) = from_zone {
                        return invalid(format!(
                            "\"zone:{zone}\" is not allowed in src for autogroup:self"
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The SSH rules of every device of `tailnet`, in the order its SSH
    /// server tries them. A device no rule opens has no entry.
    pub(crate) fn compile_ssh(&self, tailnet: Tailnet<'_>) -> BTreeMap<u64, Vec<SshRule>> {
        let mut rules: BTreeMap<u64, Vec<SshRule>> = BTreeMap::new();
        let zones = tailnet.zones();
        for rule in self.ssh.iter().filter(|rule| !rule.opens_nothing()) {
            for (rule, within) in rule.for_each_zone(&zones) {
                let Some(compiled) = CompiledSsh::new(self, tailnet, &rule, within) else {
                    continue;
                };
                for node in tailnet.nodes {
                    let mut emitted = Vec::new();
                    compiled.rules_for(node, &mut emitted);
                    if !emitted.is_empty() {
                        rules.entry(node.id).or_default().extend(emitted);
                    }
                }
            }
        }
        // A device's SSH server stops at the first rule that matches, and
        // Tailscale sends the rules that ask for a check first, so that
        // an accept rule elsewhere in the policy never lets a connection
        // skip a check another rule demands.
        for rules in rules.values_mut() {
            rules.sort_by_key(|rule| rule.action != SshAction::Check);
        }
        rules
    }
}

/// One `ssh` entry resolved against a tailnet: everything about it that
/// does not depend on the device receiving the rule.
struct CompiledSsh<'p> {
    rule: &'p Ssh,
    /// Every address the rule's sources stand for.
    sources: IpSet,
    /// The addresses of each user's source devices, by user id.
    by_user: BTreeMap<u64, Vec<IpAddr>>,
    /// The addresses of tagged source devices.
    tagged: Vec<IpAddr>,
    /// What `users` allows before any `localpart:` entry.
    ssh_users: BTreeMap<String, String>,
    /// The local user a `localpart:` entry gives each user, by user id.
    /// `None` when the rule has no such entry.
    localparts: Option<BTreeMap<u64, String>>,
    to_self: bool,
    /// The DNS zones among the destinations. A rule opens their tagged
    /// devices, which are in `destinations`, to all its sources, and a
    /// person's device there to that person alone: no rule can open a
    /// person's device to someone else, and naming its zone is no way
    /// around that.
    to_zones: BTreeSet<&'p str>,
    /// Destinations other than `autogroup:self`; `None` if there are none.
    destinations: Option<IpSet>,
}

impl<'p> CompiledSsh<'p> {
    /// `None` when the sources have no devices. `within`: only those in
    /// this DNS zone count.
    fn new(
        policy: &Policy,
        tailnet: Tailnet<'_>,
        rule: &'p Ssh,
        within: Option<&str>,
    ) -> Option<Self> {
        let mut sources = IpSet::new();
        for alias in &rule.sources {
            match alias {
                // A check asks the person behind the source, and a
                // tagged device has nobody behind it.
                Alias::Zone(zone) if rule.action == SshAction::Check => {
                    let people = |node: &&PolicyNode| node.tags.is_empty();
                    for node in tailnet.in_zone(zone).filter(people) {
                        node.add_ips_to(&mut sources);
                    }
                }
                _ => sources.add_set(&policy.resolve(tailnet, alias).set),
            }
        }
        if let Some(zone) = within {
            let mut inside = IpSet::new();
            for node in tailnet.in_zone(zone).filter(|node| node.in_set(&sources)) {
                node.add_ips_to(&mut inside);
            }
            sources = inside;
        }
        if sources.is_empty() {
            return None;
        }

        let mut by_user: BTreeMap<u64, Vec<IpAddr>> = BTreeMap::new();
        let mut tagged = Vec::new();
        for node in tailnet.nodes.iter().filter(|node| node.in_set(&sources)) {
            if !node.tags.is_empty() {
                // Tailscale lists a tagged device once for each of its
                // tags.
                for _ in &node.tags {
                    tagged.extend(&node.ips);
                }
            } else if let Some(user) = node.user {
                by_user.entry(user).or_default().extend(&node.ips);
            }
        }
        for addresses in by_user.values_mut() {
            addresses.sort_unstable();
            addresses.dedup();
        }

        let mut ssh_users = BTreeMap::new();
        if rule.users.iter().any(|user| user == NON_ROOT) {
            ssh_users.insert("*".to_owned(), "=".to_owned());
        }
        // Root is always spelled out, so that `*` never reaches it, and
        // so is the name `0`, which a device may read as root's user id.
        let root = rule.users.iter().any(|user| user == "root");
        ssh_users.insert("root".to_owned(), if root { "root" } else { "" }.to_owned());
        ssh_users.insert("0".to_owned(), String::new());
        for user in &rule.users {
            if user != "root" && user != NON_ROOT && localpart_domain(user).is_none() {
                ssh_users.insert(user.clone(), user.clone());
            }
        }

        let domains: Vec<&str> = rule
            .users
            .iter()
            .filter_map(|user| localpart_domain(user))
            .collect();
        let localparts = (!domains.is_empty()).then(|| {
            let mut localparts = BTreeMap::new();
            for user in tailnet.users {
                let Some(email) = user.email.as_deref() else {
                    continue;
                };
                let Some((local, domain)) = email.rsplit_once('@') else {
                    continue;
                };
                // An address must never be a way to root that the rule
                // does not spell out: whoever hands out addresses at the
                // identity provider would be handing out root. `root` is
                // not the only spelling: a device may read a name as a
                // user id, and its user database takes `00`, `+0`, `-0`
                // and ` 0` for zero. So only a local part that is plainly
                // a user name gives a login, unless the rule names it.
                if !is_plain_user_name(local) && !rule.users.iter().any(|user| user == local) {
                    continue;
                }
                // As everywhere else in a policy, an address that two
                // users hold names neither of them.
                let shared = tailnet.users.iter().any(|other| {
                    other.id != user.id
                        && other
                            .email
                            .as_deref()
                            .is_some_and(|theirs| theirs.eq_ignore_ascii_case(email))
                });
                if shared {
                    continue;
                }
                if domains.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
                    localparts.insert(user.id, local.to_owned());
                }
            }
            localparts
        });

        let mut destinations = None;
        let mut to_self = false;
        let mut to_zones = BTreeSet::new();
        for alias in &rule.destinations {
            if *alias == Alias::AutoGroup(AutoGroup::SelfDevices) {
                to_self = true;
            } else if let Alias::Zone(zone) = alias {
                to_zones.insert(zone.as_str());
                let tagged = destinations.get_or_insert_with(IpSet::new);
                let servers = |node: &&PolicyNode| !node.tags.is_empty();
                for node in tailnet.in_zone(zone).filter(servers) {
                    node.add_ips_to(tagged);
                }
            } else {
                // `validate_ssh` made sure that the two are written as one
                // user. An address and the same with `@local` can still
                // fit two, if one is the name of a local user from before
                // names were limited. Nobody gets into another's devices
                // that way.
                if let Alias::User(name) = alias
                    && let Some(owner) = policy.user_id(tailnet, name)
                    && by_user.keys().any(|user| *user != owner)
                {
                    continue;
                }
                destinations
                    .get_or_insert_with(IpSet::new)
                    .add_set(&policy.resolve(tailnet, alias).set);
            }
        }

        Some(Self {
            rule,
            sources,
            by_user,
            tagged,
            ssh_users,
            localparts,
            to_self,
            to_zones,
            destinations,
        })
    }

    fn emit(&self, principals: &[IpAddr], ssh_users: BTreeMap<String, String>) -> SshRule {
        SshRule {
            principals: principals.to_vec(),
            ssh_users,
            action: self.rule.action,
            check_period: match (self.rule.action, self.rule.check_period) {
                (SshAction::Accept, _) | (SshAction::Check, None) => None,
                (SshAction::Check, Some(CheckPeriod::Always)) => Some(Duration::ZERO),
                (SshAction::Check, Some(CheckPeriod::Every(period))) => Some(period),
            },
            accept_env: self.rule.accept_env.clone(),
        }
    }

    /// The rule for `principals`, followed by the one that lets `user`
    /// log in under the local part of their own address, if a
    /// `localpart:` entry gives them one.
    fn emit_for(&self, principals: &[IpAddr], user: Option<u64>, into: &mut Vec<SshRule>) {
        into.push(self.emit(principals, self.ssh_users.clone()));
        let local = user.and_then(|user| self.localparts.as_ref()?.get(&user));
        if let Some(local) = local {
            into.push(self.emit(principals, BTreeMap::from([(local.clone(), local.clone())])));
        }
    }

    /// Appends what this entry means for `node` as a destination.
    fn rules_for(&self, node: &PolicyNode, into: &mut Vec<SshRule>) {
        let owner = if node.tags.is_empty() {
            node.user
        } else {
            None
        };

        // autogroup:self: the owner's own devices among the sources. A
        // tagged device belongs to nobody. In a zone the rule opens, the
        // owner gets as much and nobody gets more.
        let in_zone = |zone: &str| self.to_zones.contains(zone);
        let by_zone = owner.is_some() && node.zone.as_deref().is_some_and(in_zone);
        if (self.to_self || by_zone)
            && let Some(owner) = owner
            && let Some(principals) = self.by_user.get(&owner)
        {
            self.emit_for(principals, Some(owner), into);
        }
        if by_zone {
            return;
        }

        let Some(destinations) = &self.destinations else {
            return;
        };
        if node.in_set(destinations) {
            if self.localparts.is_some() {
                // Each source user gets their own pair of rules, because
                // the local part differs from user to user.
                for (user, principals) in &self.by_user {
                    self.emit_for(principals, Some(*user), into);
                }
                if !self.tagged.is_empty() {
                    self.emit_for(&self.tagged, None, into);
                }
            } else {
                let principals: Vec<IpAddr> = self
                    .by_user
                    .values()
                    .flatten()
                    .chain(&self.tagged)
                    .copied()
                    .collect();
                if !principals.is_empty() {
                    into.push(self.emit(&principals, self.ssh_users.clone()));
                }
            }
        } else if self.localparts.is_some() && node.in_set(&self.sources) {
            // With a `localpart:` entry Tailscale also sends the rule to
            // the source devices themselves, limited to the same user.
            match owner {
                None if !node.tags.is_empty() => {
                    let mut own = node.ips.clone();
                    own.sort_unstable();
                    self.emit_for(&own, None, into);
                }
                Some(owner) => {
                    if let Some(principals) = self.by_user.get(&owner) {
                        self.emit_for(principals, Some(owner), into);
                    }
                }
                None => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::PolicyUser;

    fn parse(rule: &str) -> Result<Policy, PolicyError> {
        Policy::parse(&format!(
            r#"{{"tagOwners": {{"tag:web": [], "tag:db": []}},
                 "groups": {{"group:ops": ["alice@"]}},
                 "hosts": {{"box": "100.64.0.9"}},
                 "ssh": [{rule}]}}"#
        ))
    }

    fn rejected(rule: &str) -> String {
        match parse(rule) {
            Err(PolicyError::Invalid(message)) => message,
            other => panic!("{rule}: expected a rejection, got {other:?}"),
        }
    }

    fn rule(src: &str, dst: &str) -> String {
        format!(r#"{{"action": "accept", "src": [{src}], "dst": [{dst}], "users": ["root"]}}"#)
    }

    #[test]
    fn sources_are_users_and_devices_never_addresses() {
        for src in [
            r#""alice@""#,
            r#""group:ops""#,
            r#""tag:db""#,
            r#""autogroup:member""#,
            r#""autogroup:tagged""#,
            r#""user:*@example.com""#,
        ] {
            assert!(parse(&rule(src, r#""tag:web""#)).is_ok(), "{src}");
        }
        for (src, why) in [
            (r#""*""#, "[ssh] \"*\" is not allowed"),
            (
                r#""100.64.0.1""#,
                "[ssh] \"100.64.0.1\": IPs and CIDRs are not allowed",
            ),
            (
                r#""10.0.0.0/8""#,
                "[ssh] \"10.0.0.0/8\": IPs and CIDRs are not allowed",
            ),
            (r#""box""#, "[ssh] \"box\": hosts are not allowed"),
            (
                r#""autogroup:self""#,
                "[ssh] \"autogroup:self\" is not allowed in src",
            ),
            (
                r#""autogroup:internet""#,
                "[ssh] \"autogroup:internet\" is not allowed in src",
            ),
            (
                r#""autogroup:danger-all""#,
                "[ssh] \"autogroup:danger-all\" is not allowed in src",
            ),
            (r#""group:nope""#, "group not found: \"group:nope\""),
            (r#""tag:nope""#, "[ssh] tag not found: \"tag:nope\""),
        ] {
            assert_eq!(rejected(&rule(src, r#""tag:web""#)), why, "{src}");
        }
    }

    #[test]
    fn destinations_are_devices_named_by_tag_owner_or_autogroup() {
        for dst in [
            r#""tag:web""#,
            r#""autogroup:tagged""#,
            r#""autogroup:self""#,
        ] {
            assert!(parse(&rule(r#""group:ops""#, dst)).is_ok(), "{dst}");
        }
        for (dst, why) in [
            (r#""*""#, "invalid dst \"*\""),
            (r#""box""#, "invalid dst \"box\""),
            (r#""100.64.0.9""#, "invalid dst \"100.64.0.9\""),
            (r#""group:ops""#, "groups are not allowed dst"),
            (
                r#""autogroup:internet""#,
                "invalid dst \"autogroup:internet\"",
            ),
            // Every user's devices at once are not a destination either.
            (r#""autogroup:member""#, "invalid dst \"autogroup:member\""),
            (r#""tag:nope""#, "tag not found: \"tag:nope\""),
        ] {
            assert_eq!(rejected(&rule(r#""group:ops""#, dst)), why, "{dst}");
        }
    }

    #[test]
    fn a_users_devices_open_only_to_that_user() {
        let not_them = "users in dst are only allowed from the same user";
        // By name, or through a group they are the only member of.
        // Devices that belong to nobody may be let in next to them.
        for src in [
            r#""alice@""#,
            r#""group:ops""#,
            r#""alice@", "autogroup:tagged""#,
        ] {
            assert!(parse(&rule(src, r#""alice@""#)).is_ok(), "{src}");
        }
        for src in [
            r#""bob@""#,
            r#""alice@", "bob@""#,
            r#""group:ops", "bob@""#,
            r#""autogroup:member""#,
            r#""alice@", "autogroup:member""#,
            r#""user:*@example.com""#,
            // Nobody the destination could be the same user as.
            r#""tag:db""#,
            r#""autogroup:tagged""#,
            // A tag named outright never stands next to a user.
            r#""alice@", "tag:db""#,
        ] {
            assert_eq!(rejected(&rule(src, r#""alice@""#)), not_them, "{src}");
        }
        // One user too many among the destinations.
        assert_eq!(
            rejected(&rule(r#""alice@""#, r#""alice@", "bob@""#)),
            not_them
        );

        // The same for autogroup:self: `autogroup:tagged` may stand in
        // the source, where it opens nothing, and a tag may not.
        for src in [
            r#""autogroup:member""#,
            r#""autogroup:tagged""#,
            r#""alice@", "autogroup:tagged""#,
        ] {
            assert!(parse(&rule(src, r#""autogroup:self""#)).is_ok(), "{src}");
        }
        for src in [r#""tag:db""#, r#""alice@", "tag:db""#] {
            assert_eq!(
                rejected(&rule(src, r#""autogroup:self""#)),
                "\"tag:db\" is not allowed in src for autogroup:self",
                "{src}"
            );
        }
    }

    #[test]
    fn a_check_rule_takes_no_devices_without_a_person_as_its_source() {
        let check = |src: &str| {
            parse(&format!(
                r#"{{"action": "check", "src": [{src}], "dst": ["tag:web"], "users": ["root"]}}"#
            ))
        };
        assert!(check(r#""alice@""#).is_ok());
        for src in [
            r#""tag:db""#,
            r#""autogroup:tagged""#,
            r#""alice@", "tag:db""#,
        ] {
            assert_eq!(
                check(src),
                Err(PolicyError::Invalid(
                    "[ssh] \"check\" action does not support tags in src".into()
                )),
                "{src}"
            );
        }
    }

    #[test]
    fn a_check_period_belongs_to_a_check_rule() {
        let with = |action: &str, period: &str| {
            parse(&format!(
                r#"{{"action": "{action}", "src": ["alice@"], "dst": ["tag:web"],
                     "users": ["root"], "checkPeriod": {period}}}"#
            ))
        };
        let period = |text: &str| with("check", text).unwrap().ssh[0].check_period;
        assert_eq!(period("null"), None);
        assert_eq!(period(r#""always""#), Some(CheckPeriod::Always));
        assert_eq!(
            period(r#""90m""#),
            Some(CheckPeriod::Every(Duration::from_secs(5400)))
        );
        assert_eq!(
            period(r#""168h""#),
            Some(CheckPeriod::Every(CHECK_PERIOD_MAX))
        );
        assert_eq!(
            with("check", r#""168h1ns""#),
            Err(PolicyError::Invalid(
                "checkPeriod 168h1ns is above the max (168h)".into()
            ))
        );
        assert_eq!(
            with("check", r#""-1m""#),
            Err(PolicyError::Invalid(
                "checkPeriod -1m0s must be a positive duration".into()
            ))
        );
        assert!(with("check", "5").is_err());
        assert_eq!(
            with("accept", r#""1h""#),
            Err(PolicyError::Invalid(
                "\"checkPeriod\" can only be specified for the \"check\" action".into()
            ))
        );
        assert!(with("accept", "null").is_ok());
    }

    fn node(id: u64, user: u64, tags: &[&str]) -> PolicyNode {
        PolicyNode {
            id,
            user: Some(user),
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            ips: vec![format!("100.64.0.{id}").parse().unwrap()],
            approved_routes: Vec::new(),
            zone: None,
        }
    }

    fn user(id: u64, name: &str, email: Option<&str>) -> PolicyUser {
        PolicyUser {
            id,
            name: name.to_owned(),
            local: false,
            email: email.map(str::to_owned),
            role: rustscale_types::Role::Member,
        }
    }

    #[test]
    fn a_policy_without_ssh_rules_lets_nobody_in() {
        let users = [user(1, "alice", None)];
        let nodes = [node(1, 1, &[]), node(2, 1, &["tag:web"])];
        let policy = Policy::parse(
            r#"{"tagOwners": {"tag:web": []},
                "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#,
        )
        .unwrap();
        let evaluation = policy.evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        assert!(evaluation.ssh(1).is_empty());
        assert!(evaluation.ssh(2).is_empty());
        // Nor is a device outside the tailnet told anything.
        assert!(evaluation.ssh(9).is_empty());
    }

    #[test]
    fn the_local_part_comes_from_the_address_on_record_not_the_name() {
        // Mallory is called root here, but the address their identity
        // provider vouches for says otherwise. Alice has no address on
        // record, so the rule gives her no login at all.
        let users = [
            user(1, "alice", None),
            user(2, "root", Some("mallory@example.com")),
            user(3, "carol", Some("carol@other.example")),
        ];
        let nodes = [
            node(1, 1, &[]),
            node(2, 2, &[]),
            node(3, 3, &[]),
            node(4, 1, &["tag:web"]),
        ];
        let policy = parse(
            r#"{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:web"],
                "users": ["localpart:*@example.com"]}"#,
        )
        .unwrap();
        let evaluation = policy.evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        /// A rule's principals and the logins it lets them have.
        type Logins<'a> = (Vec<String>, Vec<(&'a str, &'a str)>);
        let logins: Vec<Logins<'_>> = evaluation
            .ssh(4)
            .iter()
            .map(|rule| {
                (
                    rule.principals.iter().map(ToString::to_string).collect(),
                    rule.ssh_users
                        .iter()
                        .filter(|(_, local)| !local.is_empty())
                        .map(|(asked, local)| (asked.as_str(), local.as_str()))
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            logins,
            [
                (vec!["100.64.0.1".to_owned()], vec![]),
                (vec!["100.64.0.2".to_owned()], vec![]),
                (vec!["100.64.0.2".to_owned()], vec![("mallory", "mallory")]),
                (vec!["100.64.0.3".to_owned()], vec![]),
            ]
        );
        // Root stays refused by name in every rule that could match.
        assert!(
            evaluation
                .ssh(4)
                .iter()
                .filter(|rule| rule.ssh_users.len() > 1)
                .all(|rule| rule.ssh_users["root"].is_empty() && rule.ssh_users["0"].is_empty())
        );
    }

    #[test]
    fn an_address_does_not_make_someone_root_unless_the_rule_names_root() {
        let users = [
            user(1, "mallory", Some("root@example.com")),
            user(2, "trudy", Some("0@example.com")),
            user(3, "carol", Some("carol@example.com")),
            user(5, "peggy", Some("00@example.com")),
            // Two accounts that report one address: it names neither.
            user(6, "dave", Some("dave@example.com")),
            user(7, "dave-again", Some("Dave@example.com")),
            // Spellings a device's user database reads as user id zero.
            user(8, "eve", Some("+0@example.com")),
            user(9, "oscar", Some("-0@example.com")),
            user(10, "victor", Some(" 0@example.com")),
            // Root as a device that ignores case reads it, and root's
            // twin on the BSDs.
            user(11, "wendy", Some("Root@example.com")),
            user(12, "walter", Some("ROOT@example.com")),
            user(13, "ted", Some("toor@example.com")),
            user(14, "tina", Some("Toor@example.com")),
        ];
        let nodes = [
            node(1, 1, &[]),
            node(2, 2, &[]),
            node(3, 3, &[]),
            node(4, 3, &["tag:web"]),
            node(5, 5, &[]),
            node(6, 6, &[]),
            node(7, 7, &[]),
            node(8, 8, &[]),
            node(9, 9, &[]),
            node(10, 10, &[]),
            node(11, 11, &[]),
            node(12, 12, &[]),
            node(13, 13, &[]),
            node(14, 14, &[]),
        ];
        // What each rule sent to the web server lets someone log in as.
        let logins = |users_json: &str| -> Vec<(String, String)> {
            let policy = parse(&format!(
                r#"{{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:web"],
                     "users": {users_json}}}"#
            ))
            .unwrap();
            let evaluation = policy.evaluate(Tailnet {
                users: &users,
                nodes: &nodes,
            });
            let mut logins = Vec::new();
            for rule in evaluation.ssh(4) {
                for local in rule.ssh_users.values().filter(|local| !local.is_empty()) {
                    for principal in &rule.principals {
                        logins.push((principal.to_string(), local.clone()));
                    }
                }
            }
            logins
        };
        let login = |ip: &str, local: &str| (ip.to_owned(), local.to_owned());

        // Only carol's address gives her a login.
        assert_eq!(
            logins(r#"["localpart:*@example.com"]"#),
            [login("100.64.0.3", "carol")]
        );
        // A rule that names root gives root to every source anyway, and
        // then the address may say so too.
        let with_root = logins(r#"["localpart:*@example.com", "root"]"#);
        assert!(with_root.contains(&login("100.64.0.1", "root")));
        assert!(with_root.contains(&login("100.64.0.3", "root")));
        assert!(!with_root.iter().any(|(_, local)| matches!(
            local.as_str(),
            "0" | "00" | "+0" | "-0" | " 0" | "dave" | "Dave" | "Root" | "ROOT" | "toor" | "Toor"
        )));
        // Naming `toor` gives it to every source, and still not under
        // another case from an address.
        let with_toor = logins(r#"["localpart:*@example.com", "toor"]"#);
        assert!(with_toor.contains(&login("100.64.0.13", "toor")));
        assert!(
            !with_toor
                .iter()
                .any(|(_, local)| matches!(local.as_str(), "Toor" | "Root" | "ROOT" | "root"))
        );
        // A rule that names such a login outright still gives it, to
        // every source, as it would without the address.
        let named = logins(r#"["localpart:*@example.com", "+0"]"#);
        assert!(named.contains(&login("100.64.0.3", "+0")));
        assert!(!named.iter().any(|(_, local)| local == "-0"));
    }

    #[test]
    fn a_rule_mixing_ownerless_sources_with_a_users_own_devices_opens_nothing() {
        let users = [user(1, "alice", None)];
        let nodes = [
            node(1, 1, &[]),
            node(2, 1, &[]),
            node(3, 1, &["tag:web"]),
            node(4, 1, &["tag:db"]),
        ];
        let rules = |src: &str, dst: &str| -> usize {
            let policy = parse(&rule(src, dst)).unwrap();
            let evaluation = policy.evaluate(Tailnet {
                users: &users,
                nodes: &nodes,
            });
            (1..=4).map(|id| evaluation.ssh(id).len()).sum()
        };
        // Alice reaches her own devices, and the web server.
        assert_eq!(rules(r#""alice@""#, r#""autogroup:self""#), 2);
        assert_eq!(rules(r#""alice@""#, r#""alice@", "tag:web""#), 3);
        // With tagged devices among the sources the rule is accepted, as
        // on Tailscale, and no device is sent anything for it: not
        // alice's, and not the web server either.
        for src in [r#""autogroup:tagged""#, r#""alice@", "autogroup:tagged""#] {
            assert_eq!(rules(src, r#""autogroup:self""#), 0, "{src}");
        }
        assert_eq!(
            rules(r#""alice@", "autogroup:tagged""#, r#""alice@", "tag:web""#),
            0
        );
        // The same sources still reach tagged devices on their own.
        assert_eq!(rules(r#""alice@", "autogroup:tagged""#, r#""tag:web""#), 1);
    }

    #[test]
    fn a_compiled_check_rule_carries_the_period_the_policy_names() {
        let users = [user(1, "alice", None)];
        let nodes = [node(1, 1, &[]), node(2, 1, &["tag:web"])];
        let period = |rule: &str| {
            let policy = parse(&format!(
                r#"{{"src": ["alice@"], "dst": ["tag:web"], "users": ["root"], {rule}}}"#
            ))
            .unwrap();
            let rules = policy
                .evaluate(Tailnet {
                    users: &users,
                    nodes: &nodes,
                })
                .ssh(2)
                .to_vec();
            assert_eq!(rules.len(), 1);
            (rules[0].action, rules[0].check_period)
        };
        // A rule that names no period leaves it to the server.
        assert_eq!(period(r#""action": "check""#), (SshAction::Check, None));
        assert_eq!(
            period(r#""action": "check", "checkPeriod": "1h""#),
            (SshAction::Check, Some(Duration::from_secs(3600)))
        );
        assert_eq!(
            period(r#""action": "check", "checkPeriod": "always""#),
            (SshAction::Check, Some(Duration::ZERO))
        );
        assert_eq!(period(r#""action": "accept""#), (SshAction::Accept, None));
    }

    #[test]
    fn nonroot_never_reaches_root_by_name_or_by_number() {
        let users = [user(1, "alice", None)];
        let nodes = [node(1, 1, &[]), node(2, 1, &["tag:web"])];
        let users_of = |users_json: &str| {
            let policy = parse(&format!(
                r#"{{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                     "users": {users_json}}}"#
            ))
            .unwrap();
            policy
                .evaluate(Tailnet {
                    users: &users,
                    nodes: &nodes,
                })
                .ssh(2)[0]
                .ssh_users
                .clone()
        };
        let map = |entries: &[(&str, &str)]| -> BTreeMap<String, String> {
            entries
                .iter()
                .map(|(asked, local)| ((*asked).to_owned(), (*local).to_owned()))
                .collect()
        };
        assert_eq!(
            users_of(r#"["autogroup:nonroot"]"#),
            map(&[("*", "="), ("0", ""), ("root", "")])
        );
        assert_eq!(
            users_of(r#"["autogroup:nonroot", "root"]"#),
            map(&[("*", "="), ("0", ""), ("root", "root")])
        );
        assert_eq!(
            users_of(r#"["deploy"]"#),
            map(&[("0", ""), ("deploy", "deploy"), ("root", "")])
        );
        // Named outright, `0` is a login like any other.
        assert_eq!(users_of(r#"["0"]"#), map(&[("0", "0"), ("root", "")]));
    }

    /// Alice and bob each have a device and a server in Lisbon; alice has
    /// another device in Porto.
    fn two_sites() -> ([PolicyUser; 2], [PolicyNode; 5]) {
        let in_zone = |node: PolicyNode, zone: &str| PolicyNode {
            zone: Some(zone.to_owned()),
            ..node
        };
        (
            [
                user(1, "alice", Some("alice@example.com")),
                user(2, "bob", Some("bob@example.com")),
            ],
            [
                in_zone(node(1, 1, &[]), "lisbon"),
                in_zone(node(2, 2, &[]), "lisbon"),
                in_zone(node(3, 1, &["tag:web"]), "lisbon"),
                in_zone(node(4, 1, &[]), "porto"),
                node(5, 2, &["tag:web"]),
            ],
        )
    }

    /// Whom each device of [`two_sites`] lets in, by the last number of
    /// their address.
    fn let_in(rule: &str) -> [Vec<u8>; 5] {
        let (users, nodes) = two_sites();
        let evaluation = parse(rule).unwrap().evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        [1, 2, 3, 4, 5].map(|id| {
            let rules = evaluation.ssh(id).iter();
            let mut sources: Vec<u8> = rules
                .flat_map(|rule| &rule.principals)
                .map(|ip| match ip {
                    IpAddr::V4(ip) => ip.octets()[3],
                    IpAddr::V6(_) => panic!("{ip}"),
                })
                .collect();
            sources.sort_unstable();
            sources.dedup();
            sources
        })
    }

    #[test]
    fn a_zones_tagged_devices_open_to_all_and_a_persons_to_them_alone() {
        // From a zone: people's devices and tagged ones.
        let none = Vec::new;
        assert_eq!(
            let_in(&rule(r#""zone:lisbon""#, r#""tag:web""#)),
            [none(), none(), vec![1, 2, 3], none(), vec![1, 2, 3]]
        );
        // To a zone. Bob's device is not opened to alice, nor hers to
        // bob, and a tagged device gets into neither.
        assert_eq!(
            let_in(&rule(r#""autogroup:member""#, r#""zone:lisbon""#)),
            [vec![1, 4], vec![2], vec![1, 2, 4], none(), none()]
        );
        assert_eq!(
            let_in(&rule(r#""zone:lisbon""#, r#""zone:lisbon""#)),
            [vec![1], vec![2], vec![1, 2, 3], none(), none()]
        );
        assert_eq!(
            let_in(&rule(r#""tag:web""#, r#""zone:lisbon""#)),
            [none(), none(), vec![3, 5], none(), none()]
        );
        assert_eq!(
            let_in(&rule(r#""zone:lisbon""#, r#""zone:porto""#)),
            [none(), none(), none(), vec![1], none()]
        );

        // The same when everyone logs in under a name of their own.
        let own_names = r#"{"action": "accept", "src": ["autogroup:member"],
            "dst": ["zone:lisbon"], "users": ["localpart:*@example.com"]}"#;
        let of_sites = [vec![1, 4], vec![2], vec![1, 2, 4]];
        assert_eq!(let_in(own_names)[..3], of_sites);
    }

    #[test]
    fn a_rule_to_the_sources_own_zone_stays_in_each_zone() {
        // As `zone:lisbon` from Lisbon and `zone:porto` from Porto. The
        // server in no zone gets in nowhere and lets nobody in.
        let own_zone = r#""autogroup:self-zone""#;
        let everyone = r#""autogroup:member", "autogroup:tagged""#;
        assert_eq!(
            let_in(&rule(everyone, own_zone)),
            [vec![1], vec![2], vec![1, 2, 3], vec![4], vec![]]
        );
        assert_eq!(
            let_in(&rule(r#""tag:web""#, own_zone)),
            [vec![], vec![], vec![3], vec![], vec![]]
        );
        // Beside another destination each keeps its own sources.
        assert_eq!(
            let_in(&rule(
                r#""autogroup:member""#,
                r#""tag:web", "autogroup:self-zone""#
            )),
            [vec![1], vec![2], vec![1, 2, 4], vec![4], vec![1, 2, 4]]
        );
        let own_names = r#"{"action": "check", "src": ["autogroup:member"],
            "dst": ["autogroup:self-zone"], "users": ["localpart:*@example.com"]}"#;
        assert_eq!(
            let_in(own_names),
            [vec![1], vec![2], vec![1, 2], vec![4], vec![]]
        );
        assert!(rejected(&rule(own_zone, r#""tag:web""#)).contains("is not allowed in src"));
    }

    #[test]
    fn a_check_from_a_zone_is_for_its_people_alone() {
        let check = r#"{"action": "check", "src": ["zone:lisbon"], "dst": ["tag:web"],
            "users": ["root"]}"#;
        assert_eq!(
            let_in(check),
            [vec![], vec![], vec![1, 2], vec![], vec![1, 2]]
        );
        let own_names = check.replace("root", "localpart:*@example.com");
        assert_eq!(let_in(&own_names)[2], [1, 2]);
    }

    #[test]
    fn a_zone_is_no_source_for_one_users_devices() {
        for (dst, refusal) in [
            (
                "alice@example.com",
                "users in dst are only allowed from the same user",
            ),
            (
                "autogroup:self",
                r#""zone:lisbon" is not allowed in src for autogroup:self"#,
            ),
        ] {
            let sources = r#""alice@example.com", "zone:lisbon""#;
            assert_eq!(rejected(&rule(sources, &format!("{dst:?}"))), refusal);
        }
    }

    #[test]
    fn ssh_tests_name_zones() {
        let (users, nodes) = two_sites();
        let tailnet = Tailnet {
            users: &users,
            nodes: &nodes,
        };
        let failures = |tests: &str| {
            let text = format!(
                r#"{{"tagOwners": {{"tag:web": []}},
                    "ssh": [{{"action": "accept", "src": ["autogroup:member"],
                              "dst": ["zone:lisbon"], "users": ["root"]}}],
                    "sshTests": [{tests}]}}"#
            );
            let policy = Policy::parse(&text).unwrap();
            policy.run_ssh_tests(tailnet).len()
        };
        for holds in [
            r#"{"src": "alice@example.com", "dst": ["zone:lisbon"], "accept": ["root"]}"#,
            r#"{"src": "alice@example.com", "dst": ["zone:porto"], "deny": ["root"]}"#,
            r#"{"src": "tag:web", "dst": ["zone:lisbon"], "deny": ["root"]}"#,
            r#"{"src": "zone:porto", "dst": ["zone:lisbon"], "accept": ["root"]}"#,
        ] {
            assert_eq!(failures(holds), 0, "{holds}");
        }
        for fails in [
            r#"{"src": "alice@example.com", "dst": ["zone:lisbon"], "deny": ["root"]}"#,
            r#"{"src": "zone:lisbon", "dst": ["tag:web"], "accept": ["root"]}"#,
            r#"{"src": "zone:porto", "dst": ["zone:porto"], "accept": ["root"]}"#,
        ] {
            assert_eq!(failures(fails), 1, "{fails}");
        }
    }
}

/// Durations as Go's `time` package reads and prints them, which is how
/// Tailscale reads `checkPeriod` and words its complaints about it.
mod go_duration {
    /// Nanoseconds, or Go's error text.
    pub(super) fn parse(text: &str) -> Result<i128, String> {
        let bad = || format!("time: invalid duration {text:?}");
        let (negative, mut rest) = match text.as_bytes().first() {
            Some(b'-') => (true, &text[1..]),
            Some(b'+') => (false, &text[1..]),
            _ => (false, text),
        };
        if rest == "0" {
            return Ok(0);
        }
        if rest.is_empty() {
            return Err(bad());
        }

        let mut total: i128 = 0;
        while !rest.is_empty() {
            let whole_len = rest.bytes().take_while(u8::is_ascii_digit).count();
            let (whole, after) = rest.split_at(whole_len);
            let (fraction, after) = match after.strip_prefix('.') {
                Some(after) => {
                    let len = after.bytes().take_while(u8::is_ascii_digit).count();
                    after.split_at(len)
                }
                None => ("", after),
            };
            if whole.is_empty() && fraction.is_empty() {
                return Err(bad());
            }
            let unit_len = after
                .bytes()
                .take_while(|b| *b != b'.' && !b.is_ascii_digit())
                .count();
            let (unit, after) = after.split_at(unit_len);
            if unit.is_empty() {
                return Err(format!("time: missing unit in duration {text:?}"));
            }
            let scale: i128 = match unit {
                "ns" => 1,
                "us" | "µs" | "μs" => 1_000,
                "ms" => 1_000_000,
                "s" => 1_000_000_000,
                "m" => 60_000_000_000,
                "h" => 3_600_000_000_000,
                _ => return Err(format!("time: unknown unit {unit:?} in duration {text:?}")),
            };

            let mut nanos: i128 = 0;
            if !whole.is_empty() {
                // Longer than any duration Go can hold.
                if whole.len() > 19 {
                    return Err(bad());
                }
                nanos = whole.parse::<i128>().map_err(|_| bad())? * scale;
            }
            let mut place = scale;
            for digit in fraction.bytes() {
                place /= 10;
                nanos += i128::from(digit - b'0') * place;
            }
            total += nanos;
            if total > i128::from(i64::MAX) {
                return Err(bad());
            }
            rest = after;
        }
        Ok(if negative { -total } else { total })
    }

    pub(super) fn format(nanos: i128) -> String {
        let sign = if nanos < 0 { "-" } else { "" };
        let nanos = nanos.unsigned_abs();
        let with_fraction = |value: u128, unit: u128| {
            let fraction = format!("{:0width$}", value % unit, width = unit.ilog10() as usize);
            let fraction = fraction.trim_end_matches('0');
            if fraction.is_empty() {
                format!("{}", value / unit)
            } else {
                format!("{}.{fraction}", value / unit)
            }
        };
        let body = match nanos {
            0 => "0s".to_owned(),
            n if n < 1_000 => format!("{n}ns"),
            n if n < 1_000_000 => format!("{}µs", with_fraction(n, 1_000)),
            n if n < 1_000_000_000 => format!("{}ms", with_fraction(n, 1_000_000)),
            n => {
                let seconds = with_fraction(n % 60_000_000_000, 1_000_000_000);
                let minutes = n / 60_000_000_000;
                match (minutes / 60, minutes % 60) {
                    (0, 0) => format!("{seconds}s"),
                    (0, minutes) => format!("{minutes}m{seconds}s"),
                    (hours, minutes) => format!("{hours}h{minutes}m{seconds}s"),
                }
            }
        };
        format!("{sign}{body}")
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn durations_are_read_and_printed_as_go_does() {
            for (text, printed) in [
                ("0", "0s"),
                ("0s", "0s"),
                ("30s", "30s"),
                ("1m", "1m0s"),
                ("-1m", "-1m0s"),
                ("90m", "1h30m0s"),
                ("168h0m1s", "168h0m1s"),
                ("200h", "200h0m0s"),
                ("1.5s", "1.5s"),
                ("1h1.25s", "1h0m1.25s"),
                ("1500ms", "1.5s"),
                ("250ms", "250ms"),
                ("1.5ms", "1.5ms"),
                ("2us", "2µs"),
                ("7ns", "7ns"),
                ("1us", "1µs"),
                ("1ms", "1ms"),
                ("1s", "1s"),
                ("9223372036854775807ns", "2562047h47m16.854775807s"),
                (".5h", "30m0s"),
                ("+2h", "2h0m0s"),
            ] {
                assert_eq!(format(parse(text).unwrap()), printed, "{text}");
            }
        }

        #[test]
        fn malformed_durations_get_gos_messages() {
            for (text, message) in [
                ("abc", "time: invalid duration \"abc\""),
                ("", "time: invalid duration \"\""),
                ("-", "time: invalid duration \"-\""),
                (".s", "time: invalid duration \".s\""),
                ("5", "time: missing unit in duration \"5\""),
                ("5x", "time: unknown unit \"x\" in duration \"5x\""),
                ("1h 2m", "time: unknown unit \"h \" in duration \"1h 2m\""),
                (
                    "99999999999999999999h",
                    "time: invalid duration \"99999999999999999999h\"",
                ),
                ("3000000h", "time: invalid duration \"3000000h\""),
                (
                    "9223372036854775808ns",
                    "time: invalid duration \"9223372036854775808ns\"",
                ),
            ] {
                assert_eq!(parse(text).unwrap_err(), message, "{text}");
            }
        }
    }
}

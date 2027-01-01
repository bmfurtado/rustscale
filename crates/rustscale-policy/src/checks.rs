//! The policy file's `tests` section: connections its author expects the
//! policy to allow or refuse, checked before the policy is taken into use.
//!
//! How a test is decided is ported from Headscale's
//! `hscontrol/policy/v2/test.go` (BSD-3-Clause, Copyright (c) Juan Font and
//! the Headscale authors). What a failure says follows Tailscale's hosted
//! control plane, as recorded in the captures under `testdata/tailscale/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rustscale_types::{FilterRule, PortRange, ProviderIdentity, without_local};

use crate::compile::{PolicyNode, PolicyUser, Tailnet};
use crate::ipset::IpSet;
use crate::model::{Alias, AutoGroup, Owner, Policy, PolicyTest, parse_proto};

/// A `tests` or `sshTests` entry the policy does not satisfy, or that
/// cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedTest {
    /// The entry's `src`, as written.
    pub src: String,
    /// One line for each expectation that does not hold, in Tailscale's
    /// wording. An entry that cannot be read has one line saying why.
    pub errors: Vec<String>,
}

/// The `tests` and `sshTests` entries a policy fails, in the order the
/// policy has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestsFailed(pub Vec<FailedTest>);

impl fmt::Display for TestsFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("test(s) failed")?;
        for test in &self.0 {
            for error in &test.errors {
                write!(f, "\n{}: {error}", test.src)?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for TestsFailed {}

const TCP: u8 = 6;
const UDP: u8 = 17;
const SCTP: u8 = 132;

fn unknown(name: &str) -> String {
    format!("user or host is invalid: unknown user or host: {name:?}")
}

/// A rule of the packet filter, with its addresses read.
struct Opening {
    sources: IpSet,
    /// Empty for every protocol.
    protos: Vec<u8>,
    destinations: Vec<(IpSet, PortRange)>,
}

impl Opening {
    fn of(rule: &FilterRule) -> Self {
        let set = |text: &str| IpSet::parse(text).unwrap_or_default();
        let mut sources = IpSet::new();
        for src in &rule.src_ips {
            sources.add_set(&set(src));
        }
        Self {
            sources,
            protos: rule.ip_proto.clone(),
            destinations: rule
                .dst_ports
                .iter()
                .map(|dst| (set(&dst.ip), dst.ports))
                .collect(),
        }
    }

    fn lets(&self, source: IpNet, target: &IpSet, port: u16, protos: &[u8]) -> bool {
        self.sources.overlaps_net(source)
            && (self.protos.is_empty() || self.protos.iter().any(|proto| protos.contains(proto)))
            && self.destinations.iter().any(|(addresses, ports)| {
                ports.first <= port && port <= ports.last && addresses.overlaps_set(target)
            })
    }
}

/// A destination of a test.
struct Destination<'t> {
    written: &'t str,
    addresses: IpSet,
    port: u16,
}

/// Splits `host:port`. A test is about one connection, so the port is one
/// number.
fn host_and_port(dst: &str) -> Result<(&str, u16), String> {
    let missing = || format!("address {dst}: missing port in address");
    let (host, port, bracketed) = match dst.strip_prefix('[') {
        Some(rest) => {
            let (host, port) = rest.split_once("]:").ok_or_else(missing)?;
            (host, port, true)
        }
        None => {
            let (host, port) = dst.rsplit_once(':').ok_or_else(missing)?;
            (host, port, false)
        }
    };
    // Tags, groups and zones carry a colon of their own; nothing else may,
    // which also keeps autogroups out: none of them names one host.
    let prefixed = ["tag:", "group:", "user:", "zone:"]
        .iter()
        .any(|prefix| host.starts_with(prefix));
    if !bracketed && !prefixed && host.contains(':') {
        return Err(format!("address {dst}: too many colons in address"));
    }
    let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    match port.parse::<u16>() {
        Ok(port) if digits => Ok((host, port)),
        _ => Err(format!("address {dst}: invalid port {port:?}")),
    }
}

impl Policy {
    /// Checks the policy against its own `tests` and `sshTests` sections
    /// in `tailnet`. A failure lists the `tests` entries first, as
    /// Tailscale does.
    pub fn run_all_tests(&self, tailnet: Tailnet<'_>) -> Result<(), TestsFailed> {
        let mut failed = match self.run_tests(tailnet) {
            Ok(()) => Vec::new(),
            Err(TestsFailed(failed)) => failed,
        };
        failed.extend(self.run_ssh_tests(tailnet));
        if failed.is_empty() {
            Ok(())
        } else {
            Err(TestsFailed(failed))
        }
    }

    /// Checks the policy against its own `tests` section in `tailnet`.
    ///
    /// A test speaks for whole devices: an `accept` holds when every
    /// device of the source reaches every device of the destination, a
    /// `deny` when the source as a whole does not reach the destination.
    /// Tests are decided on the rules every device is offered, so access
    /// to `autogroup:self` and access through routers (`via`) cannot be
    /// tested, as on Tailscale.
    pub fn run_tests(&self, tailnet: Tailnet<'_>) -> Result<(), TestsFailed> {
        if self.tests.is_empty() {
            return Ok(());
        }
        let openings: Vec<Opening> = self.shared_rules(tailnet).iter().map(Opening::of).collect();
        let failed: Vec<FailedTest> = self
            .tests
            .iter()
            .filter_map(|test| {
                let errors = match self.run_test(tailnet, test, &openings) {
                    Ok(errors) => errors,
                    Err(unreadable) => vec![unreadable],
                };
                (!errors.is_empty()).then(|| FailedTest {
                    src: test.src.clone(),
                    errors,
                })
            })
            .collect();
        if failed.is_empty() {
            Ok(())
        } else {
            Err(TestsFailed(failed))
        }
    }

    /// The expectations of `test` that do not hold, or why the entry
    /// cannot be read. Of several things wrong with an entry only the
    /// first is reported.
    fn run_test(
        &self,
        tailnet: Tailnet<'_>,
        test: &PolicyTest,
        openings: &[Opening],
    ) -> Result<Vec<String>, String> {
        let source = self.test_source(tailnet, &test.src)?;
        if test.accept.is_empty() && test.deny.is_empty() {
            return Err(
                "must have at least one test destination in Allow or Deny (of form \
                        ip:port or host:port)"
                    .to_owned(),
            );
        }
        let accept = self.test_destinations(tailnet, &test.accept)?;
        let deny = self.test_destinations(tailnet, &test.deny)?;

        let (protos, label): (&[u8], &str) = match &test.proto {
            // Unset means TCP, which is what Tailscale names in its
            // answer. Headscale lets UDP or ICMP access satisfy such a
            // test too; no capture shows Tailscale doing so, and a test
            // that passes because ping is open would mislead its author.
            None => (&[TCP], "tcp"),
            Some(written) => match parse_proto(written) {
                Ok(Some(TCP)) => (&[TCP], written),
                Ok(Some(UDP)) => (&[UDP], written),
                Ok(Some(SCTP)) => (&[SCTP], written),
                _ => {
                    return Err(format!(
                        "protocol {written:?} cannot be tested: a test names a port, so its \
                         protocol is tcp, udp or sctp"
                    ));
                }
            },
        };

        // Address by address: a source is never a range, and neighbouring
        // devices must not answer for each other.
        let sources: Vec<IpNet> = source.addrs().map(IpNet::from).collect();
        let reaches = |source: IpNet, target: &IpSet, port: u16| {
            openings
                .iter()
                .any(|opening| opening.lets(source, target, port, protos))
        };
        let mut errors = Vec::new();
        let mut report = |dst: &Destination<'_>, want: &str, got: &str| {
            errors.push(format!(
                "address {:?} (protocol {label:?}): want: {want}, got: {got}",
                dst.written
            ));
        };
        for dst in &accept {
            let targets = per_device(tailnet, &dst.addresses);
            // Nobody to connect, or nothing to connect to, is not a
            // connection that worked.
            let accepted = !sources.is_empty()
                && !targets.is_empty()
                && sources.iter().all(|source| {
                    targets
                        .iter()
                        .all(|target| reaches(*source, target, dst.port))
                });
            if !accepted {
                report(dst, "Accept", "Drop");
            }
        }
        for dst in &deny {
            let accepted = !sources.is_empty()
                && !dst.addresses.is_empty()
                && sources
                    .iter()
                    .all(|source| reaches(*source, &dst.addresses, dst.port));
            if accepted {
                report(dst, "Drop", "Accept");
            }
        }
        Ok(errors)
    }

    /// The addresses a test's `src` stands for. A test follows one kind of
    /// sender, so a source that takes in unrelated devices or a range of
    /// addresses is refused.
    fn test_source(&self, tailnet: Tailnet<'_>, src: &str) -> Result<IpSet, String> {
        match Alias::parse(src.trim()) {
            Ok(Alias::Wildcard | Alias::AutoGroup(_)) | Err(_) => Err(unknown(src)),
            Ok(alias) => self.named_by(tailnet, &alias, src),
        }
    }

    fn test_destinations<'t>(
        &self,
        tailnet: Tailnet<'_>,
        written: &'t [String],
    ) -> Result<Vec<Destination<'t>>, String> {
        written
            .iter()
            .map(|dst| self.test_destination(tailnet, dst))
            .collect()
    }

    fn test_destination<'t>(
        &self,
        tailnet: Tailnet<'_>,
        dst: &'t str,
    ) -> Result<Destination<'t>, String> {
        let (host, port) = host_and_port(dst)?;
        if host.contains('/') {
            return Err(unknown(host));
        }
        let alias = Alias::parse(host).map_err(|_| unknown(host))?;
        Ok(Destination {
            written: dst,
            addresses: self.named_by(tailnet, &alias, host)?,
            port,
        })
    }

    /// The addresses of the devices `alias` names. Refuses a range of
    /// addresses and a host or tag the policy does not define. A user or
    /// group nobody belongs to is no error: it names no device, and a test
    /// about it finds no connection.
    fn named_by(
        &self,
        tailnet: Tailnet<'_>,
        alias: &Alias,
        written: &str,
    ) -> Result<IpSet, String> {
        let one_address = |net: &IpNet| net.prefix_len() == net.max_prefix_len();
        match alias {
            Alias::Prefix(net) if !one_address(net) => Err(unknown(written)),
            Alias::Host(host) if !self.hosts.get(host).is_some_and(one_address) => {
                Err(unknown(written))
            }
            Alias::Tag(tag) if !self.tag_owners.contains_key(tag) => {
                Err(format!("user or host is invalid: tag not found: {tag:?}"))
            }
            _ => Ok(self.resolve(tailnet, alias).set),
        }
    }
}

impl Policy {
    /// A tailnet made up from the policy alone, to run its tests in when
    /// the real one is out of reach: every user the policy names, with one
    /// device each, and one device for every tag. Their addresses are in
    /// no range the policy writes out, unless that range takes in the
    /// whole tailnet or the policy leaves too few others.
    ///
    /// Tests that pass here can still fail on a real tailnet, where a user
    /// may have no device or a tag several.
    pub fn stand_in_tailnet(&self) -> (Vec<PolicyUser>, Vec<PolicyNode>) {
        let mut names = BTreeSet::new();
        let mut written: Vec<IpNet> = Vec::new();
        self.each_alias(&mut |alias| match alias {
            Alias::User(name) => {
                names.insert(name.clone());
            }
            Alias::Prefix(net) => written.push(*net),
            _ => {}
        });
        names.extend(self.groups.values().flatten().cloned());
        for owner in self.tag_owners.values().flatten() {
            if let Owner::User(name) = owner {
                names.insert(name.clone());
            }
        }
        written.extend(self.hosts.values());

        // `alice@` and `alice@local` are one user, not two. An address
        // is a user at a provider, and with `@local` after it a local one
        // from before names were limited: two users. An identity written
        // out (`https://idp.example#subject`) is a provider's user,
        // whatever the subject ends in.
        let is_identity = ProviderIdentity::is_written_out;
        // No provider's address in `@LOCAL` counts either, as in
        // `User::vouched_email`.
        let in_local = |name: &str| {
            (name.rsplit_once('@'))
                .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(ProviderIdentity::LOCAL))
        };
        let users: BTreeMap<String, bool> = names
            .into_iter()
            .map(|name| match without_local(&name) {
                Some(bare) if !bare.contains('@') => (bare.to_owned(), true),
                Some(_) => (name, true),
                None => {
                    let local = !name.contains('@') && !is_identity(&name);
                    (name, local)
                }
            })
            .collect();
        let users: Vec<PolicyUser> = (1..)
            .zip(users)
            .map(|(id, (name, local))| PolicyUser {
                id,
                email: (!local && !is_identity(&name) && !in_local(&name)).then(|| name.clone()),
                name,
                local,
                // Users the policy only names hold no role.
                role: rustscale_types::Role::Member,
            })
            .collect();
        // From the start of Tailscale's ranges, past whatever the policy
        // names.
        let mut ranges = TAILNET_RANGES.map(|range| StandInRange::new(range, &written));
        let mut addresses = || -> Vec<IpAddr> {
            ranges
                .iter_mut()
                .filter_map(StandInRange::next_address)
                .collect()
        };
        let mut nodes = Vec::new();
        for user in &users {
            nodes.push(PolicyNode {
                id: nodes.len() as u64 + 1,
                user: Some(user.id),
                tags: BTreeSet::new(),
                zone: None,
                ips: addresses(),
                approved_routes: Vec::new(),
            });
        }
        for tag in self.tag_owners.keys() {
            nodes.push(PolicyNode {
                id: nodes.len() as u64 + 1,
                user: None,
                tags: BTreeSet::from([tag.clone()]),
                zone: None,
                ips: addresses(),
                approved_routes: Vec::new(),
            });
        }
        (users, nodes)
    }

    /// Whether the outcome of the policy's tests depends on which devices
    /// are in which DNS zone, because a rule or a test names one, or a rule
    /// the source's own. The policy does not tell, so no made-up tailnet
    /// can answer for the real one:
    /// [`AclPolicyEngine`](crate::AclPolicyEngine) then leaves the tests to
    /// the server.
    pub fn tests_depend_on_zones(&self) -> bool {
        let mut named = false;
        self.each_alias(&mut |alias| named |= matches!(alias, Alias::Zone(_)));
        // A test cannot name the source's own zone, and is refused for it
        // when it is run.
        let own_zone = Alias::AutoGroup(AutoGroup::SelfZone);
        self.each_rule_alias(&mut |alias| named |= *alias == own_zone);
        named && !(self.tests.is_empty() && self.ssh_tests.is_empty())
    }

    /// The DNS zones the policy names, in its rules, attributes and tests.
    pub fn zones(&self) -> BTreeSet<String> {
        let mut zones = BTreeSet::new();
        let mut see = |alias: &Alias| {
            if let Alias::Zone(zone) = alias {
                zones.insert(zone.clone());
            }
        };
        self.each_alias(&mut see);
        let attributes = self.node_attrs.iter();
        attributes.flat_map(|entry| &entry.targets).for_each(see);
        zones
    }

    /// Shows `see` whatever the rules and the policy's tests name.
    fn each_alias(&self, see: &mut dyn FnMut(&Alias)) {
        self.each_rule_alias(see);
        for test in &self.ssh_tests {
            for written in std::iter::once(&test.src).chain(&test.dst) {
                if let Ok(alias) = Alias::parse(written) {
                    see(&alias);
                }
            }
        }
        for test in &self.tests {
            if let Ok(alias) = Alias::parse(test.src.trim()) {
                see(&alias);
            }
            for dst in test.accept.iter().chain(&test.deny) {
                if let Ok((host, _)) = host_and_port(dst)
                    && let Ok(alias) = Alias::parse(host)
                {
                    see(&alias);
                }
            }
        }
    }

    /// Shows `see` whatever the rules name.
    fn each_rule_alias(&self, see: &mut dyn FnMut(&Alias)) {
        for acl in &self.acls {
            acl.sources.iter().for_each(&mut *see);
            acl.destinations.iter().for_each(|dst| see(&dst.alias));
        }
        for grant in &self.grants {
            grant.sources.iter().for_each(&mut *see);
            grant.destinations.iter().for_each(&mut *see);
        }
        for rule in &self.ssh {
            rule.sources.iter().for_each(&mut *see);
            rule.destinations.iter().for_each(&mut *see);
        }
    }
}

/// The ranges tailnet addresses come from, one for each address family.
const TAILNET_RANGES: [IpNet; 2] = [
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10)),
    IpNet::V6(Ipv6Net::new_assert(
        Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0),
        48,
    )),
];

/// Hands out the addresses of one family to the devices of
/// [`Policy::stand_in_tailnet`].
struct StandInRange {
    range: IpNet,
    /// What the policy names and what was handed out.
    avoided: IpSet,
    /// The same without the ranges the policy names, for when those leave
    /// no address over.
    taken: IpSet,
}

impl StandInRange {
    fn new(range: IpNet, written: &[IpNet]) -> Self {
        let mut avoided = IpSet::new();
        let mut taken = IpSet::new();
        // A range that takes in the whole tailnet is meant to have every
        // device in it.
        for net in written.iter().filter(|net| !net.contains(&range)) {
            avoided.add_net(*net);
            if net.prefix_len() == net.max_prefix_len() {
                taken.add_net(*net);
            }
        }
        Self {
            range,
            avoided,
            taken,
        }
    }

    /// `None` when the policy names every single address of the range.
    fn next_address(&mut self) -> Option<IpAddr> {
        let address = (self.avoided.first_free_in(self.range))
            .or_else(|| self.taken.first_free_in(self.range))?;
        self.avoided.add_addr(address);
        self.taken.add_addr(address);
        Some(address)
    }
}

/// `destination` split by device: each device's own addresses in it
/// together, then whatever belongs to no device.
fn per_device(tailnet: Tailnet<'_>, destination: &IpSet) -> Vec<IpSet> {
    let mut targets = Vec::new();
    let mut rest = destination.clone();
    for node in tailnet.nodes {
        let mut own = IpSet::new();
        for ip in node.ips.iter().filter(|ip| destination.contains(**ip)) {
            own.add_addr(*ip);
            rest.remove_net(IpNet::from(*ip));
        }
        if !own.is_empty() {
            targets.push(own);
        }
    }
    if !rest.is_empty() {
        targets.push(rest);
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(id: u64, name: &str) -> PolicyUser {
        PolicyUser {
            id,
            name: name.to_owned(),
            local: true,
            email: None,
            role: rustscale_types::Role::Member,
        }
    }

    fn node(id: u64, user: u64, tags: &[&str]) -> PolicyNode {
        PolicyNode {
            id,
            user: Some(user),
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            ips: vec![
                format!("100.64.0.{id}").parse().unwrap(),
                format!("fd7a:115c:a1e0::{id}").parse().unwrap(),
            ],
            approved_routes: Vec::new(),
            zone: None,
        }
    }

    /// Alice has devices 1 and 2, bob device 3; 4 and 5 are web servers.
    fn run(rules: &str, tests: &str) -> Vec<(String, Vec<String>)> {
        let policy = Policy::parse(&format!(
            r#"{{
                "groups": {{"group:staff": ["alice@", "bob@"], "group:nobody": []}},
                "hosts": {{"db": "100.64.0.4", "office": "10.0.0.0/8"}},
                "tagOwners": {{"tag:web": ["alice@"], "tag:unused": ["alice@"]}},
                {rules},
                "tests": {tests},
            }}"#
        ))
        .unwrap();
        let users = [user(1, "alice"), user(2, "bob")];
        let nodes = [
            node(1, 1, &[]),
            node(2, 1, &[]),
            node(3, 2, &[]),
            node(4, 1, &["tag:web"]),
            node(5, 1, &["tag:web"]),
        ];
        match policy.run_tests(Tailnet {
            users: &users,
            nodes: &nodes,
        }) {
            Ok(()) => Vec::new(),
            Err(failed) => failed
                .0
                .into_iter()
                .map(|test| (test.src, test.errors))
                .collect(),
        }
    }

    const ALICE_TO_WEB: &str =
        r#""acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web:443"]}]"#;

    fn drop_of(dst: &str) -> String {
        format!("address {dst:?} (protocol \"tcp\"): want: Accept, got: Drop")
    }

    #[test]
    fn expectations_that_hold_pass() {
        let passed = run(
            ALICE_TO_WEB,
            r#"[
                {"src": "alice@", "accept": ["tag:web:443", "100.64.0.4:443", "db:443"],
                 "deny": ["tag:web:22", "bob@:443"]},
                {"src": "bob@", "deny": ["tag:web:443"]},
                {"src": "100.64.0.1", "proto": "tcp", "accept": ["[fd7a:115c:a1e0::4]:443"]},
            ]"#,
        );
        assert_eq!(passed, []);
    }

    #[test]
    fn every_failed_expectation_of_an_entry_is_reported() {
        let failed = run(
            ALICE_TO_WEB,
            r#"[
                {"src": "alice@", "accept": ["tag:web:22", "tag:web:443", "tag:web:80"],
                 "deny": ["tag:web:443"]},
                {"src": "alice@", "accept": ["tag:web:443"]},
                {"src": "bob@", "accept": ["tag:web:443"]},
            ]"#,
        );
        assert_eq!(
            failed,
            [
                (
                    "alice@".to_owned(),
                    vec![
                        drop_of("tag:web:22"),
                        drop_of("tag:web:80"),
                        "address \"tag:web:443\" (protocol \"tcp\"): want: Drop, got: Accept"
                            .to_owned(),
                    ]
                ),
                ("bob@".to_owned(), vec![drop_of("tag:web:443")]),
            ]
        );
    }

    #[test]
    fn an_accept_needs_every_source_device_to_reach_every_destination_device() {
        // Only one of the two web servers is open.
        let one_server =
            r#""acls": [{"action": "accept", "src": ["alice@"], "dst": ["100.64.0.4:443"]}]"#;
        assert_eq!(
            run(
                one_server,
                r#"[{"src": "alice@", "accept": ["tag:web:443"]}]"#
            ),
            [("alice@".to_owned(), vec![drop_of("tag:web:443")])]
        );
        // Only alice of the group gets in.
        assert_eq!(
            run(
                ALICE_TO_WEB,
                r#"[{"src": "group:staff", "accept": ["tag:web:443"]}]"#
            ),
            [("group:staff".to_owned(), vec![drop_of("tag:web:443")])]
        );
        // Neither is a denial: something does get through.
        assert_eq!(
            run(
                one_server,
                r#"[{"src": "alice@", "deny": ["tag:web:443"]}]"#
            )
            .len(),
            1
        );
        assert_eq!(
            run(
                ALICE_TO_WEB,
                r#"[{"src": "group:staff", "deny": ["tag:web:443"]}]"#
            ),
            []
        );
    }

    #[test]
    fn names_without_devices_connect_to_nothing() {
        let failed = run(
            r#""acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]"#,
            r#"[
                {"src": "carol@", "accept": ["tag:web:443"], "deny": ["tag:web:443"]},
                {"src": "group:nobody", "accept": ["tag:web:443"]},
                {"src": "alice@", "accept": ["tag:unused:443"], "deny": ["carol@:443"]},
            ]"#,
        );
        assert_eq!(
            failed,
            [
                ("carol@".to_owned(), vec![drop_of("tag:web:443")]),
                ("group:nobody".to_owned(), vec![drop_of("tag:web:443")]),
                ("alice@".to_owned(), vec![drop_of("tag:unused:443")]),
            ]
        );
    }

    #[test]
    fn the_protocol_is_part_of_the_question() {
        let udp_only = r#""acls": [{"action": "accept", "proto": "udp", "src": ["alice@"], "dst": ["tag:web:53"]}]"#;
        assert_eq!(
            run(
                udp_only,
                r#"[
                    {"src": "alice@", "deny": ["tag:web:53"]},
                    {"src": "alice@", "proto": "udp", "accept": ["tag:web:53"]},
                    {"src": "alice@", "proto": "17", "accept": ["tag:web:53"]},
                    {"src": "alice@", "proto": "tcp", "deny": ["tag:web:53"]},
                ]"#
            ),
            []
        );
        assert_eq!(
            run(
                udp_only,
                r#"[{"src": "alice@", "proto": "6", "accept": ["tag:web:53"]}]"#
            ),
            [(
                "alice@".to_owned(),
                vec!["address \"tag:web:53\" (protocol \"6\"): want: Accept, got: Drop".to_owned()]
            )]
        );
    }

    #[test]
    fn a_test_without_a_protocol_is_about_tcp() {
        // Only ping is open.
        let ping = r#""acls": [{"action": "accept", "proto": "icmp", "src": ["alice@"], "dst": ["tag:web:*"]}]"#;
        assert_eq!(
            run(ping, r#"[{"src": "alice@", "accept": ["tag:web:22"]}]"#),
            [("alice@".to_owned(), vec![drop_of("tag:web:22")])]
        );
        // A rule without a protocol opens TCP.
        assert_eq!(
            run(
                ALICE_TO_WEB,
                r#"[{"src": "alice@", "accept": ["tag:web:443"]}]"#
            ),
            []
        );
    }

    #[test]
    fn an_entry_that_cannot_be_read_fails_with_the_reason() {
        let unknown = |name: &str| unknown(name);
        let cases: &[(&str, String)] = &[
            (r#"{"src": "*", "accept": ["db:22"]}"#, unknown("*")),
            (r#"{"accept": ["db:22"]}"#, unknown("")),
            (
                r#"{"src": "autogroup:member", "accept": ["db:22"]}"#,
                unknown("autogroup:member"),
            ),
            (
                r#"{"src": "100.64.0.0/24", "accept": ["db:22"]}"#,
                unknown("100.64.0.0/24"),
            ),
            (
                r#"{"src": "office", "accept": ["db:22"]}"#,
                unknown("office"),
            ),
            (
                r#"{"src": "nowhere", "accept": ["db:22"]}"#,
                unknown("nowhere"),
            ),
            (
                r#"{"src": "tag:missing", "accept": ["db:22"]}"#,
                "user or host is invalid: tag not found: \"tag:missing\"".to_owned(),
            ),
            (
                r#"{"src": "alice@"}"#,
                "must have at least one test destination in Allow or Deny (of form ip:port or \
                 host:port)"
                    .to_owned(),
            ),
            (
                r#"{"src": "alice@", "accept": ["office:22"]}"#,
                unknown("office"),
            ),
            (
                r#"{"src": "alice@", "deny": ["10.0.0.0/8:22"]}"#,
                unknown("10.0.0.0/8"),
            ),
            (
                r#"{"src": "alice@", "accept": ["tag:missing:22"]}"#,
                "user or host is invalid: tag not found: \"tag:missing\"".to_owned(),
            ),
            (
                r#"{"src": "alice@", "accept": ["db:22-23"]}"#,
                "address db:22-23: invalid port \"22-23\"".to_owned(),
            ),
            (
                r#"{"src": "alice@", "accept": ["db:*"]}"#,
                "address db:*: invalid port \"*\"".to_owned(),
            ),
            (
                r#"{"src": "alice@", "accept": ["db:70000"]}"#,
                "address db:70000: invalid port \"70000\"".to_owned(),
            ),
            (
                r#"{"src": "alice@", "accept": ["db"]}"#,
                "address db: missing port in address".to_owned(),
            ),
            (
                r#"{"src": "alice@", "accept": ["autogroup:internet:443"]}"#,
                "address autogroup:internet:443: too many colons in address".to_owned(),
            ),
            (
                r#"{"src": "alice@", "proto": "icmp", "accept": ["db:22"]}"#,
                "protocol \"icmp\" cannot be tested: a test names a port, so its protocol is \
                 tcp, udp or sctp"
                    .to_owned(),
            ),
            // Only the first thing wrong is reported.
            (r#"{"src": "*", "accept": ["db:*", "db"]}"#, unknown("*")),
        ];
        for (entry, reason) in cases {
            let failed = run(ALICE_TO_WEB, &format!("[{entry}]"));
            assert_eq!(failed.len(), 1, "{entry}");
            assert_eq!(failed[0].1, std::slice::from_ref(reason), "{entry}");
        }
    }

    #[test]
    fn a_failure_reads_as_one_line_per_expectation() {
        let failed = TestsFailed(vec![
            FailedTest {
                src: "alice@".to_owned(),
                errors: vec!["first".to_owned(), "second".to_owned()],
            },
            FailedTest {
                src: "bob@".to_owned(),
                errors: vec!["third".to_owned()],
            },
        ]);
        assert_eq!(
            failed.to_string(),
            "test(s) failed\nalice@: first\nalice@: second\nbob@: third"
        );
    }

    #[test]
    fn the_stand_in_tailnet_has_a_device_for_every_user_and_tag_the_policy_names() {
        let policy = Policy::parse(
            r#"{
                "groups": {"group:staff": ["carol@"]},
                "hosts": {"first": "100.64.0.1"},
                "tagOwners": {"tag:web": ["dave@example.com"]},
                "acls": [{"action": "accept", "src": ["alice@", "100.64.0.2"], "dst": ["bob@:22"]}],
                "tests": [{"src": "erin@", "accept": ["frank@:22"]}],
            }"#,
        )
        .unwrap();
        let (users, nodes) = policy.stand_in_tailnet();
        let names: Vec<&str> = users.iter().map(|user| user.name.as_str()).collect();
        assert_eq!(
            names,
            ["alice", "bob", "carol", "dave@example.com", "erin", "frank"]
        );
        assert_eq!(users[3].email.as_deref(), Some("dave@example.com"));
        assert_eq!(nodes.len(), 7);
        assert!(nodes[6].tags.contains("tag:web") && nodes[6].user.is_none());
        // Addresses the policy writes out are left alone.
        assert_eq!(nodes[0].ips[0].to_string(), "100.64.0.3");
        assert_eq!(nodes[0].ips[1].to_string(), "fd7a:115c:a1e0::1");
        assert_eq!(nodes[6].ips[0].to_string(), "100.64.0.9");
    }

    /// The addresses of the made-up devices of a policy with these hosts
    /// and three tags.
    fn stand_in_addresses(hosts: &str) -> Vec<Vec<String>> {
        let policy = Policy::parse(&format!(
            r#"{{"hosts": {{{hosts}}}, "tagOwners": {{"tag:a": [], "tag:b": [], "tag:c": []}}}}"#
        ))
        .unwrap();
        let (_, nodes) = policy.stand_in_tailnet();
        (nodes.iter())
            .map(|node| node.ips.iter().map(IpAddr::to_string).collect())
            .collect()
    }

    #[test]
    fn made_up_devices_stay_in_the_tailnet_whatever_ranges_the_policy_names() {
        let from_the_start = [
            ["100.64.0.1", "fd7a:115c:a1e0::1"],
            ["100.64.0.2", "fd7a:115c:a1e0::2"],
            ["100.64.0.3", "fd7a:115c:a1e0::3"],
        ];
        // Ranges that take in the whole tailnet have every device in them.
        for hosts in [
            "",
            r#""v4": "100.64.0.0/10""#,
            r#""v6": "fd7a:115c:a1e0::/48""#,
            r#""v4": "0.0.0.0/0", "v6": "::/0""#,
            // Together they leave nothing else.
            r#""low": "100.64.0.0/11", "high": "100.96.0.0/11""#,
        ] {
            assert_eq!(stand_in_addresses(hosts), from_the_start, "{hosts}");
        }
        // Any other range is left alone, in one family without the other.
        assert_eq!(
            stand_in_addresses(r#""v4": "100.64.0.0/11", "v6": "fd7a:115c:a1e0::/49""#)[0],
            ["100.96.0.0", "fd7a:115c:a1e0:8000::"]
        );
        assert_eq!(
            stand_in_addresses(r#""v4": "100.64.0.0/24""#)[2],
            ["100.64.1.2", "fd7a:115c:a1e0::3"]
        );
        // Together with the one address these leave none free. The devices
        // are put in the ranges, but not on the address.
        let nearly_all: Vec<String> = (11..=31)
            .map(|len| {
                let net = format!("100.64.0.0/{len}").parse::<Ipv4Net>().unwrap();
                let upper = u32::from(net.network()) + (1 << (32 - len));
                format!(r#""n{len}": "{}/{len}""#, Ipv4Addr::from(upper))
            })
            .chain([r#""one": "100.64.0.1""#.to_owned()])
            .collect();
        assert_eq!(
            (stand_in_addresses(&nearly_all.join(",")).iter())
                .map(|ips| ips[0].as_str())
                .collect::<Vec<_>>(),
            ["100.64.0.2", "100.64.0.3", "100.64.0.4"]
        );
    }

    #[test]
    fn tests_checked_alone_hold_when_the_policy_names_the_tailnets_ranges() {
        for (whole, inside) in [
            ("100.64.0.0/10", "100.64.9.9"),
            ("fd7a:115c:a1e0::/48", "[fd7a:115c:a1e0::9:9]"),
        ] {
            // The second rule is for sources in the tailnet's own ranges.
            let policy = Policy::parse(&format!(
                r#"{{
                    "tagOwners": {{"tag:a": []}},
                    "acls": [{{"action": "accept", "src": ["alice@"], "dst": ["{whole}:22"]}},
                             {{"action": "accept", "src": ["*"], "dst": ["tag:a:443"]}}],
                    "tests": [{{"src": "alice@", "accept": ["{inside}:22", "tag:a:443"],
                                "deny": ["tag:a:80"]}}],
                }}"#
            ))
            .unwrap();
            let (users, nodes) = policy.stand_in_tailnet();
            let tailnet = Tailnet {
                users: &users,
                nodes: &nodes,
            };
            assert_eq!(policy.run_tests(tailnet), Ok(()), "{whole}");
        }
    }

    #[test]
    fn a_test_can_be_about_sctp() {
        let sctp = r#""acls": [{"action": "accept", "proto": "sctp", "src": ["alice@"], "dst": ["tag:web:5060"]}]"#;
        let tests = r#"[
            {"src": "alice@", "proto": "sctp", "accept": ["tag:web:5060"]},
            {"src": "alice@", "deny": ["tag:web:5060"]},
        ]"#;
        assert_eq!(run(sctp, tests), []);
    }

    #[test]
    fn a_port_is_written_in_digits_alone() {
        assert_eq!(host_and_port("db:80"), Ok(("db", 80)));
        for refused in ["db:+80", "db:", "db:x", "db:65536"] {
            assert!(host_and_port(refused).is_err(), "{refused}");
        }
    }
}

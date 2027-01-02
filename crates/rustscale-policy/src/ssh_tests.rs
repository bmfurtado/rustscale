//! The policy file's `sshTests` section: SSH logins its author expects the
//! `ssh` rules to allow, refuse, or allow only after a check, verified
//! before the policy is taken into use.
//!
//! How an entry is decided is ported from Headscale's
//! `hscontrol/policy/v2/sshtest.go` (BSD-3-Clause, Copyright (c) Juan Font
//! and the Headscale authors). What is refused and what a failure says
//! follow Tailscale's hosted control plane, as recorded in the captures
//! under `testdata/tailscale/`.

use std::collections::BTreeMap;
use std::net::IpAddr;

use ipnet::IpNet;
use rustscale_types::{SshAction, SshRule};

use crate::checks::FailedTest;
use crate::compile::{PolicyNode, Tailnet};
use crate::model::{Alias, AutoGroup, Policy, PolicyError, invalid};

/// One entry of the `sshTests` section: logins from `src` to every device
/// of `dst`, by the name of the local user asked for.
///
/// Kept as written, so that a failure can name things the way the
/// policy's author did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshTest {
    pub src: String,
    pub dst: Vec<String>,
    /// Local users the source must be able to log in as.
    pub accept: Vec<String>,
    /// Local users the source must not be able to log in as.
    pub deny: Vec<String>,
    /// Local users the source must be able to log in as, and only through
    /// a rule whose action is `check`.
    pub check: Vec<String>,
}

/// What a login from one address as one user comes to on one device.
#[derive(Debug, Clone, Copy, Default)]
struct Reach {
    /// Some rule lets it in.
    any: bool,
    /// A `check` rule lets it in.
    checked: bool,
    /// A rule that asks for no check lets it in.
    plain: bool,
}

/// Whether a rule's user map lets a connection log in as `user`.
fn allows(ssh_users: &BTreeMap<String, String>, user: &str) -> bool {
    if user.is_empty() {
        return false;
    }
    match ssh_users.get(user) {
        Some(local) => !local.is_empty(),
        // `*` stands for every name but root.
        None if user == "root" => false,
        None => ssh_users.get("*").is_some_and(|local| !local.is_empty()),
    }
}

fn reach(rules: &[SshRule], source: IpAddr, user: &str) -> Reach {
    let mut reach = Reach::default();
    for rule in rules {
        if rule.principals.contains(&source) && allows(&rule.ssh_users, user) {
            reach.any = true;
            if rule.action == SshAction::Check {
                reach.checked = true;
            } else {
                reach.plain = true;
            }
        }
    }
    reach
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    Accept,
    Deny,
    Check,
}

impl Want {
    fn word(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Deny => "deny",
            Self::Check => "check",
        }
    }
}

impl Policy {
    /// Refuses `sshTests` entries that cannot be run, in Tailscale's
    /// words where it has been seen refusing them.
    pub(crate) fn validate_ssh_test(&self, test: &SshTest) -> Result<(), PolicyError> {
        let one_address = |net: &IpNet| net.prefix_len() == net.max_prefix_len();
        // A test follows one sender to devices named one by one; a range
        // of addresses, or a host name standing for one, is neither.
        let range = |alias: &Alias| match alias {
            Alias::Wildcard => true,
            Alias::Prefix(net) => !one_address(net),
            Alias::Host(host) => !self.hosts.get(host).is_some_and(one_address),
            _ => false,
        };

        if test.src.is_empty() {
            return invalid("SSH tests entry has no src");
        }
        let src_refused = || {
            invalid(format!(
                "SSH tests src contains disallowed element {:?}",
                test.src
            ))
        };
        match Alias::parse(&test.src) {
            Ok(alias) if range(&alias) => return src_refused(),
            // No capture has an autogroup here. One names unrelated
            // senders, which `tests` refuses as a source too.
            Ok(Alias::AutoGroup(_)) | Err(_) => return src_refused(),
            Ok(Alias::Tag(tag)) if !self.tag_owners.contains_key(&tag) => {
                return invalid(format!("SSH tests src contains unknown tag {tag:?}"));
            }
            Ok(_) => {}
        }

        if test.dst.is_empty() {
            return invalid("SSH tests entry has no dst");
        }
        for dst in &test.dst {
            let refused = || invalid(format!("SSH tests dst contains disallowed element {dst:?}"));
            // Also where a port was added, as in `tag:server:22`.
            if dst.starts_with("tag:") && !self.tag_owners.contains_key(dst) {
                return invalid(format!("SSH tests dst contains unknown tag {dst:?}"));
            }
            match Alias::parse(dst) {
                Ok(alias) if range(&alias) => return refused(),
                Ok(Alias::AutoGroup(AutoGroup::SelfDevices | AutoGroup::Tagged)) => {}
                Ok(Alias::AutoGroup(_)) | Err(_) => return refused(),
                Ok(_) => {}
            }
        }
        Ok(())
    }

    /// Checks the `ssh` rules against the policy's own `sshTests` section
    /// in `tailnet`, and returns the entries that do not hold, in the
    /// order the policy has them.
    ///
    /// An `accept` holds when every device of the source can log in on
    /// every device a destination names, a `deny` when none of them can
    /// on any, and a `check` when every one can through a rule that asks
    /// for a check. A name that stands for no device logs in nowhere and
    /// is logged in to by nobody.
    pub fn run_ssh_tests(&self, tailnet: Tailnet<'_>) -> Vec<FailedTest> {
        if self.ssh_tests.is_empty() {
            return Vec::new();
        }
        let rules = self.compile_ssh(tailnet);
        self.ssh_tests
            .iter()
            .filter_map(|test| {
                let errors = self.run_ssh_test(tailnet, test, &rules);
                (!errors.is_empty()).then(|| FailedTest {
                    src: test.src.clone(),
                    errors,
                })
            })
            .collect()
    }

    fn run_ssh_test(
        &self,
        tailnet: Tailnet<'_>,
        test: &SshTest,
        rules: &BTreeMap<u64, Vec<SshRule>>,
    ) -> Vec<String> {
        if test.accept.is_empty() && test.deny.is_empty() && test.check.is_empty() {
            // Tailscale's sentence, written for `tests` and used for
            // both sections.
            return vec![
                "must have at least one test destination in Allow or Deny (of form ip:port or \
                 host:port)"
                    .to_owned(),
            ];
        }
        // Tailscale refuses such an entry without saying which name it
        // is about.
        if let Some(user) = test.accept.iter().find(|user| test.deny.contains(user)) {
            return vec![format!("ssh user {user:?} is in both accept and deny")];
        }

        // Entries are validated when the policy is read; one that does
        // not parse stands for nothing.
        let source = Alias::parse(&test.src).ok();
        let sources: Vec<IpAddr> = match &source {
            // An address stands for itself, whether a device has it or
            // not.
            Some(alias @ (Alias::Prefix(_) | Alias::Host(_))) => {
                self.resolve(tailnet, alias).set.addrs().collect()
            }
            Some(alias) => {
                let set = self.resolve(tailnet, alias).set;
                tailnet
                    .nodes
                    .iter()
                    .flat_map(|node| &node.ips)
                    .filter(|ip| set.contains(**ip))
                    .copied()
                    .collect()
            }
            None => Vec::new(),
        };
        // `autogroup:self` is the devices of the user the test is about.
        let source_user = match &source {
            Some(Alias::User(name)) => self.user_id(tailnet, name),
            _ => None,
        };

        // What a destination stands for, and what it does for a `deny`.
        // The two differ for a DNS zone alone: no rule opens a person's
        // device to anyone else, so an `accept` or `check` is about its
        // tagged devices and the source's own. That nobody gets in is
        // asked of every device there.
        let destinations: Vec<(&str, Vec<&PolicyNode>, Vec<&PolicyNode>)> = test
            .dst
            .iter()
            .map(|dst| {
                let nodes: Vec<_> = match Alias::parse(dst) {
                    Ok(Alias::AutoGroup(AutoGroup::SelfDevices)) => tailnet
                        .nodes
                        .iter()
                        .filter(|node| source_user.is_some() && node.owner() == source_user)
                        .collect(),
                    Ok(alias) => {
                        let set = self.resolve(tailnet, &alias).set;
                        tailnet
                            .nodes
                            .iter()
                            .filter(|node| node.in_set(&set))
                            .collect()
                    }
                    Err(_) => Vec::new(),
                };
                let mut opened = nodes.clone();
                if dst.starts_with("zone:") {
                    let own =
                        |node: &PolicyNode| source_user.is_some() && node.owner() == source_user;
                    opened.retain(|node| !node.tags.is_empty() || own(node));
                }
                (dst.as_str(), opened, nodes)
            })
            .collect();

        // What the source gets instead when `want` does not hold.
        let instead = |want: Want, user: &str, nodes: &[&PolicyNode]| -> Option<&'static str> {
            if sources.is_empty() || nodes.is_empty() {
                return (want != Want::Deny).then_some("deny");
            }
            let mut got = None;
            // Whether everything that let a refused login in asks for a
            // check.
            let mut only_checked = true;
            for node in nodes {
                let rules = rules.get(&node.id).map(Vec::as_slice).unwrap_or_default();
                for source in &sources {
                    let reach = reach(rules, *source, user);
                    match want {
                        Want::Accept if !reach.any => return Some("deny"),
                        Want::Check if !reach.any => return Some("deny"),
                        Want::Check if !reach.checked => got = Some("accept"),
                        Want::Deny if reach.any => {
                            only_checked &= reach.checked && !reach.plain;
                            got = Some("accept");
                        }
                        _ => {}
                    }
                }
            }
            match got {
                Some(_) if want == Want::Deny && only_checked => Some("check"),
                got => got,
            }
        };

        let mut errors = Vec::new();
        for (users, want) in [
            (&test.accept, Want::Accept),
            (&test.deny, Want::Deny),
            (&test.check, Want::Check),
        ] {
            // One line for every name as often as it is listed, as
            // Tailscale answers.
            for user in users {
                for (dst, opened, all) in &destinations {
                    let nodes = if want == Want::Deny { all } else { opened };
                    if let Some(got) = instead(want, user, nodes) {
                        errors.push(format!(
                            "src {:?}, dst {dst:?}, ssh user {user:?}: want: {:?} got: {got:?}",
                            test.src,
                            want.word()
                        ));
                    }
                }
            }
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::compile::PolicyUser;

    fn user(id: u64, name: &str) -> PolicyUser {
        PolicyUser {
            id,
            name: name.to_owned(),
            local: true,
            email: None,
            role: rustscale_types::Role::Member,
        }
    }

    fn node(id: u64, owner: u64, tags: &[&str]) -> PolicyNode {
        PolicyNode {
            id,
            user: Some(owner),
            tags: tags
                .iter()
                .map(|t| (*t).to_owned())
                .collect::<BTreeSet<_>>(),
            ips: vec![
                format!("100.64.0.{id}").parse().unwrap(),
                format!("fd7a:115c:a1e0::{id}").parse().unwrap(),
            ],
            approved_routes: Vec::new(),
            zone: None,
        }
    }

    fn policy(ssh: &str, tests: &str) -> Result<Policy, PolicyError> {
        Policy::parse(&format!(
            r#"{{
                "groups": {{"group:staff": ["alice@", "bob@"]}},
                "hosts": {{"db": "100.64.0.4", "office": "10.0.0.0/8"}},
                "tagOwners": {{"tag:web": ["alice@"], "tag:unused": ["alice@"]}},
                "ssh": {ssh},
                "sshTests": {tests},
            }}"#
        ))
    }

    /// Alice has devices 1 and 2, bob device 3; 4 and 5 are web servers.
    fn run(ssh: &str, tests: &str) -> Vec<(String, Vec<String>)> {
        let users = [user(1, "alice"), user(2, "bob")];
        let nodes = [
            node(1, 1, &[]),
            node(2, 1, &[]),
            node(3, 2, &[]),
            node(4, 1, &["tag:web"]),
            node(5, 1, &["tag:web"]),
        ];
        policy(ssh, tests)
            .unwrap()
            .run_ssh_tests(Tailnet {
                users: &users,
                nodes: &nodes,
            })
            .into_iter()
            .map(|test| (test.src, test.errors))
            .collect()
    }

    fn line(src: &str, dst: &str, user: &str, want: &str, got: &str) -> String {
        format!("src {src:?}, dst {dst:?}, ssh user {user:?}: want: {want:?} got: {got:?}")
    }

    const ALICE_TO_WEB: &str = r#"[{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
        "users": ["root", "autogroup:nonroot"]}]"#;
    const OWN_DEVICES: &str = r#"[{"action": "accept", "src": ["autogroup:member"],
        "dst": ["autogroup:self"], "users": ["autogroup:nonroot"]}]"#;
    const CHECKED: &str = r#"[{"action": "check", "src": ["alice@"], "dst": ["tag:web"],
        "users": ["root"]}]"#;

    #[test]
    fn expectations_that_hold_pass() {
        assert_eq!(
            run(
                ALICE_TO_WEB,
                r#"[
                    {"src": "alice@", "dst": ["tag:web", "db", "100.64.0.5"],
                     "accept": ["root", "ubuntu"]},
                    {"src": "bob@", "dst": ["tag:web"], "deny": ["root", "ubuntu"]},
                    {"src": "alice@", "dst": ["bob@", "tag:unused"], "deny": ["root"]},
                    {"src": "100.64.0.1", "dst": ["tag:web"], "accept": ["root"]},
                    {"src": "100.64.0.3", "dst": ["tag:web"], "deny": ["root"]},
                ]"#
            ),
            []
        );
    }

    #[test]
    fn every_failed_expectation_is_reported_by_name_and_destination() {
        let failed = run(
            r#"[{"action": "accept", "src": ["alice@"], "dst": ["tag:web"], "users": ["root"]}]"#,
            r#"[
                {"src": "alice@", "dst": ["tag:web", "db"], "accept": ["ubuntu", "ubuntu"],
                 "deny": ["root"]},
                {"src": "alice@", "dst": ["tag:web"], "accept": ["root"]},
                {"src": "bob@", "dst": ["tag:web"], "accept": ["root"], "deny": ["ubuntu"]},
            ]"#,
        );
        assert_eq!(
            failed,
            [
                (
                    "alice@".to_owned(),
                    vec![
                        line("alice@", "tag:web", "ubuntu", "accept", "deny"),
                        line("alice@", "db", "ubuntu", "accept", "deny"),
                        line("alice@", "tag:web", "ubuntu", "accept", "deny"),
                        line("alice@", "db", "ubuntu", "accept", "deny"),
                        line("alice@", "tag:web", "root", "deny", "accept"),
                        line("alice@", "db", "root", "deny", "accept"),
                    ]
                ),
                (
                    "bob@".to_owned(),
                    vec![line("bob@", "tag:web", "root", "accept", "deny")]
                ),
            ]
        );
    }

    #[test]
    fn an_accept_needs_every_source_device_on_every_destination_device() {
        // Alice gets on her own devices, not on bob's.
        let own =
            r#"[{"action": "accept", "src": ["alice@"], "dst": ["alice@"], "users": ["root"]}]"#;
        assert_eq!(
            run(
                own,
                r#"[{"src": "alice@", "dst": ["group:staff"], "accept": ["root"]}]"#
            ),
            [(
                "alice@".to_owned(),
                vec![line("alice@", "group:staff", "root", "accept", "deny")]
            )]
        );
        // And that is no denial either: a login gets through.
        assert_eq!(
            run(
                own,
                r#"[{"src": "alice@", "dst": ["group:staff"], "deny": ["root"]}]"#
            ),
            [(
                "alice@".to_owned(),
                vec![line("alice@", "group:staff", "root", "deny", "accept")]
            )]
        );
        // Only alice of the group gets in.
        let failed = run(
            ALICE_TO_WEB,
            r#"[{"src": "group:staff", "dst": ["tag:web"], "accept": ["root"]},
                {"src": "group:staff", "dst": ["tag:web"], "deny": ["root"]}]"#,
        );
        assert_eq!(failed.len(), 2);
    }

    #[test]
    fn root_and_the_empty_name_are_never_covered_by_nonroot() {
        let nonroot = r#"[{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
            "users": ["autogroup:nonroot"]}]"#;
        assert_eq!(
            run(
                nonroot,
                r#"[{"src": "alice@", "dst": ["tag:web"], "accept": ["ubuntu"],
                     "deny": ["root", "", "0"]}]"#
            ),
            []
        );
        assert_eq!(
            run(
                nonroot,
                r#"[{"src": "alice@", "dst": ["tag:web"], "accept": [""]}]"#
            ),
            [(
                "alice@".to_owned(),
                vec![line("alice@", "tag:web", "", "accept", "deny")]
            )]
        );
    }

    #[test]
    fn a_users_own_devices_are_reached_only_by_that_user() {
        assert_eq!(
            run(
                OWN_DEVICES,
                r#"[
                    {"src": "alice@", "dst": ["autogroup:self", "alice@"], "accept": ["ubuntu"],
                     "deny": ["root"]},
                    {"src": "alice@", "dst": ["bob@", "tag:web"], "deny": ["ubuntu"]},
                    {"src": "tag:web", "dst": ["autogroup:self"], "deny": ["ubuntu"]},
                ]"#
            ),
            []
        );
        // A tag has no devices of its own to log in to.
        assert_eq!(
            run(
                OWN_DEVICES,
                r#"[{"src": "tag:web", "dst": ["autogroup:self"], "accept": ["ubuntu"]}]"#
            ),
            [(
                "tag:web".to_owned(),
                vec![line(
                    "tag:web",
                    "autogroup:self",
                    "ubuntu",
                    "accept",
                    "deny"
                )]
            )]
        );
    }

    #[test]
    fn a_check_holds_only_through_a_rule_that_asks_for_one() {
        assert_eq!(
            run(
                CHECKED,
                r#"[{"src": "alice@", "dst": ["tag:web"], "check": ["root"], "accept": ["root"]}]"#
            ),
            []
        );
        assert_eq!(
            run(
                ALICE_TO_WEB,
                r#"[{"src": "alice@", "dst": ["tag:web"], "check": ["root"]},
                    {"src": "bob@", "dst": ["tag:web"], "check": ["root"]}]"#
            ),
            [
                (
                    "alice@".to_owned(),
                    vec![line("alice@", "tag:web", "root", "check", "accept")]
                ),
                (
                    "bob@".to_owned(),
                    vec![line("bob@", "tag:web", "root", "check", "deny")]
                ),
            ]
        );
        // A denial that fails says when a check stands in the way.
        assert_eq!(
            run(
                CHECKED,
                r#"[{"src": "alice@", "dst": ["tag:web"], "deny": ["root"]}]"#
            ),
            [(
                "alice@".to_owned(),
                vec![line("alice@", "tag:web", "root", "deny", "check")]
            )]
        );
    }

    #[test]
    fn names_without_devices_log_in_nowhere() {
        assert_eq!(
            run(
                r#"[{"action": "accept", "src": ["autogroup:member"],
                     "dst": ["tag:web", "tag:unused"], "users": ["root"]}]"#,
                r#"[
                    {"src": "carol@", "dst": ["tag:web"], "deny": ["root"]},
                    {"src": "alice@", "dst": ["tag:unused", "100.64.0.99"], "deny": ["root"]},
                    {"src": "100.64.0.99", "dst": ["tag:web"], "deny": ["root"]},
                    {"src": "carol@", "dst": ["tag:web"], "accept": ["root"]},
                    {"src": "alice@", "dst": ["tag:unused"], "check": ["root"]},
                ]"#
            ),
            [
                (
                    "carol@".to_owned(),
                    vec![line("carol@", "tag:web", "root", "accept", "deny")]
                ),
                (
                    "alice@".to_owned(),
                    vec![line("alice@", "tag:unused", "root", "check", "deny")]
                ),
            ]
        );
    }

    #[test]
    fn an_entry_that_expects_nothing_or_contradicts_itself_fails() {
        let failed = run(
            ALICE_TO_WEB,
            r#"[{"src": "alice@", "dst": ["tag:web"]},
                {"src": "alice@", "dst": ["tag:web"], "accept": ["root"], "deny": ["root"]}]"#,
        );
        assert_eq!(
            failed,
            [
                (
                    "alice@".to_owned(),
                    vec![
                        "must have at least one test destination in Allow or Deny (of form \
                         ip:port or host:port)"
                            .to_owned()
                    ]
                ),
                (
                    "alice@".to_owned(),
                    vec!["ssh user \"root\" is in both accept and deny".to_owned()]
                ),
            ]
        );
    }

    #[test]
    fn entries_that_cannot_be_run_are_refused_when_the_policy_is_read() {
        let cases = [
            (
                r#"{"dst": ["tag:web"], "accept": ["root"]}"#,
                "SSH tests entry has no src",
            ),
            (
                r#"{"src": "alice@", "accept": ["root"]}"#,
                "SSH tests entry has no dst",
            ),
            (
                r#"{"src": "100.64.0.0/24", "dst": ["tag:web"], "deny": ["root"]}"#,
                "SSH tests src contains disallowed element \"100.64.0.0/24\"",
            ),
            (
                r#"{"src": "office", "dst": ["tag:web"], "deny": ["root"]}"#,
                "SSH tests src contains disallowed element \"office\"",
            ),
            (
                r#"{"src": "nowhere", "dst": ["tag:web"], "deny": ["root"]}"#,
                "SSH tests src contains disallowed element \"nowhere\"",
            ),
            (
                r#"{"src": "*", "dst": ["tag:web"], "deny": ["root"]}"#,
                "SSH tests src contains disallowed element \"*\"",
            ),
            (
                r#"{"src": "autogroup:member", "dst": ["tag:web"], "deny": ["root"]}"#,
                "SSH tests src contains disallowed element \"autogroup:member\"",
            ),
            (
                r#"{"src": "tag:missing", "dst": ["tag:web"], "deny": ["root"]}"#,
                "SSH tests src contains unknown tag \"tag:missing\"",
            ),
            (
                r#"{"src": "alice@", "dst": ["autogroup:member"], "accept": ["root"]}"#,
                "SSH tests dst contains disallowed element \"autogroup:member\"",
            ),
            (
                r#"{"src": "alice@", "dst": ["autogroup:internet"], "accept": ["root"]}"#,
                "SSH tests dst contains disallowed element \"autogroup:internet\"",
            ),
            (
                r#"{"src": "alice@", "dst": ["tag:web", "10.0.0.0/8"], "accept": ["root"]}"#,
                "SSH tests dst contains disallowed element \"10.0.0.0/8\"",
            ),
            (
                r#"{"src": "alice@", "dst": ["office"], "accept": ["root"]}"#,
                "SSH tests dst contains disallowed element \"office\"",
            ),
            (
                r#"{"src": "alice@", "dst": ["*"], "accept": ["root"]}"#,
                "SSH tests dst contains disallowed element \"*\"",
            ),
            (
                r#"{"src": "alice@", "dst": ["tag:web:22"], "accept": ["root"]}"#,
                "SSH tests dst contains unknown tag \"tag:web:22\"",
            ),
            (
                r#"{"src": "alice@", "dst": ["tag:web"], "acept": ["root"]}"#,
                "unknown sshTests field \"acept\"",
            ),
        ];
        for (entry, reason) in cases {
            assert_eq!(
                policy("[]", &format!("[{entry}]")).unwrap_err().to_string(),
                reason,
                "{entry}"
            );
        }
        assert!(
            policy(
                "[]",
                r#"[{"src": "alice@", "dst": ["autogroup:tagged", "autogroup:self", "db"],
                     "deny": ["root"]}]"#
            )
            .is_ok()
        );
    }
}

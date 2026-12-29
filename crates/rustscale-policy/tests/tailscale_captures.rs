//! Checks the engine against Tailscale's hosted control plane.
//!
//! Each line of a file under `testdata/tailscale/` records a policy
//! submitted to Tailscale, whether it was accepted, and what every device
//! of a fixed tailnet was then sent. `cargo xtask
//! import-captures` produces the files from the captures Headscale
//! publishes; the README next to them describes the format.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;
use rustscale_policy::{Policy, PolicyNode, PolicyUser, Tailnet};
use rustscale_types::{CapMap, FilterRule, SshAction, SshRule};
use serde::Deserialize;
use serde::de::DeserializeOwned;

/// A capture whose devices each recorded a `D`.
#[derive(Debug, Deserialize)]
struct Capture<D = CapturedDevice> {
    test_id: String,
    policy: String,
    accepted: bool,
    error: Option<String>,
    users: Vec<CapturedUser>,
    nodes: BTreeMap<String, CapturedNode>,
    devices: BTreeMap<String, D>,
    /// The `tests` entries Tailscale found failing.
    #[serde(default)]
    failures: Vec<CapturedFailure>,
}

#[derive(Debug, Deserialize)]
struct CapturedFailure {
    user: String,
    errors: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CapturedUser {
    id: u64,
    name: String,
    email: String,
}

#[derive(Debug, Deserialize)]
struct CapturedNode {
    #[serde(default, deserialize_with = "null_as_default")]
    tags: BTreeSet<String>,
    ipv4: IpAddr,
    ipv6: IpAddr,
    #[serde(default)]
    user: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    routable_ips: Vec<IpNet>,
    #[serde(default, deserialize_with = "null_as_default")]
    approved_routes: Vec<IpNet>,
}

#[derive(Debug, Deserialize)]
struct CapturedDevice {
    packet_filter_rules: Vec<WireRule>,
    /// Names of the devices in this device's netmap.
    peers: BTreeSet<String>,
}

/// A filter rule as Tailscale serialises it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct WireRule {
    #[serde(rename = "SrcIPs", default, deserialize_with = "null_as_default")]
    src_ips: Vec<String>,
    #[serde(default)]
    dst_ports: Vec<WireDst>,
    #[serde(rename = "IPProto", default)]
    ip_proto: Vec<u8>,
    #[serde(default)]
    cap_grant: Vec<WireCapGrant>,
}

/// Go writes an empty list as `null`.
fn null_as_default<'de, D, T>(from: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(from)?.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct WireCapGrant {
    #[serde(default, deserialize_with = "null_as_default")]
    dsts: Vec<String>,
    cap_map: CapMap,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDst {
    #[serde(rename = "IP")]
    ip: String,
    #[serde(rename = "Ports")]
    ports: WirePorts,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct WirePorts {
    first: u16,
    last: u16,
}

/// A rule with the lists inside it sorted. The order of entries within a
/// rule carries no meaning to a client; the order of rules is compared.
#[derive(Debug, PartialEq, Eq)]
struct Normal {
    src_ips: Vec<String>,
    dst_ports: Vec<(String, u16, u16)>,
    ip_proto: Vec<u8>,
    /// In the order sent: it follows the grant's destinations.
    cap_grant: Vec<(Vec<String>, CapMap)>,
}

impl Normal {
    fn new(
        mut src_ips: Vec<String>,
        mut dst_ports: Vec<(String, u16, u16)>,
        mut ip_proto: Vec<u8>,
        cap_grant: Vec<(Vec<String>, CapMap)>,
    ) -> Self {
        src_ips.sort();
        dst_ports.sort();
        ip_proto.sort_unstable();
        Self {
            src_ips,
            dst_ports,
            ip_proto,
            cap_grant,
        }
    }

    fn of_wire(rule: &WireRule) -> Self {
        Self::new(
            rule.src_ips.clone(),
            rule.dst_ports
                .iter()
                .map(|d| (d.ip.clone(), d.ports.first, d.ports.last))
                .collect(),
            rule.ip_proto.clone(),
            rule.cap_grant
                .iter()
                .map(|grant| (grant.dsts.clone(), grant.cap_map.clone()))
                .collect(),
        )
    }

    fn of_rule(rule: &FilterRule) -> Self {
        Self::new(
            rule.src_ips.clone(),
            rule.dst_ports
                .iter()
                .map(|d| (d.ip.clone(), d.ports.first, d.ports.last))
                .collect(),
            rule.ip_proto.clone(),
            rule.cap_grant
                .iter()
                .map(|grant| (grant.dsts.clone(), grant.cap_map.clone()))
                .collect(),
        )
    }
}

fn load<D: DeserializeOwned>(category: &str) -> Vec<Capture<D>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/tailscale")
        .join(format!("{category}.jsonl.zst"));
    let packed = fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let mut lines = String::new();
    ruzstd::decoding::StreamingDecoder::new(packed.as_slice())
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .read_to_string(&mut lines)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    lines
        .lines()
        .enumerate()
        .map(|(index, line)| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("{} line {}: {e}", path.display(), index + 1))
        })
        .collect()
}

/// The capture's tailnet, and each device's id by name.
fn tailnet<D>(capture: &Capture<D>) -> (Vec<PolicyUser>, Vec<PolicyNode>, BTreeMap<String, u64>) {
    let mut users: Vec<PolicyUser> = capture
        .users
        .iter()
        .filter(|user| !user.email.is_empty())
        .map(|user| PolicyUser {
            id: user.id,
            name: user.name.clone(),
            email: Some(user.email.clone()),
        })
        .collect();
    // Every capture was taken in the same tailnet of three users. Some
    // record only the ones with devices, or none of their addresses.
    for (id, name, email) in [
        (1, "odin", "odin@example.com"),
        (2, "thor", "thor@example.org"),
        (3, "freya", "freya@example.com"),
    ] {
        if !users.iter().any(|user| user.name == name) {
            users.push(PolicyUser {
                id: 100 + id,
                name: name.to_owned(),
                email: Some(email.to_owned()),
            });
        }
    }

    let mut ids = BTreeMap::new();
    let mut nodes = Vec::new();
    for (index, (name, node)) in capture.nodes.iter().enumerate() {
        let id = index as u64 + 1;
        ids.insert(name.clone(), id);
        let user = node.user.as_ref().map(|name| {
            users
                .iter()
                .find(|u| &u.name == name)
                .unwrap_or_else(|| panic!("{}: unknown user {name}", capture.test_id))
                .id
        });
        nodes.push(PolicyNode {
            id,
            user,
            tags: node.tags.clone(),
            ips: vec![node.ipv4, node.ipv6],
            // A route counts once it is both advertised and approved.
            approved_routes: node
                .approved_routes
                .iter()
                .filter(|route| node.routable_ips.contains(route))
                .copied()
                .collect(),
        });
    }
    (users, nodes, ids)
}

/// Captures of accepted policies the engine is known to answer
/// differently, with the reason. The tests fail if one of them starts
/// matching, so the list cannot go stale.
const KNOWN_GAPS: &[(&str, &str)] = &[(
    "acl-n01",
    "a policy with neither acls nor grants allows everything on Tailscale and nothing here \
     (docs/decisions/0004-policy-engine.md)",
)];

/// Compares the filter of every device under every accepted policy of
/// `category`. Returns the captures that differ.
fn filter_failures(category: &str, at_least: usize) -> BTreeMap<String, String> {
    let captures = load::<CapturedDevice>(category);
    let mut failures: BTreeMap<String, String> = BTreeMap::new();
    let mut compared = 0;
    for capture in captures.iter().filter(|c| c.accepted) {
        let policy = match Policy::parse(&capture.policy) {
            Ok(policy) => policy,
            Err(e) => {
                failures.insert(capture.test_id.clone(), format!("rejected: {e}"));
                continue;
            }
        };
        let (users, nodes, ids) = tailnet(capture);
        let evaluation = policy.evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        for (name, device) in &capture.devices {
            let want: Vec<Normal> = device
                .packet_filter_rules
                .iter()
                .map(Normal::of_wire)
                .collect();
            let got: Vec<Normal> = evaluation
                .filter(ids[name])
                .iter()
                .map(Normal::of_rule)
                .collect();
            compared += 1;
            if want != got {
                failures
                    .entry(capture.test_id.clone())
                    .or_insert_with(|| format!("{name}:\n   want {want:?}\n    got {got:?}"));
            }
        }
    }
    assert!(
        compared >= at_least,
        "only {compared} device filters compared"
    );
    failures
}

/// Compares the peer list of every device under every accepted policy of
/// `category`. Returns the captures that differ.
fn peer_failures(category: &str, at_least: usize) -> BTreeMap<String, String> {
    let mut failures: BTreeMap<String, String> = BTreeMap::new();
    let mut compared = 0;
    for capture in load::<CapturedDevice>(category)
        .iter()
        .filter(|c| c.accepted)
    {
        let Ok(policy) = Policy::parse(&capture.policy) else {
            failures.insert(capture.test_id.clone(), "rejected".to_owned());
            continue;
        };
        let (users, nodes, ids) = tailnet(capture);
        let evaluation = policy.evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        for (name, device) in &capture.devices {
            let visible: BTreeSet<u64> = evaluation.peers(ids[name]).collect();
            let got: BTreeSet<String> = ids
                .iter()
                .filter(|(_, id)| visible.contains(id))
                .map(|(name, _)| name.clone())
                .collect();
            compared += 1;
            if device.peers != got {
                failures.entry(capture.test_id.clone()).or_insert_with(|| {
                    format!("{name}:\n   want {:?}\n    got {got:?}", device.peers)
                });
            }
        }
    }
    assert!(
        compared >= at_least,
        "only {compared} device peer lists compared"
    );
    failures
}

/// Checks that every policy of `category` Tailscale refused is refused
/// with the same message. Returns the captures that differ.
fn refusal_failures(category: &str, at_least: usize) -> BTreeMap<String, String> {
    let captures = load::<CapturedDevice>(category);
    let rejected: Vec<_> = captures.iter().filter(|c| !c.accepted).collect();
    assert!(
        rejected.len() >= at_least,
        "only {} rejections",
        rejected.len()
    );

    let mut failures = BTreeMap::new();
    for capture in rejected {
        let want = capture.error.as_deref().expect("a rejection has a message");
        match Policy::parse(&capture.policy) {
            Ok(_) => {
                failures.insert(capture.test_id.clone(), format!("accepted; want {want:?}"));
            }
            Err(e) if e.to_string() != want => {
                failures.insert(
                    capture.test_id.clone(),
                    format!("want {want:?}\n    got {:?}", e.to_string()),
                );
            }
            Err(_) => {}
        }
    }
    failures
}

#[test]
fn acl_packet_filters_match_tailscale() {
    assert!(load::<CapturedDevice>("acl").len() >= 231);
    check_against_known_gaps(filter_failures("acl", 1500), KNOWN_GAPS);
}

#[test]
fn acl_peer_visibility_matches_tailscale() {
    check_against_known_gaps(peer_failures("acl", 1500), KNOWN_GAPS);
}

#[test]
fn acl_policies_tailscale_rejects_are_rejected_with_its_message() {
    check_against_known_gaps(refusal_failures("acl", 24), &[]);
}

#[test]
fn grant_packet_filters_match_tailscale() {
    assert!(load::<CapturedDevice>("grant").len() >= 340);
    check_against_known_gaps(filter_failures("grant", 2000), &[]);
}

/// Grant captures whose peer lists the engine is known to answer
/// differently.
const GRANT_PEER_GAPS: &[(&str, &str)] = &[
    (
        "grant-via-internet-exit-is-source",
        OWN_DEVICES_ARE_NOT_LISTED_WITHOUT_A_RULE,
    ),
    (
        "grant-via-router-covered",
        OWN_DEVICES_ARE_NOT_LISTED_WITHOUT_A_RULE,
    ),
];

const OWN_DEVICES_ARE_NOT_LISTED_WITHOUT_A_RULE: &str = "Tailscale lists a user's own devices to \
    each other whatever the rules say; here only a rule does \
    (docs/decisions/0004-policy-engine.md)";

#[test]
fn grant_peer_visibility_matches_tailscale() {
    check_against_known_gaps(peer_failures("grant", 2000), GRANT_PEER_GAPS);
}

#[test]
fn grant_policies_tailscale_rejects_are_rejected_with_its_message() {
    check_against_known_gaps(refusal_failures("grant", 40), &[]);
}

/// Policy-test captures the engine is known to answer differently.
const POLICY_TEST_GAPS: &[(&str, &str)] = &[(
    "policytest-report-both-blocks",
    "the ssh and sshTests sections are refused as unsupported",
)];

/// Every policy with a `tests` section must be accepted exactly when
/// Tailscale accepted it, and a refusal must name the same entries with
/// the same words.
#[test]
fn policy_tests_pass_and_fail_as_on_tailscale() {
    let captures = load::<CapturedDevice>("policytest");
    assert!(captures.len() >= 72);
    let mut failures = BTreeMap::new();
    for capture in &captures {
        let want: Vec<(String, Vec<String>)> = capture
            .failures
            .iter()
            .map(|failure| {
                let errors = failure
                    .errors
                    .iter()
                    .map(|error| {
                        error
                            .strip_prefix("[acl test error]: ")
                            .unwrap_or(error)
                            .to_owned()
                    })
                    .collect();
                (failure.user.clone(), errors)
            })
            .collect();
        assert_eq!(
            capture.accepted,
            want.is_empty(),
            "{}: a refusal lists what failed",
            capture.test_id
        );
        let policy = match Policy::parse(&capture.policy) {
            Ok(policy) => policy,
            Err(e) => {
                failures.insert(capture.test_id.clone(), format!("rejected: {e}"));
                continue;
            }
        };
        let (users, nodes, _) = tailnet(capture);
        let got = match policy.run_tests(Tailnet {
            users: &users,
            nodes: &nodes,
        }) {
            Ok(()) => Vec::new(),
            Err(failed) => {
                assert!(failed.to_string().starts_with("test(s) failed"));
                assert_eq!(capture.error.as_deref(), Some("test(s) failed"));
                failed
                    .0
                    .into_iter()
                    .map(|test| (test.src, test.errors))
                    .collect()
            }
        };
        if got != want {
            failures.insert(
                capture.test_id.clone(),
                format!("\n  tailscale: {want:?}\n  engine:    {got:?}"),
            );
        }
    }
    check_against_known_gaps(failures, POLICY_TEST_GAPS);
}

fn check_against_known_gaps(mut failures: BTreeMap<String, String>, gaps: &[(&str, &str)]) {
    let mut fixed = Vec::new();
    for (id, _) in gaps {
        if failures.remove(*id).is_none() {
            fixed.push(*id);
        }
    }
    let report: String = failures
        .iter()
        .map(|(id, why)| format!("\n{id}: {why}"))
        .collect();
    assert!(
        failures.is_empty(),
        "{} captures differ from Tailscale:{report}",
        failures.len()
    );
    assert!(
        fixed.is_empty(),
        "these now match Tailscale; remove them from the list of known gaps: {fixed:?}"
    );
}

#[derive(Debug, Deserialize)]
struct SshDevice {
    ssh_rules: Vec<WireSshRule>,
}

/// An SSH rule as Tailscale serialises it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireSshRule {
    principals: Vec<WirePrincipal>,
    ssh_users: BTreeMap<String, String>,
    action: WireSshAction,
    #[serde(default)]
    accept_env: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePrincipal {
    #[serde(rename = "nodeIP")]
    node_ip: IpAddr,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireSshAction {
    #[serde(default)]
    accept: bool,
    #[serde(default)]
    allow_agent_forwarding: bool,
    #[serde(default)]
    allow_local_port_forwarding: bool,
    #[serde(default)]
    allow_remote_port_forwarding: bool,
    /// Where the device asks whether to let the session in. The captures
    /// hold a placeholder host, so only its presence is compared.
    #[serde(default)]
    hold_and_delegate: String,
}

/// An SSH rule with its principals sorted: their order carries no meaning
/// to a device, while a repeated address is kept as Tailscale sends it.
/// The order of rules is compared, because the first match wins.
#[derive(Debug, PartialEq, Eq)]
struct NormalSsh {
    principals: Vec<IpAddr>,
    ssh_users: BTreeMap<String, String>,
    action: SshAction,
    accept_env: Vec<String>,
}

impl NormalSsh {
    fn of_wire(rule: &WireSshRule, test_id: &str) -> Self {
        let action = &rule.action;
        let accept = action.accept
            && action.allow_agent_forwarding
            && action.allow_local_port_forwarding
            && action.allow_remote_port_forwarding;
        let check = !action.hold_and_delegate.is_empty()
            && !action.accept
            && !action.allow_agent_forwarding
            && !action.allow_local_port_forwarding
            && !action.allow_remote_port_forwarding;
        assert!(
            accept != check,
            "{test_id}: an action that is neither a plain accept nor a plain check: {action:?}"
        );
        let mut principals: Vec<IpAddr> = rule.principals.iter().map(|p| p.node_ip).collect();
        principals.sort_unstable();
        Self {
            principals,
            ssh_users: rule.ssh_users.clone(),
            action: if check {
                SshAction::Check
            } else {
                SshAction::Accept
            },
            accept_env: rule.accept_env.clone(),
        }
    }

    fn of_rule(rule: &SshRule) -> Self {
        let mut principals = rule.principals.clone();
        principals.sort_unstable();
        Self {
            principals,
            ssh_users: rule.ssh_users.clone(),
            action: rule.action,
            accept_env: rule.accept_env.clone(),
        }
    }
}

/// Accepted SSH captures the engine is known to answer differently,
/// with the reason. As with [`KNOWN_GAPS`], one that starts matching
/// fails the test.
const KNOWN_SSH_GAPS: &[(&str, &str)] = &[];

/// The same for SSH policies Tailscale rejects.
const KNOWN_SSH_REJECTION_GAPS: &[(&str, &str)] = &[
    (
        "ssh-b4",
        "user:*@<domain> is accepted for any domain; Tailscale wants one of the tailnet's own",
    ),
    (
        "ssh-d1",
        "localpart:*@<domain> is accepted for any domain, as in Headscale; Tailscale wants the \
         tailnet's own",
    ),
    (
        "ssh-e1",
        "localpart:*@<domain> is accepted for any domain, as in Headscale; Tailscale wants the \
         tailnet's own",
    ),
    (
        "ssh-e2",
        "localpart:*@<domain> is accepted for any domain, as in Headscale; Tailscale wants the \
         tailnet's own",
    ),
    (
        "ssh-malformed-user-localpart-multi-glob",
        "localpart:*@<domain> is accepted for any domain, as in Headscale; Tailscale wants the \
         tailnet's own",
    ),
];

/// Compares the SSH rules of every device of every accepted capture of
/// `category`, and returns how many devices were compared.
/// `predates_refusing_zero` says the captures were taken before Tailscale
/// refused the login name `0`.
fn compare_ssh_rules(
    category: &str,
    predates_refusing_zero: bool,
    failures: &mut BTreeMap<String, String>,
) -> usize {
    let mut compared = 0;
    for capture in load::<SshDevice>(category).iter().filter(|c| c.accepted) {
        let policy = match Policy::parse(&capture.policy) {
            Ok(policy) => policy,
            Err(e) => {
                failures.insert(capture.test_id.clone(), format!("rejected: {e}"));
                continue;
            }
        };
        let (users, nodes, ids) = tailnet(capture);
        let evaluation = policy.evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        for (name, device) in &capture.devices {
            let want: Vec<NormalSsh> = device
                .ssh_rules
                .iter()
                .map(|rule| NormalSsh::of_wire(rule, &capture.test_id))
                .collect();
            let mut got: Vec<NormalSsh> = evaluation
                .ssh(ids[name])
                .iter()
                .map(NormalSsh::of_rule)
                .collect();
            // The engine always refuses the login name `0`, so the entry
            // is set aside for captures taken before Tailscale did.
            if predates_refusing_zero {
                for (want, got) in want.iter().zip(&mut got) {
                    if !want.ssh_users.contains_key("0")
                        && got.ssh_users.get("0") == Some(&String::new())
                    {
                        got.ssh_users.remove("0");
                    }
                }
            }
            compared += 1;
            if want != got {
                failures
                    .entry(capture.test_id.clone())
                    .or_insert_with(|| format!("{name}:\n   want {want:?}\n    got {got:?}"));
            }
        }
    }
    compared
}

#[test]
fn ssh_rules_match_tailscale() {
    let mut failures = BTreeMap::new();
    let compared = compare_ssh_rules("ssh", true, &mut failures);
    assert!(compared >= 1100, "only {compared} devices compared");
    // Newer captures, taken once Tailscale refused the login name `0`.
    let newer = compare_ssh_rules("ssh-forwarding", false, &mut failures);
    assert!(newer >= 4, "only {newer} devices compared");
    check_against_known_gaps(failures, KNOWN_SSH_GAPS);
}

#[test]
fn ssh_policies_tailscale_rejects_are_rejected_with_its_message() {
    let mut failures = BTreeMap::new();
    let mut rejections = 0;
    for category in ["ssh", "ssh-forwarding"] {
        for capture in load::<SshDevice>(category).iter().filter(|c| !c.accepted) {
            rejections += 1;
            let want = capture.error.as_deref().expect("a rejection has a message");
            match Policy::parse(&capture.policy) {
                Ok(_) => {
                    failures.insert(capture.test_id.clone(), format!("accepted; want {want:?}"));
                }
                Err(e) if e.to_string() != want => {
                    failures.insert(
                        capture.test_id.clone(),
                        format!("want {want:?}\n    got {:?}", e.to_string()),
                    );
                }
                Err(_) => {}
            }
        }
    }
    assert!(rejections >= 34, "only {rejections} rejections");
    check_against_known_gaps(failures, KNOWN_SSH_REJECTION_GAPS);
}

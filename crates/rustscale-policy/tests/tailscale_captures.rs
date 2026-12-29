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
use rustscale_types::{FilterRule, SshAction, SshRule};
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
}

#[derive(Debug, Deserialize)]
struct CapturedUser {
    id: u64,
    name: String,
    email: String,
}

#[derive(Debug, Deserialize)]
struct CapturedNode {
    tags: BTreeSet<String>,
    ipv4: IpAddr,
    ipv6: IpAddr,
    user: Option<String>,
    routable_ips: Vec<IpNet>,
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
    #[serde(rename = "SrcIPs")]
    src_ips: Vec<String>,
    dst_ports: Vec<WireDst>,
    #[serde(rename = "IPProto", default)]
    ip_proto: Vec<u8>,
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
}

impl Normal {
    fn new(
        mut src_ips: Vec<String>,
        mut dst_ports: Vec<(String, u16, u16)>,
        mut ip_proto: Vec<u8>,
    ) -> Self {
        src_ips.sort();
        dst_ports.sort();
        ip_proto.sort_unstable();
        Self {
            src_ips,
            dst_ports,
            ip_proto,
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
    let users: Vec<PolicyUser> = capture
        .users
        .iter()
        .map(|user| PolicyUser {
            id: user.id,
            name: user.name.clone(),
            email: Some(user.email.clone()),
        })
        .collect();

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

#[test]
fn acl_packet_filters_match_tailscale() {
    let captures: Vec<Capture> = load("acl");
    assert!(captures.len() >= 231, "only {} captures", captures.len());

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
    assert!(compared >= 1500, "only {compared} device filters compared");

    check_against_known_gaps(failures, KNOWN_GAPS);
}

#[test]
fn acl_peer_visibility_matches_tailscale() {
    let mut failures: BTreeMap<String, String> = BTreeMap::new();
    let mut compared = 0;
    for capture in load::<CapturedDevice>("acl").iter().filter(|c| c.accepted) {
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
        compared >= 1500,
        "only {compared} device peer lists compared"
    );
    check_against_known_gaps(failures, KNOWN_GAPS);
}

#[test]
fn acl_policies_tailscale_rejects_are_rejected_with_its_message() {
    let captures: Vec<Capture> = load("acl");
    let rejected: Vec<_> = captures.iter().filter(|c| !c.accepted).collect();
    assert!(rejected.len() >= 24, "only {} rejections", rejected.len());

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
    check_against_known_gaps(failures, &[]);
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

/// The policy of an SSH capture as this engine is asked to read it.
fn ssh_policy<D>(capture: &Capture<D>) -> String {
    let json = rustscale_policy::hujson::to_json(&capture.policy)
        .unwrap_or_else(|e| panic!("{}: {e}", capture.test_id));
    let mut policy: serde_json::Value =
        serde_json::from_str(&json).unwrap_or_else(|e| panic!("{}: {e}", capture.test_id));
    // TODO(#20): many of these policies open the network with a grant,
    // which the engine refuses until it enforces grants. A grant has no
    // bearing on the SSH rules compared here.
    if let Some(fields) = policy.as_object_mut() {
        fields.remove("grants");
    }
    policy.to_string()
}

/// Accepted SSH captures the engine is known to answer differently,
/// with the reason. As with [`KNOWN_GAPS`], one that starts matching
/// fails the test.
const KNOWN_SSH_GAPS: &[(&str, &str)] = &[
    (
        "ssh-b5",
        "user:*@<domain> sources are refused: this server keeps no record of a tailnet's domains",
    ),
    (
        "ssh-d10",
        "user:*@<domain> sources are refused: this server keeps no record of a tailnet's domains",
    ),
];

/// The same for SSH policies Tailscale rejects.
const KNOWN_SSH_REJECTION_GAPS: &[(&str, &str)] = &[
    (
        "ssh-b4",
        "user:*@<domain> sources are refused whatever the domain, so the message differs",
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
        let policy = match Policy::parse(&ssh_policy(capture)) {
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
            match Policy::parse(&ssh_policy(capture)) {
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

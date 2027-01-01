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
use rustscale_policy::{Policy, PolicyNode, PolicyUser, Router, Tailnet};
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
    #[serde(default)]
    packet_filter_rules: Vec<WireRule>,
    /// Names of the devices in this device's netmap.
    #[serde(default)]
    peers: BTreeSet<String>,
    /// By peer, the routes this device was told the peer serves.
    #[serde(default)]
    peer_routes: BTreeMap<String, CapturedRoutes>,
    /// The names in the device's own capability map. Only recorded for
    /// captures about `nodeAttrs`.
    #[serde(default)]
    capabilities: BTreeSet<String>,
    /// The device's own addresses, recorded with its capabilities.
    #[serde(default)]
    addresses: Vec<String>,
    /// The relays the device was sent. Only recorded for captures about
    /// `derpMap`.
    relays: Option<CapturedRelays>,
}

#[derive(Debug, Deserialize)]
struct CapturedRelays {
    /// The ids of every region sent.
    region_ids: Vec<u32>,
    /// By id, the regions sent that a policy can have added, as
    /// Tailscale serialises them.
    added: BTreeMap<String, serde_json::Value>,
    /// Whether the map came with `HomeParams`.
    home_params: bool,
}

#[derive(Debug, Deserialize)]
struct CapturedRoutes {
    /// What the peer's `AllowedIPs` held beyond its addresses.
    allowed: BTreeSet<IpNet>,
    /// The subnet routes the peer was serving at all.
    primary: BTreeSet<IpNet>,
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
            local: false,
            email: Some(user.email.clone()),
            role: rustscale_types::Role::Member,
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
                local: false,
                email: Some(email.to_owned()),
                role: rustscale_types::Role::Member,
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
const KNOWN_GAPS: &[(&str, &str)] = &[];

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
    let captures = load::<CapturedDevice>(category);
    let mut failures: BTreeMap<String, String> = BTreeMap::new();
    let mut compared = 0;
    let mut left_out: BTreeSet<&(&str, &str)> = PEERS_NOT_COMPARED
        .iter()
        .filter(|(capture, _)| capture.starts_with(category))
        .collect();
    for capture in captures.iter().filter(|c| c.accepted) {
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
            let pair = (capture.test_id.as_str(), name.as_str());
            if PEERS_NOT_COMPARED.contains(&pair) {
                if device.peers != got {
                    left_out.remove(&pair);
                }
                continue;
            }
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
    for (capture, device) in left_out {
        // A policy that was refused is in here as that already.
        failures.entry((*capture).to_owned()).or_insert_with(|| {
            format!("{device} matches now or is gone; take it off PEERS_NOT_COMPARED")
        });
    }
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

#[test]
fn grant_peer_visibility_matches_tailscale() {
    check_against_known_gaps(peer_failures("grant", 2000), &[]);
}

#[test]
fn grant_policies_tailscale_rejects_are_rejected_with_its_message() {
    check_against_known_gaps(refusal_failures("grant", 40), &[]);
}

/// What Tailscale said of the entries of `tests` and `sshTests` that
/// failed, without the label in front of each line and without the
/// addresses, which are stand-ins of its own (`100.64.0.0`, `100.64.0.1`,
/// ...) and belong to no device.
fn captured_failures<D>(capture: &Capture<D>) -> Vec<(String, Vec<String>)> {
    fn without_addresses(line: &str) -> String {
        let mut out = String::new();
        let mut rest = line;
        while let Some((before, after)) = rest.split_once(" at \"") {
            out.push_str(before);
            rest = after.split_once('"').map_or("", |(_, rest)| rest);
        }
        out + rest
    }
    capture
        .failures
        .iter()
        .map(|failure| {
            let errors = failure
                .errors
                .iter()
                .map(|error| {
                    if let Some(line) = error.strip_prefix("[ssh test error]: ") {
                        without_addresses(line)
                    } else {
                        error
                            .strip_prefix("[acl test error]: ")
                            .unwrap_or(error)
                            .to_owned()
                    }
                })
                .collect();
            (failure.user.clone(), errors)
        })
        .collect()
}

/// Replays captures of policies with `tests` or `sshTests`: each must be
/// accepted exactly when Tailscale accepted it, a policy refused as
/// written must be refused with Tailscale's message, and one refused
/// over its tests must name the same entries with the same words.
fn test_failures<D: DeserializeOwned>(category: &str, at_least: usize) -> BTreeMap<String, String> {
    let captures = load::<D>(category);
    assert!(captures.len() >= at_least);
    let mut failures = BTreeMap::new();
    let (mut passed, mut failed, mut refused) = (0, 0, 0);
    for capture in &captures {
        let want = captured_failures(capture);
        let over_tests = capture.error.as_deref() == Some("test(s) failed");
        assert!(
            want.is_empty() || over_tests,
            "{}: only a refusal over tests lists what failed",
            capture.test_id
        );
        let policy = match Policy::parse(&capture.policy) {
            Ok(policy) => policy,
            Err(e) => {
                refused += 1;
                if over_tests || capture.error != Some(e.to_string()) {
                    failures.insert(
                        capture.test_id.clone(),
                        format!(
                            "\n  tailscale: {:?}\n  engine:    rejected: {e}",
                            capture.error
                        ),
                    );
                }
                continue;
            }
        };
        let (users, nodes, _) = tailnet(capture);
        let got = match policy.run_all_tests(Tailnet {
            users: &users,
            nodes: &nodes,
        }) {
            Ok(()) => {
                passed += 1;
                None
            }
            Err(tests) => {
                failed += 1;
                assert!(tests.to_string().starts_with("test(s) failed"));
                Some(
                    tests
                        .0
                        .into_iter()
                        .map(|test| (test.src, test.errors))
                        .collect::<Vec<_>>(),
                )
            }
        };
        let differs = match &got {
            None => !capture.accepted,
            // Tailscale refuses some policies over their tests without
            // saying which entry failed.
            Some(got) => !over_tests || (!want.is_empty() && *got != want),
        };
        if differs {
            failures.insert(
                capture.test_id.clone(),
                format!(
                    "\n  tailscale: {:?} {want:?}\n  engine:    {got:?}",
                    capture.error
                ),
            );
        }
    }
    // Each kind of answer is in the captures, so each is compared.
    assert!(passed > 0 && failed > 0, "{passed} passed, {failed} failed");
    println!("{category}: {passed} passed, {failed} failed their tests, {refused} refused");
    failures
}

/// Policy-test captures the engine is known to answer differently.
const POLICY_TEST_GAPS: &[(&str, &str)] = &[];

#[test]
fn policy_tests_pass_and_fail_as_on_tailscale() {
    check_against_known_gaps(
        test_failures::<CapturedDevice>("policytest", 72),
        POLICY_TEST_GAPS,
    );
}

/// `sshTests` captures the engine is known to answer differently.
const SSH_TEST_GAPS: &[(&str, &str)] = &[];

#[test]
fn ssh_tests_pass_and_fail_as_on_tailscale() {
    check_against_known_gaps(test_failures::<SshDevice>("sshtest", 53), SSH_TEST_GAPS);
}

/// Peer lists left out of the comparison, as capture and device.
/// In these captures routers that overlap the tailnet's own address
/// range were sent every device as a peer, whatever the policy says,
/// which Tailscale's answer elsewhere contradicts. Headscale leaves the
/// same ones out of its own comparison for that reason. The test fails
/// once one of them matches.
const PEERS_NOT_COMPARED: &[(&str, &str)] = &[
    ("routes-t1-auto-v4-default", "ovl-r-ctrl"),
    ("routes-t1-auto-v4-default", "ovl-r-host4"),
    ("routes-t1-auto-v4-default", "ovl-r-host6"),
    ("routes-t1-auto-v4-default", "ovl-r-mapped"),
    ("routes-t1-auto-v4-default", "ovl-r-narrow"),
    ("routes-t1-auto-v4-default", "ovl-r-via"),
    ("routes-t1-auto-v4-default", "ovl-r-wide-in"),
    ("routes-t2-auto-v6-default", "ovl-r-ctrl"),
    ("routes-t2-auto-v6-default", "ovl-r-host4"),
    ("routes-t2-auto-v6-default", "ovl-r-host6"),
    ("routes-t2-auto-v6-default", "ovl-r-mapped"),
    ("routes-t2-auto-v6-default", "ovl-r-narrow"),
    ("routes-t2-auto-v6-default", "ovl-r-via"),
    ("routes-t3-auto-narrow-keys", "ovl-r-ctrl"),
    ("routes-t3-auto-narrow-keys", "ovl-r-host4"),
    ("routes-t3-auto-narrow-keys", "ovl-r-host6"),
    ("routes-t3-auto-narrow-keys", "ovl-r-mapped"),
    ("routes-t3-auto-narrow-keys", "ovl-r-narrow"),
    ("routes-t3-auto-narrow-keys", "ovl-r-via"),
    ("routes-t4-admin", "ovl-r-ctrl"),
    ("routes-t4-admin", "ovl-r-host4"),
    ("routes-t4-admin", "ovl-r-host6"),
    ("routes-t4-admin", "ovl-r-mapped"),
    ("routes-t4-admin", "ovl-r-narrow"),
    ("routes-t4-admin", "ovl-r-via"),
    ("routes-t5-oauth-routes-scope", "ovl-r-ctrl"),
    ("routes-t5-oauth-routes-scope", "ovl-r-host4"),
    ("routes-t5-oauth-routes-scope", "ovl-r-host6"),
    ("routes-t5-oauth-routes-scope", "ovl-r-mapped"),
    ("routes-t5-oauth-routes-scope", "ovl-r-narrow"),
    ("routes-t5-oauth-routes-scope", "ovl-r-via"),
];

#[test]
fn route_packet_filters_match_tailscale() {
    assert!(load::<CapturedDevice>("routes").len() >= 150);
    check_against_known_gaps(filter_failures("routes", 1000), &[]);
}

#[test]
fn route_peer_visibility_matches_tailscale() {
    check_against_known_gaps(peer_failures("routes", 1000), &[]);
}

/// Captures whose routes were approved through Tailscale's API by the
/// capture tool, not by `autoApprovers`; they say nothing about it, also
/// where the two agree.
const APPROVED_BY_HAND: &[&str] = &[
    "routes-t4-admin",
    "routes-t5-oauth-routes-scope",
    "routes-tailnet-range-route",
];

/// Every advertised route is approved by `autoApprovers` exactly when
/// Tailscale was serving it.
#[test]
fn routes_are_auto_approved_as_by_tailscale() {
    let mut failures: BTreeMap<String, String> = BTreeMap::new();
    let (mut approved, mut refused) = (0, 0);
    let captures = load::<CapturedDevice>("routes");
    for id in APPROVED_BY_HAND {
        assert!(captures.iter().any(|c| c.test_id == *id), "no capture {id}");
    }
    for capture in captures.iter().filter(|c| c.accepted) {
        if APPROVED_BY_HAND.contains(&capture.test_id.as_str()) {
            continue;
        }
        let policy = Policy::parse(&capture.policy).expect("an accepted policy");
        let (users, nodes, ids) = tailnet(capture);
        let tailnet = Tailnet {
            users: &users,
            nodes: &nodes,
        };
        for (name, captured) in &capture.nodes {
            let node = nodes.iter().find(|n| n.id == ids[name]).expect("listed");
            for route in &captured.routable_ips {
                let want = captured.approved_routes.contains(route);
                let got = policy.auto_approves(tailnet, node, *route);
                match want {
                    true => approved += 1,
                    false => refused += 1,
                }
                if want != got {
                    failures
                        .entry(capture.test_id.clone())
                        .or_insert_with(|| format!("{name} {route}: want {want}, got {got}"));
                }
            }
        }
    }
    assert!(
        approved >= 300 && refused >= 50,
        "only {approved} approved and {refused} refused routes compared"
    );
    check_against_known_gaps(failures, &[]);
}

/// Each device is told of a peer's routes exactly as by Tailscale: of
/// the subnet routes the peer was serving and the exit routes approved
/// for it, those the policy lets the device use.
#[test]
fn devices_are_told_of_the_routes_tailscale_tells_them_of() {
    let (failures, told, withheld) = told_routes("routes");
    assert!(
        told >= 1000 && withheld >= 100,
        "only {told} routes told and {withheld} withheld"
    );
    check_against_known_gaps(failures, &[]);
    let (failures, told, withheld) = told_routes("acl");
    assert!(
        told >= 200 && withheld >= 10,
        "only {told} routes told and {withheld} withheld"
    );
    check_against_known_gaps(failures, &[]);
}

/// Compares, for every accepted capture of `category`, the routes each
/// device is told each peer carries with those in the peer's
/// `AllowedIPs` as Tailscale sent it. Gives the first difference of
/// each capture that has one, and how many routes were told and how
/// many a router had that a device was not told of.
fn told_routes(category: &str) -> (BTreeMap<String, String>, usize, usize) {
    let mut failures: BTreeMap<String, String> = BTreeMap::new();
    let (mut told, mut withheld) = (0, 0);
    for capture in load::<CapturedDevice>(category)
        .iter()
        .filter(|c| c.accepted)
    {
        let policy = Policy::parse(&capture.policy).expect("an accepted policy");
        let (users, nodes, ids) = tailnet(capture);
        let evaluation = policy.evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        // The router each subnet route was served by: the one some
        // device was told serves it. One that every device is to be kept
        // from is missed here, which the count of withheld routes
        // guards. A grant with `via` shows its sources a router of its
        // own choosing as the one serving a route, so where devices were
        // told of several, the one serving it for everyone is the one a
        // router standing by for the route was told of.
        let mut seen_by: BTreeMap<IpNet, BTreeMap<&String, Vec<&String>>> = BTreeMap::new();
        for (viewer, device) in &capture.devices {
            for (peer, routes) in &device.peer_routes {
                for route in &routes.primary {
                    seen_by
                        .entry(*route)
                        .or_default()
                        .entry(peer)
                        .or_default()
                        .push(viewer);
                }
            }
        }
        let mut serving: BTreeMap<&String, BTreeSet<IpNet>> = BTreeMap::new();
        for (route, routers) in seen_by {
            let routes_it = |name: &String| {
                nodes[ids[name] as usize - 1]
                    .approved_routes
                    .contains(&route)
            };
            let by_router = routers
                .iter()
                .find(|(_, viewers)| viewers.iter().any(|viewer| routes_it(viewer)));
            let (router, _) = match by_router {
                Some(found) if routers.len() > 1 => found,
                _ => routers.iter().next().expect("seen by someone"),
            };
            serving.entry(*router).or_default().insert(route);
        }
        let routers: Vec<Router> = ids
            .iter()
            .map(|(name, id)| {
                let node = &nodes[*id as usize - 1];
                let primary = serving.remove(name).unwrap_or_default();
                // An exit node is offered as one for both families or
                // not at all.
                let exit: Vec<IpNet> = node
                    .approved_routes
                    .iter()
                    .filter(|route| route.prefix_len() == 0)
                    .copied()
                    .collect();
                let exit = exit.iter().filter(|_| exit.len() == 2).copied();
                Router {
                    id: *id,
                    standby: node
                        .approved_routes
                        .iter()
                        .filter(|route| route.prefix_len() != 0 && !primary.contains(route))
                        .copied()
                        .collect(),
                    serving: primary.into_iter().chain(exit).collect(),
                }
            })
            .collect();
        for (name, device) in &capture.devices {
            if PEERS_NOT_COMPARED.contains(&(capture.test_id.as_str(), name.as_str())) {
                continue;
            }
            let routes = evaluation.peer_routes(ids[name], &routers);
            for peer in &device.peers {
                let none = CapturedRoutes {
                    allowed: BTreeSet::new(),
                    primary: BTreeSet::new(),
                };
                let seen = device.peer_routes.get(peer).unwrap_or(&none);
                let got: BTreeSet<IpNet> = routes
                    .get(&ids[peer])
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect();
                let served = routers
                    .iter()
                    .find(|router| router.id == ids[peer])
                    .map_or(0, |router| router.serving.len());
                told += got.len();
                withheld += served.saturating_sub(got.len());
                if got != seen.allowed {
                    failures.entry(capture.test_id.clone()).or_insert_with(|| {
                        format!(
                            "{name} about {peer}:\n   want {:?}\n    got {got:?}",
                            seen.allowed
                        )
                    });
                }
            }
        }
    }
    (failures, told, withheld)
}

/// A grant with `via` gives its sources their routes on the routers it
/// names, as Tailscale does.
#[test]
fn grants_steer_routes_to_the_routers_tailscale_steers_them_to() {
    let (failures, told, withheld) = told_routes("grant");
    assert!(
        told >= 1000 && withheld >= 200,
        "only {told} routes told and {withheld} withheld"
    );
    check_against_known_gaps(failures, &[]);
}

/// Capabilities Tailscale's service gives devices for reasons other than
/// `nodeAttrs`: the tailnet's settings, the role of the device's owner,
/// features every tailnet has. The policy engine has no say in them, so
/// they are left out on both sides of the comparison.
const NOT_FROM_NODE_ATTRS: &[&str] = &[
    "default-auto-update",
    "https://tailscale.com/cap/file-sharing",
    "https://tailscale.com/cap/is-admin",
    "https://tailscale.com/cap/is-owner",
    "https://tailscale.com/cap/ssh",
    "https://tailscale.com/cap/tailnet-lock",
    "never-gso-equal-tail",
    "probe-udp-lifetime",
    "ssh-behavior-v1",
    "ssh-env-vars",
    "store-appc-routes",
    "tailnet-display-name",
];

const FUNNEL: &str = "Funnel needs Tailscale's ingress relays; the attribute is refused";
const IP_POOL: &str = "addresses are not handed out from pools; ipPool is refused";
/// Captures filed with the `nodeAttrs` ones that are about the policy's
/// `derpMap` section instead, and say nothing about node attributes.
fn about_node_attrs(capture: &&Capture) -> bool {
    !about_relays(capture)
}

fn about_relays(capture: &&Capture) -> bool {
    capture.test_id.starts_with("nodeattrs-derpmap-")
}

#[test]
fn relay_sections_are_accepted_and_refused_as_by_tailscale() {
    let captures = load("nodeattrs");
    let captures: Vec<&Capture> = captures.iter().filter(about_relays).collect();
    assert!(captures.len() >= 35, "only {} captures", captures.len());
    let refused = captures.iter().filter(|c| !c.accepted).count();
    assert!(refused >= 15, "only {refused} rejections");

    let mut failures = BTreeMap::new();
    for capture in captures {
        let answer = Policy::parse(&capture.policy).map_err(|e| e.to_string());
        let difference = match (&answer, capture.error.as_deref()) {
            (Ok(_), None) => continue,
            (Ok(_), Some(want)) => format!("accepted; want {want:?}"),
            (Err(got), None) => format!("rejected: {got}"),
            // A value of the wrong type is refused in the words of Go's
            // JSON decoder, which name its own types.
            (Err(_), Some(want)) if want.starts_with("json: cannot unmarshal") => continue,
            (Err(got), Some(want)) => {
                // Tailscale knows the names of its relays and says "host
                // name" of one. Here every name under its domain gets
                // the words it uses for the rest of the domain.
                let want = want.replace("Tailscale host name", "Tailscale hostname or subdomain");
                if *got == want {
                    continue;
                }
                format!("want {want:?}\n    got {got:?}")
            }
        };
        failures.insert(capture.test_id.clone(), difference);
    }
    check_against_known_gaps(
        failures,
        &[(
            "nodeattrs-derpmap-node-tailscale-ip",
            "Tailscale refuses the addresses of its own relays, which takes its list of them",
        )],
    );
}

/// The relay regions Tailscale sends a tailnet whose policy changes
/// none, by the capture of a policy that only scores regions.
fn tailscales_regions(captures: &[&Capture]) -> rustscale_types::DerpMap {
    let unchanged = captures
        .iter()
        .find(|c| c.test_id == "nodeattrs-derpmap-homeparams-regionscore")
        .expect("the capture of a policy that changes no region");
    let relays = unchanged.devices.values().next().expect("a device");
    let ids = &relays.relays.as_ref().expect("its relays").region_ids;
    assert!(ids.len() >= 20 && ids.iter().all(|id| *id < 900), "{ids:?}");
    rustscale_types::DerpMap {
        regions: ids
            .iter()
            .map(|id| rustscale_types::DerpRegion {
                id: *id,
                code: format!("tailscale-{id}"),
                name: String::new(),
                avoid: false,
                no_measure_no_home: false,
                nodes: Vec::new(),
            })
            .collect(),
    }
}

/// A relay region as Tailscale serialises it, reduced to what clients
/// act on, with the defaults they apply to a field that is left out.
fn captured_region(region: &serde_json::Value) -> serde_json::Value {
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_owned();
    let on = |value: &serde_json::Value| value.as_bool().unwrap_or_default();
    let nodes: Vec<_> = region["Nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|node| {
            serde_json::json!({
                "name": text(&node["Name"]),
                "region": node["RegionID"],
                "host": text(&node["HostName"]),
                "cert": text(&node["CertName"]),
                "ipv4": text(&node["IPv4"]),
                "ipv6": text(&node["IPv6"]),
                "derp_port": match node["DERPPort"].as_i64().unwrap_or_default() {
                    0 => 443,
                    port => port,
                },
                "stun_port": match node["STUNPort"].as_i64().unwrap_or_default() {
                    0 => 3478,
                    port => port.max(-1),
                },
                "stun_only": on(&node["STUNOnly"]),
                "port_80": on(&node["CanPort80"]),
            })
        })
        .collect();
    serde_json::json!({
        "id": region["RegionID"],
        "code": text(&region["RegionCode"]),
        "name": text(&region["RegionName"]),
        "avoid": on(&region["Avoid"]),
        "no_measure_no_home": on(&region["NoMeasureNoHome"]),
        "nodes": nodes,
    })
}

/// The same reduction of a region this engine adds.
fn added_region(region: &rustscale_types::DerpRegion) -> serde_json::Value {
    let nodes: Vec<_> = region
        .nodes
        .iter()
        .map(|node| {
            let address = |fixed: Option<String>, unused: bool| match fixed {
                Some(address) => address,
                None if unused => "none".to_owned(),
                None => String::new(),
            };
            serde_json::json!({
                "name": node.name,
                "region": region.id,
                "host": node.host_name,
                "cert": node.cert_name.clone().unwrap_or_default(),
                "ipv4": address(node.ipv4.map(|a| a.to_string()), node.no_ipv4),
                "ipv6": address(node.ipv6.map(|a| a.to_string()), node.no_ipv6),
                "derp_port": node.derp_port,
                "stun_port": node.stun_port.map_or(-1, i64::from),
                "stun_only": node.stun_only,
                "port_80": node.can_port_80,
            })
        })
        .collect();
    serde_json::json!({
        "id": region.id,
        "code": region.code,
        "name": region.name,
        "avoid": region.avoid,
        "no_measure_no_home": region.no_measure_no_home,
        "nodes": nodes,
    })
}

#[test]
fn relays_a_policy_sets_are_sent_as_by_tailscale() {
    let captures = load("nodeattrs");
    let captures: Vec<&Capture> = captures.iter().filter(about_relays).collect();
    let configured = tailscales_regions(&captures);

    let mut failures = BTreeMap::new();
    let mut compared = 0;
    let (mut adding, mut removing, mut omitting) = (0, 0, 0);
    for capture in captures.iter().filter(|c| c.accepted) {
        let policy = match Policy::parse(&capture.policy) {
            Ok(policy) => policy,
            // Counted by the test of what is accepted.
            Err(_) => continue,
        };
        let sent = policy.relays.apply(configured.clone());
        let ids: Vec<u32> = sent.regions.iter().map(|region| region.id).collect();
        let added: BTreeMap<String, serde_json::Value> = sent
            .regions
            .iter()
            .filter(|region| region.id >= 900)
            .map(|region| (region.id.to_string(), added_region(region)))
            .collect();
        for (name, device) in &capture.devices {
            let Some(relays) = &device.relays else {
                continue;
            };
            compared += 1;
            // Tailscale sends no region scores, whatever the policy's
            // `HomeParams` say, and this engine keeps none to send.
            let want_added: BTreeMap<String, serde_json::Value> = relays
                .added
                .iter()
                .map(|(id, region)| (id.clone(), captured_region(region)))
                .collect();
            if relays.home_params {
                failures.insert(capture.test_id.clone(), format!("{name}: HomeParams sent"));
            } else if relays.region_ids != ids {
                failures.insert(
                    capture.test_id.clone(),
                    format!("{name}:\n   want {:?}\n    got {ids:?}", relays.region_ids),
                );
            } else if want_added != added {
                failures.insert(
                    capture.test_id.clone(),
                    format!("{name}:\n   want {want_added:?}\n    got {added:?}"),
                );
            }
        }
        if !capture.devices.is_empty() {
            adding += usize::from(!policy.relays.added.is_empty());
            removing += usize::from(!policy.relays.removed.is_empty());
            omitting += usize::from(policy.relays.omit_configured);
        }
    }
    assert!(compared >= 15, "only {compared} devices compared");
    // Each thing a policy can do is among what was compared.
    assert!(
        adding >= 3 && removing >= 1 && omitting >= 1,
        "{adding} {removing} {omitting}"
    );
    check_against_known_gaps(failures, &[]);
}

const SERVERS_OWN: &str = "Tailscale accepts its own capability names as attributes; here the \
                           server alone decides those, so the policy is refused";

/// `nodeAttrs` captures the engine is known to answer differently.
const NODE_ATTR_GAPS: &[(&str, &str)] = &[
    ("nodeattrs-attr-c7-file-sharing", SERVERS_OWN),
    ("nodeattrs-attr-c8-admin", SERVERS_OWN),
    ("nodeattrs-attr-c9-ssh", SERVERS_OWN),
    ("nodeattrs-attr-c1-funnel", FUNNEL),
    ("nodeattrs-funnel-f1-tag", FUNNEL),
    ("nodeattrs-funnel-f2-user", FUNNEL),
    ("nodeattrs-ippool-g1-admin", IP_POOL),
    ("nodeattrs-ippool-g2-group", IP_POOL),
    ("nodeattrs-ippool-g3-mixed", IP_POOL),
];

#[test]
fn node_attributes_match_tailscale() {
    let captures = load("nodeattrs");
    let captures: Vec<&Capture> = captures.iter().filter(about_node_attrs).collect();
    assert!(captures.len() >= 60, "only {} captures", captures.len());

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
        let (mut users, nodes, ids) = tailnet(capture);
        // The roles the three users held in the tailnet the captures
        // were taken in, as the captures of role targets show them.
        for user in &mut users {
            user.role = match user.name.as_str() {
                "odin" => rustscale_types::Role::Owner,
                _ => rustscale_types::Role::Admin,
            };
        }
        let evaluation = policy.evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        for (name, device) in &capture.devices {
            let from_policy =
                |attribute: &&String| !NOT_FROM_NODE_ATTRS.contains(&attribute.as_str());
            let want: BTreeSet<&String> = device.capabilities.iter().filter(from_policy).collect();
            let got: BTreeSet<&String> = evaluation
                .attributes()
                .get(&ids[name])
                .into_iter()
                .flatten()
                .filter(from_policy)
                .collect();
            compared += 1;
            if want != got {
                failures
                    .entry(capture.test_id.clone())
                    .or_insert_with(|| format!("{name}:\n   want {want:?}\n    got {got:?}"));
            }
            // Tailscale leaves the IPv4 address out of what a device
            // with `disable-ipv4` is told of itself, which is what the
            // core does with the attribute.
            let has_ipv4 = device
                .addresses
                .iter()
                .any(|address| !address.contains(':'));
            if has_ipv4
                == got
                    .iter()
                    .any(|attribute| attribute.as_str() == "disable-ipv4")
            {
                failures
                    .entry(capture.test_id.clone())
                    .or_insert_with(|| format!("{name}: addresses {:?}", device.addresses));
            }
        }
    }
    assert!(compared >= 280, "only {compared} devices compared");
    check_against_known_gaps(failures, NODE_ATTR_GAPS);
}

#[test]
fn node_attribute_policies_tailscale_rejects_are_rejected() {
    let captures = load("nodeattrs");
    let rejected: Vec<_> = captures
        .iter()
        .filter(about_node_attrs)
        .filter(|c| !c.accepted)
        .collect();
    assert!(rejected.len() >= 4, "only {} rejections", rejected.len());

    let mut failures = BTreeMap::new();
    for capture in rejected {
        // Tailscale answered one of them with "internal server error",
        // which is not a message to match.
        let want = capture
            .error
            .as_deref()
            .filter(|m| *m != "internal server error");
        match (Policy::parse(&capture.policy), want) {
            (Ok(_), _) => {
                failures.insert(capture.test_id.clone(), "accepted".to_owned());
            }
            (Err(e), Some(want)) if e.to_string() != want => {
                failures.insert(
                    capture.test_id.clone(),
                    format!("want {want:?}\n    got {:?}", e.to_string()),
                );
            }
            (Err(_), _) => {}
        }
    }
    check_against_known_gaps(
        failures,
        &[(
            "nodeattrs-error-e4-reserved-ippool",
            "refused as unsupported before the pool's range is looked at",
        )],
    );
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
fn compare_ssh_rules(category: &str, failures: &mut BTreeMap<String, String>) -> usize {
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
            let got: Vec<NormalSsh> = evaluation
                .ssh(ids[name])
                .iter()
                .map(NormalSsh::of_rule)
                .collect();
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
    let compared = compare_ssh_rules("ssh", &mut failures);
    assert!(compared >= 1300, "only {compared} devices compared");
    let forwarding = compare_ssh_rules("ssh-forwarding", &mut failures);
    assert!(forwarding >= 4, "only {forwarding} devices compared");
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
    assert!(rejections >= 64, "only {rejections} rejections");
    check_against_known_gaps(failures, KNOWN_SSH_REJECTION_GAPS);
}

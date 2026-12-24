//! Replays captures of Tailscale's hosted control plane against the policy
//! engine: for each captured policy and tailnet, every node must get the
//! packet filter and the peer list Tailscale sent, and a policy Tailscale
//! refused must be refused with Tailscale's message.
//!
//! The captures live in `conformance/tailscale-captures/acl` (see the
//! README there for where they come from). A check that does not pass yet
//! must be listed in `acl-known-gaps.toml` with a reason; a listed check
//! that passes fails the test too, so the list cannot go stale.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rustscale_policy::{Compiled, DefaultPolicy, Policy, Snapshot, SnapshotNode, SnapshotUser, Wildcard};
use rustscale_types::FilterRule;
use serde::Deserialize;
use serde_json::Value as Json;

#[derive(Debug, Deserialize)]
struct Capture {
    test_id: String,
    error: Option<CaptureError>,
    policy: Json,
    users: Vec<CaptureUser>,
    nodes: BTreeMap<String, CaptureNode>,
}

#[derive(Debug, Deserialize)]
struct CaptureError {
    message: String,
}

#[derive(Debug, Deserialize)]
struct CaptureUser {
    id: u64,
    name: String,
    email: String,
}

#[derive(Debug, Deserialize)]
struct CaptureNode {
    user: Option<String>,
    tags: BTreeSet<String>,
    ipv4: String,
    ipv6: String,
    #[serde(default)]
    approved_routes: Vec<String>,
    /// Absent when the capture has no data for this node.
    packet_filter: Option<Vec<WireRule>>,
    peers: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRule {
    #[serde(rename = "SrcIPs")]
    src_ips: Vec<String>,
    #[serde(rename = "DstPorts")]
    dst_ports: Vec<WireDest>,
    #[serde(rename = "IPProto", default)]
    ip_proto: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct WireDest {
    #[serde(rename = "IP")]
    ip: String,
    #[serde(rename = "Ports")]
    ports: WirePorts,
}

#[derive(Debug, Deserialize)]
struct WirePorts {
    #[serde(rename = "First")]
    first: u16,
    #[serde(rename = "Last")]
    last: u16,
}

/// A rule with its lists sorted. Tailscale does not order sources or
/// destinations in a way clients depend on; the order of the rules
/// themselves is compared.
type Normalised = (Vec<String>, Vec<(String, u16, u16)>, Vec<u8>);

fn normalise_wire(rule: &WireRule) -> Normalised {
    let mut srcs = rule.src_ips.clone();
    srcs.sort();
    let mut dsts: Vec<_> = rule
        .dst_ports
        .iter()
        .map(|d| (d.ip.clone(), d.ports.first, d.ports.last))
        .collect();
    dsts.sort();
    let mut protos = rule.ip_proto.clone();
    protos.sort();
    (srcs, dsts, protos)
}

fn normalise(rule: &FilterRule) -> Normalised {
    let mut srcs: Vec<String> = rule.sources.iter().map(ToString::to_string).collect();
    srcs.sort();
    let mut dsts: Vec<_> = rule
        .destinations
        .iter()
        .map(|d| (d.addr.to_string(), d.ports.first, d.ports.last))
        .collect();
    dsts.sort();
    let mut protos = rule.protocols.clone();
    protos.sort();
    (srcs, dsts, protos)
}

fn captures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/tailscale-captures")
}

fn load_captures() -> Vec<Capture> {
    let dir = captures_dir().join("acl");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("reading {}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    assert!(paths.len() >= 200, "expected the ACL captures in {}", dir.display());
    paths
        .iter()
        .map(|p| {
            serde_json::from_str(&std::fs::read_to_string(p).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
        })
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Gaps {
    #[serde(default)]
    gap: Vec<Gap>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Gap {
    /// `<test_id>/<check>` or `<test_id>/<node>/<check>`.
    check: String,
    reason: String,
}

fn known_gaps() -> BTreeMap<String, String> {
    let path = captures_dir().join("acl-known-gaps.toml");
    let gaps: Gaps = toml::from_str(&std::fs::read_to_string(&path).unwrap())
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    gaps.gap
        .into_iter()
        .map(|g| {
            assert!(!g.reason.trim().is_empty(), "{} needs a reason", g.check);
            (g.check, g.reason)
        })
        .collect()
}

fn policy_text(capture: &Capture) -> String {
    match &capture.policy {
        Json::String(text) => text.clone(),
        other => serde_json::to_string(other).unwrap(),
    }
}

fn snapshot(capture: &Capture) -> (Snapshot, BTreeMap<u64, String>) {
    // Policies name users by email, so that is the login.
    let users: Vec<SnapshotUser> = capture
        .users
        .iter()
        .map(|u| SnapshotUser {
            id: u.id,
            name: u.email.clone(),
        })
        .collect();
    let mut names = BTreeMap::new();
    let nodes = capture
        .nodes
        .iter()
        .enumerate()
        .map(|(i, (name, node))| {
            let id = i as u64 + 1;
            names.insert(id, name.clone());
            let user = node
                .user
                .as_ref()
                .map(|login| {
                    capture
                        .users
                        .iter()
                        .find(|u| &u.name == login)
                        .unwrap_or_else(|| panic!("{}: unknown user {login}", capture.test_id))
                        .id
                })
                .unwrap_or(capture.users[0].id);
            SnapshotNode {
                id,
                user,
                tags: node.tags.clone(),
                ipv4: Some(node.ipv4.parse().unwrap()),
                ipv6: Some(node.ipv6.parse().unwrap()),
                approved_routes: node
                    .approved_routes
                    .iter()
                    .map(|r| r.parse().unwrap())
                    .collect(),
            }
        })
        .collect();
    (Snapshot { users, nodes }, names)
}

/// Runs `check` for every named check and compares the outcome with the
/// known-gaps list. `check` returns `None` on a match, or what differed.
struct Report {
    kind: &'static str,
    gaps: BTreeMap<String, String>,
    ran: usize,
    failures: Vec<String>,
    stale: Vec<String>,
}

impl Report {
    fn new(kind: &'static str) -> Self {
        Self {
            kind,
            gaps: known_gaps(),
            ran: 0,
            failures: Vec::new(),
            stale: Vec::new(),
        }
    }

    fn check(&mut self, name: String, difference: Option<String>) {
        self.ran += 1;
        match (difference, self.gaps.contains_key(&name)) {
            (None, false) | (Some(_), true) => {}
            (None, true) => self.stale.push(name),
            (Some(diff), false) => self.failures.push(format!("{name}: {diff}")),
        }
    }

    fn finish(self) {
        let listed = self
            .gaps
            .keys()
            .filter(|k| k.ends_with(&format!("/{}", self.kind)))
            .count();
        println!(
            "{}: {} checks, {} known gaps",
            self.kind, self.ran, listed
        );
        assert!(
            self.stale.is_empty(),
            "these checks pass now; remove them from acl-known-gaps.toml:\n{}",
            self.stale.join("\n")
        );
        assert!(
            self.failures.is_empty(),
            "{} of {} {} checks differ from Tailscale:\n{}",
            self.failures.len(),
            self.ran,
            self.kind,
            self.failures.join("\n")
        );
        assert!(self.ran > 0);
    }
}

fn compiled(capture: &Capture) -> Result<(Compiled, Snapshot, BTreeMap<u64, String>), String> {
    // `Policy::parse`, not `parse_enforceable`: nearly every capture has an
    // `autoApprovers` section, which rustscale validates but does not act
    // on. The routes it would approve are given by the capture's topology.
    let policy = Policy::parse(&policy_text(capture)).map_err(|e| e.to_string())?;
    let (snapshot, names) = snapshot(capture);
    let compiled = Compiled::new(
        Some(&policy),
        DefaultPolicy::AllowAll,
        &snapshot,
        &Wildcard::default(),
    );
    Ok((compiled, snapshot, names))
}

#[test]
fn acl_captures_packet_filters_match_tailscale() {
    let mut report = Report::new("filter");
    for capture in load_captures().iter().filter(|c| c.error.is_none()) {
        let result = compiled(capture);
        for (i, (name, node)) in capture.nodes.iter().enumerate() {
            let Some(want) = &node.packet_filter else {
                continue;
            };
            let difference = match &result {
                Err(e) => Some(format!("Tailscale accepted this policy; rustscale says: {e}")),
                Ok((compiled, snapshot, _)) => {
                    let got: Vec<Normalised> = compiled
                        .filter_for(&snapshot.nodes[i])
                        .iter()
                        .map(normalise)
                        .collect();
                    let want: Vec<Normalised> = want.iter().map(normalise_wire).collect();
                    (got != want).then(|| format!("\n  want {want:?}\n  got  {got:?}"))
                }
            };
            report.check(format!("{}/{name}/filter", capture.test_id), difference);
        }
    }
    report.finish();
}

#[test]
fn acl_captures_peer_lists_match_tailscale() {
    let mut report = Report::new("peers");
    for capture in load_captures().iter().filter(|c| c.error.is_none()) {
        let result = compiled(capture);
        for (i, (name, node)) in capture.nodes.iter().enumerate() {
            let Some(want) = &node.peers else {
                continue;
            };
            let difference = match &result {
                Err(e) => Some(format!("Tailscale accepted this policy; rustscale says: {e}")),
                Ok((compiled, snapshot, names)) => {
                    let mut got: Vec<String> = compiled
                        .visible_peers(snapshot, &snapshot.nodes[i])
                        .iter()
                        .map(|id| names[id].clone())
                        .collect();
                    got.sort();
                    (&got != want).then(|| format!("\n  want {want:?}\n  got  {got:?}"))
                }
            };
            report.check(format!("{}/{name}/peers", capture.test_id), difference);
        }
    }
    report.finish();
}

#[test]
fn acl_captures_refused_policies_are_refused_with_tailscales_message() {
    let mut report = Report::new("refused");
    for capture in load_captures() {
        let Some(error) = &capture.error else {
            continue;
        };
        let difference = match Policy::parse(&policy_text(&capture)) {
            Ok(_) => Some(format!(
                "Tailscale refused this policy ({}); rustscale accepted it",
                error.message
            )),
            Err(e) if e.problems.iter().any(|p| p.message.contains(&error.message)) => None,
            Err(e) => Some(format!("\n  want {:?}\n  got  {:?}", error.message, e.to_string())),
        };
        report.check(format!("{}/refused", capture.test_id), difference);
    }
    report.finish();
}

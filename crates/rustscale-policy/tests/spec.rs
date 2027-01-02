//! Holds the formal specification in `spec/policy` against Tailscale's
//! own answers, and the engine against the specification.
//!
//! The specification is written in Lean, and is also a program: given a
//! policy, a tailnet and the packet filter of every device, it looks for
//! a packet that a filter treats otherwise than the policy means. It
//! tries every combination that can make a difference, so finding none
//! settles it for that policy and tailnet. It judges the same way whatever
//! else `Answers` holds, such as the peers each device is told about.
//!
//! Run with: cargo test -p rustscale-policy --test spec -- --ignored

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use ipnet::IpNet;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed, TestCaseError, TestRunner};
use rustscale_plugin_api::{Ctx, PolicyEngine, RequestId, TailnetView};
use rustscale_policy::{AclPolicyEngine, Policy, PolicyNode, PolicyUser, Router, Tailnet, hujson};
use rustscale_types::{FilterRule, SshAction, SshRule};
use serde::Serialize;
use serde_json::{Value, json};

mod captures;
mod cases;
mod wire;
use captures::CapturedRoutes;
use cases::{Case, case_with_own_users, misplaced};

/// What devices were sent, by device. One that is not listed is not
/// judged.
#[derive(Default)]
struct Answers {
    filters: BTreeMap<u64, Value>,
    peers: BTreeMap<u64, Vec<u64>>,
    /// What the routers handed out, and by device and router the routes
    /// the device was told of.
    routers: Vec<Router>,
    routes: BTreeMap<u64, BTreeMap<u64, Vec<IpNet>>>,
    ssh: BTreeMap<u64, Value>,
    attributes: BTreeMap<u64, BTreeSet<String>>,
    approvals: BTreeMap<u64, Approvals>,
    /// Whether someone may give a device some tags.
    tagging: Vec<Value>,
}

/// The routes a device advertises, and those of them the policy approves.
#[derive(Serialize)]
struct Approvals {
    advertised: Vec<IpNet>,
    approved: Vec<IpNet>,
}

struct Spec {
    program: PathBuf,
    child: Child,
    questions: ChildStdin,
    answers: BufReader<ChildStdout>,
}

/// Starts the program the specification was built into.
fn spawn(program: &Path) -> (Child, ChildStdin, BufReader<ChildStdout>) {
    let mut child = Command::new(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let questions = child.stdin.take().unwrap();
    let answers = BufReader::new(child.stdout.take().unwrap());
    (child, questions, answers)
}

impl Spec {
    fn start() -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/policy");
        // Two builds at the same time get in each other's way.
        static BUILDING: Mutex<()> = Mutex::new(());
        let building = BUILDING.lock().unwrap();
        let out = Command::new("lake")
            .args(["build", "--wfail"])
            .current_dir(&dir)
            .output()
            .expect("running `lake build` (is Lean installed?)");
        assert!(
            out.status.success(),
            "building the specification failed: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        drop(building);
        let program = dir.join(".lake/build/bin/policyspec");
        let (child, questions, answers) = spawn(&program);
        Self {
            program,
            child,
            questions,
            answers,
        }
    }

    /// The packets `filters` treat otherwise than `policy` means, one for
    /// each device that has any, and the `peers` a device is told about
    /// or not told about by mistake, and the routes likewise.
    ///
    /// A case that ends the program fails, and the program is started
    /// again: otherwise every later case would fail too.
    fn wrong(
        &mut self,
        policy: &str,
        users: &[PolicyUser],
        nodes: &[PolicyNode],
        answers: &Answers,
    ) -> Result<Vec<Value>, TestCaseError> {
        let policy: Value = serde_json::from_str(&hujson::to_json(policy).unwrap()).unwrap();
        let users: Vec<Value> = users
            .iter()
            .map(|user| {
                json!({
                    "id": user.id, "name": user.name, "local": user.local,
                    "email": user.email, "role": user.role.to_string(),
                })
            })
            .collect();
        let nodes: Vec<Value> = nodes
            .iter()
            .map(|node| {
                json!({
                    "id": node.id, "user": node.user, "tags": node.tags,
                    "zone": node.zone,
                    "ips": node.ips, "routes": node.approved_routes,
                })
            })
            .collect();
        let routers: Vec<Value> = answers
            .routers
            .iter()
            .map(|r| json!({"id": r.id, "serving": r.serving, "standby": r.standby}))
            .collect();
        let question = json!({"policy": policy, "zones": cases::zones(), "users": users, "nodes": nodes, "filters": answers.filters, "peers": answers.peers,
                "routers": routers, "routes": answers.routes, "ssh": answers.ssh, "attributes": answers.attributes,
                "approvals": answers.approvals, "tagging": answers.tagging});
        let answer = self.ask(&question)?;
        match answer["wrong"].as_array() {
            Some(wrong) => Ok(wrong.clone()),
            None => Err(TestCaseError::fail(format!(
                "the specification does not take the policy: {answer}"
            ))),
        }
    }

    /// Why `policy` is to be refused: what it puts where it may not
    /// stand, or names without defining it. An error if the
    /// specification cannot read it.
    fn faults(&mut self, policy: &str) -> Result<Result<Vec<String>, String>, TestCaseError> {
        let Ok(policy) = hujson::to_json(policy) else {
            return Ok(Err("no JSON".to_owned()));
        };
        let policy: Value = serde_json::from_str(&policy).unwrap();
        let answer = self.ask(&json!({
            "policy": policy, "zones": cases::zones(), "users": [], "nodes": [],
        }))?;
        if let Some(error) = answer["error"].as_str() {
            return Ok(Err(error.to_owned()));
        }
        let faults = answer.get("faults").cloned().unwrap_or_else(|| json!([]));
        Ok(Ok(serde_json::from_value(faults).unwrap()))
    }

    fn ask(&mut self, question: &Value) -> Result<Value, TestCaseError> {
        let mut line = String::new();
        let asked =
            writeln!(self.questions, "{question}").and_then(|()| self.answers.read_line(&mut line));
        if !matches!(asked, Ok(read) if read > 0) {
            let _ = self.child.kill();
            let status = self.child.wait();
            (self.child, self.questions, self.answers) = spawn(&self.program);
            return Err(TestCaseError::fail(format!(
                "the specification ended instead of answering: {status:?}"
            )));
        }
        Ok(serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("the specification answered {line:?}: {e}")))
    }
}

impl Drop for Spec {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A rule as clients are sent it.
fn wire(rule: &FilterRule) -> Value {
    let ports: Vec<Value> = rule
        .dst_ports
        .iter()
        .map(|dst| {
            json!({"IP": dst.ip, "Ports": {"First": dst.ports.first, "Last": dst.ports.last}})
        })
        .collect();
    let caps: Vec<Value> = rule
        .cap_grant
        .iter()
        .map(|grant| json!({"Dsts": grant.dsts, "CapMap": grant.cap_map}))
        .collect();
    json!({
        "SrcIPs": rule.src_ips, "DstPorts": ports, "IPProto": rule.ip_proto, "CapGrant": caps,
    })
}

/// An SSH rule as clients are sent it, as far as it decides who gets in.
fn wire_ssh(rule: &SshRule) -> Value {
    let principals: Vec<Value> = rule
        .principals
        .iter()
        .map(|ip| json!({"nodeIP": ip}))
        .collect();
    let action = match rule.action {
        SshAction::Accept => json!({"accept": true}),
        SshAction::Check => json!({"holdAndDelegate": "https://unused"}),
    };
    json!({"principals": principals, "sshUsers": rule.ssh_users, "action": action})
}

fn filters(policy: &Policy, users: &[PolicyUser], nodes: &[PolicyNode]) -> BTreeMap<u64, Value> {
    let evaluation = policy.evaluate(Tailnet { users, nodes });
    nodes
        .iter()
        .map(|node| {
            let rules = evaluation.filter(node.id).iter().map(wire);
            (node.id, rules.collect())
        })
        .collect()
}

fn from_env<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).map_or(default, |value| {
        value.parse().unwrap_or_else(|_| panic!("{name}={value:?}"))
    })
}

/// Routes that were approved though no entry of `autoApprovers` covers
/// them, so someone approved them: captures, a device and its routes.
const APPROVED_BY_HAND: &[(&[&str], &str, &[&str])] = &[
    (
        &["acl-self-routed-by-other-user"],
        "kris-router",
        &["100.64.0.19/32"],
    ),
    (
        &["acl-self-routed-by-third-user"],
        "mon-router",
        &["100.64.0.19/32"],
    ),
    (
        &["acl-self-routed-wide-route"],
        "kris-router",
        &["100.64.0.16/30"],
    ),
    (
        &["grant-via-internet-one-family-exit"],
        "exit-v4",
        &["2001:4860::/32"],
    ),
    (
        &["grant-via-internet-one-family-exit-untagged"],
        "exit-v4",
        &["0.0.0.0/0", "2001:4860::/32"],
    ),
    (
        &["grant-via-router-covered"],
        "caterpie",
        &["100.64.0.16/30"],
    ),
    (
        &["grant-via-router-covered"],
        "kris-router",
        &["100.64.0.1/32"],
    ),
    (OVERLAPPING, "ovl-r-ctrl", &["10.9.0.0/24"]),
    (OVERLAPPING, "ovl-r-host4", &["100.64.0.11/32"]),
    (OVERLAPPING, "ovl-r-host6", &["fd7a:115c:a1e0::b/128"]),
    (
        OVERLAPPING,
        "ovl-r-mapped",
        &[
            "::ffff:100.64.0.11/128",
            "::ffff:100.64.0.0/112",
            "::ffff:10.9.0.0/120",
        ],
    ),
    (
        OVERLAPPING,
        "ovl-r-narrow",
        &[
            "100.64.1.1/32",
            "100.64.1.2/31",
            "100.64.1.4/30",
            "100.64.1.8/29",
            "100.64.2.0/24",
            "fd7a:115c:a1e0::1:1/128",
            "fd7a:115c:a1e0::1:2/127",
            "fd7a:115c:a1e0::2:0/120",
        ],
    ),
    (
        OVERLAPPING,
        "ovl-r-via",
        &[
            "fd7a:115c:a1e0:b1a:0:7:a09:0/120",
            "fd7a:115c:a1e0:b1a:0:7:a09:5/128",
        ],
    ),
    (
        OVERLAPPING,
        "ovl-r-wide-in",
        &["100.64.0.8/29", "fd7a:115c:a1e0::/48"],
    ),
    (OVERLAPPING, "ovl-r-wide-out", &["0.0.0.0/1", "fd00::/8"]),
    (
        &["routes-tailnet-range-route"],
        "caterpie",
        &["100.64.0.16/30", "100.64.0.19/32"],
    ),
];

/// Two captures of the same routers, whose routes overlap the tailnet's
/// own ranges.
const OVERLAPPING: &[&str] = &["routes-t4-admin", "routes-t5-oauth-routes-scope"];

/// The specification describes what Tailscale does: every filter
/// Tailscale sent lets in what the specification says and no more, every
/// device was told about the peers and routes it names, and had those of
/// its own routes approved that it names.
#[test]
#[ignore = "needs Lean"]
fn the_specification_describes_tailscale() {
    let mut spec = Spec::start();
    let mut wrong = Vec::new();
    let mut left_out = BTreeSet::new();
    let mut by_hand = BTreeSet::new();
    for (captures, device, routes) in APPROVED_BY_HAND {
        for capture in *captures {
            for route in *routes {
                let route: IpNet = route.parse().unwrap();
                by_hand.insert(((*capture).to_owned(), (*device).to_owned(), route));
            }
        }
    }
    for category in ["acl", "grant", "routes"] {
        let (mut policies, mut devices) = (0, 0);
        for capture in captures::load::<Value>(category) {
            if !capture.accepted {
                continue;
            }
            let (users, nodes, ids) = captures::tailnet(&capture);
            let approvals = (capture.nodes.iter())
                .map(|(name, node)| {
                    let approvals = Approvals {
                        advertised: node.routable_ips.clone(),
                        approved: node.approved_routes.clone(),
                    };
                    (ids[name], approvals)
                })
                .collect();
            let mut filters: BTreeMap<u64, Value> = BTreeMap::new();
            let mut peers: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for (name, device) in &capture.devices {
                let rules = device.get("packet_filter_rules").cloned();
                let told = device.get("peers").and_then(Value::as_array);
                let told = told
                    .into_iter()
                    .flatten()
                    .map(|peer| ids[peer.as_str().unwrap()]);
                peers.insert(ids[name], told.collect());
                filters.insert(ids[name], rules.unwrap_or_else(|| json!([])));
            }
            let told_by: BTreeMap<&String, BTreeMap<String, CapturedRoutes>> = capture
                .devices
                .iter()
                .map(|(name, device)| {
                    let told = device.get("peer_routes").cloned();
                    let told = told.map(|told| serde_json::from_value(told).unwrap());
                    (name, told.unwrap_or_default())
                })
                .collect();
            let told = told_by.iter().map(|(name, told)| (*name, told)).collect();
            let routers = captures::routers(&nodes, &ids, &told);
            // For every device, what it was told of every other. Of one
            // that is not its peer it was told nothing.
            let name_of = |id: &u64| ids.iter().find(|(_, of)| *of == id).unwrap().0;
            let routes = (peers.keys())
                .map(|id| {
                    let told = &told_by[name_of(id)];
                    let of_other = |other: &u64| {
                        let routes = told.get(name_of(other)).map(|routes| &routes.allowed);
                        (*other, routes.into_iter().flatten().copied().collect())
                    };
                    let others = ids.values().filter(|other| *other != id);
                    (*id, others.map(of_other).collect())
                })
                .collect();
            policies += 1;
            devices += filters.len();
            let answers = Answers {
                filters,
                peers,
                routers,
                routes,
                approvals,
                ..Answers::default()
            };
            let found = spec.wrong(&capture.policy, &users, &nodes, &answers);
            for packet in found.unwrap_or_else(|e| panic!("{}: {e}", capture.test_id)) {
                if packet.get("peer").is_some() || packet.get("router").is_some() {
                    let name = name_of(&packet["device"].as_u64().unwrap());
                    let listed = (captures::PEERS_NOT_COMPARED.iter())
                        .find(|pair| **pair == (&*capture.test_id, name));
                    if let Some(listed) = listed {
                        left_out.insert(listed);
                        continue;
                    }
                }
                if packet["approved"] == false {
                    let name = name_of(&packet["device"].as_u64().unwrap());
                    let route = packet["route"].as_str().unwrap().parse().unwrap();
                    let entry = (capture.test_id.clone(), name.clone(), route);
                    if by_hand.remove(&entry) {
                        continue;
                    }
                }
                wrong.push(format!("{}: {packet}", capture.test_id));
            }
        }
        println!("{category}: {policies} policies, {devices} filters judged");
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
    let now_match: Vec<_> = (captures::PEERS_NOT_COMPARED.iter())
        .filter(|pair| !left_out.contains(pair))
        .collect();
    assert!(now_match.is_empty(), "no longer differ: {now_match:?}");
    assert!(by_hand.is_empty(), "not approved by hand: {by_hand:?}");
}

/// The same for Tailscale SSH: every device was sent rules that let in
/// whom the specification says, and ask for a check where it says.
#[test]
#[ignore = "needs Lean"]
fn the_specification_describes_tailscale_ssh() {
    let mut spec = Spec::start();
    let mut wrong = Vec::new();
    let mut devices = 0;
    for category in ["ssh", "ssh-forwarding"] {
        for capture in captures::load::<Value>(category) {
            if !capture.accepted {
                continue;
            }
            let (users, nodes, ids) = captures::tailnet(&capture);
            let rules = |device: &Value| device["ssh_rules"].clone();
            let answers = Answers {
                ssh: (capture.devices.iter())
                    .map(|(name, device)| (ids[name], rules(device)))
                    .collect(),
                ..Answers::default()
            };
            devices += answers.ssh.len();
            let found = spec.wrong(&capture.policy, &users, &nodes, &answers);
            for session in found.unwrap_or_else(|e| panic!("{}: {e}", capture.test_id)) {
                wrong.push(format!("{}: {session}", capture.test_id));
            }
        }
    }
    println!("ssh: {devices} devices judged");
    assert!(devices >= 1300, "only {devices} devices judged");
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// A device that would also let in an address of no device is found out.
#[test]
#[ignore = "needs Lean"]
fn ssh_rules_let_in_devices_alone() {
    let captures = captures::load::<Value>("ssh");
    let opened = captures.iter().filter(|capture| capture.accepted);
    let (capture, name, mut rules) = opened
        .flat_map(|capture| {
            (capture.devices.iter()).map(move |(name, device)| (capture, name, device))
        })
        .map(|(capture, name, device)| (capture, name, device["ssh_rules"].clone()))
        .find(|(_, _, rules)| rules[0]["principals"][0].is_object())
        .unwrap();
    let (users, nodes, ids) = captures::tailnet(capture);
    let mut spec = Spec::start();
    let mut wrong = |rules: &Value| {
        let answers = Answers {
            ssh: [(ids[name], rules.clone())].into(),
            ..Answers::default()
        };
        spec.wrong(&capture.policy, &users, &nodes, &answers)
            .unwrap()
    };
    assert_eq!(wrong(&rules), [] as [Value; 0]);
    let principals = rules[0]["principals"].as_array_mut().unwrap();
    principals.push(json!({"nodeIP": "100.64.99.99"}));
    let found = wrong(&rules);
    assert_eq!(found[0]["src"], "100.64.99.99", "{found:?}");
}

/// The same for the attributes `nodeAttrs` gives.
#[test]
#[ignore = "needs Lean"]
fn the_specification_describes_tailscale_node_attributes() {
    let mut spec = Spec::start();
    let mut wrong = Vec::new();
    let mut devices = 0;
    for capture in captures::load::<Value>("nodeattrs") {
        // Those about `derpMap` recorded no attributes.
        if !capture.accepted || capture.test_id.starts_with("nodeattrs-derpmap-") {
            continue;
        }
        let (mut users, nodes, ids) = captures::tailnet(&capture);
        captures::set_roles(&mut users);
        let attributes = (capture.devices.iter())
            .map(|(name, device)| {
                let own = serde_json::from_value(device["capabilities"].clone()).unwrap();
                (ids[name], own)
            })
            .collect();
        let answers = Answers {
            attributes,
            ..Answers::default()
        };
        devices += answers.attributes.len();
        let found = spec.wrong(&capture.policy, &users, &nodes, &answers);
        for difference in found.unwrap_or_else(|e| panic!("{}: {e}", capture.test_id)) {
            let name = difference["attribute"].as_str().unwrap();
            if !captures::NOT_FROM_NODE_ATTRS.contains(&name) && !WITH_FUNNEL.contains(&name) {
                wrong.push(format!("{}: {difference}", capture.test_id));
            }
        }
    }
    println!("nodeattrs: {devices} devices judged");
    assert!(devices >= 280, "only {devices} devices judged");
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// What Tailscale's service tells a device besides, once it has the
/// attribute `funnel`.
const WITH_FUNNEL: &[&str] = &[
    "https://tailscale.com/cap/funnel-ports?ports=443,8443,10000",
    "https://tailscale.com/cap/warn-funnel-no-https",
];

/// Parts of what Tailscale answers to policies the specification has
/// nothing against, because of how something in them is written or of a
/// part of the policy that is not described.
const REFUSED_FOR_ELSE: &[&str] = &[
    // The policy's own tests.
    "test(s) failed",
    "SSH tests ",
    // `derpMap`, `ipPool` and fields that do not exist.
    "derpMap",
    "DERP",
    "region ID",
    "IPPool",
    "json: unknown field",
    // How names, ports, prefixes, actions, times and logins are written.
    "action must be specified",
    "is not a valid action",
    "action=\"deny\" is not supported",
    "port range",
    "has non-address bits set",
    "capability name must",
    "tag names must start with a letter",
    "acceptEnv values cannot be empty",
    "checkPeriod",
    "time: invalid duration",
    "user \"\" is not valid",
    "user \"*\" is not valid",
    // Tailscale knows which e-mail domains belong to a tailnet.
    "is not a domain associated with your organization",
];

/// A capture with two things wrong with it. Tailscale names the SSH rule
/// without `users`; the specification cannot read the other one, whose
/// action is empty.
const UNREADABLE: &str = "ssh-reject-two-rules-invalid";

/// The specification has something against every policy Tailscale refused
/// over what it names where, and nothing against those it accepted.
#[test]
#[ignore = "needs Lean"]
fn the_specification_refuses_what_tailscale_refuses() {
    let mut spec = Spec::start();
    let mut wrong = Vec::new();
    let (mut accepted, mut refused) = (0, 0);
    for category in [
        "acl",
        "grant",
        "routes",
        "nodeattrs",
        "ssh",
        "ssh-forwarding",
        "policytest",
        "sshtest",
    ] {
        for capture in captures::load::<Value>(category) {
            let faults = spec.faults(&capture.policy).unwrap();
            let Some(error) = &capture.error else {
                accepted += 1;
                if faults != Ok(vec![]) {
                    wrong.push(format!("{}: accepted, but {faults:?}", capture.test_id));
                }
                continue;
            };
            let for_else = REFUSED_FOR_ELSE.iter().any(|part| error.contains(part));
            let found = faults.as_ref().is_ok_and(|faults| !faults.is_empty());
            refused += usize::from(found);
            // A policy can have more than one thing wrong with it, and
            // Tailscale names the first it comes to.
            let unreadable = capture.test_id == UNREADABLE && faults.is_err();
            if !found && !for_else && !unreadable {
                wrong.push(format!("{}: {error:?}, but {faults:?}", capture.test_id));
            }
        }
    }
    println!("{accepted} accepted policies and {refused} refused ones judged");
    assert!(accepted >= 800 && refused >= 80, "{accepted}, {refused}");
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// What the engine says to everyone who could ask for tags, for each tag
/// and for some two at once.
fn tagging(policy: &Policy, users: &[PolicyUser]) -> Vec<Value> {
    let tags: Vec<String> = Case::tags().into_iter().map(str::to_owned).collect();
    let one_or_two = tags.chunks(1).chain(tags.windows(2));
    let asked: Vec<BTreeSet<String>> = one_or_two
        .map(|tags| tags.iter().cloned().collect())
        .collect();
    let mut answers = Vec::new();
    for tags in &asked {
        // The last is a user who is not there.
        let people = (1..=users.len() as u64 + 1).map(Some);
        for by in people.chain([None]) {
            let may = policy.check_tags(users, by, tags).is_ok();
            answers.push(json!({"by": by, "tags": tags, "may": may}));
        }
        for held in &asked {
            let may = policy.check_tags_held(held, tags).is_ok();
            answers.push(json!({"by": held, "tags": tags, "may": may}));
        }
    }
    answers
}

/// Fails where the engine does otherwise than the specification says.
fn hold_engine_against(
    spec: &mut Spec,
    text: &str,
    policy: &Policy,
    users: &[PolicyUser],
    nodes: &[PolicyNode],
    routers: Vec<Router>,
) -> Result<(), TestCaseError> {
    let evaluation = policy.evaluate(Tailnet { users, nodes });
    let ids = nodes.iter().map(|node| node.id);
    let peers = ids.map(|id| (id, evaluation.peers(id).collect())).collect();
    let ssh = nodes
        .iter()
        .map(|node| {
            let rules = evaluation.ssh(node.id).iter().map(wire_ssh);
            (node.id, rules.collect())
        })
        .collect();
    // Of a device that is left out, or is not its peer, it is told no
    // route: the core only looks up the routes of peers.
    let routes = nodes
        .iter()
        .map(|node| {
            let mut told = evaluation.peer_routes(node.id, &routers);
            told.retain(|router, _| evaluation.peers(node.id).any(|peer| peer == *router));
            for router in routers.iter().filter(|router| router.id != node.id) {
                told.entry(router.id).or_default();
            }
            (node.id, told)
        })
        .collect();
    let filters = filters(policy, users, nodes);
    let attributes = nodes
        .iter()
        .map(|node| {
            let own = evaluation.attributes().get(&node.id).cloned();
            (node.id, own.unwrap_or_default())
        })
        .collect();
    let tailnet = Tailnet { users, nodes };
    let approvals = nodes
        .iter()
        .map(|node| {
            let advertised = Case::routes();
            let approved = (advertised.iter().copied())
                .filter(|route| policy.auto_approves(tailnet, node, *route))
                .collect();
            let approvals = Approvals {
                advertised,
                approved,
            };
            (node.id, approvals)
        })
        .collect();
    let answers = Answers {
        attributes,
        approvals,
        tagging: tagging(policy, users),
        filters,
        peers,
        routers,
        routes,
        ssh,
    };
    let wrong = spec.wrong(text, users, nodes, &answers)?;
    prop_assert!(
        wrong.is_empty(),
        "the engine and the specification differ: {wrong:?}"
    );
    Ok(())
}

/// Fails where the engine refuses a policy and the specification does
/// not, or the other way around. Returns whether both do.
fn hold_refusal_against(spec: &mut Spec, text: &str) -> Result<bool, TestCaseError> {
    // As the server asks, which knows what DNS zones there are.
    let view = TailnetView {
        users: &[],
        nodes: &[],
        zones: &cases::zones(),
    };
    let refused = AclPolicyEngine::new()
        .check(&Ctx::start(RequestId(0)), Some(view), text)
        .err();
    let faults = spec.faults(text)?.map_err(TestCaseError::fail)?;
    prop_assert!(
        refused.is_some() != faults.is_empty(),
        "the engine says {refused:?}, the specification {faults:?}"
    );
    Ok(refused.is_some())
}

/// A case random policies hardly ever reach. A grant sends `tag:b` to the
/// office through `tag:a`, and another router serves the office. The
/// office may use the drives of `tag:b`, so `tag:b` holds the other half
/// of that capability towards it, and is told of the route after all.
#[test]
#[ignore = "needs Lean"]
fn half_a_pair_of_capabilities_leads_to_a_route() {
    let text = json!({
        "tagOwners": {"tag:a": [], "tag:b": [], "tag:c": []},
        "grants": [
            {"src": ["tag:b"], "dst": ["10.33.0.0/16"], "ip": ["*"], "via": ["tag:a"]},
            {"src": ["10.33.0.0/16"], "dst": ["tag:b"],
             "app": {"tailscale.com/cap/drive": [{"shares": ["*"], "access": "rw"}]}},
        ],
    })
    .to_string();
    let office: IpNet = "10.33.0.0/16".parse().unwrap();
    let node = |id: u64, tag: &str, approved_routes| PolicyNode {
        id,
        user: None,
        tags: [tag.to_owned()].into(),
        ips: vec![format!("100.64.0.{id}").parse().unwrap()],
        approved_routes,
        zone: None,
    };
    let nodes = [node(1, "tag:b", vec![]), node(2, "tag:c", vec![office])];
    let routers = vec![Router {
        id: 2,
        serving: vec![office],
        standby: vec![],
    }];
    let policy = Policy::parse(&text).unwrap();
    let told = policy.evaluate(Tailnet {
        users: &[],
        nodes: &nodes,
    });
    assert_eq!(told.peer_routes(1, &routers)[&2], [office]);
    hold_engine_against(&mut Spec::start(), &text, &policy, &[], &nodes, routers).unwrap();
}

#[test]
#[ignore = "needs Lean"]
fn the_engine_does_what_the_specification_says() {
    let spec = std::cell::RefCell::new(Spec::start());
    let cases = from_env("RUSTSCALE_FUZZ_CASES", 3000);
    let judged = std::cell::Cell::new(0);
    let mut runner = TestRunner::new(Config {
        cases,
        rng_seed: RngSeed::Fixed(from_env("RUSTSCALE_FUZZ_SEED", 6)),
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&case_with_own_users(), |case| {
        let text = case.policy.to_string();
        let policy = match Policy::parse(&text) {
            Ok(policy) => policy,
            Err(_) => return hold_refusal_against(&mut spec.borrow_mut(), &text).map(|_| ()),
        };
        judged.set(judged.get() + 1);
        let (users, nodes) = (case.users(), case.nodes());
        hold_engine_against(
            &mut spec.borrow_mut(),
            &text,
            &policy,
            &users,
            &nodes,
            case.routers(),
        )
    });
    println!("{} of {cases} policies judged", judged.get());
    if let Err(e) = result {
        panic!("{e}");
    }
}

/// Random policies in which names stand where they may not, or are not
/// defined, are refused when the specification says so and only then.
#[test]
#[ignore = "needs Lean"]
fn the_engine_refuses_what_the_specification_refuses() {
    let spec = std::cell::RefCell::new(Spec::start());
    let cases = from_env("RUSTSCALE_FUZZ_CASES", 3000) * 3;
    let refused = std::cell::Cell::new(0);
    let mut runner = TestRunner::new(Config {
        cases,
        rng_seed: RngSeed::Fixed(from_env("RUSTSCALE_FUZZ_SEED", 6)),
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&misplaced(), |case| {
        let text = case.policy.to_string();
        let is_refused = hold_refusal_against(&mut spec.borrow_mut(), &text)?;
        refused.set(refused.get() + u32::from(is_refused));
        Ok(())
    });
    let refused = refused.get();
    println!("{refused} of {cases} policies refused");
    if let Err(e) = result {
        panic!("{e}");
    }
    // About a quarter are refused with every name left in its place.
    assert!(
        refused * 5 >= cases * 2 && refused * 4 <= cases * 3,
        "{refused} of {cases} policies refused, so one side is hardly tried"
    );
}

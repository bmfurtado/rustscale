//! Compares the engine with Headscale's on policies and tailnets made up
//! at random: both must accept or refuse the policy, send every device
//! the same packet filter and tell it about the same peers.
//!
//! Headscale's engine is a Go library, called by the small program in
//! this crate's `policyoracle` directory, so the test needs Go. Which
//! version of Headscale is in the `go.mod` there.
//!
//! Run with: cargo test -p rustscale-policy --test headscale_fuzz -- --ignored
//!
//! Every run tries the same policies, so that a change to the engine is
//! what makes it fail. `RUSTSCALE_FUZZ_SEED` picks others, and
//! `RUSTSCALE_FUZZ_CASES` how many.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use ipnet::IpNet;
use proptest::prelude::*;
use proptest::sample::{select, subsequence};
use proptest::test_runner::{Config, RngSeed, TestRunner};
use rustscale_policy::{Policy, PolicyNode, PolicyUser, Tailnet};
use serde::Deserialize;
use serde_json::{Value, json};

mod wire;
use wire::{Normal, WireRule, null_as_default};

/// Login names of the tailnet's users; their ids count from 1.
const USERS: &[&str] = &["alice@example.com", "bob@example.com", "carol@example.org"];
const TAGS: &[&str] = &["tag:a", "tag:b", "tag:c"];
const GROUPS: &[&str] = &["group:x", "group:y"];
/// Names in `hosts`: a device's address, an address of no device, a
/// subnet and a part of it.
const HOSTS: &[(&str, &str)] = &[
    ("first", "100.64.0.1"),
    ("printer", "10.33.0.7"),
    ("office", "10.33.0.0/16"),
    ("desk", "10.33.1.0/24"),
];
/// Written as they are, as a source or a destination.
const ADDRESSES: &[&str] = &[
    "100.64.0.2",
    "fd7a:115c:a1e0::3",
    "100.64.0.0/30",
    "10.33.1.9",
    "10.32.0.0/15",
    "172.16.0.0/12",
    "fd00:33::/64",
];
/// What a router can serve; the exit routes come as a pair.
const ROUTES: &[&[&str]] = &[
    &["10.33.0.0/16"],
    &["10.33.1.0/24"],
    &["fd00:33::/64"],
    &["0.0.0.0/0", "::/0"],
];

/// A policy and the tailnet it is for.
#[derive(Clone)]
struct Case {
    policy: Value,
    nodes: Vec<Node>,
}

/// A device. Its id and addresses follow from its place in the list.
#[derive(Debug, Clone)]
struct Node {
    /// An index into [`USERS`], of the owner if it has no tags.
    user: usize,
    tags: Vec<&'static str>,
    routes: Vec<IpNet>,
}

/// One of the names in `names`.
fn one_of(names: &[&'static str]) -> BoxedStrategy<String> {
    select(names.to_vec()).prop_map(str::to_owned).boxed()
}

/// Some of the names in `names`, none of them too.
fn some_of(names: &[&'static str]) -> impl Strategy<Value = Vec<&'static str>> + use<> {
    subsequence(names.to_vec(), 0..=names.len())
}

fn host() -> BoxedStrategy<String> {
    select(HOSTS).prop_map(|(name, _)| name.to_owned()).boxed()
}

fn source() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => one_of(USERS),
        3 => one_of(TAGS),
        2 => one_of(GROUPS),
        2 => one_of(&["autogroup:member", "autogroup:tagged"]),
        1 => one_of(&["*", "user:*@example.com"]),
        1 => one_of(ADDRESSES),
        1 => host(),
    ]
}

fn destination() -> impl Strategy<Value = String> {
    prop_oneof![
        2 => one_of(USERS),
        3 => one_of(TAGS),
        1 => one_of(GROUPS),
        1 => one_of(&["autogroup:member", "autogroup:tagged"]),
        1 => one_of(&["*", "user:*@example.com", "autogroup:internet"]),
        3 => one_of(ADDRESSES),
        3 => host(),
    ]
}

fn sources() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(source(), 1..4)
}

/// `autogroup:self` takes only people as sources.
fn people() -> impl Strategy<Value = Vec<String>> {
    let person = prop_oneof![one_of(USERS), one_of(GROUPS), one_of(&["autogroup:member"])];
    prop::collection::vec(person, 1..4)
}

/// The sources and destinations of a rule.
fn ends() -> impl Strategy<Value = (Vec<String>, Vec<String>)> {
    let destinations = || prop::collection::vec(destination(), 1..4);
    prop_oneof![
        8 => (sources(), destinations()),
        1 => (people(), destinations()).prop_map(|(from, mut to)| {
            to.push("autogroup:self".to_owned());
            (from, to)
        }),
    ]
}

/// An entry of `acls`.
fn acl() -> impl Strategy<Value = Value> {
    let ports = prop_oneof![
        3 => one_of(&["*"]),
        3 => one_of(&["22", "80,443", "8000-8100", "53,8000-8100"]),
    ];
    let proto = prop_oneof![
        4 => Just(None),
        2 => one_of(&["tcp", "udp", "6"]).prop_map(Some),
        1 => one_of(&["icmp", "sctp", "gre", "47"]).prop_map(Some),
    ];
    (ends(), ports, proto).prop_map(|((src, dst), ports, proto)| {
        let dst: Vec<String> = dst.iter().map(|dst| format!("{dst}:{ports}")).collect();
        let mut acl = json!({"action": "accept", "src": src, "dst": dst});
        if let Some(proto) = proto {
            acl["proto"] = proto.into();
        }
        acl
    })
}

/// An entry of `grants`.
fn grant() -> impl Strategy<Value = Value> {
    let ip = prop::collection::vec(
        one_of(&[
            "*", "22", "80-443", "tcp:443", "udp:53", "tcp:*", "icmp:*", "sctp:*",
        ]),
        1..4,
    );
    let app = one_of(&[
        "example.com/cap/print",
        "tailscale.com/cap/drive",
        "tailscale.com/cap/relay",
    ])
    .prop_map(|name| json!({name: [{"level": 1}]}));
    let what = prop_oneof![
        4 => ip.clone().prop_map(|ip| (Some(ip), None)),
        1 => app.clone().prop_map(|app| (None, Some(app))),
        1 => (ip, app).prop_map(|(ip, app)| (Some(ip), Some(app))),
    ];
    let via = prop_oneof![
        6 => Just(vec![]),
        1 => subsequence(TAGS.to_vec(), 1..=2),
    ];
    (ends(), what, via).prop_map(|((src, dst), (ip, app), via)| {
        let mut grant = json!({"src": src, "dst": dst});
        if let Some(ip) = ip {
            grant["ip"] = ip.into();
        }
        if let Some(app) = app {
            grant["app"] = app;
        }
        if !via.is_empty() {
            grant["via"] = via.into();
        }
        grant
    })
}

fn policy() -> impl Strategy<Value = Value> {
    let members = || prop::collection::vec(one_of(USERS), 0..3);
    let rules = (
        prop::option::weighted(0.8, prop::collection::vec(acl(), 0..5)),
        prop::option::weighted(0.5, prop::collection::vec(grant(), 0..4)),
    );
    (members(), members(), rules).prop_map(|(x, y, (acls, grants))| {
        let hosts: BTreeMap<_, _> = HOSTS.iter().copied().collect();
        let owners: BTreeMap<_, _> = TAGS.iter().map(|tag| (*tag, Vec::<&str>::new())).collect();
        let mut policy = json!({
            "groups": {GROUPS[0]: x, GROUPS[1]: y},
            "hosts": hosts,
            "tagOwners": owners,
        });
        if let Some(acls) = acls {
            policy["acls"] = acls.into();
        }
        if let Some(grants) = grants {
            policy["grants"] = grants.into();
        }
        policy
    })
}

fn node() -> impl Strategy<Value = Node> {
    let tags = prop_oneof![Just(vec![]), some_of(TAGS)];
    let routes = prop_oneof![
        2 => Just(vec![]),
        1 => subsequence(ROUTES.to_vec(), 1..=2),
    ];
    (0..USERS.len(), tags, routes).prop_map(|(user, tags, routes)| Node {
        user,
        tags,
        routes: routes
            .concat()
            .iter()
            .map(|route| route.parse().unwrap())
            .collect(),
    })
}

fn case() -> impl Strategy<Value = Case> {
    (policy(), prop::collection::vec(node(), 1..7))
        .prop_map(|(policy, nodes)| Case { policy, nodes })
}

impl Case {
    fn users() -> Vec<PolicyUser> {
        let user = |(index, email): (usize, &&str)| PolicyUser {
            id: index as u64 + 1,
            name: email.split('@').next().unwrap().to_owned(),
            local: false,
            email: Some((*email).to_owned()),
            role: rustscale_types::Role::Member,
        };
        USERS.iter().enumerate().map(user).collect()
    }

    fn nodes(&self) -> Vec<PolicyNode> {
        let node = |(index, node): (usize, &Node)| {
            let id = index as u64 + 1;
            let ips = [format!("100.64.0.{id}"), format!("fd7a:115c:a1e0::{id:x}")];
            PolicyNode {
                id,
                user: node.tags.is_empty().then_some(node.user as u64 + 1),
                tags: node.tags.iter().map(|tag| (*tag).to_owned()).collect(),
                ips: ips.iter().map(|ip| ip.parse::<IpAddr>().unwrap()).collect(),
                approved_routes: node.routes.clone(),
                zone: None,
            }
        };
        self.nodes.iter().enumerate().map(node).collect()
    }

    /// As the Go program reads it.
    fn question(&self) -> Value {
        let users: Vec<Value> = Self::users()
            .iter()
            .map(|user| json!({"id": user.id, "name": user.name, "email": user.email}))
            .collect();
        let nodes: Vec<Value> = self
            .nodes()
            .iter()
            .map(|node| {
                json!({
                    "id": node.id,
                    "user": node.user.unwrap_or(0),
                    "tags": node.tags,
                    "ipv4": node.ips[0],
                    "ipv6": node.ips[1],
                    "routes": node.approved_routes,
                })
            })
            .collect();
        json!({"policy": self.policy.to_string(), "users": users, "nodes": nodes})
    }

    /// What rustscale makes of it, or why it refuses the policy.
    fn ours(&self) -> Result<Meaning, String> {
        let policy = Policy::parse(&self.policy.to_string()).map_err(|e| e.to_string())?;
        let (users, nodes) = (Self::users(), self.nodes());
        let evaluation = policy.evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        let filter = |id| evaluation.filter(id).iter().map(Normal::of_rule).collect();
        let ids = || nodes.iter().map(|node| node.id);
        Ok(Meaning {
            filters: ids().map(|id| (id, filter(id))).collect(),
            peers: ids()
                .map(|id| (id, evaluation.peers(id).collect()))
                .collect(),
        })
    }
}

/// Short enough to read in a failure: `hosts` and `tagOwners` are always
/// the same.
impl std::fmt::Debug for Case {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (section, value) in self.policy.as_object().into_iter().flatten() {
            if !["hosts", "tagOwners"].contains(&section.as_str()) {
                write!(f, "\n  {section}: {value}")?;
            }
        }
        for node in self.nodes() {
            let routes: Vec<String> = node
                .approved_routes
                .iter()
                .map(ToString::to_string)
                .collect();
            write!(
                f,
                "\n  node {}: user {:?}, {:?}, routes {routes:?}",
                node.id, node.user, node.tags
            )?;
        }
        Ok(())
    }
}

/// What an engine makes of a policy it accepts.
#[derive(Debug)]
struct Meaning {
    /// By device, the rules it is sent.
    filters: BTreeMap<u64, Vec<Normal>>,
    /// By device, the peers it is told about.
    peers: BTreeMap<u64, BTreeSet<u64>>,
}

/// An answer of the Go program.
#[derive(Debug, Deserialize)]
struct Answer {
    refused: Option<String>,
    #[serde(default)]
    filters: BTreeMap<u64, Option<Vec<WireRule>>>,
    #[serde(default, deserialize_with = "null_as_default")]
    peers: BTreeMap<u64, BTreeSet<u64>>,
}

/// Headscale's engine, as a program that answers questions.
struct Headscale {
    child: Child,
    questions: ChildStdin,
    answers: BufReader<ChildStdout>,
    dir: tempfile::TempDir,
}

/// Starts the Go program built in `dir`.
fn spawn(dir: &tempfile::TempDir) -> (Child, ChildStdin, BufReader<ChildStdout>) {
    let mut child = Command::new(dir.path().join("policyoracle"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let questions = child.stdin.take().unwrap();
    let answers = BufReader::new(child.stdout.take().unwrap());
    (child, questions, answers)
}

impl Headscale {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("policyoracle");
        let out = Command::new("go")
            .args(["build", "-o"])
            .arg(&bin)
            .arg(".")
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("policyoracle"))
            .output()
            .expect("running `go build` (is Go installed?)");
        assert!(
            out.status.success(),
            "building policyoracle failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let (child, questions, answers) = spawn(&dir);
        Self {
            child,
            questions,
            answers,
            dir,
        }
    }

    /// What Headscale makes of the policy, or why it refuses it. A case
    /// that ends the program fails, and the program is started again:
    /// otherwise every later case would fail too, and the one reported
    /// would be the smallest there is instead of one that ends it.
    fn ask(&mut self, case: &Case) -> Result<Result<Meaning, String>, TestCaseError> {
        let mut line = String::new();
        let asked = writeln!(self.questions, "{}", case.question())
            .and_then(|()| self.answers.read_line(&mut line));
        if !matches!(asked, Ok(read) if read > 0) {
            let _ = self.child.kill();
            let status = self.child.wait();
            (self.child, self.questions, self.answers) = spawn(&self.dir);
            return Err(TestCaseError::fail(format!(
                "policyoracle ended instead of answering: {status:?}"
            )));
        }
        let answer: Answer = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("policyoracle answered {line:?}: {e}"));
        if let Some(why) = answer.refused {
            return Ok(Err(why));
        }
        let rules = |rules: Option<Vec<WireRule>>| {
            let rules = rules.unwrap_or_default();
            rules.iter().map(Normal::of_wire).collect()
        };
        Ok(Ok(Meaning {
            filters: answer
                .filters
                .into_iter()
                .map(|(id, filter)| (id, rules(filter)))
                .collect(),
            peers: answer.peers,
        }))
    }
}

impl Drop for Headscale {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn from_env<T: std::str::FromStr>(name: &str, default: T) -> T {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .unwrap_or_else(|_| panic!("{name} is not a number: {value:?}")),
        Err(_) => default,
    }
}

#[test]
#[ignore = "needs go; run in a CI job of its own"]
fn policies_mean_the_same_as_on_headscale() {
    let headscale = std::cell::RefCell::new(Headscale::start());
    let cases = from_env("RUSTSCALE_FUZZ_CASES", 5000);
    let accepted = std::cell::Cell::new(0);
    let mut runner = TestRunner::new(Config {
        cases,
        rng_seed: RngSeed::Fixed(from_env("RUSTSCALE_FUZZ_SEED", 6)),
        // The seed finds a failure again.
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&case(), |case| {
        let (ours, theirs) = match (case.ours(), headscale.borrow_mut().ask(&case)?) {
            (Ok(ours), Ok(theirs)) => (ours, theirs),
            (Err(_), Err(_)) => return Ok(()),
            (ours, theirs) => {
                return Err(TestCaseError::fail(format!(
                    "only one refuses the policy: rustscale {:?}, Headscale {:?}",
                    ours.err(),
                    theirs.err()
                )));
            }
        };
        accepted.set(accepted.get() + 1);
        for (id, filter) in &ours.filters {
            let theirs = &theirs.filters[id];
            prop_assert_eq!(filter, theirs, "the filter of node {}", id);
        }
        for (id, peers) in &ours.peers {
            let theirs = theirs.peers.get(id).cloned().unwrap_or_default();
            prop_assert_eq!(peers, &theirs, "the peers of node {}", id);
        }
        Ok(())
    });
    if let Err(e) = result {
        panic!("rustscale (left) and Headscale (right) differ: {e}");
    }
    // Policies both refuse compare nothing else.
    println!("{} of {cases} policies accepted", accepted.get());
    assert!(
        accepted.get() > cases / 2,
        "only {} of {cases} policies were accepted",
        accepted.get()
    );
}

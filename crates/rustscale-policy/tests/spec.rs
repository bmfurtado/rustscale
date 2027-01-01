//! Holds the formal specification in `spec/policy` against Tailscale's
//! own answers, and the engine against the specification.
//!
//! The specification is written in Lean, and is also a program: given a
//! policy, a tailnet and the packet filter of every device, it looks for
//! a packet that a filter treats otherwise than the policy means. It
//! tries every combination that can make a difference, so finding none
//! settles it for that policy and tailnet. It also says which peers each
//! device is told about.
//!
//! Run with: cargo test -p rustscale-policy --test spec -- --ignored

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed, TestCaseError, TestRunner};
use rustscale_policy::{Policy, PolicyNode, PolicyUser, Tailnet, hujson};
use rustscale_types::FilterRule;
use serde_json::{Value, json};

mod captures;
mod cases;
mod wire;
use cases::{Case, case};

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
    /// or not told about by mistake.
    ///
    /// A case that ends the program fails, and the program is started
    /// again: otherwise every later case would fail too.
    fn wrong(
        &mut self,
        policy: &str,
        users: &[PolicyUser],
        nodes: &[PolicyNode],
        filters: &BTreeMap<u64, Value>,
        peers: &BTreeMap<u64, Vec<u64>>,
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
                    "ips": node.ips, "routes": node.approved_routes,
                })
            })
            .collect();
        let question = json!({"policy": policy, "users": users, "nodes": nodes, "filters": filters, "peers": peers});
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
        let answer: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("the specification answered {line:?}: {e}"));
        match answer["wrong"].as_array() {
            Some(wrong) => Ok(wrong.clone()),
            None => Err(TestCaseError::fail(format!(
                "the specification cannot read the case: {}",
                answer["error"]
            ))),
        }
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
    json!({"SrcIPs": rule.src_ips, "DstPorts": ports, "IPProto": rule.ip_proto})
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

/// The specification describes what Tailscale does: every filter
/// Tailscale sent lets in what the specification says and no more, and
/// every device was told about the peers it names.
#[test]
#[ignore = "needs Lean"]
fn the_specification_describes_tailscale() {
    let mut spec = Spec::start();
    let mut wrong = Vec::new();
    for category in ["acl", "grant", "routes"] {
        let (mut policies, mut devices) = (0, 0);
        for capture in captures::load::<Value>(category) {
            if !capture.accepted {
                continue;
            }
            let (users, nodes, ids) = captures::tailnet(&capture);
            let mut filters: BTreeMap<u64, Value> = BTreeMap::new();
            let mut peers: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for (name, device) in &capture.devices {
                let rules = device.get("packet_filter_rules").cloned();
                let told = device.get("peers").and_then(Value::as_array);
                let told = told
                    .into_iter()
                    .flatten()
                    .map(|peer| ids[peer.as_str().unwrap()]);
                let pair = (capture.test_id.as_str(), name.as_str());
                if !captures::PEERS_NOT_COMPARED.contains(&pair) {
                    peers.insert(ids[name], told.collect());
                }
                filters.insert(ids[name], rules.unwrap_or_else(|| json!([])));
            }
            policies += 1;
            devices += filters.len();
            let found = spec.wrong(&capture.policy, &users, &nodes, &filters, &peers);
            for packet in found.unwrap_or_else(|e| panic!("{}: {e}", capture.test_id)) {
                wrong.push(format!("{}: {packet}", capture.test_id));
            }
        }
        println!("{category}: {policies} policies, {devices} filters judged");
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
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
    let result = runner.run(&case(), |case| {
        let text = case.policy.to_string();
        let Ok(policy) = Policy::parse(&text) else {
            return Ok(());
        };
        judged.set(judged.get() + 1);
        let (users, nodes) = (Case::users(), case.nodes());
        let evaluation = policy.evaluate(Tailnet {
            users: &users,
            nodes: &nodes,
        });
        let ids = nodes.iter().map(|node| node.id);
        let peers = ids.map(|id| (id, evaluation.peers(id).collect())).collect();
        let filters = filters(&policy, &users, &nodes);
        let wrong = spec
            .borrow_mut()
            .wrong(&text, &users, &nodes, &filters, &peers)?;
        prop_assert!(
            wrong.is_empty(),
            "the engine and the specification differ: {wrong:?}"
        );
        Ok(())
    });
    println!("{} of {cases} policies judged", judged.get());
    if let Err(e) = result {
        panic!("{e}");
    }
}

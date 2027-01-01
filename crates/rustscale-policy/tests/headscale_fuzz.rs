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
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed, TestRunner};
use rustscale_policy::{Policy, Tailnet};
use serde::Deserialize;
use serde_json::{Value, json};

mod cases;
mod wire;
use cases::{Case, case};
use wire::{Normal, WireRule, null_as_default};

/// A case as the Go program reads it.
fn question(case: &Case) -> Value {
    let users: Vec<Value> = case
        .users()
        .iter()
        .map(|user| json!({"id": user.id, "name": user.name, "email": user.email}))
        .collect();
    let nodes: Vec<Value> = case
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
    json!({"policy": case.policy.to_string(), "users": users, "nodes": nodes})
}

/// What rustscale makes of a case, or why it refuses the policy.
fn ours(case: &Case) -> Result<Meaning, String> {
    let policy = Policy::parse(&case.policy.to_string()).map_err(|e| e.to_string())?;
    let (users, nodes) = (case.users(), case.nodes());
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
        let asked = writeln!(self.questions, "{}", question(case))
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
    // Only who reaches whom is compared. The other sections are left out,
    // as Headscale refuses some of them that Tailscale takes, and so does
    // rustscale. They are held against the specification instead.
    let cases_about_access = case().prop_map(|mut case| {
        let policy = case.policy.as_object_mut().unwrap();
        for section in ["ssh", "nodeAttrs", "autoApprovers"] {
            policy.remove(section);
        }
        policy["tagOwners"]
            .as_object_mut()
            .unwrap()
            .values_mut()
            .for_each(|owners| *owners = Value::Array(Vec::new()));
        case
    });
    let result = runner.run(&cases_about_access, |case| {
        let (ours, theirs) = match (ours(&case), headscale.borrow_mut().ask(&case)?) {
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

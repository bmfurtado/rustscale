//! `cargo xtask conformance [--markdown <path>]`
//!
//! Checks `conformance/manifest.toml` (testing-strategy layer 4): every
//! feature we claim must name tests, every named test must exist, and a
//! feature that is not finished must say what is missing and in which
//! issue. Checks too that every note in `docs/decisions` has a status and
//! is in the index there. Prints a coverage summary and can render the
//! public compatibility page.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    feature: Vec<Feature>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Feature {
    id: String,
    area: String,
    /// Where the feature comes from: `headscale`, `tailscale-api`,
    /// `tailscale-client` or `rustscale`.
    source: String,
    description: String,
    status: Status,
    /// What a `partial` or `planned` feature still lacks, with the issue
    /// that tracks it (`#123`). An `implemented` one has none.
    missing: Option<String>,
    /// `crate-name::test_fn_name` entries.
    #[serde(default)]
    tests: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Planned,
    Partial,
    Implemented,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Planned => "planned",
            Status::Partial => "partial",
            Status::Implemented => "implemented",
        }
    }
}

const SOURCES: &[&str] = &[
    "headscale",
    "tailscale-api",
    "tailscale-client",
    "rustscale",
];

mod captures;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("conformance") => {
            let markdown = match args.get(1).map(String::as_str) {
                Some("--markdown") => Some(PathBuf::from(
                    args.get(2).context("--markdown needs a path")?,
                )),
                Some(other) => bail!("unknown argument {other:?}"),
                None => None,
            };
            conformance(&workspace_root(), markdown.as_deref())
        }
        Some("import-captures") => {
            let dir = args
                .get(1)
                .context("import-captures needs the path of Headscale's policy testdata")?;
            captures::import(&workspace_root(), Path::new(dir))
        }
        _ => bail!(
            "usage: cargo xtask conformance [--markdown <path>]\n       \
             cargo xtask import-captures <headscale>/hscontrol/policy/v2/testdata"
        ),
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask is in the workspace")
        .to_owned()
}

fn conformance(root: &Path, markdown: Option<&Path>) -> anyhow::Result<()> {
    let path = root.join("conformance/manifest.toml");
    let manifest: Manifest = toml::from_str(&std::fs::read_to_string(&path)?)
        .with_context(|| format!("parsing {}", path.display()))?;
    let tests = collect_tests(&root.join("crates"))?;
    let mut errors = validate(&manifest, &tests);
    errors.extend(check_decisions(&root.join("docs/decisions"))?);

    print_summary(&manifest);
    if let Some(out) = markdown {
        std::fs::write(out, render_markdown(&manifest))?;
        println!("wrote {}", out.display());
    }
    if !errors.is_empty() {
        for e in &errors {
            eprintln!("error: {e}");
        }
        bail!("{} conformance manifest error(s)", errors.len());
    }
    Ok(())
}

/// Every `crate::fn` that is marked as a test, by scanning sources for a
/// test attribute followed by a function, and for the macros that make a
/// test of every case of a plugin suite. Crate names come from directory
/// names under `crates/`, which match package names by convention.
fn collect_tests(crates_dir: &Path) -> anyhow::Result<BTreeSet<String>> {
    let suites = shared_suites(&crates_dir.join("rustscale-plugin-api/src/testing"))?;
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(crates_dir)? {
        let dir = entry?.path();
        let Some(krate) = dir.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            continue;
        };
        let mut files = Vec::new();
        rust_files(&dir, &mut files)?;
        for file in files {
            let text = std::fs::read_to_string(&file)?;
            let mut pending_test = false;
            for line in text.lines().map(str::trim) {
                if line.starts_with("#[test]") || line.starts_with("#[tokio::test") {
                    pending_test = true;
                } else if pending_test && let Some(name) = fn_name(line) {
                    found.insert(format!("{krate}::{name}"));
                    pending_test = false;
                } else if let Some(suite) = suite_used(line) {
                    let cases = suites
                        .get(suite)
                        .with_context(|| format!("{}: unknown suite {suite}!", file.display()))?;
                    found.extend(cases.iter().map(|case| format!("{krate}::{case}")));
                }
            }
        }
    }
    Ok(found)
}

/// The cases of each shared plugin suite by the name of its macro, read
/// from the list in that macro.
fn shared_suites(testing_dir: &Path) -> anyhow::Result<BTreeMap<String, Vec<String>>> {
    let mut files = Vec::new();
    rust_files(testing_dir, &mut files)?;
    let mut suites = BTreeMap::new();
    for file in files {
        suites.extend(suite_in(&std::fs::read_to_string(&file)?));
    }
    Ok(suites)
}

/// The suite whose macro `source` defines: `macro_rules! <name>_tests`,
/// with one case and a comma on each line.
fn suite_in(source: &str) -> Option<(String, Vec<String>)> {
    let mut lines = source
        .lines()
        .skip_while(|line| !line.starts_with("macro_rules!"));
    let name = lines.next()?.split_whitespace().nth(1)?;
    let cases: Vec<String> = lines
        .take_while(|line| *line != "}")
        .filter_map(|line| line.trim().strip_suffix(','))
        .filter(|case| is_name(case))
        .map(str::to_owned)
        .collect();
    (!cases.is_empty()).then(|| (name.to_owned(), cases))
}

/// The macro a line calls to have a shared suite run:
/// `rustscale_plugin_api::<name>_tests!(`.
fn suite_used(line: &str) -> Option<&str> {
    let (name, _) = line
        .strip_prefix("rustscale_plugin_api::")?
        .split_once('!')?;
    (is_name(name) && name.ends_with("_tests")).then_some(name)
}

fn is_name(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

fn fn_name(line: &str) -> Option<&str> {
    let rest = line
        .strip_prefix("async fn ")
        .or_else(|| line.strip_prefix("fn "))?;
    rest.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .filter(|n| !n.is_empty())
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            rust_files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn validate(manifest: &Manifest, tests: &BTreeSet<String>) -> Vec<String> {
    let mut errors = Vec::new();
    let mut ids = BTreeSet::new();
    for f in &manifest.feature {
        if !ids.insert(f.id.as_str()) {
            errors.push(format!("{}: duplicate id", f.id));
        }
        if !SOURCES.contains(&f.source.as_str()) {
            errors.push(format!("{}: unknown source {:?}", f.id, f.source));
        }
        if f.status != Status::Planned && f.tests.is_empty() {
            errors.push(format!(
                "{}: status {} needs at least one test",
                f.id,
                f.status.label()
            ));
        }
        for t in &f.tests {
            if !tests.contains(t) {
                errors.push(format!("{}: test {t} not found", f.id));
            }
        }
        match (&f.missing, f.status) {
            (Some(_), Status::Implemented) => errors.push(format!(
                "{}: status implemented, yet `missing` says something is",
                f.id
            )),
            (None, Status::Planned | Status::Partial) => errors.push(format!(
                "{}: status {} needs `missing`: what it lacks, and the issue",
                f.id,
                f.status.label()
            )),
            (Some(missing), _) if !names_an_issue(missing) => {
                errors.push(format!("{}: `missing` names no issue (`#123`)", f.id))
            }
            _ => {}
        }
    }
    errors
}

/// Whether `text` has a `#` followed by a digit.
fn names_an_issue(text: &str) -> bool {
    text.split('#')
        .skip(1)
        .any(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// The words a decision note's status may start with.
const NOTE_STATUSES: &[&str] = &["proposed", "accepted", "replaced", "rejected"];

/// What is wrong with the notes in `dir`: each `NNNN-name.md` needs a
/// `Status:` line that starts with a word of [`NOTE_STATUSES`], and a
/// line in `README.md` that links to it and has that word.
fn check_decisions(dir: &Path) -> anyhow::Result<Vec<String>> {
    let index = std::fs::read_to_string(dir.join("README.md")).unwrap_or_default();
    let mut notes = BTreeMap::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name.ends_with(".md") && name.starts_with(|c: char| c.is_ascii_digit()) {
            notes.insert(name.to_owned(), std::fs::read_to_string(&path)?);
        }
    }
    Ok(decision_errors(&notes, &index))
}

fn decision_errors(notes: &BTreeMap<String, String>, index: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for (name, text) in notes {
        let Some(status) = note_status(text) else {
            errors.push(format!(
                "docs/decisions/{name}: no `Status:` line that starts with one of {NOTE_STATUSES:?}"
            ));
            continue;
        };
        let link = format!("]({name})");
        match index.lines().find(|line| line.contains(&link)) {
            None => errors.push(format!(
                "docs/decisions/{name}: not listed in docs/decisions/README.md"
            )),
            Some(line) if row_status(line) != status => errors.push(format!(
                "docs/decisions/{name}: status {status}, but README.md lists it otherwise"
            )),
            Some(_) => {}
        }
    }
    for line in index.lines() {
        for link in line.split("](").skip(1) {
            let target = link.split(')').next().unwrap_or_default();
            if target.starts_with(|c: char| c.is_ascii_digit()) && !notes.contains_key(target) {
                errors.push(format!(
                    "docs/decisions/README.md: lists {target}, which is not there"
                ));
            }
        }
    }
    errors
}

/// The first word of the last cell of a row of the index, which is
/// where the status goes.
fn row_status(line: &str) -> &str {
    let cell = line
        .split('|')
        .map(str::trim)
        .rfind(|cell| !cell.is_empty())
        .unwrap_or_default();
    cell.split(|c: char| !c.is_alphabetic())
        .next()
        .unwrap_or_default()
}

/// The first word of a note's status, if it is one a note may have.
fn note_status(text: &str) -> Option<&'static str> {
    let status = text
        .lines()
        .find_map(|line| line.strip_prefix("Status: "))?;
    let word = status
        .split(|c: char| !c.is_alphabetic())
        .next()
        .unwrap_or_default();
    NOTE_STATUSES.iter().copied().find(|known| *known == word)
}

fn counts(manifest: &Manifest) -> BTreeMap<&str, BTreeMap<Status, usize>> {
    let mut by_area: BTreeMap<&str, BTreeMap<Status, usize>> = BTreeMap::new();
    for f in &manifest.feature {
        *by_area
            .entry(&f.area)
            .or_default()
            .entry(f.status)
            .or_default() += 1;
    }
    by_area
}

fn print_summary(manifest: &Manifest) {
    println!(
        "{:<14} {:>8} {:>8} {:>12}",
        "area", "planned", "partial", "implemented"
    );
    for (area, c) in counts(manifest) {
        let get = |s| c.get(&s).copied().unwrap_or(0);
        println!(
            "{area:<14} {:>8} {:>8} {:>12}",
            get(Status::Planned),
            get(Status::Partial),
            get(Status::Implemented)
        );
    }
}

fn render_markdown(manifest: &Manifest) -> String {
    let mut s = String::from(
        "# Compatibility\n\nGenerated by `cargo xtask conformance --markdown`. Do not edit by hand.\n\n\
         | Feature | Area | From | Status | Missing | Tests |\n| --- | --- | --- | --- | --- | --- |\n",
    );
    let mut features: Vec<&Feature> = manifest.feature.iter().collect();
    features.sort_by(|a, b| (&a.area, &a.id).cmp(&(&b.area, &b.id)));
    for f in features {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} |",
            f.description,
            f.area,
            f.source,
            f.status.label(),
            f.missing.as_deref().unwrap_or_default(),
            f.tests.len()
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feature(id: &str, status: Status, tests: &[&str]) -> Feature {
        Feature {
            id: id.into(),
            area: "a".into(),
            source: "headscale".into(),
            description: "d".into(),
            status,
            missing: (status != Status::Implemented).then(|| "the rest (#1)".into()),
            tests: tests.iter().map(|t| t.to_string()).collect(),
        }
    }

    #[test]
    fn unfinished_features_say_what_is_missing_and_where() {
        let known: BTreeSet<String> = ["c::t1".to_string()].into();
        let with = |id: &str, status, missing: Option<&str>| Feature {
            missing: missing.map(str::to_owned),
            ..feature(id, status, &["c::t1"])
        };
        let m = Manifest {
            feature: vec![
                with("done", Status::Implemented, None),
                with("tracked", Status::Partial, Some("half of it (#12)")),
                with("silent", Status::Partial, None),
                with("unplanned", Status::Planned, None),
                with("untracked", Status::Partial, Some("half of it, see # 12")),
                with("both", Status::Implemented, Some("a bit (#3)")),
            ],
        };
        let errors = validate(&m, &known);
        assert_eq!(errors.len(), 4, "{errors:?}");
        assert!(errors[0].starts_with("silent: status partial needs `missing`"));
        assert!(errors[1].starts_with("unplanned: status planned needs `missing`"));
        assert!(errors[2].starts_with("untracked: `missing` names no issue"));
        assert!(errors[3].starts_with("both: status implemented"));
    }

    #[test]
    fn decision_notes_need_a_status_and_a_line_in_the_index() {
        let note = |status: &str| format!("# Title\n\nStatus: {status}\n\nText.\n");
        let notes: BTreeMap<String, String> = [
            ("0001-a.md", note("accepted (2026-12-21)")),
            ("0002-b.md", note("accepted. The maintainer chose it.")),
            ("0003-c.md", note("proposed")),
            ("0004-d.md", note("accepted")),
            ("0005-e.md", note("settled")),
            ("0006-f.md", "# No status\n".to_owned()),
            ("0007-g.md", note("replaced by 0008")),
            ("0008-accepted-h.md", note("proposed")),
        ]
        .into_iter()
        .map(|(name, text)| (name.to_owned(), text))
        .collect();
        let index = "| [0001](0001-a.md) | A | accepted |\n\
                     | [0002](0002-b.md) | B | accepted |\n\
                     | [0003](0003-c.md) | C | accepted |\n\
                     | [0007](0007-g.md) | G | accepted, replaced in part by 0008 |\n\
                     | [0008](0008-accepted-h.md) | An accepted title | accepted |\n\
                     | [0009](0009-gone.md) | G | accepted |\n\
                     See [the guide](../testing.md).\n";
        let errors = decision_errors(&notes, index);
        assert_eq!(errors.len(), 7, "{errors:?}");
        assert!(errors[0].contains("0003-c.md: status proposed, but"));
        assert!(errors[1].contains("0004-d.md: not listed"));
        assert!(errors[2].contains("0005-e.md: no `Status:` line"));
        assert!(errors[3].contains("0006-f.md: no `Status:` line"));
        assert!(errors[4].contains("0007-g.md: status replaced, but"));
        assert!(errors[5].contains("0008-accepted-h.md: status proposed, but"));
        assert!(errors[6].contains("lists 0009-gone.md"));
    }

    #[test]
    fn claimed_features_need_existing_tests() {
        let known: BTreeSet<String> = ["c::t1".to_string()].into();
        let m = Manifest {
            feature: vec![
                feature("ok", Status::Implemented, &["c::t1"]),
                feature("planned", Status::Planned, &[]),
                feature("untested", Status::Partial, &[]),
                feature("missing", Status::Implemented, &["c::nope"]),
                feature("ok", Status::Planned, &[]),
            ],
        };
        let errors = validate(&m, &known);
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(errors[0].starts_with("untested:"));
        assert!(errors[1].contains("c::nope"));
        assert!(errors[2].contains("duplicate"));
    }

    #[test]
    fn fn_name_parses_sync_and_async() {
        assert_eq!(fn_name("fn foo_bar() {"), Some("foo_bar"));
        assert_eq!(fn_name("async fn baz() {"), Some("baz"));
        assert_eq!(fn_name("let x = 1;"), None);
    }

    #[test]
    fn a_shared_suite_gives_a_test_for_each_case() {
        let source = "/// Docs.\nmacro_rules! store_tests {\n    ($store:expr) => {\n        \
                      $crate::plugin_tests! {\n            store: $crate::Store = $store;\n            \
                      first_case,\n            second,\n        }\n    };\n}\n\n\
                      pub async fn first_case(\n    a: u8,\n) {}\n";
        assert_eq!(
            suite_in(source),
            Some((
                "store_tests".into(),
                vec!["first_case".into(), "second".into()]
            ))
        );
        assert_eq!(suite_in("pub fn helper() {}"), None);
        assert_eq!(
            suite_used("rustscale_plugin_api::store_tests!(Arc::new(Store::new()));"),
            Some("store_tests")
        );
        assert_eq!(
            suite_used("rustscale_plugin_api::testing::run(case);"),
            None
        );
        assert_eq!(suite_used("store_tests!(x);"), None);
    }
}

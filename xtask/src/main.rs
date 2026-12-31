//! `cargo xtask conformance [--markdown <path>]`
//!
//! Checks `conformance/manifest.toml` (testing-strategy layer 4): every
//! feature we claim must name tests, and every named test must exist. Prints
//! a coverage summary and can render the public compatibility page.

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
    let errors = validate(&manifest, &tests);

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
    }
    errors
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
         | Feature | Area | From | Status | Tests |\n| --- | --- | --- | --- | --- |\n",
    );
    let mut features: Vec<&Feature> = manifest.feature.iter().collect();
    features.sort_by(|a, b| (&a.area, &a.id).cmp(&(&b.area, &b.id)));
    for f in features {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} |",
            f.description,
            f.area,
            f.source,
            f.status.label(),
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
            tests: tests.iter().map(|t| t.to_string()).collect(),
        }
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

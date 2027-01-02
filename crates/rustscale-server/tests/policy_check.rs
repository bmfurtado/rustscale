//! `rustscale policy check`, run as a user would.

use std::path::Path;
use std::process::{Command, Output};

fn check(dir: &Path, name: &str, text: &str) -> Output {
    let file = dir.join(name);
    std::fs::write(&file, text).unwrap();
    Command::new(env!("CARGO_BIN_EXE_rustscale"))
        // Neither exists: the check must not need a server or a config.
        .arg("--config")
        .arg(dir.join("no-config.toml"))
        .arg("--socket")
        .arg(dir.join("no.sock"))
        .args(["policy", "check", "--file"])
        .arg(&file)
        .output()
        .unwrap()
}

#[test]
fn policy_check_accepts_and_refuses_files_without_a_server() {
    let dir = tempfile::tempdir().unwrap();

    let good = check(
        dir.path(),
        "good.hujson",
        r#"{
            // comments and trailing commas are fine
            "tagOwners": {"tag:web": ["alice@"]},
            "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web:443"]}],
            "tests": [{"src": "alice@", "accept": ["tag:web:443"], "deny": ["tag:web:22"]}],
            "ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web"], "users": ["deploy"]}],
            "sshTests": [{"src": "alice@", "dst": ["tag:web"], "accept": ["deploy"], "deny": ["root"]}],
        }"#,
    );
    assert!(good.status.success(), "{good:?}");
    assert_eq!(String::from_utf8_lossy(&good.stdout), "policy ok\n");

    let cases = [
        (
            r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["tag:web:443"]}]}"#,
            "tag not found: \"tag:web\"",
        ),
        (
            r#"{"postures": {"posture:linux": ["node:os == 'linux'"]}}"#,
            "\"postures\" is not supported yet",
        ),
        (r#"{"acls": ["#, "policy syntax"),
        (
            r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}], "acls": []}"#,
            "the policy gives \"acls\" more than once",
        ),
        // Without a server the policy's tests run with one device for
        // every user and tag it names.
        (
            r#"{
                "tagOwners": {"tag:web": ["alice@"]},
                "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web:443"]}],
                "tests": [{"src": "alice@", "accept": ["tag:web:443"], "deny": ["tag:web:443"]}],
            }"#,
            "alice@: address \"tag:web:443\" (protocol \"tcp\"): want: Drop, got: Accept",
        ),
        (
            r#"{
                "tagOwners": {"tag:web": ["alice@"]},
                "ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                         "users": ["autogroup:nonroot"]}],
                "sshTests": [{"src": "alice@", "dst": ["tag:web"], "accept": ["deploy", "root"]}],
            }"#,
            "alice@: src \"alice@\", dst \"tag:web\", ssh user \"root\": want: \"accept\" \
             got: \"deny\"",
        ),
    ];
    for (text, reason) in cases {
        let bad = check(dir.path(), "bad.hujson", text);
        assert!(!bad.status.success(), "{text}");
        assert!(bad.stdout.is_empty(), "{text}");
        let stderr = String::from_utf8_lossy(&bad.stderr);
        assert!(
            stderr.contains("bad.hujson is not a valid policy"),
            "{stderr}"
        );
        assert!(stderr.contains(reason), "{stderr}");
    }

    // Every address a made-up device could have is one the policy names.
    let whole_range = check(
        dir.path(),
        "whole-range.hujson",
        r#"{
            "tagOwners": {"tag:a": []},
            "acls": [{"action": "accept", "src": ["*"], "dst": ["fd7a:115c:a1e0::/48:*"]}],
        }"#,
    );
    assert!(whole_range.status.success(), "{whole_range:?}");

    let missing = Command::new(env!("CARGO_BIN_EXE_rustscale"))
        .args(["policy", "check", "--file"])
        .arg(dir.path().join("absent.hujson"))
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("absent.hujson"));
}

#[test]
fn policy_check_says_when_it_leaves_tests_to_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let policy = |source: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": []}},
                "acls": [{{"action": "accept", "src": ["{source}"], "dst": ["tag:web:443"]}}],
                "tests": [{{"src": "{source}", "accept": ["tag:web:443"]}}],
            }}"#
        )
    };
    for (source, left) in [("zone:lisbon", true), ("alice@", false)] {
        let checked = check(dir.path(), "policy.hujson", &policy(source));
        assert!(checked.status.success(), "{checked:?}");
        assert_eq!(String::from_utf8_lossy(&checked.stdout), "policy ok\n");
        let stderr = String::from_utf8_lossy(&checked.stderr);
        assert_eq!(stderr.contains("tests were not run"), left, "{stderr}");
    }
}

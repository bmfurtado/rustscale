//! The admin console in a real browser: Chromium, driven by
//! `web/e2e/console.mjs`, against the `rustscale` binary serving HTTPS.
//!
//! It needs the console built into the binary (`npm ci && npm run build`
//! in `web/` before `cargo build`), Node, and Playwright's Chromium.
//! Where one is missing the test is skipped with a message, unless
//! `RUSTSCALE_REQUIRE_CONSOLE` is set, as it is in CI: there a missing
//! piece is a failure.
//!
//! Run with: cargo test -p rustscale-server --test console -- --ignored

use std::path::{Path, PathBuf};
use std::process::Command;

use rustscale_harness::RustscaleProcess;

fn web_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web")
}

/// Why the browser test cannot run here, if it cannot.
fn missing() -> Option<String> {
    // The binary embeds `web/dist` as it is when cargo builds it.
    if !web_dir().join("dist/index.html").is_file() {
        return Some("the console is not built: run `npm ci && npm run build` in web/".into());
    }
    if !web_dir().join("node_modules/playwright").is_dir() {
        return Some("web/node_modules is missing: run `npm ci` in web/".into());
    }
    if Command::new("node").arg("--version").output().is_err() {
        return Some("node is not installed".into());
    }
    None
}

/// Skip, or fail where the console is required.
macro_rules! require {
    ($missing:expr) => {
        if let Some(why) = $missing {
            if std::env::var_os("RUSTSCALE_REQUIRE_CONSOLE").is_some() {
                panic!("the console test cannot run: {why}");
            }
            eprintln!("skipping: {why}");
            return;
        }
    };
}

#[test]
#[ignore = "needs node and a browser; run in the integration CI job"]
fn a_person_signs_in_to_the_console_and_out_again_in_a_browser() {
    require!(missing());
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    // No clients here, so no relays to fetch.
    let server = RustscaleProcess::start_with_tls(bin, "[derp]\nurls = []\n").unwrap();
    let base = server.login_server();
    assert!(base.starts_with("https://"), "{base}");

    server.create_user("erin").unwrap();
    server
        .admin(&["users", "set-role", "erin", "network-admin"])
        .unwrap();
    let link = server.admin(&["web", "login", "--user", "erin"]).unwrap();
    let link = link["url"].as_str().unwrap().to_owned();
    let sessions = || {
        let listed = server.admin(&["web", "sessions", "list"]).unwrap();
        listed.as_array().cloned().unwrap_or_default()
    };
    assert!(sessions().is_empty());

    let mut script = Command::new("node");
    // `CONSOLE_CHROMIUM`, if set, reaches the script as it is.
    script
        .arg(web_dir().join("e2e/console.mjs"))
        .env("CONSOLE_URL", &base)
        .env("CONSOLE_LINK", &link)
        .env("CONSOLE_LOGIN", "erin@local")
        .env("CONSOLE_ROLE", "Network admin");
    let out = script.output().expect("running node");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if said.contains("Executable doesn't exist") {
        require!(Some(format!("Playwright's Chromium is missing:\n{said}")));
    }
    assert!(
        out.status.success(),
        "the browser did not see what it should:\n{said}\nServer log:\n{}",
        server.logs()
    );
    // The browser signed out: the server holds no session of erin's, so
    // the click reached it and was let through.
    assert!(sessions().is_empty(), "{:?}", sessions());
    // And it had signed in: the link is spent.
    let spent = server.admin(&["web", "login", "--user", "erin"]).unwrap();
    assert_ne!(spent["url"].as_str().unwrap(), link);
    let log = server.logs();
    assert!(log.contains("signed in to the console"), "{log}");
    assert!(log.contains("signed out of the console"), "{log}");
}

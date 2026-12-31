//! The acceptance tests of Tailscale's Terraform provider, run as
//! released against a control server's `/api/v2`.
//!
//! The provider's source is fetched as a Go module, so Go checks it
//! against its public checksum database. Its tests download Terraform
//! themselves, from HashiCorp, and for comparisons with older releases
//! of the provider the provider from the Terraform registry. To use a
//! mirror, name a Terraform CLI configuration in `TF_CLI_CONFIG_FILE`.

use std::process::{Command, Output};

use anyhow::{Context, bail};

/// The release of the provider whose tests are run.
const PROVIDER: &str = "github.com/tailscale/terraform-provider-tailscale@v0.30.0";
const TERRAFORM_VERSION: &str = "1.17.3";

/// Runs `go` in the version the provider asks for: an older one that is
/// installed fetches it, also where `GOTOOLCHAIN` says not to, as
/// `actions/setup-go` has it.
fn go(command: &mut Command) -> anyhow::Result<Output> {
    let out = command
        .env("GOTOOLCHAIN", "auto")
        .output()
        .context("running `go` (is Go installed?)")?;
    if !out.status.success() {
        bail!(
            "go failed: {}\n{}",
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    Ok(out)
}

/// Run the provider's acceptance tests called `tests`, in one process,
/// against the server on `port` of this machine. `device` is the full
/// name of a device in the tailnet, which the tests may change.
///
/// Fails unless every one of `tests` ran and passed: one that is
/// skipped, or that the release does not have, is a failure too.
pub fn provider_acceptance_tests(
    port: u16,
    access_token: &str,
    device: &str,
    tests: &[&str],
) -> anyhow::Result<()> {
    let work = tempfile::tempdir()?;
    let out = go(Command::new("go")
        .args(["mod", "download", "-json", PROVIDER])
        .current_dir(work.path()))?;
    let module: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let source = module["Dir"].as_str().context("no Dir for the module")?;
    let bin = work.path().join("provider.test");
    go(Command::new("go")
        .args(["test", "-c", "-o"])
        .arg(&bin)
        .arg("./tailscale")
        .current_dir(source))?;

    let out = Command::new(&bin)
        .args(["-test.v", "-test.timeout", "10m", "-test.run"])
        .arg(format!("^({})$", tests.join("|")))
        .current_dir(work.path())
        .env("TF_ACC", "1")
        .env("TF_ACC_TERRAFORM_VERSION", TERRAFORM_VERSION)
        .env("CHECKPOINT_DISABLE", "1")
        .env("TAILSCALE_BASE_URL", format!("http://127.0.0.1:{port}"))
        .env("TAILSCALE_API_KEY", access_token)
        .env("TAILSCALE_TEST_DEVICE_NAME", device)
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .output()
        .with_context(|| format!("running {}", bin.display()))?;
    let printed = String::from_utf8_lossy(&out.stdout);
    let missing: Vec<&&str> = tests
        .iter()
        .filter(|test| !printed.contains(&format!("--- PASS: {test} (")))
        .collect();
    if !out.status.success() || !missing.is_empty() {
        bail!(
            "these did not pass: {missing:?}\n{printed}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

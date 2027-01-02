//! The policy file.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::admin;
use crate::config::Config;
use crate::offline::stopped_tailnet;
use anyhow::Context;
use clap::Subcommand;
use rustscale_core::Tailnet;
use rustscale_plugin_api::{Ctx, Plugin, PolicyEngine, RequestId};
use rustscale_policy::{AclPolicyEngine, Policy};
use rustscale_types::Actor;

use super::{Output, client};

/// The policy file in the API, which the server's socket serves to
/// its administrator.
const ACL: &str = "/api/v2/tailnet/-/acl";
const HUJSON: &str = "application/hujson";
/// The version of a policy file that was never set.
const UNSET: &str = "ts-default";

#[derive(Debug, Subcommand)]
pub(crate) enum PolicyCommand {
    /// Print the policy in force.
    Get {
        /// Read it from the database the config file names, while the
        /// server is stopped.
        #[arg(long)]
        offline: bool,
    },
    /// Replace the policy. Connected nodes are updated at once; a file
    /// with errors is refused and changes nothing.
    Set {
        /// Policy file in Tailscale's HuJSON format.
        #[arg(short, long)]
        file: PathBuf,
        /// Store it in the database the config file names, while the
        /// server is stopped. This is the way out for a server that does
        /// not start because it refuses the policy stored for it. Run it
        /// as the user the server runs as, or as root.
        #[arg(long)]
        offline: bool,
    },
    /// Check a policy file without a running server.
    Check {
        #[arg(short, long)]
        file: PathBuf,
    },
}

fn read_policy_file(path: &Path) -> anyhow::Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

/// The tailnet of the server the config file is for, which has to be
/// stopped.
async fn stopped(config: &Path, plugins: &[Arc<dyn Plugin>]) -> anyhow::Result<Tailnet> {
    stopped_tailnet(&Config::load(config)?, plugins).await
}

pub(crate) async fn run(
    config: &Path,
    socket: Option<PathBuf>,
    output: Output,
    plugins: &[Arc<dyn Plugin>],
    cmd: PolicyCommand,
) -> anyhow::Result<()> {
    match cmd {
        PolicyCommand::Get { offline } => {
            let current: admin::Policy = if offline {
                let tailnet = stopped(config, plugins).await?;
                let policy = tailnet.policy().await?;
                admin::Policy { policy }
            } else {
                // The file as it was written. While none is set the
                // API serves one that says what the default allows,
                // under the version Tailscale gives an unset file.
                let (text, version) = client(config, socket)?.get_file(ACL, HUJSON).await?;
                let policy = (version != UNSET).then_some(text);
                admin::Policy { policy }
            };
            output.show(current, |current| match current.policy {
                Some(text) => print!("{text}"),
                None => eprintln!("no policy is set: the server's [policy] default applies"),
            })?;
        }
        PolicyCommand::Set { file, offline } => {
            let text = read_policy_file(&file)?;
            let set = async {
                if offline {
                    let tailnet = stopped(config, plugins).await?;
                    return Ok(tailnet.set_policy(Actor::Admin, &text).await?);
                }
                // To the API an empty file takes the policy away.
                if text.trim().is_empty() {
                    anyhow::bail!("{} is empty", file.display());
                }
                client(config, socket)?.post_file(ACL, HUJSON, text).await
            };
            set.await.context("the policy was not changed")?;
            output.say("policy updated");
        }
        // Needs no server: the file is checked by the same engine the
        // server runs.
        PolicyCommand::Check { file } => {
            let text = read_policy_file(&file)?;
            AclPolicyEngine::new()
                .check(&Ctx::start(RequestId(0)), None, &text)
                .with_context(|| format!("{} is not a valid policy", file.display()))?;
            if Policy::parse(&text)?.tests_depend_on_zones() {
                eprintln!(
                    "the policy's tests were not run: it names DNS zones, and only the server \
                     knows which devices are in them. `rustscale policy set` runs the tests."
                );
            }
            output.say("policy ok");
        }
    }
    Ok(())
}

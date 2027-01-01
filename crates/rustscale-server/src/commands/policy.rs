//! The policy file.

use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Subcommand;
use rustscale_core::Tailnet;
use rustscale_plugin_api::{Ctx, PolicyEngine, RequestId};
use rustscale_policy::AclPolicyEngine;
use rustscale_server::admin;
use rustscale_server::config::Config;
use rustscale_server::offline::stopped_tailnet;

use super::{Output, client};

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
async fn stopped(config: &Path, socket: Option<PathBuf>) -> anyhow::Result<Tailnet> {
    let config = Config::load(config)?;
    let socket = socket.unwrap_or_else(|| config.admin_socket.clone());
    stopped_tailnet(&config, &socket).await
}

pub(crate) async fn run(
    config: &Path,
    socket: Option<PathBuf>,
    output: Output,
    cmd: PolicyCommand,
) -> anyhow::Result<()> {
    match cmd {
        PolicyCommand::Get { offline } => {
            let current: admin::Policy = if offline {
                let policy = stopped(config, socket).await?.policy().await?;
                admin::Policy { policy }
            } else {
                client(config, socket)?.get("/v1/policy").await?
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
                    let tailnet = stopped(config, socket).await?;
                    return Ok(tailnet.set_policy(&text).await?);
                }
                let policy = admin::Policy { policy: Some(text) };
                client(config, socket)?.put("/v1/policy", &policy).await
            };
            set.await.context("the policy was not changed")?;
            output.say("policy updated");
        }
        // Needs no server: the file is checked by the same engine the
        // server runs.
        PolicyCommand::Check { file } => {
            AclPolicyEngine::new()
                .check(&Ctx::start(RequestId(0)), None, &read_policy_file(&file)?)
                .with_context(|| format!("{} is not a valid policy", file.display()))?;
            output.say("policy ok");
        }
    }
    Ok(())
}

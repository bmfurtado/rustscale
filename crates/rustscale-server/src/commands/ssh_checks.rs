//! The SSH connections that wait for someone to confirm who is behind them.

use clap::Subcommand;
use rustscale_server::admin;

use super::{Output, print_table};

#[derive(Debug, Subcommand)]
pub(crate) enum SshChecksCommand {
    /// The connections waiting now.
    List,
    /// Let a connection in. You vouch that the user the connecting node
    /// belongs to is the person at its keyboard. Under a check rule
    /// that names no period, that also lets the node in to other
    /// devices under such rules for twelve hours; `ssh-checks list`
    /// shows what an approval covers.
    Approve {
        /// The connection's id, as `ssh-checks list` shows it and as the
        /// link shown to the person connecting ends in.
        id: String,
    },
    /// Turn a connection away.
    Deny {
        /// The connection's id.
        id: String,
    },
}

/// An id as `ssh-checks list` shows it, checked before it becomes part
/// of a request path.
fn ssh_check_id(text: &str) -> anyhow::Result<&str> {
    let id = text.trim();
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!("{id:?} is not the id of a waiting SSH connection: expected 64 hex digits");
    }
    Ok(id)
}

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: SshChecksCommand,
) -> anyhow::Result<()> {
    match cmd {
        SshChecksCommand::List => {
            let checks: Vec<admin::SshCheck> = client.get("/v1/ssh/checks").await?;
            output.show(checks, |checks| {
                let rows: Vec<_> = checks
                    .into_iter()
                    .map(|c| {
                        vec![
                            c.id,
                            c.user,
                            c.source,
                            c.destination,
                            c.local_user,
                            c.approval_covers,
                        ]
                    })
                    .collect();
                print_table(
                    &[
                        "ID",
                        "USER",
                        "FROM",
                        "TO",
                        "LOGGING IN AS",
                        "AN APPROVAL COVERS",
                    ],
                    &rows,
                );
            })?;
        }
        SshChecksCommand::Approve { id } => {
            client
                .post_empty(&format!("/v1/ssh/checks/{}/approve", ssh_check_id(&id)?))
                .await?;
            output.say("connection approved");
        }
        SshChecksCommand::Deny { id } => {
            client
                .post_empty(&format!("/v1/ssh/checks/{}/deny", ssh_check_id(&id)?))
                .await?;
            output.say("connection denied");
        }
    }
    Ok(())
}

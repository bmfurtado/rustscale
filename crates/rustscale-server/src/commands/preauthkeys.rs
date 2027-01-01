//! Pre-auth keys.

use anyhow::Context;
use clap::{Args, Subcommand};
use rustscale_server::admin;
use rustscale_server::config::parse_duration_secs;

use super::{Output, owner, print_table, yes_no};

#[derive(Debug, Subcommand)]
pub(crate) enum KeysCommand {
    Create(CreateKey),
    List,
    /// Stop a key from registering nodes. Nodes it registered stay.
    #[command(visible_alias = "revoke")]
    Expire {
        /// The key's id, as `preauthkeys list` shows it.
        #[arg(short, long)]
        id: u64,
    },
    /// Remove a key. Nodes it registered stay.
    Delete {
        /// The key's id, as `preauthkeys list` shows it.
        #[arg(short, long)]
        id: u64,
    },
}

#[derive(Debug, Args)]
pub(crate) struct CreateKey {
    /// User the nodes registered with this key belong to. A key that
    /// gives tags needs none: its nodes then belong to their tags alone.
    #[arg(short, long)]
    user: Option<String>,
    /// Allow the key to register more than one node.
    #[arg(long)]
    reusable: bool,
    /// Nodes registered with this key are removed when they disconnect.
    #[arg(long)]
    ephemeral: bool,
    /// How long the key stays valid, e.g. `1h` or `30d`; `never` disables expiry.
    #[arg(short, long, default_value = "1h")]
    expiration: String,
    /// Tag given to nodes registered with this key, e.g. `tag:server`. Repeatable.
    #[arg(long = "tag")]
    tags: Vec<String>,
    /// Make the key on behalf of this user (a LOGIN of `users list`): it
    /// can only carry tags the policy lets them apply, and stops working
    /// if they lose that right. Without this the key is the
    /// administrator's own and may carry any tag the policy defines.
    #[arg(long = "as", value_name = "USER")]
    created_by: Option<String>,
    /// A device that joins with this key is approved by it: it does not
    /// wait for `nodes approve` where `settings set --device-approval true`
    /// makes new devices wait.
    #[arg(long)]
    preapproved: bool,
    /// Place a device that joins with this key in this DNS zone (one of
    /// `zones list`).
    #[arg(long)]
    zone: Option<String>,
}

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: KeysCommand,
) -> anyhow::Result<()> {
    match cmd {
        KeysCommand::Create(args) => {
            let expires_in_secs = match args.expiration.as_str() {
                "never" => None,
                text => Some(parse_duration_secs(text).with_context(|| {
                    format!(
                        "invalid --expiration {text:?}: expected e.g. 90s, 30m, 1h, 7d or never"
                    )
                })?),
            };
            let req = admin::CreatePreAuthKey {
                user: args.user,
                reusable: args.reusable,
                ephemeral: args.ephemeral,
                tags: args.tags,
                expires_in_secs,
                created_by: args.created_by,
                preapproved: args.preapproved,
                zone: args.zone,
            };
            let key: admin::PreAuthKey = client.post("/v1/preauthkeys", &req).await?;
            output.show(key, |key| {
                // Only the key itself, so the output can be piped into `tailscale up`.
                println!("{}", key.key.unwrap_or_default());
            })?;
        }
        KeysCommand::Expire { id } => {
            client
                .post_empty(&format!("/v1/preauthkeys/{id}/expire"))
                .await?;
            output.say(format_args!("key {id} expired"));
        }
        KeysCommand::Delete { id } => {
            client.delete(&format!("/v1/preauthkeys/{id}")).await?;
            output.say(format_args!("key {id} deleted"));
        }
        KeysCommand::List => {
            let keys: Vec<admin::PreAuthKey> = client.get("/v1/preauthkeys").await?;
            output.show(keys, |keys| {
                let rows: Vec<_> = keys
                    .into_iter()
                    .map(|k| {
                        vec![
                            k.id.to_string(),
                            k.prefix,
                            owner(k.user),
                            k.created_by.unwrap_or_else(|| "-".into()),
                            yes_no(k.reusable),
                            yes_no(k.ephemeral),
                            yes_no(k.used),
                            yes_no(k.revoked),
                            yes_no(k.preapproved),
                            k.expires_at.unwrap_or_else(|| "never".into()),
                            k.tags.join(","),
                            k.zone.unwrap_or_else(|| "-".into()),
                        ]
                    })
                    .collect();
                print_table(
                    &[
                        "ID",
                        "PREFIX",
                        "USER",
                        "CREATED BY",
                        "REUSABLE",
                        "EPHEMERAL",
                        "USED",
                        "REVOKED",
                        "PREAPPROVED",
                        "EXPIRES",
                        "TAGS",
                        "ZONE",
                    ],
                    &rows,
                );
            })?;
        }
    }
    Ok(())
}

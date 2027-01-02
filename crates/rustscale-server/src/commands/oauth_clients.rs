//! The OAuth clients of the API.

use crate::admin;
use clap::Subcommand;

use super::{Output, print_table};

#[derive(Debug, Subcommand)]
pub(crate) enum OAuthClientsCommand {
    /// Create a client and print its id and secret. The secret is shown
    /// this once.
    Create {
        /// What the client may do: all, auth_keys (create and delete
        /// pre-auth keys), devices:core (list, delete, name, tag and
        /// approve devices), devices:routes (enable the routes a device
        /// serves), devices:zones (place devices in DNS zones, now or by
        /// the keys it creates), policy_file (replace the policy file, and with it
        /// who may do what), dns (change DNS settings and define zones) or
        /// feature_settings (change the tailnet's settings), or one of
        /// them followed by :read for reading only. May be repeated.
        #[arg(short, long = "scope", required = true)]
        scopes: Vec<String>,
        /// A tag the client holds. It can give the keys it creates and
        /// the devices it tags these tags and the tags that the policy's
        /// tagOwners let one of them own. A client that creates keys
        /// needs one. May be repeated.
        #[arg(short, long = "tag")]
        tags: Vec<String>,
        /// What the client is for.
        #[arg(short, long, default_value = "")]
        description: String,
    },
    List,
    /// Remove a client, with its access tokens and the pre-auth keys it
    /// created. Nodes those keys registered stay.
    Delete {
        /// The client's id, as `oauth-clients list` shows it.
        #[arg(short, long)]
        id: u64,
    },
}

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: OAuthClientsCommand,
) -> anyhow::Result<()> {
    match cmd {
        OAuthClientsCommand::Create {
            scopes,
            tags,
            description,
        } => {
            let req = admin::CreateOAuthClient {
                scopes,
                tags,
                description,
            };
            let made: admin::OAuthClient = client.post("/v1/oauth-clients", &req).await?;
            output.show(made, |made| {
                println!("client id:     {}", made.client_id);
                println!("client secret: {}", made.secret.unwrap_or_default());
                println!("The secret is not shown again.");
            })?;
        }
        OAuthClientsCommand::Delete { id } => {
            client.delete(&format!("/v1/oauth-clients/{id}")).await?;
            output.say(format_args!("OAuth client {id} deleted"));
        }
        OAuthClientsCommand::List => {
            let clients: Vec<admin::OAuthClient> = client.get("/v1/oauth-clients").await?;
            output.show(clients, |clients| {
                let rows: Vec<_> = clients
                    .into_iter()
                    .map(|c| {
                        vec![
                            c.id.to_string(),
                            c.client_id,
                            c.scopes.join(","),
                            c.tags.join(","),
                            c.created_at,
                            c.description,
                        ]
                    })
                    .collect();
                print_table(
                    &[
                        "ID",
                        "CLIENT ID",
                        "SCOPES",
                        "TAGS",
                        "CREATED",
                        "DESCRIPTION",
                    ],
                    &rows,
                );
            })?;
        }
    }
    Ok(())
}

//! The personal access tokens of the API.

use clap::Subcommand;
use rustscale_server::admin;

use super::{Output, print_table};

#[derive(Debug, Subcommand)]
pub(crate) enum ApiTokensCommand {
    /// Create a token and print it. It is shown this once. It may do
    /// what its user's role allows at the time it is used.
    Create {
        /// The user it speaks for (a LOGIN of `users list`), who needs
        /// the role owner, admin, network-admin or it-admin.
        #[arg(short, long)]
        user: String,
        /// How many days the token lasts, 1 to 90.
        #[arg(long, default_value_t = 90)]
        days: u64,
        /// What the token is for.
        #[arg(short, long, default_value = "")]
        description: String,
    },
    List,
    /// Revoke a token: it stops working at once.
    #[command(visible_alias = "revoke")]
    Delete {
        /// The token's id, as `api-tokens list` shows it.
        #[arg(short, long)]
        id: String,
    },
}

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: ApiTokensCommand,
) -> anyhow::Result<()> {
    match cmd {
        ApiTokensCommand::Create {
            user,
            days,
            description,
        } => {
            let req = admin::CreatePersonalToken {
                user,
                days,
                description,
            };
            let made: admin::PersonalToken = client.post("/v1/api-tokens", &req).await?;
            output.show(made, |made| {
                println!("{}", made.token.unwrap_or_default());
                println!("It is not shown again, and expires {}.", made.expires_at);
            })?;
        }
        ApiTokensCommand::Delete { id } => {
            client.delete(&format!("/v1/api-tokens/{id}")).await?;
            output.say(format_args!("API access token {id} revoked"));
        }
        ApiTokensCommand::List => {
            let tokens: Vec<admin::PersonalToken> = client.get("/v1/api-tokens").await?;
            output.show(tokens, |tokens| {
                let rows: Vec<_> = tokens
                    .into_iter()
                    .map(|t| vec![t.id, t.user, t.created_at, t.expires_at, t.description])
                    .collect();
                print_table(&["ID", "USER", "CREATED", "EXPIRES", "DESCRIPTION"], &rows);
            })?;
        }
    }
    Ok(())
}

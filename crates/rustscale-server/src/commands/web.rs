//! Who is signed in to the admin console.

use clap::Subcommand;
use rustscale_server::admin;

use super::{Output, print_table};

#[derive(Debug, Subcommand)]
pub(crate) enum WebCommand {
    /// Print a link that signs a browser in to the admin console as a
    /// user, without the identity provider. It works once, for ten
    /// minutes. Whoever opens it acts as that user: hand it over the
    /// way you would a password.
    Login {
        /// The user's login name, as `users list` shows it. They need a
        /// role other than member.
        #[arg(short, long)]
        user: String,
    },
    /// See and end console sessions.
    #[command(subcommand)]
    Sessions(WebSessionsCommand),
}

#[derive(Debug, Subcommand)]
pub(crate) enum WebSessionsCommand {
    /// The browsers signed in to the console.
    List,
    /// Sign a browser out.
    Revoke {
        /// The session's id, as `web sessions list` shows it.
        id: u64,
    },
}

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: WebCommand,
) -> anyhow::Result<()> {
    match cmd {
        WebCommand::Login { user } => {
            let link: admin::WebLoginLink = client
                .post("/v1/web/logins", &admin::WebLogin { user })
                .await?;
            output.show(link, |link| {
                println!("{}", link.url);
                eprintln!(
                    "Valid once, for {} minutes. Whoever opens it is signed in as that user.",
                    link.valid_secs / 60
                );
            })?;
        }
        WebCommand::Sessions(WebSessionsCommand::List) => {
            let sessions: Vec<admin::WebSession> = client.get("/v1/web/sessions").await?;
            output.show(sessions, |sessions| {
                let rows: Vec<_> = sessions
                    .into_iter()
                    .map(|s| {
                        vec![
                            s.id.to_string(),
                            s.user,
                            s.role.to_string(),
                            s.created,
                            s.last_seen,
                            s.expires,
                        ]
                    })
                    .collect();
                print_table(
                    &["ID", "USER", "ROLE", "SIGNED IN", "LAST USED", "EXPIRES"],
                    &rows,
                );
            })?;
        }
        WebCommand::Sessions(WebSessionsCommand::Revoke { id }) => {
            client.delete(&format!("/v1/web/sessions/{id}")).await?;
            output.say(format_args!("session {id} revoked"));
        }
    }
    Ok(())
}

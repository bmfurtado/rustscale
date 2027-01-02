//! Users, through the API the socket serves: Tailscale's for roles and
//! removal, and rustscale's own for what Tailscale's has no place for.

use crate::admin;
use clap::{Args, Subcommand};

use super::{Output, print_table, query_value};

#[derive(Debug, Subcommand)]
pub(crate) enum UsersCommand {
    Create {
        /// Letters, digits, `-`, `_` and `.`. The user is known to others
        /// as `<name>@local`.
        name: String,
        /// How the user is shown to people, in place of the name.
        #[arg(short, long)]
        display_name: Option<String>,
        /// The user's address, for people to read. A policy names a user
        /// created here as `<name>@local`, not by this.
        #[arg(short, long)]
        email: Option<String>,
        /// Where clients fetch the user's picture.
        #[arg(short, long)]
        picture_url: Option<String>,
    },
    /// List users: all of them, or those that fit every option given.
    List {
        #[arg(short, long)]
        identifier: Option<u64>,
        #[arg(short, long)]
        name: Option<String>,
        #[arg(short, long)]
        email: Option<String>,
    },
    /// Give a user a role: owner, admin, network-admin, it-admin,
    /// billing-admin, auditor or member. Where a login provider has
    /// `role_groups`, its users get their role from their groups again at
    /// their next login.
    SetRole {
        /// The user, as the LOGIN column of `users list` shows them. The
        /// `@local` may be left out.
        user: String,
        role: String,
    },
    /// Remove a user and their devices, their pre-auth keys, and the
    /// keys they created for other users (`--as`), which stop registering
    /// nodes. Tagged nodes stay and belong to their tags alone.
    #[command(visible_alias = "delete")]
    Destroy {
        #[command(flatten)]
        user: WhichUser,
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
    },
    /// Rename a user created with `users create`.
    Rename {
        #[command(flatten)]
        user: WhichUser,
        #[arg(short = 'r', long)]
        new_name: String,
    },
}

/// The user a command is about, by id or by name.
#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub(crate) struct WhichUser {
    /// The user's id, as `users list` shows it.
    #[arg(short, long)]
    identifier: Option<u64>,
    /// The user's name. Use the id where several users share a name.
    #[arg(short, long)]
    name: Option<String>,
}

impl WhichUser {
    async fn find(self, client: &admin::Client) -> anyhow::Result<admin::User> {
        let users: Vec<admin::User> = client.get(USERS).await?;
        let mut found = users
            .into_iter()
            .filter(|u| match (&self.identifier, &self.name) {
                (Some(id), _) => u.id == id.to_string(),
                (None, name) => name.as_deref().is_some_and(|name| {
                    u.name == name
                        || u.provider.is_local()
                            && rustscale_types::without_local(name) == Some(u.name.as_str())
                }),
            });
        match (found.next(), found.next(), self.identifier, self.name) {
            (Some(user), None, ..) => Ok(user),
            (Some(_), Some(_), _, name) => anyhow::bail!(
                "several users are named {:?}; pick one with --identifier",
                name.unwrap_or_default()
            ),
            (None, _, Some(id), _) => anyhow::bail!("no user with id {id}"),
            (None, _, None, name) => {
                anyhow::bail!("no user named {:?}", name.unwrap_or_default())
            }
        }
    }
}

/// Ask a yes-or-no question on the terminal; anything but yes is no.
fn confirmed(question: &str) -> anyhow::Result<bool> {
    use std::io::Write;
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// rustscale's own users, who are listed with more than Tailscale's.
const USERS: &str = "/api/rustscale/v1/users";

fn print_users(users: Vec<admin::User>) {
    let rows: Vec<_> = users
        .into_iter()
        .map(|u| {
            vec![
                u.id,
                u.login_name,
                u.role.to_string(),
                u.name,
                u.email.unwrap_or_default(),
                u.provider.issuer,
                u.provider.subject,
            ]
        })
        .collect();
    print_table(
        &["ID", "LOGIN", "ROLE", "NAME", "EMAIL", "ISSUER", "SUBJECT"],
        &rows,
    );
}

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: UsersCommand,
) -> anyhow::Result<()> {
    match cmd {
        UsersCommand::Create {
            name,
            display_name,
            email,
            picture_url,
        } => {
            let req = admin::CreateUser {
                name,
                display_name,
                email,
                profile_pic_url: picture_url,
            };
            let user: admin::User = client.post(USERS, &req).await?;
            output.show(user, |user| print_users(vec![user]))?;
        }
        UsersCommand::List {
            identifier,
            name,
            email,
        } => {
            let filters = [
                identifier.map(|id| format!("id={id}")),
                name.map(|name| format!("name={}", query_value(&name))),
                email.map(|email| format!("email={}", query_value(&email))),
            ];
            let query: Vec<String> = filters.into_iter().flatten().collect();
            let users: Vec<admin::User> =
                client.get(&format!("{USERS}?{}", query.join("&"))).await?;
            output.show(users, print_users)?;
        }
        UsersCommand::SetRole { user, role } => {
            // Who the login names is the server's to say: it is what
            // peers and the policy know the user by.
            let known = format!("{USERS}?login={}", query_value(&user));
            let known: Vec<admin::User> = client.get(&known).await?;
            let id = match known.as_slice() {
                [one] => &one.id,
                [] => anyhow::bail!(
                    "no user is known as {user:?}; see the LOGIN column of `users list`"
                ),
                // A login that fits two users names neither: authority
                // is not handed to whoever happens to be listed first.
                _ => anyhow::bail!(
                    "several users are known as {user:?}; rename the local one with `users rename`"
                ),
            };
            let change = serde_json::json!({ "role": role });
            client
                .post_for_nothing(&format!("/api/v2/users/{id}/role"), &change)
                .await?;
            let now: Vec<admin::User> = client.get(&format!("{USERS}?id={id}")).await?;
            let now = now.into_iter().next();
            let now = now.ok_or_else(|| anyhow::anyhow!("the user is gone"))?;
            output.show(now, |user| print_users(vec![user]))?;
        }
        UsersCommand::Destroy { user, force } => {
            let user = user.find(client).await?;
            let keys: Vec<crate::api::keys::OwnKey> = client.get("/api/rustscale/v1/keys").await?;
            let for_others = keys
                .iter()
                .filter(|k| {
                    k.created_by.as_ref() == Some(&user.login_name)
                        && k.user.as_ref() != Some(&user.login_name)
                })
                .count();
            let nodes: Vec<admin::Node> = client.get("/v1/nodes").await?;
            let devices: Vec<&str> = nodes
                .iter()
                .filter(|node| node.user.as_ref() == Some(&user.login_name) && node.tags.is_empty())
                .map(|node| node.name.as_str())
                .collect();
            let mut question = format!("Remove user {:?} (id {}), ", user.name, user.id);
            if !devices.is_empty() {
                question.push_str(&format!(
                    "their {} device(s) ({}) ",
                    devices.len(),
                    devices.join(", ")
                ));
            }
            question.push_str("and their pre-auth keys");
            if for_others > 0 {
                question.push_str(&format!(
                    ", and {for_others} key(s) they created for other users"
                ));
            }
            question.push('?');
            if !force && !confirmed(&question)? {
                anyhow::bail!("not confirmed; nothing was removed (--force skips the question)");
            }
            client
                .post_empty(&format!("/api/v2/users/{}/delete", user.id))
                .await?;
            output.say(format_args!("user {} ({}) destroyed", user.name, user.id));
        }
        UsersCommand::Rename { user, new_name } => {
            let id = user.find(client).await?.id;
            let user: admin::User = client
                .post(
                    &format!("{USERS}/{id}/name"),
                    &admin::RenameUser { name: new_name },
                )
                .await?;
            output.show(user, |user| print_users(vec![user]))?;
        }
    }
    Ok(())
}

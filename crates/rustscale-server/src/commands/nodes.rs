//! Nodes: what they are called, who they belong to, what they may do.

use clap::Subcommand;
use rustscale_server::admin;

use super::{Output, owner, print_table, query_value, yes_no};

#[derive(Debug, Subcommand)]
pub(crate) enum NodesCommand {
    List {
        /// Only the nodes of this user, named as the USER column does.
        #[arg(short, long)]
        user: Option<String>,
        /// Only the nodes of approved devices (`true`), or only those of
        /// devices that wait for approval (`false`).
        #[arg(long, value_name = "true|false")]
        approved: Option<bool>,
    },
    /// Approve the device a node runs on, so that it becomes part of the
    /// tailnet. Every node of that device is approved with it.
    Approve {
        /// The node's id, as `nodes list` shows it.
        #[arg(short = 'i', long = "identifier", visible_alias = "id")]
        id: u64,
    },
    /// Take a device's approval back: its nodes stay registered, but are
    /// cut off from the others until it is approved again. A device that
    /// holds a pre-approved key can approve itself again with it, so
    /// expire that key first.
    Unapprove {
        /// The node's id, as `nodes list` shows it.
        #[arg(short = 'i', long = "identifier", visible_alias = "id")]
        id: u64,
    },
    Delete {
        id: u64,
    },
    /// Give a node another name in MagicDNS. The name is used as given
    /// and no longer follows the device's hostname, until
    /// `--from-hostname` hands it back.
    Rename {
        /// The node's id, as `nodes list` shows it.
        #[arg(short, long)]
        identifier: u64,
        /// A DNS label: lower-case letters, digits and hyphens.
        #[arg(required_unless_present = "from_hostname")]
        new_name: Option<String>,
        /// Make the name from the device's hostname again, and let it
        /// follow the hostname.
        #[arg(long, conflicts_with = "new_name")]
        from_hostname: bool,
    },
    /// Place a node in a DNS zone (`zones create`), which puts the
    /// zone's name into its own: `nas` in the zone `lisbon` is
    /// `nas.lisbon` under the base domain. Devices in the same zone find
    /// it as `nas`.
    SetZone {
        /// The node's id, as `nodes list` shows it.
        #[arg(short, long)]
        identifier: u64,
        #[arg(required_unless_present = "none")]
        zone: Option<String>,
        /// Take the node out of its zone, back to directly under the
        /// base domain.
        #[arg(long, conflicts_with = "zone")]
        none: bool,
    },
    /// Replace a node's tags. A tagged node belongs to its tags rather
    /// than its user. The tags cannot all be taken off here: they last
    /// until someone logs in on the node again.
    #[command(visible_alias = "tags")]
    Tag {
        /// The node's id, as `nodes list` shows it.
        #[arg(short, long)]
        identifier: u64,
        /// The tags the node is to have, e.g. `tag:server,tag:prod`.
        #[arg(short, long, value_delimiter = ',', required = true)]
        tags: Vec<String>,
    },
    /// Give nodes that lack an IPv4 or IPv6 address one.
    Backfillips {
        /// Accepted as on Headscale; nothing is asked, since no address
        /// a node already has is changed.
        #[arg(long)]
        force: bool,
    },
    /// End a node's login: it is kept, cut off from the others, until
    /// someone logs in on it again. With `--expiry` the login ends at
    /// that time instead of now, and `--disable` lets it last for good.
    Expire {
        id: u64,
        /// When the login ends, in RFC 3339, e.g. `2030-01-31T10:00:00Z`.
        #[arg(short, long, conflicts_with = "disable")]
        expiry: Option<String>,
        /// Keep the key from expiring.
        #[arg(short, long)]
        disable: bool,
    },
    /// Ask a connected node to update its Tailscale client, as
    /// `tailscale update` on the device does. The command ends when the
    /// client has started the update, not when it is done; `nodes list`
    /// shows the client as updating until it reports its new version.
    ///
    /// A device is only asked if it allows remote updates, which
    /// `tailscale set --auto-update` on the device turns on.
    UpdateClient {
        /// The node's id, as `nodes list` shows it.
        id: u64,
    },
    /// Approve a node waiting at its login URL and assign it to a user.
    Register {
        /// User the node will belong to.
        #[arg(short, long)]
        user: String,
        /// The id at the end of the login URL the node printed.
        #[arg(short, long)]
        key: String,
    },
    /// List the routes nodes advertise, are approved for, and serve.
    ListRoutes {
        /// Only the node with this id. Without it, every node that
        /// advertises or is approved for a route.
        #[arg(short = 'i', long = "identifier", visible_alias = "id")]
        id: Option<u64>,
    },
    /// Set the routes a node is approved to serve, replacing the ones it
    /// has. Approving `0.0.0.0/0` or `::/0` makes it an exit node.
    ApproveRoutes {
        /// The node's id.
        #[arg(short = 'i', long = "identifier", visible_alias = "id")]
        id: u64,
        /// The routes, separated by commas; empty to approve none.
        #[arg(short, long, value_delimiter = ',')]
        routes: Vec<String>,
    },
}

fn print_routes(nodes: Vec<admin::Node>) {
    let rows: Vec<_> = nodes
        .into_iter()
        .map(|n| {
            vec![
                n.id.to_string(),
                n.short_name(),
                n.advertised_routes.join(", "),
                n.approved_routes.join(", "),
                if n.unresponsive {
                    "(not answering)".to_owned()
                } else {
                    n.serving_routes.join(", ")
                },
            ]
        })
        .collect();
    print_table(&["ID", "NAME", "ADVERTISED", "APPROVED", "SERVING"], &rows);
}

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: NodesCommand,
) -> anyhow::Result<()> {
    match cmd {
        NodesCommand::Delete { id } => {
            client.delete(&format!("/v1/nodes/{id}")).await?;
            output.say(format_args!("node {id} deleted"));
        }
        NodesCommand::Rename {
            identifier,
            new_name,
            from_hostname: _,
        } => {
            let node: admin::Node = client
                .post(
                    &format!("/v1/nodes/{identifier}/rename"),
                    &admin::RenameNode { new_name },
                )
                .await?;
            output.show(node, |node| {
                println!("node {} renamed to {}", node.id, node.short_name());
            })?;
        }
        NodesCommand::SetZone {
            identifier,
            zone,
            none: _,
        } => {
            let node: admin::Node = client
                .put_for(
                    &format!("/v1/nodes/{identifier}/zone"),
                    &admin::PlaceNode { zone },
                )
                .await?;
            output.show(node, |node| {
                println!("node {} is now {}", node.id, node.short_name());
            })?;
        }
        NodesCommand::Tag { identifier, tags } => {
            let node: admin::Node = client
                .post(
                    &format!("/v1/nodes/{identifier}/tags"),
                    &admin::TagNode { tags },
                )
                .await?;
            output.show(node, |node| {
                println!("node {} tagged {}", node.id, node.tags.join(","));
            })?;
        }
        NodesCommand::Backfillips { force: _ } => {
            let done: admin::Backfill = client.post("/v1/nodes/backfillips", &()).await?;
            output.show(done, |done| {
                if done.changes.is_empty() {
                    println!("no node lacks an address");
                }
                for change in done.changes {
                    println!("{change}");
                }
            })?;
        }
        NodesCommand::Expire {
            id,
            expiry,
            disable,
        } => {
            let node: admin::Node = client
                .post(
                    &format!("/v1/nodes/{id}/expire"),
                    &admin::ExpireNode { expiry, disable },
                )
                .await?;
            output.show(node, |node| match node.key_expiry {
                Some(_) if node.expired => println!("node {id} ({}) expired", node.hostname),
                Some(at) => println!("node {id} ({}) expires at {at}", node.hostname),
                None => println!("node {id} ({}) never expires", node.hostname),
            })?;
        }
        NodesCommand::UpdateClient { id } => {
            let node: admin::Node = client
                .post(&format!("/v1/nodes/{id}/update-client"), &())
                .await?;
            output.show(node, |node| {
                println!("client update started on node {id} ({})", node.hostname);
            })?;
        }
        NodesCommand::Register { user, key } => {
            let node: admin::Node = client
                .post("/v1/nodes/register", &admin::RegisterNode { user, key })
                .await?;
            output.show(node, |node| {
                println!("node {} ({}) registered", node.id, node.hostname);
            })?;
        }
        NodesCommand::ListRoutes { id } => {
            let mut nodes: Vec<admin::Node> = client.get("/v1/nodes").await?;
            match id {
                Some(id) => {
                    nodes.retain(|n| n.id == id);
                    anyhow::ensure!(!nodes.is_empty(), "no node with id {id}");
                }
                None => nodes
                    .retain(|n| !(n.advertised_routes.is_empty() && n.approved_routes.is_empty())),
            }
            output.show(nodes, print_routes)?;
        }
        NodesCommand::ApproveRoutes { id, routes } => {
            let routes = routes.into_iter().filter(|r| !r.is_empty()).collect();
            let node: admin::Node = client
                .put_for(
                    &format!("/v1/nodes/{id}/routes"),
                    &admin::ApproveRoutes { routes },
                )
                .await?;
            output.show(node, |node| print_routes(vec![node]))?;
        }
        NodesCommand::Approve { id } | NodesCommand::Unapprove { id } => {
            let approved = matches!(cmd, NodesCommand::Approve { .. });
            let node: admin::Node = client
                .put_for(
                    &format!("/v1/nodes/{id}/approval"),
                    &admin::ApproveNode { approved },
                )
                .await?;
            output.show(node, |node| {
                if node.approved {
                    println!("node {id} ({}) approved", node.hostname);
                } else {
                    println!("node {id} ({}) waits for approval", node.hostname);
                }
            })?;
        }
        NodesCommand::List { user, approved } => {
            let mut query = Vec::new();
            if let Some(user) = user {
                query.push(format!("user={}", query_value(&user)));
            }
            if let Some(approved) = approved {
                query.push(format!("approved={approved}"));
            }
            let path = match query.as_slice() {
                [] => "/v1/nodes".into(),
                query => format!("/v1/nodes?{}", query.join("&")),
            };
            let nodes: Vec<admin::Node> = client.get(&path).await?;
            output.show(nodes, |nodes| {
                let rows: Vec<_> = nodes
                    .into_iter()
                    .map(|n| {
                        vec![
                            n.id.to_string(),
                            n.short_name(),
                            n.hostname,
                            owner(n.user),
                            match n.ipv4 {
                                // Kept for the node, and told to nobody.
                                Some(address) if n.ipv4_disabled => format!("{address} (off)"),
                                address => address.unwrap_or_default(),
                            },
                            n.ipv6.unwrap_or_default(),
                            yes_no(n.online),
                            match n.last_seen {
                                _ if n.online => "now".into(),
                                Some(at) => at,
                                None => "never".into(),
                            },
                            yes_no(n.approved),
                            yes_no(n.ephemeral),
                            match n.key_expiry {
                                Some(_) if n.expired => "expired".into(),
                                Some(at) => at,
                                None => "never".into(),
                            },
                            match (n.client_version, n.client_updating) {
                                (Some(version), true) => format!("{version} (updating)"),
                                (Some(version), false) if n.update_available => {
                                    format!("{version} (update available)")
                                }
                                (Some(version), false) => version,
                                (None, true) => "(updating)".into(),
                                (None, false) => String::new(),
                            },
                            n.tags.join(","),
                        ]
                    })
                    .collect();
                print_table(
                    &[
                        "ID",
                        "NAME",
                        "HOSTNAME",
                        "USER",
                        "IPV4",
                        "IPV6",
                        "ONLINE",
                        "LAST SEEN",
                        "APPROVED",
                        "EPHEMERAL",
                        "EXPIRES",
                        "CLIENT",
                        "TAGS",
                    ],
                    &rows,
                );
            })?;
        }
    }
    Ok(())
}

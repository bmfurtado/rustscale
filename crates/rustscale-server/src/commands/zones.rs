//! DNS zones.

use clap::Subcommand;
use rustscale_server::admin;

use super::{Output, print_table};

#[derive(Debug, Subcommand)]
pub(crate) enum ZonesCommand {
    List,
    /// Create a DNS zone: a subdomain of the base domain that nodes are
    /// then placed in with `nodes set-zone`.
    Create {
        /// One DNS label: lower-case letters, digits and hyphens.
        name: String,
    },
    /// Delete a DNS zone no node is in.
    Delete {
        name: String,
    },
}

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: ZonesCommand,
) -> anyhow::Result<()> {
    match cmd {
        ZonesCommand::List => {
            let zones: Vec<admin::Zone> = client.get("/v1/zones").await?;
            output.show(zones, |zones| {
                let rows: Vec<_> = zones
                    .into_iter()
                    .map(|zone| vec![zone.name, zone.domain, zone.nodes.to_string()])
                    .collect();
                print_table(&["NAME", "DOMAIN", "NODES"], &rows);
            })?;
        }
        ZonesCommand::Create { name } => {
            let zone: admin::Zone = client
                .post("/v1/zones", &admin::CreateZone { name })
                .await?;
            output.show(zone, |zone| {
                println!("zone {} created for names under {}", zone.name, zone.domain);
            })?;
        }
        ZonesCommand::Delete { name } => {
            client
                .delete(&format!("/v1/zones/{}", super::query_value(&name)))
                .await?;
            output.say(format_args!("zone {name} deleted"));
        }
    }
    Ok(())
}

//! DNS zones.

use crate::admin;
use clap::Subcommand;
use serde_json::{Value, json};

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

/// The DNS zones in the API, which the server's socket serves to its
/// administrator.
const ZONES: &str = "/api/v2/tailnet/-/dns/zones";

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: ZonesCommand,
) -> anyhow::Result<()> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    match cmd {
        ZonesCommand::List => {
            let zones: Value = client.get(ZONES).await?;
            output.show(zones, |zones| {
                let details = zones["details"].as_array().cloned().unwrap_or_default();
                let rows: Vec<_> = details
                    .iter()
                    .map(|zone| {
                        vec![
                            text(&zone["name"]),
                            text(&zone["domain"]),
                            zone["devices"].to_string(),
                        ]
                    })
                    .collect();
                print_table(&["NAME", "DOMAIN", "NODES"], &rows);
            })?;
        }
        ZonesCommand::Create { name } => {
            // The answer is every zone there now is.
            let zones: Value = client.post(ZONES, &json!({"name": name})).await?;
            output.show(zones, |zones| {
                let details = zones["details"].as_array().cloned().unwrap_or_default();
                let domain = details.iter().find(|zone| zone["name"] == name.as_str());
                let domain = domain.map(|zone| text(&zone["domain"])).unwrap_or_default();
                println!("zone {name} created for names under {domain}");
            })?;
        }
        ZonesCommand::Delete { name } => {
            client
                .delete(&format!("{ZONES}/{}", super::query_value(&name)))
                .await?;
            output.say(format_args!("zone {name} deleted"));
        }
    }
    Ok(())
}

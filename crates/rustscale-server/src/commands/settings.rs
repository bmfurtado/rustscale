//! The settings of the tailnet.

use crate::admin;
use clap::Subcommand;
use serde_json::{Value, json};

use super::{Output, print_table};

#[derive(Debug, Subcommand)]
pub(crate) enum SettingsCommand {
    /// The settings as they are now.
    Show,
    /// Change settings. One that is not named stays as it is.
    Set {
        /// Whether a new device waits until an administrator approves
        /// it (`nodes approve`) before it is part of the tailnet. It
        /// changes no device that is already registered: switching it
        /// off approves none of the devices that wait.
        #[arg(long, value_name = "true|false")]
        device_approval: Option<bool>,
    },
}

/// The tailnet's settings in the API, which the server's socket
/// serves to its administrator.
const SETTINGS: &str = "/api/v2/tailnet/-/settings";

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: SettingsCommand,
) -> anyhow::Result<()> {
    let settings: Value = match cmd {
        SettingsCommand::Show => client.get(SETTINGS).await?,
        SettingsCommand::Set { device_approval } => {
            // One that is not named is sent as null, which changes
            // nothing.
            let change = json!({"devicesApprovalOn": device_approval});
            client.patch_for(SETTINGS, &change).await?
        }
    };
    output.show(settings, |settings| {
        print_table(
            &["SETTING", "VALUE"],
            &[vec![
                "device-approval".into(),
                settings["devicesApprovalOn"].to_string(),
            ]],
        );
    })?;
    Ok(())
}

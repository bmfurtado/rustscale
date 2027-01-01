//! The settings of the tailnet.

use clap::Subcommand;
use rustscale_server::admin;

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

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    cmd: SettingsCommand,
) -> anyhow::Result<()> {
    let settings: admin::Settings = match cmd {
        SettingsCommand::Show => client.get("/v1/settings").await?,
        SettingsCommand::Set { device_approval } => {
            let change = admin::ChangeSettings { device_approval };
            client.put_for("/v1/settings", &change).await?
        }
    };
    output.show(settings, |settings| {
        print_table(
            &["SETTING", "VALUE"],
            &[vec![
                "device-approval".into(),
                settings.device_approval.to_string(),
            ]],
        );
    })?;
    Ok(())
}

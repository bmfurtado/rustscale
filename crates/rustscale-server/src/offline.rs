//! A command that works on a server's database while the server is
//! stopped.

use std::sync::Arc;

use rustscale_core::{Plugins, Tailnet};
use rustscale_plugin_api::{Plugin, StorePurpose};

use crate::config::Config;
use crate::plugins::Extensions;
use crate::{core_config, open_store, policy_engine};

/// The tailnet of a server that is not running, to read and replace the
/// policy stored for it. Unlike [`crate::build_tailnet`] it starts
/// nothing, contacts nobody, and takes a stored policy as it is, also
/// one the server refuses to start with.
///
/// Fails if a server runs on the database: that one would go on telling
/// its clients the old policy. None can start while the tailnet is
/// there: it has the database. Fails too if there is no database yet,
/// rather than making one for what may be a wrong path.
pub async fn stopped_tailnet(
    config: &Config,
    plugins: &[Arc<dyn Plugin>],
) -> anyhow::Result<Tailnet> {
    let mut extensions = Extensions::build_for_command(config, plugins)?;
    let store = open_store(&mut extensions, StorePurpose::Command).await?;
    let mut plugins = Plugins::with_store(store);
    plugins.policy = Some(policy_engine(config));
    Ok(Tailnet::with_config(plugins, core_config(config)?))
}

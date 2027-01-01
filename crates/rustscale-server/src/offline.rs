//! Work on the database of a server that is stopped.

use std::path::Path;

use anyhow::Context;
use rustscale_core::{Plugins, Tailnet};

use crate::config::{Config, StoreConfig};
use crate::{admin, core_config, open_store, policy_engine};

/// The tailnet of a server that is not running, to read and replace the
/// policy stored for it. Unlike [`crate::build_tailnet`] it starts
/// nothing, contacts nobody, and takes a stored policy as it is, also
/// one the server refuses to start with.
///
/// Fails if a server listens on `socket`: that one would go on telling
/// its clients the old policy. Fails too if there is no database yet,
/// rather than making one for what may be a wrong path.
pub async fn stopped_tailnet(config: &Config, socket: &Path) -> anyhow::Result<Tailnet> {
    match &config.store {
        StoreConfig::Memory {} => {
            anyhow::bail!("the in-memory store keeps nothing while the server is stopped")
        }
        StoreConfig::Sqlite { path } => anyhow::ensure!(
            crate::is_there(path)?,
            "there is no database at {}",
            path.display()
        ),
    }
    admin::ensure_not_in_use(socket)
        .await
        .context("--offline is for a server that is stopped")?;
    let mut plugins = Plugins::with_store(open_store(&config.store)?);
    plugins.policy = Some(policy_engine(config));
    Ok(Tailnet::with_config(plugins, core_config(config)?))
}

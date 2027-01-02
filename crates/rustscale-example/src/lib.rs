//! An example plugin: relays read from a file, which can be changed while
//! the server runs. Connected devices get the new relays within seconds.
//!
//! ```toml
//! [plugins.relay-file]
//! path = "/etc/rustscale/relays.json"
//! ```
//!
//! The file holds what `[[derp.regions]]` does, as JSON:
//!
//! ```json
//! {"regions": [{"id": 900, "code": "home", "name": "Home relay", "nodes": [
//!     {"name": "900a", "host_name": "derp.example.com", "derp_port": 443}
//! ]}]}
//! ```

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustscale_plugin_api::types::DerpMap;
use rustscale_plugin_api::{
    Ctx, DerpSource, Extension, Host, Plugin, PluginError, PluginResult, Service, Settings,
    async_trait,
};
use serde::Deserialize;

/// How often the file is read again.
const READ_EVERY: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(2)
};

/// The plugin, as the configuration file knows it.
#[derive(Debug)]
pub struct RelayFile;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayFileSettings {
    path: PathBuf,
}

impl Plugin for RelayFile {
    fn name(&self) -> &'static str {
        "relay-file"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>> {
        let RelayFileSettings { path } = settings.parse()?;
        // A file that cannot be used stops the server from starting.
        let text = std::fs::read_to_string(&path)
            .map_err(|e| PluginError::Invalid(format!("{}: {e}", path.display())))?;
        let map = parse(&path, &text).map_err(PluginError::Invalid)?;
        let relays = Arc::new(FileRelays {
            path,
            last: Mutex::new(Last {
                read: Ok(text),
                map,
            }),
        });
        // The same object twice: as the relays the server asks for, and
        // as the service that keeps them up to date while it runs.
        Ok(vec![
            Extension::Relays(relays.clone()),
            Extension::Service(relays),
        ])
    }
}

/// The relays of a file, as they were when it was last read.
#[derive(Debug)]
struct FileRelays {
    path: PathBuf,
    last: Mutex<Last>,
}

#[derive(Debug)]
struct Last {
    /// What the file held when it was last read, or why it could not be.
    /// Kept so that each problem is logged once.
    read: Result<String, String>,
    /// The relays of the last text that could be used.
    map: DerpMap,
}

#[async_trait]
impl DerpSource for FileRelays {
    fn name(&self) -> &'static str {
        "relay-file"
    }

    async fn derp_map(&self, _ctx: &Ctx) -> PluginResult<DerpMap> {
        // Asked for with every update of the devices' network maps, so
        // it answers from memory and leaves the reading to the service.
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(last.map.clone())
    }
}

#[async_trait]
impl Service for FileRelays {
    async fn start(self: Arc<Self>, host: Host) -> PluginResult<()> {
        // `build` has read the file once, so there is nothing to wait
        // for here: the server starts with those relays.
        let server = host.clone();
        host.spawn("read-file", move || {
            let (relays, server) = (self.clone(), server.clone());
            async move {
                loop {
                    tokio::time::sleep(READ_EVERY).await;
                    if relays.read_again().await {
                        // Connected devices get the new relays now, and
                        // not with whatever next changes their map.
                        server.changed();
                    }
                }
            }
        });
        Ok(())
    }
}

impl FileRelays {
    /// Read the file, and say whether the relays are no longer what
    /// they were. A file that is missing or cannot be used leaves them
    /// as they are: taking every relay away would cut devices off.
    async fn read_again(&self) -> bool {
        let now = tokio::fs::read_to_string(&self.path).await;
        let now = now.map_err(|e| format!("{}: {e}", self.path.display()));
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if now == last.read {
            return false;
        }
        last.read = now.clone();
        match now.and_then(|text| parse(&self.path, &text)) {
            Ok(map) if map != last.map => {
                last.map = map;
                true
            }
            Ok(_) => false,
            Err(error) => {
                tracing::warn!("keeping the relays read before: {error}");
                false
            }
        }
    }
}

/// The relays in `text`, the contents of the file at `path`, or what is
/// wrong with them.
fn parse(path: &Path, text: &str) -> Result<DerpMap, String> {
    serde_json::from_str(text).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use rustscale_plugin_api::RequestId;
    use rustscale_plugin_api::testing::service::TestHost;

    use super::*;

    const RELAY: &str = r#"{"regions": [{"id": 900, "code": "home", "name": "Home relay",
        "nodes": [{"name": "900a", "host_name": "derp.example.com", "derp_port": 443}]}]}"#;

    /// What the plugin makes for a file with `text`: its relays, and the
    /// service that follows the file.
    fn built(dir: &Path, text: &str) -> PluginResult<(Arc<dyn DerpSource>, Arc<dyn Service>)> {
        let path = dir.join("relays.json");
        std::fs::write(&path, text).unwrap();
        let settings = serde_json::from_value(serde_json::json!({ "path": path })).unwrap();
        let mut made = RelayFile.build(&settings)?.into_iter();
        match (made.next(), made.next(), made.next()) {
            (Some(Extension::Relays(source)), Some(Extension::Service(service)), None) => {
                Ok((source, service))
            }
            other => panic!("{other:?}"),
        }
    }

    // What rustscale expects of every source of relays.
    rustscale_plugin_api::derp_source_tests!({
        let dir = tempfile::tempdir().unwrap();
        built(dir.path(), RELAY).unwrap().0
    });

    #[tokio::test]
    async fn a_changed_file_is_announced_and_a_broken_or_missing_one_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let (source, service) = built(dir.path(), RELAY).unwrap();
        let ctx = Ctx::start(RequestId(0));
        let path = dir.path().join("relays.json");
        let id = async || source.derp_map(&ctx).await.unwrap().regions[0].id;
        let a_few_readings = || tokio::time::sleep(READ_EVERY * 5);

        // Nothing is read again before the server starts the service.
        std::fs::write(&path, RELAY.replace("900", "901")).unwrap();
        a_few_readings().await;
        assert_eq!(id().await, 900);
        let server = TestHost::new();
        service.start(server.host()).await.unwrap();
        assert_eq!(server.spawned(), ["read-file"]);
        server.more_changes_than(0).await;
        assert_eq!(id().await, 901);

        // The relays stay, and the server is told of no change.
        std::fs::write(&path, "{").unwrap();
        a_few_readings().await;
        std::fs::remove_file(&path).unwrap();
        a_few_readings().await;
        // The same relays written another way are no change either.
        std::fs::write(&path, RELAY.replace("900", "901").replace('\n', "")).unwrap();
        a_few_readings().await;
        assert_eq!((id().await, server.changes()), (901, 1));

        std::fs::write(&path, RELAY).unwrap();
        server.more_changes_than(1).await;
        assert_eq!((id().await, server.changes()), (900, 2));
    }

    #[test]
    fn a_broken_file_stops_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let error = built(dir.path(), "{").map(drop).unwrap_err();
        assert!(error.to_string().contains("relays.json"), "{error}");
    }
}

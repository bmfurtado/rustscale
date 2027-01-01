//! An example plugin: relays read from a file, which can be changed while
//! the server runs.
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

use rustscale_plugin_api::types::DerpMap;
use rustscale_plugin_api::{
    Ctx, DerpSource, Extension, Plugin, PluginError, PluginResult, Settings, async_trait,
};
use serde::Deserialize;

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
        let last = read(&path).map_err(PluginError::Invalid)?;
        let source = FileRelays {
            path,
            last: Mutex::new(last),
        };
        Ok(vec![Extension::Relays(Arc::new(source))])
    }
}

/// The relays of a file, read anew each time the server asks for them.
#[derive(Debug)]
struct FileRelays {
    path: PathBuf,
    /// What the file held when it could last be read.
    last: Mutex<DerpMap>,
}

#[async_trait]
impl DerpSource for FileRelays {
    fn name(&self) -> &'static str {
        "relay-file"
    }

    async fn derp_map(&self, _ctx: &Ctx) -> PluginResult<DerpMap> {
        let now = read(&self.path);
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        match now {
            Ok(map) => *last = map,
            // An error here would keep every device from getting its
            // network map.
            Err(error) => tracing::warn!("keeping the relays read before: {error}"),
        }
        Ok(last.clone())
    }
}

/// The relays in the file at `path`, or what is wrong with it.
fn read(path: &Path) -> Result<DerpMap, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("reading the relays in {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("in {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use rustscale_plugin_api::RequestId;

    use super::*;

    const RELAY: &str = r#"{"regions": [{"id": 900, "code": "home", "name": "Home relay",
        "nodes": [{"name": "900a", "host_name": "derp.example.com", "derp_port": 443}]}]}"#;

    /// The source the plugin makes for a file with `text`.
    fn source(dir: &Path, text: &str) -> PluginResult<Arc<dyn DerpSource>> {
        let path = dir.join("relays.json");
        std::fs::write(&path, text).unwrap();
        let settings = serde_json::from_value(serde_json::json!({ "path": path })).unwrap();
        let mut made = RelayFile.build(&settings)?;
        match made.pop() {
            Some(Extension::Relays(source)) => Ok(source),
            other => panic!("{other:?}"),
        }
    }

    // What rustscale expects of every source of relays.
    rustscale_plugin_api::derp_source_tests!({
        let dir = tempfile::tempdir().unwrap();
        source(dir.path(), RELAY).unwrap()
    });

    #[tokio::test]
    async fn a_changed_file_is_read_and_a_broken_one_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let source = source(dir.path(), RELAY).unwrap();
        let ctx = Ctx::start(RequestId(0));
        let path = dir.path().join("relays.json");

        std::fs::write(&path, RELAY.replace("900", "901")).unwrap();
        assert_eq!(source.derp_map(&ctx).await.unwrap().regions[0].id, 901);
        std::fs::write(&path, "{").unwrap();
        assert_eq!(source.derp_map(&ctx).await.unwrap().regions[0].id, 901);
    }

    #[test]
    fn a_broken_file_stops_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let error = source(dir.path(), "{").unwrap_err();
        assert!(error.to_string().contains("relays.json"), "{error}");
    }
}

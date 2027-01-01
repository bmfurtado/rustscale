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
        let text = std::fs::read_to_string(&path)
            .map_err(|e| PluginError::Invalid(format!("{}: {e}", path.display())))?;
        let map = parse(&path, &text).map_err(PluginError::Invalid)?;
        let source = FileRelays {
            path,
            last: Mutex::new(Last {
                read: Ok(text),
                map,
            }),
        };
        Ok(vec![Extension::Relays(Arc::new(source))])
    }
}

/// The relays of a file, read anew each time the server asks for them.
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
        // Asked for with every update of the devices' network maps, so it
        // must not block, and parses only what has changed.
        let now = tokio::fs::read_to_string(&self.path).await;
        let now = now.map_err(|e| format!("{}: {e}", self.path.display()));
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if now == last.read {
            return Ok(last.map.clone());
        }
        last.read = now.clone();
        let changed = now.and_then(|text| parse(&self.path, &text));
        // Returned, the error would keep every device from getting its
        // network map.
        match changed {
            Ok(map) => last.map = map,
            Err(error) => tracing::warn!("keeping the relays read before: {error}"),
        }
        Ok(last.map.clone())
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
    async fn a_changed_file_is_read_and_a_broken_or_missing_one_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let source = source(dir.path(), RELAY).unwrap();
        let ctx = Ctx::start(RequestId(0));
        let path = dir.path().join("relays.json");

        std::fs::write(&path, RELAY.replace("900", "901")).unwrap();
        assert_eq!(source.derp_map(&ctx).await.unwrap().regions[0].id, 901);
        std::fs::write(&path, "{").unwrap();
        assert_eq!(source.derp_map(&ctx).await.unwrap().regions[0].id, 901);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(source.derp_map(&ctx).await.unwrap().regions[0].id, 901);
        std::fs::write(&path, RELAY).unwrap();
        assert_eq!(source.derp_map(&ctx).await.unwrap().regions[0].id, 900);
    }

    #[test]
    fn a_broken_file_stops_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let error = source(dir.path(), "{").unwrap_err();
        assert!(error.to_string().contains("relays.json"), "{error}");
    }
}

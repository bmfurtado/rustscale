//! The in-memory store as a plugin of the server.

use std::sync::Arc;

use rustscale_plugin_api::{
    Extension, OpenStore, Plugin, PluginError, PluginResult, Settings, Store, StorePurpose,
    async_trait,
};
use serde::Deserialize;

use crate::MemoryStore;

/// The database of a server whose `[store]` has `backend = "memory"`:
/// none that outlives the server.
#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryPlugin;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    store: Keys,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    backend: String,
}

impl Plugin for MemoryPlugin {
    fn name(&self) -> &'static str {
        "store-memory"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn reads(&self) -> &'static [&'static str] {
        &["store.backend"]
    }

    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>> {
        Ok(match settings.parse::<Written>()?.store.backend.as_str() {
            "memory" => vec![Extension::Store(Arc::new(Memory))],
            _ => Vec::new(),
        })
    }
}

/// Makes an empty store for a server.
#[derive(Debug)]
struct Memory;

#[async_trait]
impl OpenStore for Memory {
    async fn open(&self, purpose: StorePurpose) -> PluginResult<Arc<dyn Store>> {
        match purpose {
            StorePurpose::Serve => {
                tracing::warn!("using the in-memory store: all state is lost on restart");
                Ok(Arc::new(MemoryStore::new()))
            }
            StorePurpose::Command => Err(PluginError::Backend {
                plugin: "memory",
                source: "the in-memory store keeps nothing while the server is stopped".into(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(backend: &str) -> Vec<Extension> {
        let file = serde_json::json!({"store": {"backend": backend}});
        let settings = serde_json::from_value(file).unwrap();
        MemoryPlugin.build(&settings).unwrap()
    }

    #[tokio::test]
    async fn a_server_gets_an_empty_store_and_a_command_none() {
        assert!(build("sqlite").is_empty());
        assert!(build("plugin").is_empty());
        let Some(Extension::Store(memory)) = build("memory").pop() else {
            panic!("no store");
        };
        let store = memory.open(StorePurpose::Serve).await.unwrap();
        store.create_user("alice").await.unwrap();
        // Each server starts with nothing.
        let other = memory.open(StorePurpose::Serve).await.unwrap();
        assert!(other.list_users().await.unwrap().is_empty());

        let error = memory.open(StorePurpose::Command).await.unwrap_err();
        assert!(error.to_string().contains("keeps nothing"), "{error}");
    }
}

use rustscale_types::DerpMap;

use crate::{PluginResult, async_trait};

/// A source of DERP regions: a static config, a fetched URL such as
/// Tailscale's public map, or the embedded relay.
#[async_trait]
pub trait DerpSource: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    async fn derp_map(&self) -> PluginResult<DerpMap>;
}

/// A fixed DERP map, typically from the config file.
#[derive(Debug, Clone, Default)]
pub struct StaticDerpSource(pub DerpMap);

#[async_trait]
impl DerpSource for StaticDerpSource {
    fn name(&self) -> &'static str {
        "static"
    }

    async fn derp_map(&self) -> PluginResult<DerpMap> {
        Ok(self.0.clone())
    }
}

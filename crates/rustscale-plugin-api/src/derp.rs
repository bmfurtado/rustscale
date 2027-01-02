use rustscale_types::DerpMap;

use crate::{Ctx, PluginResult, async_trait};

/// A source of DERP regions: a static config, a fetched URL such as
/// Tailscale's public map, or the embedded relay.
#[async_trait]
pub trait DerpSource: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    /// The regions the source has now, each with an id of its own that is
    /// not 0. The names of a region's nodes differ too, and each node has
    /// a host name.
    ///
    /// Asked for with every update of the nodes' network maps, which waits
    /// for the answer. So a source that asks another service answers
    /// with what it last heard. When a source fails, the server goes by
    /// its last answer; until it has answered once, no map is sent.
    async fn derp_map(&self, ctx: &Ctx) -> PluginResult<DerpMap>;
}

/// A fixed DERP map, typically from the config file.
#[derive(Debug, Clone, Default)]
pub struct StaticDerpSource(pub DerpMap);

#[async_trait]
impl DerpSource for StaticDerpSource {
    fn name(&self) -> &'static str {
        "static"
    }

    async fn derp_map(&self, _ctx: &Ctx) -> PluginResult<DerpMap> {
        Ok(self.0.clone())
    }
}

//! The DERP relays nodes are told to use.

use rustscale_plugin_api::{Ctx, PluginResult, TailnetPolicy};
use rustscale_types::DerpMap;

use crate::{CoreResult, Tailnet};

impl Tailnet {
    /// The DERP map sent to clients: the configured sources merged, as
    /// the policy in force changes them.
    pub async fn derp_map(&self) -> CoreResult<DerpMap> {
        let ctx = self.ctx();
        let snapshot = self.snapshot().await?;
        let policy = self.policy_for(&ctx, &snapshot).await?.policy;
        Ok(self.derp_map_in(&ctx, &*policy).await?)
    }

    pub(crate) async fn derp_map_in(
        &self,
        ctx: &Ctx,
        policy: &dyn TailnetPolicy,
    ) -> PluginResult<DerpMap> {
        // The policy has the last word: it can add relays of the
        // tailnet's own and take configured ones out.
        Ok(policy.derp_map(self.configured_derp_map_in(ctx).await?))
    }

    /// The relays of the server's sources, before the policy changes
    /// them.
    pub async fn configured_derp_map(&self) -> PluginResult<DerpMap> {
        self.configured_derp_map_in(&self.ctx()).await
    }

    async fn configured_derp_map_in(&self, ctx: &Ctx) -> PluginResult<DerpMap> {
        let mut maps = Vec::with_capacity(self.plugins.derp.len());
        for source in &self.plugins.derp {
            maps.push(source.derp_map(ctx).await?);
        }
        Ok(DerpMap::merge(maps))
    }

    /// Says so in the log when the policy in force takes every
    /// configured relay away and adds none. Clients do not finish
    /// connecting without a relay, and nothing else would tell the
    /// administrator why. Returns whether that is the case.
    pub async fn warn_if_policy_leaves_no_relays(&self) -> bool {
        let (Ok(configured), Ok(sent)) = (self.configured_derp_map().await, self.derp_map().await)
        else {
            return false;
        };
        let none_left = sent.regions.is_empty() && !configured.regions.is_empty();
        if none_left {
            tracing::warn!(
                configured = configured.regions.len(),
                "the policy's derpMap removes every DERP relay this server is configured \
                 with: clients need one to finish connecting"
            );
        }
        none_left
    }
}

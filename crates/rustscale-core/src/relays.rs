//! The DERP relays nodes are told to use.

use rustscale_plugin_api::{Ctx, PluginResult, TailnetPolicy};
use rustscale_types::DerpMap;

use crate::{CoreResult, Tailnet};

/// What each relay source last answered, by its place among the sources.
#[derive(Debug, Default)]
pub(crate) struct LastAnswers(std::sync::Mutex<Vec<LastAnswer>>);

#[derive(Debug, Default)]
struct LastAnswer {
    map: Option<DerpMap>,
    /// Whether the source failed when last asked. Said in the log when
    /// it changes, not with every map built meanwhile.
    failing: bool,
}

impl LastAnswers {
    /// The `answer` of the source at `index`, or what it last answered
    /// if it failed now.
    fn or_last(
        &self,
        index: usize,
        source: &'static str,
        answer: PluginResult<DerpMap>,
    ) -> PluginResult<DerpMap> {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if last.len() <= index {
            last.resize_with(index + 1, LastAnswer::default);
        }
        let last = &mut last[index];
        match answer {
            Ok(map) => {
                if std::mem::take(&mut last.failing) {
                    tracing::info!(source, "the relay source answers again");
                }
                if last.map.as_ref() != Some(&map) {
                    last.map = Some(map.clone());
                }
                Ok(map)
            }
            Err(error) => {
                let first = !std::mem::replace(&mut last.failing, true);
                match &last.map {
                    Some(map) => {
                        if first {
                            tracing::warn!(
                                source,
                                %error,
                                "a relay source fails; nodes keep the relays it last answered with"
                            );
                        }
                        Ok(map.clone())
                    }
                    None => Err(error),
                }
            }
        }
    }
}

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

    /// A source that fails is taken at its last answer, so that its
    /// failure costs no node its map. Only one that has never answered
    /// fails the whole: without its regions the map would tell clients
    /// to leave relays they may be using.
    async fn configured_derp_map_in(&self, ctx: &Ctx) -> PluginResult<DerpMap> {
        let mut maps = Vec::with_capacity(self.plugins.derp.len());
        for (index, source) in self.plugins.derp.iter().enumerate() {
            let answer = source.derp_map(ctx).await;
            maps.push(self.inner.relays.or_last(index, source.name(), answer)?);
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

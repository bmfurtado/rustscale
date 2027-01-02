//! The policy file: storing it and keeping the policy engine on the
//! version the store holds.

use std::collections::BTreeSet;

use rustscale_plugin_api::{
    Ctx, PluginError, PluginResult, PolicyEngine, StateCtx, StoreOps, TailnetView,
};
use rustscale_types::{Action, Actor};

use crate::audit::{Target, audit};
use crate::credentials::still_may;
use crate::{CoreResult, Tailnet, within};

impl Tailnet {
    pub(crate) fn policy_engine(&self) -> PluginResult<&dyn PolicyEngine> {
        self.plugins
            .policy
            .as_deref()
            .ok_or_else(|| PluginError::Invalid("this server has no policy engine".into()))
    }

    /// Hands the stored policy to the policy engine. Call once at startup,
    /// before serving. Fails if the stored policy is not one the engine
    /// accepts, so a server never runs more open than its policy says.
    pub async fn load_policy(&self) -> CoreResult<()> {
        let ctx = self.ctx();
        within(&ctx, async {
            let tx = self.store().begin().await?;
            if self.plugins.policy.is_none() && tx.policy().await?.is_some() {
                return Err(PluginError::Invalid(
                    "a policy is stored but this server has no policy engine to enforce it".into(),
                )
                .into());
            }
            Ok(self.follow_stored_policy(&ctx, &*tx).await?)
        })
        .await
    }

    /// Give the engine the stored policy unless it already has that
    /// version. `store` is the caller's transaction.
    ///
    /// A policy change commits and then hands the engine the new policy,
    /// and another operation can begin in between. Each operation that
    /// judges by the policy calls this first, and no policy change can
    /// commit while its transaction is open, so the whole operation is
    /// judged by the one policy the store holds.
    pub(crate) async fn follow_stored_policy(
        &self,
        ctx: &Ctx,
        store: &dyn StoreOps,
    ) -> PluginResult<()> {
        let Some(engine) = &self.plugins.policy else {
            return Ok(());
        };
        let version = store.policy_version().await?;
        if *self.engine_policy() == Some(version) {
            return Ok(());
        }
        let stored = store.policy().await?;
        self.give_engine(ctx, &**engine, version, stored.as_deref())
    }

    /// Hand the engine version `version` of the stored policy, unless it
    /// has that one or a newer one.
    pub(crate) fn give_engine(
        &self,
        ctx: &Ctx,
        engine: &dyn PolicyEngine,
        version: u64,
        policy: Option<&str>,
    ) -> PluginResult<()> {
        let mut given = self.engine_policy();
        if given.is_none_or(|have| have < version) {
            engine.set_policy(ctx, policy)?;
            *given = Some(version);
        }
        Ok(())
    }

    pub(crate) fn engine_policy(&self) -> std::sync::MutexGuard<'_, Option<u64>> {
        self.inner
            .engine_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The policy file in force, as it was submitted.
    pub async fn policy(&self) -> CoreResult<Option<String>> {
        Ok(self.store().policy().await?)
    }

    /// Whether `text` would be accepted by [`Tailnet::set_policy`].
    pub async fn check_policy(&self, text: &str) -> CoreResult<()> {
        let engine = self.policy_engine()?;
        let snapshot = self.snapshot().await?;
        let view = snapshot.view();
        Ok(engine.check(&self.ctx(), Some(view), text)?)
    }

    /// Whether the policy in force lets `by` give a node `tags`. Without
    /// a policy engine nothing restricts tags.
    pub async fn check_tags(&self, by: Actor, tags: &BTreeSet<String>) -> CoreResult<()> {
        let ctx = self.ctx();
        let store = self.store();
        let asked = StateCtx::new(&ctx, store, self.plugins.policy.as_deref());
        Ok(asked.check_tags(by, tags).await?)
    }

    /// Replaces the policy and has every connected node told what it now
    /// may reach. A policy the engine refuses changes nothing.
    pub async fn set_policy(&self, by: Actor, text: &str) -> CoreResult<()> {
        self.replace_policy(by, Some(text), |_| true)
            .await
            .map(drop)
    }

    /// [`Tailnet::set_policy`] if `expected` says so of the policy now
    /// stored, and otherwise nothing: `false` is returned. No other
    /// change of the policy comes between the question and the
    /// replacement. `None` goes back to having no policy.
    pub async fn replace_policy(
        &self,
        by: Actor,
        new: Option<&str>,
        expected: impl FnOnce(Option<&str>) -> bool + Send,
    ) -> CoreResult<bool> {
        // Asked before the policy is judged, so that whoever may not
        // replace it is not told what is wrong with theirs, and again
        // below where it is stored.
        still_may(self.store(), by, Action::WritePolicy).await?;
        let engine = self.policy_engine()?;
        let ctx = self.ctx();
        // Judged against the tailnet as it is now. A device that joins
        // while the policy is being stored is not part of the judgement,
        // which is the case for every device that joins afterwards too.
        let snapshot = self.snapshot().await?;
        let view = snapshot.view();
        if let Some(text) = new {
            engine.check(&ctx, Some(view), text)?;
        }
        // Stored first: if that fails the engine keeps enforcing what the
        // store still holds. Of two changes at once, the engine ends up
        // with the one the store kept, whichever reaches it last.
        let changed = within(&ctx, async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WritePolicy).await?;
            let old = tx.policy().await?;
            if !expected(old.as_deref()) {
                return Ok(None);
            }
            // A zone may have been deleted since, before the policy that
            // names it was there to keep it.
            let zones = tx.tailnet_settings().await?.zones;
            if let Some(text) = new
                && zones != snapshot.zones
            {
                let view = TailnetView {
                    zones: &zones,
                    ..snapshot.view()
                };
                engine.check(&ctx, Some(view), text)?;
            }
            tx.set_policy(new).await?;
            let version = tx.policy_version().await?;
            Ok(Some((tx, version, old)))
        })
        .await?;
        let Some((tx, version, old)) = changed else {
            return Ok(false);
        };
        let tailnet = self.clone();
        let new = new.map(str::to_owned);
        // With the text before and after, as Tailscale's log has them.
        let mut entry = match &new {
            Some(text) => audit!(
                by,
                "policy.set",
                Target::Tailnet,
                version,
                bytes = text.len(),
                new = text,
                "policy replaced"
            ),
            None => audit!(
                by,
                "policy.delete",
                Target::Tailnet,
                version,
                "policy removed; the default applies"
            ),
        };
        if let Some(old) = old {
            entry.details.insert("old".to_owned(), old);
        }
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            let engine = tailnet.policy_engine()?;
            tailnet.give_engine(&ctx, engine, version, new.as_deref())?;
            // The policy is in force either way; a failure here leaves
            // routes to be approved when their nodes next report them.
            if let Err(e) = tailnet.approve_all_by_policy().await {
                tracing::warn!(error = %e, "approving routes under the new policy");
            }
            tailnet.warn_if_policy_leaves_no_relays().await;
            Ok(true)
        })
        .await?
    }
}

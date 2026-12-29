use std::collections::BTreeSet;

use rustscale_types::{FilterRule, Node, NodeId, SshRule, User};

use crate::{Ctx, PluginResult};

/// A consistent snapshot of the tailnet handed to the policy engine.
#[derive(Debug, Clone, Copy)]
pub struct TailnetView<'a> {
    pub users: &'a [User],
    pub nodes: &'a [Node],
}

/// Turns the tailnet policy (ACLs, grants, tags, SSH rules) into what each
/// node is told. Synchronous on purpose: compilation is pure and runs on
/// every map rebuild, so it must not do I/O, and its context gives it
/// nothing to do I/O with. The core owns where the policy
/// text is kept and hands it to the engine with [`PolicyEngine::set_policy`].
pub trait PolicyEngine: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    /// Whether `text` is a policy this engine would accept, without
    /// applying it. A policy that is refused gives
    /// [`PluginError::Invalid`](crate::PluginError::Invalid) with a message
    /// for the person who wrote it.
    ///
    /// `view` is the tailnet the policy would apply to, for what can only
    /// be judged against real users and devices, such as the policy's own
    /// `tests`. It is `None` when a file is checked away from a running
    /// server; the engine then judges the policy as far as it can.
    fn check(&self, ctx: &Ctx, view: Option<TailnetView<'_>>, text: &str) -> PluginResult<()>;

    /// Replaces the policy in force. `None` means no policy has been set,
    /// in which case the engine applies its own default, which may allow
    /// everything or nothing. A policy that is refused leaves the one in
    /// force untouched.
    fn set_policy(&self, ctx: &Ctx, text: Option<&str>) -> PluginResult<()>;

    /// Whether a node may be given `tags` under the policy in force. A
    /// tag the policy does not know gives
    /// [`PluginError::Invalid`](crate::PluginError::Invalid) naming it.
    fn check_tags(&self, ctx: &Ctx, tags: &BTreeSet<String>) -> PluginResult<()>;

    /// Packet-filter rules to send to `node`.
    fn filter_for(
        &self,
        ctx: &Ctx,
        view: TailnetView<'_>,
        node: NodeId,
    ) -> PluginResult<Vec<FilterRule>>;

    /// The Tailscale SSH rules to send to `node`, in the order its SSH
    /// server is to try them. The node lets in only what a rule accepts,
    /// so an engine without SSH rules returns none.
    fn ssh_rules_for(
        &self,
        ctx: &Ctx,
        view: TailnetView<'_>,
        node: NodeId,
    ) -> PluginResult<Vec<SshRule>>;

    /// Which peers `node` should see in its netmap.
    fn visible_peers(
        &self,
        ctx: &Ctx,
        view: TailnetView<'_>,
        node: NodeId,
    ) -> PluginResult<Vec<NodeId>>;
}

use std::collections::BTreeSet;

use rustscale_types::{Actor, FilterRule, IpNet, Node, NodeId, User};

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

    /// Whether `by` may give a node `tags` under the policy in force,
    /// `users` being the users of the tailnet. A tag the policy does not
    /// know, or one that is not `by`'s to hand out, gives
    /// [`PluginError::Invalid`](crate::PluginError::Invalid) naming it.
    /// An engine with no notion of who owns a tag judges the tags alone.
    fn check_tags(
        &self,
        ctx: &Ctx,
        users: &[User],
        by: Actor,
        tags: &BTreeSet<String>,
    ) -> PluginResult<()>;

    /// Packet-filter rules to send to `node`.
    fn filter_for(
        &self,
        ctx: &Ctx,
        view: TailnetView<'_>,
        node: NodeId,
    ) -> PluginResult<Vec<FilterRule>>;

    /// The routes `node` advertises that the policy approves for it
    /// without an administrator, as Tailscale's `autoApprovers` do. The
    /// core adds them to the node's approved routes and never takes an
    /// approval away on the engine's word. An engine that approves
    /// nothing keeps the default.
    fn auto_approved_routes(
        &self,
        _ctx: &Ctx,
        _view: TailnetView<'_>,
        _node: NodeId,
    ) -> PluginResult<Vec<IpNet>> {
        Ok(Vec::new())
    }

    /// Which of `routes`, each served by some peer of `node`, the node
    /// is to be told of. A route it is not told of is left out of the
    /// peer's `AllowedIPs`, so the node never sends that way. An engine
    /// that keeps no route back keeps the default.
    fn usable_routes(
        &self,
        _ctx: &Ctx,
        _view: TailnetView<'_>,
        _node: NodeId,
        routes: &[IpNet],
    ) -> PluginResult<Vec<IpNet>> {
        Ok(routes.to_vec())
    }

    /// Which peers `node` should see in its netmap.
    fn visible_peers(
        &self,
        ctx: &Ctx,
        view: TailnetView<'_>,
        node: NodeId,
    ) -> PluginResult<Vec<NodeId>>;
}

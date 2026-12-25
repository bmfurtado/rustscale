use std::collections::BTreeSet;

use rustscale_types::{FilterRule, Node, NodeId, User};

use crate::PluginResult;

/// A consistent snapshot of the tailnet handed to the policy engine.
#[derive(Debug, Clone, Copy)]
pub struct TailnetView<'a> {
    pub users: &'a [User],
    pub nodes: &'a [Node],
}

/// Turns the tailnet policy (ACLs, grants, tags, SSH rules) into what each
/// node is told. Synchronous on purpose: compilation is pure and runs on
/// every map rebuild, so it must not do I/O. The core owns where the policy
/// text is kept and hands it to the engine with [`PolicyEngine::set_policy`].
pub trait PolicyEngine: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    /// Whether `text` is a policy this engine would accept, without
    /// applying it. A policy that is refused gives
    /// [`PluginError::Invalid`](crate::PluginError::Invalid) with a message
    /// for the person who wrote it.
    fn check(&self, text: &str) -> PluginResult<()>;

    /// Replaces the policy in force. `None` means no policy has been set,
    /// in which case the engine applies its own default, which may allow
    /// everything or nothing. A policy that is refused leaves the one in
    /// force untouched.
    fn set_policy(&self, text: Option<&str>) -> PluginResult<()>;

    /// Whether a node may be given `tags` under the policy in force. A
    /// tag the policy does not know gives
    /// [`PluginError::Invalid`](crate::PluginError::Invalid) naming it.
    fn check_tags(&self, tags: &BTreeSet<String>) -> PluginResult<()>;

    /// Packet-filter rules to send to `node`.
    fn filter_for(&self, view: TailnetView<'_>, node: NodeId) -> PluginResult<Vec<FilterRule>>;

    /// Which peers `node` should see in its netmap.
    fn visible_peers(&self, view: TailnetView<'_>, node: NodeId) -> PluginResult<Vec<NodeId>>;
}

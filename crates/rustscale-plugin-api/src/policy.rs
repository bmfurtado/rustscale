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
/// every map rebuild, so it must not do I/O. Policy text is loaded by the
/// implementation when it is constructed or reloaded.
pub trait PolicyEngine: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    /// Packet-filter rules to send to `node`.
    fn filter_for(&self, view: TailnetView<'_>, node: NodeId) -> PluginResult<Vec<FilterRule>>;

    /// Which peers `node` should see in its netmap.
    fn visible_peers(&self, view: TailnetView<'_>, node: NodeId) -> PluginResult<Vec<NodeId>>;
}

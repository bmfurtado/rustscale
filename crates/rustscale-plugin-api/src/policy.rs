use std::collections::BTreeSet;

use rustscale_types::{FilterRule, Node, NodeId, User, UserId};

use crate::PluginResult;

/// A consistent snapshot of the tailnet handed to the policy engine.
#[derive(Debug, Clone, Copy)]
pub struct TailnetView<'a> {
    pub users: &'a [User],
    pub nodes: &'a [Node],
}

/// A request to give a node tags.
#[derive(Debug, Clone, Copy)]
pub struct TagRequest<'a> {
    /// The user the node would otherwise belong to.
    pub user: UserId,
    /// The request was made by an administrator of the server, which is
    /// what a tag owned by `autogroup:admin` asks for.
    pub by_admin: bool,
    pub tags: &'a BTreeSet<String>,
}

/// Turns the tailnet policy (ACLs, grants, tags, SSH rules) into what each
/// node is told. Synchronous on purpose: compilation is pure and runs on
/// every map rebuild, so it must not do I/O. The core loads the policy text
/// from the store and hands it over with [`PolicyEngine::set_policy`].
pub trait PolicyEngine: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    /// Packet-filter rules to send to `node`.
    fn filter_for(&self, view: TailnetView<'_>, node: NodeId) -> PluginResult<Vec<FilterRule>>;

    /// Which peers `node` should see in its netmap.
    fn visible_peers(&self, view: TailnetView<'_>, node: NodeId) -> PluginResult<Vec<NodeId>>;

    /// Check policy text without putting it into effect. Fails with
    /// [`crate::PluginError::Invalid`], whose message lists every problem
    /// with its position, one per line.
    fn check_policy(&self, text: &str) -> PluginResult<()>;

    /// Replace the policy in effect; `None` goes back to the engine's
    /// behaviour without a policy. On failure the previous policy stays.
    fn set_policy(&self, text: Option<&str>) -> PluginResult<()>;

    /// Whether the policy in effect lets these tags be assigned. Fails
    /// with [`crate::PluginError::Invalid`] naming the first tag that may
    /// not be.
    fn check_tags(&self, view: TailnetView<'_>, request: TagRequest<'_>) -> PluginResult<()>;
}

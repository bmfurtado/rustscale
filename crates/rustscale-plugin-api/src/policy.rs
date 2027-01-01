use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rustscale_types::{DerpMap, FilterRule, IpNet, Node, NodeId, SshRule, User, UserId};

use crate::{Ctx, PluginResult};

/// A consistent snapshot of the tailnet handed to the policy engine.
#[derive(Debug, Clone, Copy)]
pub struct TailnetView<'a> {
    pub users: &'a [User],
    pub nodes: &'a [Node],
    /// The DNS zones that are defined, whether or not a node is in them.
    pub zones: &'a BTreeSet<String>,
}

/// What a router can hand to its peers now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterRoutes {
    pub node: NodeId,
    /// The subnet routes it was chosen to serve, and its exit routes.
    pub serving: Vec<IpNet>,
    /// The subnet routes it could serve as well as the router chosen
    /// for them, which is another node.
    pub standby: Vec<IpNet>,
}

/// Who asks to give a node tags, as far as a policy can judge them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagGiver<'a> {
    /// The administrator of the server, who may give any tag the
    /// policy defines.
    Admin,
    /// A user, who may give the tags they own.
    User(UserId),
    /// Someone who holds these tags and is nobody else, such as an
    /// OAuth client of the API: they may give the tags they hold and
    /// the tags the policy lets one of those, or any tag, own.
    Holding(&'a BTreeSet<String>),
}

/// The refusal of tags a client asked for and may not have, in the words
/// Headscale uses for it.
pub fn tags_not_permitted<'a>(tags: impl IntoIterator<Item = &'a String>) -> crate::PluginError {
    let tags: Vec<&str> = tags.into_iter().map(String::as_str).collect();
    crate::PluginError::Invalid(format!(
        "requested tags [{}] are invalid or not permitted",
        tags.join(" ")
    ))
}

/// What a policy means for one tailnet: everything the core needs of it
/// to build the network map of any of its nodes. The answer of
/// [`PolicyEngine::evaluate`].
///
/// It speaks of the users and nodes it was made for and of the policy in
/// force at that moment, and never changes: the core keeps it and reads
/// the maps of all nodes from it, at the same time and for as long as
/// both stay as they are. It is asked only about nodes it was made for.
///
/// Peers and the packet filter have to be answered. What else a policy
/// may have a say in has a default, for engines without such a notion.
pub trait TailnetPolicy: Send + Sync + std::fmt::Debug {
    /// Which peers `node` should see in its netmap.
    fn visible_peers(&self, node: NodeId) -> Vec<NodeId>;

    /// Packet-filter rules to send to `node`.
    fn filter_for(&self, node: NodeId) -> Vec<FilterRule>;

    /// The Tailscale SSH rules to send to `node`, in the order its SSH
    /// server is to try them. The node lets in only what a rule accepts,
    /// so by default nobody.
    fn ssh_rules_for(&self, _node: NodeId) -> Vec<SshRule> {
        Vec::new()
    }

    /// The routes `node` is told each of its peers carries, given what
    /// every router can hand out now: that changes as routers come and
    /// go, without the tailnet or the policy changing. A route it is not
    /// told of is left out of the peer's `AllowedIPs`, so the node never
    /// sends that way. A policy can also send a node to a router standing
    /// by for a route, by telling it of the route there and not on the
    /// router serving it for everyone else. By default every node is told
    /// what each router serves.
    fn peer_routes(&self, node: NodeId, routers: &[RouterRoutes]) -> BTreeMap<NodeId, Vec<IpNet>> {
        routers
            .iter()
            .filter(|router| router.node != node && !router.serving.is_empty())
            .map(|router| (router.node, router.serving.clone()))
            .collect()
    }

    /// The attributes the policy gives `node` (a policy file's
    /// `nodeAttrs`), by Tailscale's name for them, such as `drive:share`.
    /// The core passes them to the node, whose client decides what each
    /// means, and acts itself on the few that change what the server
    /// sends. By default none.
    fn attributes(&self, _node: NodeId) -> Option<&BTreeSet<String>> {
        None
    }

    /// The relays nodes are sent, `configured` being the map merged from
    /// the server's [`DerpSource`](crate::DerpSource)s. A Tailscale
    /// policy file can add regions of the tailnet's own and take regions
    /// out (its `derpMap`). By default the configured relays are sent as
    /// they are.
    fn derp_map(&self, configured: DerpMap) -> DerpMap {
        configured
    }
}

/// Lets every node reach every other, as when there is no policy. SSH
/// sessions are let in by rules only, so this lets in none.
#[derive(Debug, Clone)]
pub struct AllowAll {
    nodes: Vec<NodeId>,
}

impl AllowAll {
    pub fn new(view: TailnetView<'_>) -> Self {
        Self {
            nodes: view.nodes.iter().map(|node| node.id).collect(),
        }
    }
}

impl TailnetPolicy for AllowAll {
    fn visible_peers(&self, node: NodeId) -> Vec<NodeId> {
        self.nodes.iter().copied().filter(|n| *n != node).collect()
    }

    fn filter_for(&self, _node: NodeId) -> Vec<FilterRule> {
        vec![FilterRule::allow_all()]
    }
}

/// Turns the tailnet policy (ACLs, grants, tags, SSH rules) into what each
/// node is told. Synchronous on purpose: compilation is pure, so it must
/// not do I/O, and its context gives it nothing to do I/O with. The core
/// owns where the policy text is kept and hands it to the engine with
/// [`PolicyEngine::set_policy`].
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
        by: TagGiver<'_>,
        tags: &BTreeSet<String>,
    ) -> PluginResult<()>;

    /// What the policy in force means for the tailnet `view`. One policy
    /// answers all of it: a policy set meanwhile is for the next call.
    ///
    /// The core calls this again when the users or nodes change in any
    /// way, or the policy does, and not in between. Many of those changes
    /// mean nothing to a policy, such as a node's new endpoint, so an
    /// engine whose answer is costly may return the last one again.
    fn evaluate(&self, ctx: &Ctx, view: TailnetView<'_>) -> PluginResult<Arc<dyn TailnetPolicy>>;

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
}

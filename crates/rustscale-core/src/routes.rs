//! Subnet routes and exit nodes: which approved routes are served, and by
//! which node.
//!
//! A node advertises routes, and they are approved for it one by one. A
//! subnet route several nodes are approved for is served by one of them
//! at a time, so that peers send its traffic to a single place; the
//! others stand by. Exit routes are served by every node approved for
//! them, because each client picks its own exit node.

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rustscale_plugin_api::{Ctx, PluginError, RouterRoutes, StoreOps, TailnetView};
use rustscale_types::{Action, Actor, Node, NodeId, User, is_exit_route};

use crate::audit::{Target, audit};
use crate::credentials::still_may;
use crate::{CoreResult, Tailnet, commit_change, key_expired, within};

/// A list of routes to approve as it is stored: in network form, sorted,
/// without duplicates, and with both exit routes if it has either.
pub(crate) fn normalize(routes: &[IpNet]) -> Vec<IpNet> {
    let mut routes: Vec<IpNet> = routes.iter().map(IpNet::trunc).collect();
    if routes.iter().any(is_exit_route) {
        routes.push(IpNet::V4(Ipv4Net::default()));
        routes.push(IpNet::V6(Ipv6Net::default()));
    }
    routes.sort();
    routes.dedup();
    routes
}

/// Whether an approved route is handed to clients. A single address
/// inside the ranges nodes get their own addresses from names a node,
/// not a subnet: served as a route it would take that node's traffic.
pub(crate) fn is_served(route: &IpNet, ipv4_prefix: Ipv4Net, ipv6_prefix: Ipv6Net) -> bool {
    match route {
        IpNet::V4(net) => net.prefix_len() < 32 || !ipv4_prefix.contains(&net.addr()),
        IpNet::V6(net) => {
            net.prefix_len() < 128
                || !(ipv6_prefix.contains(&net.addr())
                    || net
                        .addr()
                        .to_ipv4_mapped()
                        .is_some_and(|v4| ipv4_prefix.contains(&v4)))
        }
    }
}

/// The subnet routes of `node` that are handed to clients.
fn subnets<'a>(node: &'a Node, served: &'a impl Fn(&IpNet) -> bool) -> impl Iterator<Item = IpNet> {
    node.routes()
        .into_iter()
        .filter(move |route| !is_exit_route(route) && served(route))
}

/// The nodes among `connected` that have a subnet route to serve.
pub(crate) fn subnet_routers(
    connected: &[&Node],
    served: impl Fn(&IpNet) -> bool,
) -> BTreeSet<NodeId> {
    connected
        .iter()
        .filter(|node| subnets(node, &served).next().is_some())
        .map(|node| node.id)
        .collect()
}

/// The nodes among `connected` that have a subnet route another of them
/// has too: the ones a subnet can move between.
pub(crate) fn sharing_a_subnet(
    connected: &[&Node],
    served: impl Fn(&IpNet) -> bool,
) -> BTreeSet<NodeId> {
    let mut routers: BTreeMap<IpNet, Vec<NodeId>> = BTreeMap::new();
    for node in connected {
        for route in subnets(node, &served) {
            routers.entry(route).or_default().push(node.id);
        }
    }
    routers
        .into_values()
        .filter(|nodes| nodes.len() > 1)
        .flatten()
        .collect()
}

/// Choose the node serving each subnet route. `able` are the nodes that
/// can serve now (connected, key not expired, answering the server's
/// probes), and `previous` is the last choice.
///
/// A route stays with the node that served it while that node is able
/// and still has it, so that a node coming back does not move traffic a
/// second time. Otherwise it goes to the able node with the lowest id.
/// A route no able node has is served by nobody. Routes for which
/// `served` is false are left out.
pub(crate) fn elect(
    able: &[&Node],
    previous: &BTreeMap<IpNet, NodeId>,
    served: impl Fn(&IpNet) -> bool,
) -> BTreeMap<IpNet, NodeId> {
    let mut candidates: BTreeMap<IpNet, Vec<NodeId>> = BTreeMap::new();
    for node in able {
        for route in subnets(node, &served) {
            candidates.entry(route).or_default().push(node.id);
        }
    }
    candidates
        .into_iter()
        .filter_map(|(route, nodes)| {
            let primary = previous
                .get(&route)
                .filter(|primary| nodes.contains(primary))
                .or_else(|| nodes.iter().min())
                .copied()?;
            Some((route, primary))
        })
        .collect()
}

/// The subnet routes each of `able` could serve now but another node was
/// chosen for. Nodes with none have no entry.
pub(crate) fn standby(
    able: &[&Node],
    primaries: &BTreeMap<IpNet, NodeId>,
) -> BTreeMap<NodeId, Vec<IpNet>> {
    let mut standby: BTreeMap<NodeId, Vec<IpNet>> = BTreeMap::new();
    for node in able {
        for route in node.routes() {
            if primaries
                .get(&route)
                .is_some_and(|primary| *primary != node.id)
            {
                standby.entry(node.id).or_default().push(route);
            }
        }
    }
    standby
}

/// The routes each node serves: the subnet routes it is primary for and,
/// for each of `nodes`, its exit routes, sorted. Nodes serving none have
/// no entry.
///
/// A node is an exit node for both address families or for neither, as
/// on Tailscale: one advertising a single exit route is offered to
/// nobody.
pub(crate) fn serving<'a>(
    nodes: impl IntoIterator<Item = &'a Node>,
    primaries: &BTreeMap<IpNet, NodeId>,
) -> BTreeMap<NodeId, Vec<IpNet>> {
    let mut serving: BTreeMap<NodeId, Vec<IpNet>> = BTreeMap::new();
    for (route, node) in primaries {
        serving.entry(*node).or_default().push(*route);
    }
    for node in nodes {
        let exit: Vec<IpNet> = node.routes().into_iter().filter(is_exit_route).collect();
        if exit.len() == 2 {
            serving.entry(node.id).or_default().extend(exit);
        }
    }
    for routes in serving.values_mut() {
        routes.sort();
    }
    serving
}

/// The tailnet as the policy is shown it to approve routes: the nodes of
/// the devices that are approved, unlike in a snapshot with every route
/// approved for them, served or not.
struct Judged {
    users: Vec<User>,
    nodes: Vec<Node>,
    zones: BTreeSet<String>,
}

impl Judged {
    async fn read(state: &dyn StoreOps) -> CoreResult<Self> {
        let users = state.list_users().await?;
        let mut nodes = state.list_nodes().await?;
        nodes.retain(|n| n.approved);
        let zones = state.tailnet_settings().await?.zones;
        Ok(Self {
            users,
            nodes,
            zones,
        })
    }
}

impl Tailnet {
    /// Replace the routes `node` is approved to serve, and return the
    /// node as listings show it: a route that is stored and never served
    /// (see [`is_served`]) is not among its routes. A route takes effect once the node advertises it;
    /// approving one it does not advertise yet is allowed, and approvals
    /// of routes it stops advertising are kept. Approving either exit
    /// route approves both, because clients only treat a node as an exit
    /// node when it has both.
    pub async fn set_approved_routes(
        &self,
        by: Actor,
        node: NodeId,
        routes: &[IpNet],
    ) -> CoreResult<Node> {
        let approved = normalize(routes);
        let (changed, stored) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteRoutes).await?;
            let Some(mut current) = tx.get_node(node).await? else {
                return Err(PluginError::NotFound(format!("node {}", node.0)).into());
            };
            if current.approved_routes == approved {
                return Ok((None, current));
            }
            current.approved_routes = approved;
            tx.update_node(current.clone()).await?;
            Ok((Some(tx), current))
        })
        .await?;
        let Some(tx) = changed else {
            let mut shown = stored;
            self.as_served(&mut shown);
            return Ok(shown);
        };
        let mut shown = stored.clone();
        self.as_served(&mut shown);
        let entry = audit!(by, "node.routes.set", Target::Node(node), routes = ?stored.approved_routes, "approved routes set");
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            shown
        })
        .await
    }

    /// Add to `node`'s approved routes those it advertises that the
    /// policy approves for it, and return whether that added any. `node`
    /// is as it is about to be stored, and `state` the caller's
    /// transaction, which has followed the stored policy. An approval
    /// is only ever added here: one the policy no longer gives stays
    /// until an administrator withdraws it.
    ///
    /// Nothing is approved for a node whose device waits for approval,
    /// and the policy is not shown the waiting ones: they are not part
    /// of the tailnet. What such a node advertises is judged when its
    /// device is approved.
    pub(crate) async fn approve_by_policy(
        &self,
        ctx: &Ctx,
        state: &dyn StoreOps,
        node: &mut Node,
    ) -> CoreResult<bool> {
        if !self.may_gain_routes(node) {
            return Ok(false);
        }
        let mut judged = Judged::read(state).await?;
        self.approve_among(ctx, &mut judged, node)
    }

    /// Whether the policy could approve something `node` advertises:
    /// there is a policy engine, the node's device is approved, and not
    /// all it advertises is approved already.
    fn may_gain_routes(&self, node: &Node) -> bool {
        let approved = |route| node.approved_routes.contains(route);
        self.plugins.policy.is_some()
            && node.approved
            && !node.advertised_routes().iter().all(approved)
    }

    /// [`Self::approve_by_policy`] in the tailnet `judged`, in which
    /// `node` takes the place of the one stored under its id.
    fn approve_among(&self, ctx: &Ctx, judged: &mut Judged, node: &mut Node) -> CoreResult<bool> {
        let Some(engine) = &self.plugins.policy else {
            return Ok(false);
        };
        let at = match judged.nodes.iter().position(|n| n.id == node.id) {
            Some(at) => {
                judged.nodes[at] = node.clone();
                at
            }
            None => {
                judged.nodes.push(node.clone());
                judged.nodes.len() - 1
            }
        };
        let view = TailnetView {
            users: &judged.users,
            nodes: &judged.nodes,
            zones: &judged.zones,
        };
        let mut approved = node.approved_routes.clone();
        approved.extend(engine.auto_approved_routes(ctx, view, node.id)?);
        let approved = normalize(&approved);
        if approved == node.approved_routes {
            return Ok(false);
        }
        tracing::info!(node = node.id.0, routes = ?approved, "routes approved by the policy");
        node.approved_routes = approved;
        judged.nodes[at] = node.clone();
        Ok(true)
    }

    /// Have the policy approve what it approves of the routes every node
    /// advertises. Run after the policy changes: routes advertised
    /// before the policy approved them would otherwise wait for their
    /// node to advertise them again. Part of what follows a change in
    /// [`Self::save`], which wakes the map streams afterwards.
    pub(crate) async fn approve_all_by_policy(&self) -> CoreResult<()> {
        let ctx = self.ctx();
        let changed = within(&ctx, async {
            let tx = self.store().begin().await?;
            self.follow_stored_policy(&ctx, &*tx).await?;
            // The tailnet is read once for all nodes, and kept as the
            // transaction leaves it: a route approved for one node is
            // there when the next is judged.
            let mut judged = Judged::read(&*tx).await?;
            let mut changed = false;
            for mut node in judged.nodes.clone() {
                if self.may_gain_routes(&node)
                    && self.approve_among(&ctx, &mut judged, &mut node)?
                {
                    tx.update_node(node).await?;
                    changed = true;
                }
            }
            Ok(changed.then_some(tx))
        })
        .await?;
        if let Some(tx) = changed {
            commit_change(tx).await?;
        }
        Ok(())
    }

    /// [`Self::approve_all_by_policy`] after a user's role changed. The
    /// role is set either way; a failure here leaves routes to be
    /// approved when their nodes next report them.
    pub(crate) async fn approve_under_new_role(&self) {
        if let Err(e) = self.approve_all_by_policy().await {
            tracing::warn!(error = %e, "approving routes under the new role");
        }
    }

    /// The routes each node is serving now: the subnet routes it was
    /// chosen for among the nodes that could serve them, and its exit
    /// routes. Nodes serving none are left out.
    pub async fn serving_routes(&self) -> CoreResult<BTreeMap<NodeId, Vec<IpNet>>> {
        let snapshot = self.snapshot().await?;
        Ok(self.serving(&snapshot.nodes, self.ctx().now()))
    }

    pub(crate) fn serving(&self, nodes: &[Node], now: SystemTime) -> BTreeMap<NodeId, Vec<IpNet>> {
        self.routers(nodes, now)
            .into_iter()
            .filter(|router| !router.serving.is_empty())
            .map(|router| (router.node, router.serving))
            .collect()
    }

    /// What each router can hand to its peers now: the routes it serves
    /// and those it stands by for. Nodes with neither are left out.
    pub(crate) fn routers(&self, nodes: &[Node], now: SystemTime) -> Vec<RouterRoutes> {
        let config = &self.inner.config;
        // Few nodes route anything, and what the others advertise need
        // not be read: no route of theirs is approved.
        let nodes = || nodes.iter().filter(|n| !n.approved_routes.is_empty());
        let able: Vec<&Node> = {
            let health = self.health();
            nodes()
                .filter(|n| self.is_online(n.id) && !key_expired(n, now))
                .filter(|n| !health.is_unhealthy(n.id))
                .collect()
        };
        let mut primaries = self
            .inner
            .primaries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let elected = elect(&able, &primaries, |route| {
            is_served(route, config.ipv4_prefix, config.ipv6_prefix)
        });
        if elected != *primaries {
            *primaries = elected;
            // The election runs in whichever netmap build gets here
            // first, and not every cause of a change wakes every stream
            // (a router's key running out wakes only the streams that
            // have it as a peer). The other streams elect the same
            // again and find they have nothing new to send.
            self.notify_changed();
        }
        // A node whose key has run out serves no routes and is offered
        // as an exit node to no one, though its peers still list it.
        let current = nodes().filter(|n| !key_expired(n, now));
        let mut serving = serving(current, &primaries);
        let mut standby = standby(&able, &primaries);
        let routers: BTreeSet<NodeId> = serving.keys().chain(standby.keys()).copied().collect();
        routers
            .into_iter()
            .map(|node| RouterRoutes {
                node,
                serving: serving.remove(&node).unwrap_or_default(),
                standby: standby.remove(&node).unwrap_or_default(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(routes: &[&str]) -> Vec<IpNet> {
        routes.iter().map(|r| r.parse().unwrap()).collect()
    }

    #[test]
    fn approvals_are_stored_in_one_form() {
        assert_eq!(
            normalize(&nets(&[
                "10.1.2.3/16",
                "10.1.0.0/16",
                "fd00::/64",
                "10.0.0.0/8"
            ])),
            nets(&["10.0.0.0/8", "10.1.0.0/16", "fd00::/64"])
        );
        for one in ["0.0.0.0/0", "::/0"] {
            assert_eq!(
                normalize(&nets(&[one, "10.0.0.0/8"])),
                nets(&["0.0.0.0/0", "10.0.0.0/8", "::/0"])
            );
        }
        assert!(normalize(&[]).is_empty());
    }

    #[test]
    fn single_node_addresses_are_not_routes() {
        let v4: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        let v6: Ipv6Net = "fd7a:115c:a1e0::/48".parse().unwrap();
        let served = |route: &str| is_served(&route.parse().unwrap(), v4, v6);
        assert!(!served("100.64.0.9/32"));
        assert!(!served("fd7a:115c:a1e0::9/128"));
        assert!(!served("::ffff:100.64.0.9/128"));
        // Subnets, also inside the node ranges, and addresses outside them.
        assert!(served("100.64.0.8/31"));
        assert!(served("fd7a:115c:a1e0::/64"));
        assert!(served("192.0.2.1/32"));
        assert!(served("2001:db8::1/128"));
        assert!(served("0.0.0.0/0"));
    }
}

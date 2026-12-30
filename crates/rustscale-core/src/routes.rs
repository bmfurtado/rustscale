//! Subnet routes and exit nodes: which approved routes are served, and by
//! which node.
//!
//! A node advertises routes, and they are approved for it one by one. A
//! subnet route several nodes are approved for is served by one of them
//! at a time, so that peers send its traffic to a single place; the
//! others stand by. Exit routes are served by every node approved for
//! them, because each client picks its own exit node.

use std::collections::{BTreeMap, BTreeSet};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rustscale_types::{Node, NodeId, is_exit_route};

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

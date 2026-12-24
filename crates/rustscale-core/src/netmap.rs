//! What one node is told: itself, its peers, the filter and the DERP map.

use rustscale_plugin_api::TailnetView;
use rustscale_types::{DerpMap, FilterAddr, FilterDest, FilterRule, Node, NodeId, PortRange, User};

use crate::{CoreResult, Tailnet};

/// A node's view of the tailnet at one moment.
#[derive(Debug, Clone, PartialEq)]
pub struct NetMap {
    pub node: Node,
    pub user: User,
    /// Peers this node may see, each with whether it is currently online.
    pub peers: Vec<(Node, bool)>,
    /// Every user owning this node or one of its peers.
    pub users: Vec<User>,
    pub filter: Vec<FilterRule>,
    pub derp: DerpMap,
    pub base_domain: String,
}

/// With no policy engine configured every node may reach every other,
/// matching Headscale's behaviour without a policy file.
fn allow_all() -> Vec<FilterRule> {
    let any = [
        FilterAddr::Net("0.0.0.0/0".parse().expect("valid")),
        FilterAddr::Net("::/0".parse().expect("valid")),
    ];
    vec![FilterRule {
        sources: any.to_vec(),
        destinations: any
            .iter()
            .map(|addr| FilterDest {
                addr: *addr,
                ports: PortRange::ANY,
            })
            .collect(),
        protocols: Vec::new(),
    }]
}

pub(crate) async fn build(tailnet: &Tailnet, id: NodeId) -> CoreResult<Option<NetMap>> {
    let store = tailnet.store();
    let nodes = store.list_nodes().await?;
    let all_users = store.list_users().await?;
    let Some(node) = nodes.iter().find(|n| n.id == id).cloned() else {
        return Ok(None);
    };

    let (visible, filter) = match &tailnet.plugins.policy {
        Some(policy) => {
            let view = TailnetView {
                users: &all_users,
                nodes: &nodes,
            };
            (
                policy.visible_peers(view, id)?,
                policy.filter_for(view, id)?,
            )
        }
        None => (
            nodes.iter().map(|n| n.id).filter(|p| *p != id).collect(),
            allow_all(),
        ),
    };

    let peers: Vec<(Node, bool)> = nodes
        .iter()
        .filter(|n| n.id != id && visible.contains(&n.id))
        .map(|n| (n.clone(), tailnet.is_online(n.id)))
        .collect();

    let mut user_ids: Vec<_> = peers
        .iter()
        .map(|(n, _)| n.user)
        .chain([node.user])
        .collect();
    user_ids.sort();
    user_ids.dedup();
    let users: Vec<User> = all_users
        .iter()
        .filter(|u| user_ids.contains(&u.id))
        .cloned()
        .collect();
    let Some(user) = users.iter().find(|u| u.id == node.user).cloned() else {
        return Ok(None);
    };

    Ok(Some(NetMap {
        node,
        user,
        peers,
        users,
        filter,
        derp: tailnet.derp_map().await?,
        base_domain: tailnet.config().base_domain.clone(),
    }))
}

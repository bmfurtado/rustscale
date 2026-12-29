//! What one node is told: itself, its peers, the filter and the DERP map.

use std::collections::BTreeMap;

use rustscale_plugin_api::TailnetView;
use rustscale_types::{DerpMap, FilterRule, Node, NodeId, User, UserId};

use crate::{CoreResult, DnsConfig, Tailnet, dns};

/// Lets a node send files to the other nodes of its user (Taildrop).
pub const CAP_FILE_SHARING: &str = "https://tailscale.com/cap/file-sharing";

/// A node's view of the tailnet at one moment.
#[derive(Debug, Clone, PartialEq)]
pub struct NetMap {
    pub node: Node,
    pub user: User,
    /// Peers this node may see, each with whether it is currently online.
    pub peers: Vec<(Node, bool)>,
    /// Every user owning this node or one of its peers.
    pub users: Vec<User>,
    /// What each of `users` is known by to peers; see
    /// [`User::login_name`].
    pub login_names: BTreeMap<UserId, String>,
    pub filter: Vec<FilterRule>,
    pub derp: DerpMap,
    pub base_domain: String,
    pub dns: DnsConfig,
    /// Whether this node may upload its logs to Tailscale's log server.
    pub client_log_upload: bool,
    /// What this node is allowed to do or told to do beyond reaching its
    /// peers, by Tailscale's capability name (`tailcfg.NodeCapMap`). Each
    /// comes with a list of values, empty for most.
    pub capabilities: BTreeMap<String, Vec<serde_json::Value>>,
}

impl NetMap {
    /// The fully qualified name of `node`, which is this map's node or
    /// one of its peers, without a trailing dot.
    pub fn fqdn(&self, node: &Node) -> String {
        dns::fqdn(node, &self.base_domain)
    }
}

pub(crate) async fn build(tailnet: &Tailnet, id: NodeId) -> CoreResult<Option<NetMap>> {
    let ctx = tailnet.ctx();
    let snapshot = tailnet.snapshot().await?;
    let (nodes, all_users) = (&snapshot.nodes, &snapshot.users);
    let Some(node) = nodes.iter().find(|n| n.id == id).cloned() else {
        return Ok(None);
    };

    let (visible, filter) = match &tailnet.plugins.policy {
        Some(policy) => {
            let view = TailnetView {
                users: all_users,
                nodes,
            };
            (
                policy.visible_peers(&ctx, view, id)?,
                policy.filter_for(&ctx, view, id)?,
            )
        }
        None => (
            nodes.iter().map(|n| n.id).filter(|p| *p != id).collect(),
            // With no policy engine configured every node may reach every
            // other, matching Headscale's behaviour without a policy file.
            vec![FilterRule::allow_all()],
        ),
    };

    // A node whose key expired is cut off until it logs in again: it is
    // told about nobody, and nobody is told about it.
    let now = ctx.now();
    let self_expired = crate::key_expired(&node, now);
    let peers: Vec<(Node, bool)> = nodes
        .iter()
        .filter(|n| n.id != id && visible.contains(&n.id))
        .filter(|n| !self_expired && !crate::key_expired(n, now))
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
    let login_names = users
        .iter()
        .map(|u| (u.id, u.login_name(all_users).into_owned()))
        .collect();

    let config = tailnet.config();
    let mut capabilities = BTreeMap::new();
    // Not for tagged nodes. Clients send files between nodes of one
    // account, and all tagged nodes are shown under the same one, so with
    // the capability every tagged node could send files to every other,
    // whatever their tags.
    if config.taildrop && node.tags.is_empty() {
        capabilities.insert(CAP_FILE_SHARING.to_owned(), Vec::new());
    }
    Ok(Some(NetMap {
        node,
        user,
        peers,
        users,
        login_names,
        filter,
        derp: tailnet.derp_map_in(&ctx).await?,
        dns: DnsConfig::for_node(config.magic_dns, &config.base_domain, &config.dns),
        base_domain: config.base_domain.clone(),
        client_log_upload: config.client_log_upload,
        capabilities,
    }))
}

//! What one node is told: itself, its peers, the filter and the DERP map.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use ipnet::IpNet;
use rustscale_plugin_api::{Ctx, TailnetPolicy};
use rustscale_types::{
    DerpMap, FilterRule, Node, NodeId, Role, SshRule, User, UserId, is_exit_route,
};

use crate::snapshot::PolicyAnswer;
use crate::{CoreResult, DnsConfig, Presence, Snapshot, Tailnet, dns};

/// How long the log says nothing more about maps that cannot be built
/// after it said they fail. When only some builds fail, each failure
/// follows a build that worked.
const FAILURES_SAID_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// What the log has been told about whether maps can be built.
#[derive(Debug, Default)]
pub(crate) struct Failures(std::sync::Mutex<FailuresSaid>);

#[derive(Debug, Default)]
struct FailuresSaid {
    /// When the log was last told that builds fail.
    said: Option<tokio::time::Instant>,
    /// Whether it has not been told since that they work again.
    owes_word: bool,
}

/// What there is to say in the log after a build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Said {
    Fails,
    WorksAgain,
}

impl Failures {
    /// Take note of a build that `failed` or not at `now`. Returns what
    /// the log should be told: that builds fail, unless it was told so
    /// within [`FAILURES_SAID_EVERY`] or no build has worked since it
    /// was, and that they work again, once after each time that was
    /// said.
    pub(crate) fn note(&self, failed: bool, now: tokio::time::Instant) -> Option<Said> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !failed {
            return std::mem::take(&mut state.owes_word).then_some(Said::WorksAgain);
        }
        let lately = |said| now.duration_since(said) < FAILURES_SAID_EVERY;
        if state.owes_word || state.said.is_some_and(lately) {
            return None;
        }
        state.said = Some(now);
        state.owes_word = true;
        Some(Said::Fails)
    }
}

#[cfg(test)]
mod failures_tests {
    use super::*;

    #[test]
    fn the_log_is_told_when_builds_start_to_fail_and_not_at_every_turn() {
        let failures = Failures::default();
        let start = tokio::time::Instant::now();
        let at = |seconds| start + std::time::Duration::from_secs(seconds);

        // Every build fails, then every build works.
        assert_eq!(failures.note(false, at(0)), None);
        assert_eq!(failures.note(true, at(1)), Some(Said::Fails));
        assert_eq!(failures.note(true, at(2)), None);
        assert_eq!(failures.note(false, at(3)), Some(Said::WorksAgain));
        assert_eq!(failures.note(false, at(4)), None);

        // Some fail and some work, in turns: nothing more for a minute
        // after the log was told.
        for second in 5..60 {
            assert_eq!(failures.note(second % 2 == 1, at(second)), None);
        }
        assert_eq!(failures.note(false, at(60)), None);
        assert_eq!(failures.note(true, at(61)), Some(Said::Fails));
        assert_eq!(failures.note(false, at(62)), Some(Said::WorksAgain));
        assert_eq!(failures.note(true, at(63)), None);
        assert_eq!(failures.note(false, at(64)), None);

        // Builds that start to fail within that minute and go on failing
        // are said once it is over, and so is their end.
        for second in 65..121 {
            assert_eq!(failures.note(true, at(second)), None, "{second}");
        }
        assert_eq!(failures.note(true, at(121)), Some(Said::Fails));
        for second in 122..400 {
            assert_eq!(failures.note(true, at(second)), None, "{second}");
        }
        assert_eq!(failures.note(false, at(400)), Some(Said::WorksAgain));
    }
}

/// The prefix of the capabilities the server decides itself, such as
/// file sharing. A policy's node attributes never name one.
pub const SERVER_CAPABILITIES: &str = "https://tailscale.com/cap/";

/// Lets a node send files to the other nodes of its user (Taildrop).
pub const CAP_FILE_SHARING: &str = "https://tailscale.com/cap/file-sharing";

/// A policy attribute that takes a node's IPv4 address away, for networks
/// where Tailscale's IPv4 range is already in use.
const ATTR_DISABLE_IPV4: &str = "disable-ipv4";

/// Lets a node turn its Tailscale SSH server on; a client refuses to
/// without it. Who is let in is still up to the SSH rules, and there are
/// none unless the policy makes some.
pub const CAP_SSH: &str = "https://tailscale.com/cap/ssh";

/// Tells a node that it can get a certificate for its name. `tailscale
/// serve` offers HTTPS only with it.
pub const CAP_HTTPS: &str = "https";

/// Lets a node's SSH server honour a rule's `acceptEnv`.
pub const CAP_SSH_ENV_VARS: &str = "ssh-env-vars";

/// Tells the client that the person using it administers the tailnet.
pub const CAP_ADMIN: &str = "https://tailscale.com/cap/is-admin";

/// What a client takes for its own setting to update itself, until its
/// user chooses: the one value is `true` or `false`.
pub const CAP_DEFAULT_AUTO_UPDATE: &str = "default-auto-update";

/// Marks a peer as an exit node the client may pick by itself: what
/// `tailscale exit-node suggest` chooses among, and without which Apple
/// clients show no list of exit nodes.
pub const CAP_SUGGEST_EXIT_NODE: &str = "suggest-exit-node";

/// A node's view of the tailnet at one moment.
#[derive(Debug, Clone, PartialEq)]
pub struct NetMap {
    pub node: Node,
    /// The user the node belongs to, if it has one; see [`Node::user`].
    pub user: Option<User>,
    /// Peers this node may see, each with whether it is currently online
    /// and when it last was. The nodes are shared with the maps of the
    /// other nodes.
    pub peers: Vec<(Arc<Node>, Presence)>,
    /// Every user owning this node or one of its peers.
    pub users: Vec<User>,
    /// What each of `users` is known by to peers; see
    /// [`User::login_name`].
    pub login_names: BTreeMap<UserId, String>,
    pub filter: Vec<FilterRule>,
    /// Who may open a Tailscale SSH session to this node, and as whom.
    /// Empty means nobody.
    pub ssh: Vec<SshRule>,
    /// The routes this node and its peers serve now, beyond their own
    /// addresses: subnet routes each was chosen to serve, and exit
    /// routes. A node serving none has no entry.
    pub routes: BTreeMap<NodeId, Vec<IpNet>>,
    /// Every route this node may serve itself, sorted: also a subnet
    /// that another node is serving for now, which this one must still
    /// be ready to take traffic for.
    pub own_routes: Vec<IpNet>,
    pub derp: DerpMap,
    pub base_domain: String,
    pub dns: DnsConfig,
    /// Whether this node may upload its logs to Tailscale's log server.
    pub client_log_upload: bool,
    /// What this node is allowed to do or told to do beyond reaching its
    /// peers, by Tailscale's capability name (`tailcfg.NodeCapMap`). Each
    /// comes with a list of values, empty for most.
    pub capabilities: BTreeMap<String, Vec<serde_json::Value>>,
    /// The few capabilities a client reads from a peer rather than from
    /// itself, for the peers that have any.
    pub peer_capabilities: BTreeMap<NodeId, BTreeMap<String, Vec<serde_json::Value>>>,
}

impl NetMap {
    /// The fully qualified name of `node`, which is this map's node or
    /// one of its peers, without a trailing dot.
    pub fn fqdn(&self, node: &Node) -> String {
        dns::fqdn(node, &self.base_domain)
    }
}

/// What each of `users` is known by to peers.
fn login_names(snapshot: &Snapshot, users: &[User]) -> BTreeMap<UserId, String> {
    let names = &snapshot.login_names;
    users
        .iter()
        .filter_map(|user| Some((user.id, names.get(&user.id)?.clone())))
        .collect()
}

/// What a node is told while its device waits for approval: who it is,
/// that it waits, and the relays, which a client needs to stay
/// connected. It is not part of the tailnet, so it learns nothing of
/// it: no peers, no rules, no names or resolvers, no capabilities.
async fn waiting(
    tailnet: &Tailnet,
    ctx: &Ctx,
    node: &Node,
    snapshot: &Snapshot,
    policy: &dyn TailnetPolicy,
) -> CoreResult<Option<NetMap>> {
    let user = match node.user {
        Some(id) => match snapshot.users.iter().find(|u| u.id == id) {
            Some(user) => Some(user.clone()),
            None => return Ok(None),
        },
        None => None,
    };
    let config = tailnet.config();
    Ok(Some(NetMap {
        node: node.clone(),
        login_names: login_names(snapshot, user.as_slice()),
        users: user.iter().cloned().collect(),
        user,
        peers: Vec::new(),
        filter: Vec::new(),
        ssh: Vec::new(),
        routes: BTreeMap::new(),
        own_routes: Vec::new(),
        derp: tailnet.derp_map_in(ctx, policy).await?,
        dns: DnsConfig::default(),
        base_domain: config.base_domain.clone(),
        client_log_upload: config.client_log_upload,
        capabilities: BTreeMap::new(),
        peer_capabilities: BTreeMap::new(),
    }))
}

/// Whether `node`, given the policy `attributes` it holds, goes without
/// its IPv4 address: the address stays the node's, but neither it nor
/// its peers are told of it. A node with no IPv6 address keeps the one
/// it has.
pub(crate) fn ipv4_switched_off(node: &Node, attributes: Option<&BTreeSet<String>>) -> bool {
    node.ipv4.is_some()
        && node.ipv6.is_some()
        && attributes.is_some_and(|attributes| attributes.contains(ATTR_DISABLE_IPV4))
}

/// The nodes that go without their IPv4 address now, by the policy's
/// `disable-ipv4` attribute.
pub(crate) async fn without_ipv4(tailnet: &Tailnet) -> CoreResult<BTreeSet<NodeId>> {
    let snapshot = tailnet.snapshot().await?;
    let policy = tailnet.policy_for(&tailnet.ctx(), &snapshot).await?.policy;
    Ok(snapshot
        .nodes
        .iter()
        .filter(|node| ipv4_switched_off(node, policy.attributes(node.id)))
        .map(|node| node.id)
        .collect())
}

/// Whether a user with `role` changes anything in the tailnet: its
/// policy and network settings, or its users and devices. Billing admins
/// and Auditors only read, and Members administer nothing.
fn administers(role: Role) -> bool {
    matches!(
        role,
        Role::Owner | Role::Admin | Role::NetworkAdmin | Role::ItAdmin
    )
}

pub(crate) async fn build(tailnet: &Tailnet, id: NodeId) -> CoreResult<Option<NetMap>> {
    let ctx = tailnet.ctx();
    let snapshot = tailnet.snapshot().await?;
    let (nodes, all_users) = (&snapshot.nodes, &snapshot.users);
    // One answer for the whole map, so that no map mixes two policies.
    let PolicyAnswer { policy, told, .. } = tailnet.policy_for(&ctx, &snapshot).await?;
    if let Some(node) = snapshot.waiting.iter().find(|n| n.id == id) {
        return waiting(tailnet, &ctx, node, &snapshot, &*policy).await;
    }
    let Some(node) = told.iter().find(|n| n.id == id).map(|n| Node::clone(n)) else {
        return Ok(None);
    };

    let now = ctx.now();
    let routers = tailnet.routers(nodes, now);
    // What the node serves itself is its own; of its peers' routes it is
    // told what the policy gives it.
    let own = routers
        .iter()
        .find(|router| router.node == id && !router.serving.is_empty())
        .map(|router| (id, router.serving.clone()));
    let mut serving = if routers.iter().any(|router| router.node != id) {
        policy.peer_routes(id, &routers)
    } else {
        BTreeMap::new()
    };
    // Whatever an engine answers, a node is told of a route only on a
    // router able to carry it now.
    for (peer, routes) in &mut serving {
        let router = routers.iter().find(|router| router.node == *peer);
        routes.retain(|route| {
            router.is_some_and(|router| {
                router.serving.contains(route) || router.standby.contains(route)
            })
        });
    }
    serving.remove(&id);
    let mut visible = policy.visible_peers(id);
    visible.sort_unstable();
    let visible = |peer: &NodeId| visible.binary_search(peer).is_ok();
    serving.extend(own);

    // A node whose key expired is cut off until it logs in again: it is
    // told about nobody. Its peers go on being told about it, with the
    // expiry that makes their clients stop talking to it, so that it
    // shows as expired rather than vanishing; it is never online to them.
    let self_expired = crate::key_expired(&node, now);
    let peers: Vec<(Arc<Node>, Presence)> = {
        let presence_of = tailnet.presences();
        nodes
            .iter()
            .zip(told.iter())
            .filter(|(n, _)| !self_expired && n.id != id && visible(&n.id))
            .map(|(n, told)| {
                let mut presence = presence_of(n);
                // One that is connected with an expired key is shown
                // offline, but not as having gone: it gets no time.
                presence.online &= !crate::key_expired(n, now);
                (Arc::clone(told), presence)
            })
            .collect()
    };

    serving.retain(|served_by, routes| {
        // A node whose key expired has no peers, whoever the policy
        // lets it see.
        !routes.is_empty() && (*served_by == id || (!self_expired && visible(served_by)))
    });

    let config = tailnet.config();
    let own_routes = node.routes();

    let user_ids: HashSet<UserId> = peers
        .iter()
        .filter_map(|(n, _)| n.user)
        .chain(node.user)
        .collect();
    let users: Vec<User> = all_users
        .iter()
        .filter(|u| user_ids.contains(&u.id))
        .cloned()
        .collect();
    let user = match node.user {
        Some(id) => match users.iter().find(|u| u.id == id) {
            Some(user) => Some(user.clone()),
            None => return Ok(None),
        },
        None => None,
    };
    let login_names = login_names(&snapshot, &users);

    let mut capabilities = BTreeMap::new();
    capabilities.insert(CAP_SSH.to_owned(), Vec::new());
    capabilities.insert(CAP_SSH_ENV_VARS.to_owned(), Vec::new());
    // Not for tagged nodes. Clients send files between nodes of one
    // account, and all tagged nodes are shown under the same one, so with
    // the capability every tagged node could send files to every other,
    // whatever their tags.
    if config.taildrop && node.tags.is_empty() {
        capabilities.insert(CAP_FILE_SHARING.to_owned(), Vec::new());
    }
    // A tagged node has no person behind it to be an administrator.
    let role = user.as_ref().map(|user| user.role);
    if node.tags.is_empty() && role.is_some_and(administers) {
        capabilities.insert(CAP_ADMIN.to_owned(), Vec::new());
    }
    capabilities.insert(
        CAP_DEFAULT_AUTO_UPDATE.to_owned(),
        vec![serde_json::Value::Bool(config.auto_update)],
    );
    // Capabilities in Tailscale's own namespace are for the server to
    // give, as above. Whatever an engine answers, a policy attribute
    // never adds one. Nor does it add `https`, which tells a client it
    // can get a certificate: only the check below knows whether it can.
    let from_policy = policy.attributes(id).into_iter().flatten();
    let servers_own =
        |name: &&String| name.starts_with(SERVER_CAPABILITIES) || name.as_str() == CAP_HTTPS;
    for attribute in from_policy.filter(|name| !servers_own(name)) {
        capabilities.entry(attribute.clone()).or_default();
    }
    let extra_records = tailnet.extra_records();
    let cert_domain = crate::certificates::cert_domain(
        &node,
        config,
        snapshot.dns.magic_dns,
        tailnet.can_publish(),
        &extra_records,
    );
    if cert_domain.is_some() {
        capabilities.insert(CAP_HTTPS.to_owned(), Vec::new());
    }
    // Every exit node this node is offered is one its client may
    // suggest, as on Tailscale's service.
    let peer_capabilities = serving
        .iter()
        .filter(|(peer, routes)| **peer != id && routes.iter().any(is_exit_route))
        .map(|(peer, _)| {
            let suggest = (CAP_SUGGEST_EXIT_NODE.to_owned(), Vec::new());
            (*peer, BTreeMap::from([suggest]))
        })
        .collect();
    let mut dns = DnsConfig::for_node(
        &config.base_domain,
        (config.ipv4_prefix, config.ipv6_prefix),
        &snapshot.dns,
        &extra_records,
    )
    .placed_in(node.zone.as_deref(), &snapshot.zones, &config.base_domain)
    .asked_by(&node, policy.attributes(id));
    dns.cert_domains = cert_domain.into_iter().collect();
    Ok(Some(NetMap {
        node,
        user,
        peers,
        users,
        login_names,
        filter: policy.filter_for(id),
        // A node whose key expired is cut off from SSH as from the rest.
        ssh: if self_expired {
            Vec::new()
        } else {
            policy.ssh_rules_for(id)
        },
        routes: serving,
        own_routes,
        derp: tailnet.derp_map_in(&ctx, &*policy).await?,
        dns,
        base_domain: config.base_domain.clone(),
        client_log_upload: config.client_log_upload,
        capabilities,
        peer_capabilities,
    }))
}

impl Tailnet {
    /// The nodes whose IPv4 address is switched off by the policy's
    /// `disable-ipv4` attribute: each keeps the address, unused, and
    /// gets it back when the attribute goes.
    pub async fn nodes_without_ipv4(&self) -> CoreResult<BTreeSet<NodeId>> {
        without_ipv4(self).await
    }

    /// Everything node `id` should currently be told, or `None` if the
    /// node no longer exists.
    ///
    /// What makes this fail (the store, the policy engine, a relay
    /// source) mostly fails it for every node alike, and every open map
    /// stream asks. So the log says when it starts to fail and when it
    /// works again, not once for each node; see [`Failures`].
    pub async fn netmap(&self, id: NodeId) -> CoreResult<Option<NetMap>> {
        let built = build(self, id).await;
        let said = self
            .inner
            .maps_fail
            .note(built.is_err(), tokio::time::Instant::now());
        match (&built, said) {
            (Err(error), Some(Said::Fails)) => tracing::error!(
                node = id.0,
                %error,
                "building network maps fails; nodes keep the map they have until it works again"
            ),
            (Err(error), _) => tracing::debug!(node = id.0, %error, "building a network map"),
            (Ok(_), Some(Said::WorksAgain)) => tracing::info!("building network maps works again"),
            (Ok(_), _) => {}
        }
        built
    }
}

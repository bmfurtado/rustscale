//! The tailnet as of one moment, read once and shared by every netmap
//! built from it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rustscale_plugin_api::{AllowAll, Ctx, PluginResult, StoreOps, TailnetPolicy, TailnetView};
use rustscale_types::{Node, TailnetSettings, User, UserId, check_hostinfo};

use crate::netmap::ipv4_switched_off;
use crate::{CoreResult, DnsSettings, Tailnet, routes};

/// The users, nodes and DNS settings of the tailnet as of one generation. A node's
/// approved routes here are only those that can be served.
#[derive(Debug)]
pub(crate) struct Snapshot {
    pub(crate) generation: u64,
    /// The nodes that are part of the tailnet: what peers, routes and
    /// the policy are worked out from.
    pub(crate) nodes: Vec<Node>,
    /// The nodes of devices that wait for approval. Nothing is worked
    /// out from them: each is told only about itself.
    pub(crate) waiting: Vec<Node>,
    pub(crate) users: Vec<User>,
    /// What each user is known by to peers; see [`User::login_name`].
    /// Worked out once, because each name is compared with every user.
    pub(crate) login_names: BTreeMap<UserId, String>,
    /// The DNS settings in force.
    pub(crate) dns: DnsSettings,
    /// The DNS zones there are.
    pub(crate) zones: BTreeSet<String>,
    /// What the policy engine last answered for this tailnet; see
    /// [`Tailnet::policy_for`].
    policy: tokio::sync::Mutex<Option<PolicyAnswer>>,
}

/// What the policy engine answered for one tailnet, and what follows from
/// it for every netmap alike.
#[derive(Debug, Clone)]
pub(crate) struct PolicyAnswer {
    /// The version of the stored policy the engine had when asked.
    version: Option<u64>,
    pub(crate) policy: Arc<dyn TailnetPolicy>,
    /// The snapshot's nodes, in its order, as they and their peers are
    /// told of them. Every netmap with a node in it holds this one. None
    /// says when it was last seen, which changes without the generation
    /// moving: that is asked with [`Tailnet::presence`].
    pub(crate) told: Arc<[Arc<Node>]>,
}

/// How often the tailnet is read beside the operations that change it
/// before one is made to wait for the read.
pub(crate) const UNHELD_READS: usize = 3;

/// Every node and user and the settings, as `store` holds them.
async fn read_all(store: &dyn StoreOps) -> PluginResult<(Vec<Node>, Vec<User>, TailnetSettings)> {
    Ok((
        store.list_nodes().await?,
        store.list_users().await?,
        store.tailnet_settings().await?,
    ))
}

impl Snapshot {
    /// What the policy engine is shown of it.
    pub(crate) fn view(&self) -> TailnetView<'_> {
        TailnetView {
            users: &self.users,
            nodes: &self.nodes,
            zones: &self.zones,
        }
    }
}

impl Tailnet {
    /// The users, nodes and DNS settings of the tailnet's current generation.
    ///
    /// Read once per generation and shared by every netmap built until
    /// the generation moves: all nodes are told about the same tailnet. A
    /// write that does not move the generation is not seen here, so every
    /// change a client can see has to move it.
    pub(crate) async fn snapshot(&self) -> CoreResult<Arc<Snapshot>> {
        // Not under the operation deadline: this only reads, and a map
        // stream that waits out a busy store is better than one that is
        // closed, which would mark its node offline.
        let mut latest = self.inner.snapshot.lock().await;
        let store = self.store();
        let mut generation = store.generation().await?;
        if let Some(snapshot) = &*latest
            && snapshot.generation == generation
        {
            return Ok(Arc::clone(snapshot));
        }
        // Read on the store itself, so that no operation's transaction is
        // waited for. Every change that shows here moves the generation
        // as it is committed, so what is read between two equal readings
        // of the generation is of one moment.
        let mut read = None;
        for _ in 0..UNHELD_READS {
            let all = read_all(store).await?;
            let after = store.generation().await?;
            if after == generation {
                read = Some(all);
                break;
            }
            generation = after;
        }
        let (nodes, users, settings) = match read {
            Some(all) => all,
            // The tailnet changes faster than it is read. A transaction
            // holds it still; it is not committed.
            None => {
                let tx = store.begin().await?;
                generation = tx.generation().await?;
                read_all(&*tx).await?
            }
        };
        let snapshot = Arc::new(self.snapshot_of(generation, nodes, users, settings));
        *latest = Some(Arc::clone(&snapshot));
        Ok(snapshot)
    }

    /// The snapshot of what the store held at `generation`.
    fn snapshot_of(
        &self,
        generation: u64,
        mut nodes: Vec<Node>,
        users: Vec<User>,
        settings: TailnetSettings,
    ) -> Snapshot {
        self.forget_deleted(&nodes);
        for node in &mut nodes {
            // Said here alone, once for each generation, and not each
            // time a listing reads the node.
            if let Some(reason) = self.as_served(node) {
                tracing::warn!(
                    node = node.id.0,
                    %reason,
                    "leaving out what a node reported of itself until it reports again"
                );
            }
        }
        // A device that waits for approval is not part of the tailnet.
        let (nodes, waiting) = nodes.into_iter().partition(|node| node.approved);
        let config = &self.inner.config;
        Snapshot {
            generation,
            nodes,
            waiting,
            login_names: users
                .iter()
                .map(|user| (user.id, user.login_name(&users).into_owned()))
                .collect(),
            users,
            dns: DnsSettings::in_force(&config.dns, &settings.dns, &config.base_domain),
            zones: settings.zones,
            policy: tokio::sync::Mutex::new(None),
        }
    }

    /// Leave out of a stored `node` what no client is told of it, so that
    /// maps and listings show the same node. Returns why its `Hostinfo`
    /// was left out, if it was.
    pub(crate) fn as_served(&self, node: &mut Node) -> Option<String> {
        // Clients refuse a whole map over one `Hostinfo` they cannot
        // read. The server takes none in; this is for one a store
        // still holds from before it checked.
        let unreadable = (node.hostinfo.as_mut())
            .and_then(|hostinfo| check_hostinfo(hostinfo).err())
            .map(|e| e.to_string());
        if unreadable.is_some() {
            node.hostinfo = None;
        }
        // An approved route that is never served (see `routes::is_served`)
        // is no route of the node's: the policy engine must not count it
        // either, or the node would be sent peers and filter rules for an
        // address that is another node's.
        let config = &self.inner.config;
        node.approved_routes
            .retain(|route| routes::is_served(route, config.ipv4_prefix, config.ipv6_prefix));
        unreadable
    }

    /// What the policy in force means for the tailnet of `snapshot`. The
    /// engine is asked once, however many maps are built from the answer.
    /// Without an engine every node may reach every other, matching
    /// Headscale's behaviour without a policy file.
    pub(crate) async fn policy_for(
        &self,
        ctx: &Ctx,
        snapshot: &Snapshot,
    ) -> PluginResult<PolicyAnswer> {
        let mut answered = snapshot.policy.lock().await;
        // Read before the engine is asked. If it is given another policy
        // meanwhile, its answer may be by either, and is asked for again.
        let version = *self.engine_policy();
        if let Some(answer) = &*answered
            && answer.version == version
        {
            return Ok(answer.clone());
        }
        let view = snapshot.view();
        let policy = match &self.plugins.policy {
            Some(engine) => engine.evaluate(ctx, view)?,
            None => Arc::new(AllowAll::new(view)),
        };
        let told = snapshot.nodes.iter().map(|node| {
            let mut node = node.clone();
            if ipv4_switched_off(&node, policy.attributes(node.id)) {
                node.ipv4 = None;
            }
            node.last_seen = None;
            Arc::new(node)
        });
        let answer = PolicyAnswer {
            version,
            told: told.collect(),
            policy,
        };
        *answered = Some(answer.clone());
        Ok(answer)
    }
}

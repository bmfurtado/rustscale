//! The tailnet as of one moment, read once and shared by every netmap
//! built from it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Arc;

use rustscale_plugin_api::{AllowAll, Ctx, PluginResult, StoreOps, TailnetPolicy, TailnetView};
use rustscale_types::{Node, NodeId, TailnetSettings, User, UserId, check_hostinfo};

use crate::netmap::ipv4_switched_off;
use crate::watch::Step;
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
    policy: tokio::sync::Mutex<Answered>,
}

/// Whether the policy engine has been asked about a snapshot.
#[derive(Debug, Default)]
enum Answered {
    /// Not yet, and nothing is known from before.
    #[default]
    Never,
    /// Not yet. `told` is what the nodes of the snapshot it was made from
    /// were told as, in the order of their ids, and `changed` the nodes
    /// that are not as they were in that one. The others are told as
    /// before without being copied again.
    Before {
        told: Arc<[Arc<Node>]>,
        changed: BTreeSet<NodeId>,
    },
    Yes(PolicyAnswer),
}

impl Answered {
    /// What is known for the snapshot that follows this one's, in which
    /// `changed` are the nodes that differ.
    fn before(self, changed: BTreeSet<NodeId>) -> Answered {
        match self {
            Answered::Never => Answered::Never,
            Answered::Before {
                told,
                changed: mut earlier,
            } => {
                earlier.extend(changed);
                Answered::Before {
                    told,
                    changed: earlier,
                }
            }
            Answered::Yes(answer) => Answered::Before {
                told: answer.told,
                changed,
            },
        }
    }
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

/// What each of `users` is known by to peers.
fn login_names(users: &[User]) -> BTreeMap<UserId, String> {
    users
        .iter()
        .map(|user| (user.id, user.login_name(users).into_owned()))
        .collect()
}

/// Put `row` among `rows`, which are in the order of their ids, where it
/// belongs.
fn place<T, I: Ord>(rows: &mut Vec<T>, row: T, id: impl Fn(&T) -> I) {
    let at = rows.partition_point(|other| id(other) < id(&row));
    rows.insert(at, row);
}

impl Snapshot {
    /// Whether this snapshot holds what `other` does. Left out are when
    /// a node or a user was last seen, which is written without the
    /// generation moving and asked of [`Tailnet::presence`], and the
    /// rows in `unseen`, which the next step takes along.
    #[cfg(debug_assertions)]
    fn shows_what(&self, other: &Snapshot, unseen: &crate::watch::Rows) -> bool {
        let nodes = |nodes: &[Node]| -> Vec<Node> {
            let seen = nodes.iter().filter(|node| !unseen.nodes.contains(&node.id));
            seen.map(|node| Node {
                last_seen: None,
                ..node.clone()
            })
            .collect()
        };
        let users = |users: &[User]| -> Vec<User> {
            let seen = users.iter().filter(|user| !unseen.users.contains(&user.id));
            seen.map(|user| User {
                last_seen: None,
                ..user.clone()
            })
            .collect()
        };
        self.generation == other.generation
            && nodes(&self.nodes) == nodes(&other.nodes)
            && nodes(&self.waiting) == nodes(&other.waiting)
            && users(&self.users) == users(&other.users)
            // A user's name to peers depends on every other user.
            && (!unseen.users.is_empty() || self.login_names == other.login_names)
            && (unseen.settings || (self.dns == other.dns && self.zones == other.zones))
    }

    /// A snapshot of its own that holds the same, for which the policy
    /// engine has not been asked. What its nodes were told as is taken
    /// along, so that those that do not change are told as before.
    fn copy(&self) -> Snapshot {
        let answered = match self.policy.try_lock().as_deref() {
            Ok(Answered::Yes(answer)) => Answered::Before {
                told: Arc::clone(&answer.told),
                changed: BTreeSet::new(),
            },
            Ok(Answered::Before { told, changed }) => Answered::Before {
                told: Arc::clone(told),
                changed: changed.clone(),
            },
            // Someone is asking the engine just now.
            Ok(Answered::Never) | Err(_) => Answered::Never,
        };
        Snapshot {
            generation: self.generation,
            nodes: self.nodes.clone(),
            waiting: self.waiting.clone(),
            users: self.users.clone(),
            login_names: self.login_names.clone(),
            dns: self.dns.clone(),
            zones: self.zones.clone(),
            policy: tokio::sync::Mutex::new(answered),
        }
    }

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
    /// Made once per generation and shared by every netmap built until
    /// the generation moves: all nodes are told about the same tailnet. A
    /// write that does not move the generation is not seen here, so every
    /// change a client can see has to move it.
    ///
    /// The first is read from the store. Each one after it is the one
    /// before with the rows replaced that were written since (see
    /// [`crate::watch`]), for as long as the core saw every change, so a
    /// node's new endpoint does not have every node and user read again.
    pub(crate) async fn snapshot(&self) -> CoreResult<Arc<Snapshot>> {
        // Not under the operation deadline: this only reads, and a map
        // stream that waits out a busy store is better than one that is
        // closed, which would mark its node offline.
        let mut latest = self.inner.snapshot.lock().await;
        let generation = self.store().generation().await?;
        if let Some(snapshot) = &*latest
            && snapshot.generation == generation
        {
            return Ok(Arc::clone(snapshot));
        }
        let steps = &self.inner.steps;
        // A store whose generation went back has taken no steps, and is
        // read afresh.
        let taken = latest.as_ref().and_then(|last| {
            let taken = steps.between(last.generation, generation)?;
            (!taken.is_empty()).then_some(taken)
        });
        let snapshot = match (taken, latest.take()) {
            (Some(taken), Some(last)) => {
                // Whoever builds a netmap from the last one keeps it as
                // it is; when nobody does, it is changed in place.
                let last = Arc::try_unwrap(last).unwrap_or_else(|held| held.copy());
                let snapshot = self.stepped(last, &taken);
                #[cfg(debug_assertions)]
                self.check_against_the_store(&snapshot).await?;
                snapshot
            }
            _ => self.read_snapshot(generation).await?,
        };
        self.forget_deleted(snapshot.nodes.iter().chain(&snapshot.waiting));
        steps.forget_before(snapshot.generation);
        let snapshot = Arc::new(snapshot);
        *latest = Some(Arc::clone(&snapshot));
        Ok(snapshot)
    }

    /// The snapshot of the tailnet as the store holds it, which is at
    /// `generation` or later.
    async fn read_snapshot(&self, mut generation: u64) -> CoreResult<Snapshot> {
        #[cfg(test)]
        (self.inner.snapshots_read).fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let store = self.store();
        // Read on the store itself, so that no operation's transaction is
        // waited for. Every change that shows here moves the generation
        // as it is committed, so what is read between two equal readings
        // of the generation is of one moment.
        for _ in 0..UNHELD_READS {
            // Named before they are read, so that one written meanwhile
            // stays for the next step.
            let unseen = self.inner.steps.unseen();
            let (nodes, users, settings) = read_all(store).await?;
            let after = store.generation().await?;
            if after == generation {
                self.inner.steps.seen(&unseen);
                return Ok(self.snapshot_of(generation, nodes, users, &settings));
            }
            generation = after;
        }
        // The tailnet changes faster than it is read. A transaction
        // holds it still; it is not committed.
        let unseen = self.inner.steps.unseen();
        let tx = store.begin().await?;
        let generation = tx.generation().await?;
        let (nodes, users, settings) = read_all(&*tx).await?;
        self.inner.steps.seen(&unseen);
        Ok(self.snapshot_of(generation, nodes, users, &settings))
    }

    /// The snapshot of what the store held at `generation`.
    pub(crate) fn snapshot_of(
        &self,
        generation: u64,
        mut nodes: Vec<Node>,
        mut users: Vec<User>,
        settings: &TailnetSettings,
    ) -> Snapshot {
        // A store lists them in the order it likes. A changed row is put
        // in its place by its id, and a node is found by it.
        nodes.sort_by_key(|node| node.id);
        users.sort_by_key(|user| user.id);
        for node in &mut nodes {
            self.as_built_from(node);
        }
        // A device that waits for approval is not part of the tailnet.
        let (nodes, waiting) = nodes.into_iter().partition(|node| node.approved);
        let config = &self.inner.config;
        Snapshot {
            generation,
            nodes,
            waiting,
            login_names: login_names(&users),
            users,
            dns: DnsSettings::in_force(&config.dns, &settings.dns, &config.base_domain),
            zones: settings.zones.clone(),
            policy: tokio::sync::Mutex::default(),
        }
    }

    /// Make a stored node the one a snapshot holds.
    fn as_built_from(&self, node: &mut Node) {
        // Said here alone, when the node is read or has changed, and not
        // each time a listing reads the node.
        if let Some(reason) = self.as_served(node) {
            tracing::warn!(
                node = node.id.0,
                %reason,
                "leaving out what a node reported of itself until it reports again"
            );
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

    /// The snapshot that follows `last` once the tailnet has taken
    /// `steps`, which start at its generation and follow one another.
    fn stepped(&self, last: Snapshot, steps: &[Arc<Step>]) -> Snapshot {
        let Snapshot {
            mut generation,
            mut nodes,
            mut waiting,
            mut users,
            mut login_names,
            mut dns,
            mut zones,
            policy,
        } = last;
        let mut renamed = false;
        let mut changed = BTreeSet::new();
        for step in steps {
            generation = step.to;
            for (id, node) in &step.nodes {
                changed.insert(*id);
                nodes.retain(|node| node.id != *id);
                waiting.retain(|node| node.id != *id);
                if let Some(node) = node {
                    let mut node = node.clone();
                    self.as_built_from(&mut node);
                    let among = if node.approved {
                        &mut nodes
                    } else {
                        &mut waiting
                    };
                    place(among, node, |node| node.id);
                }
            }
            for (id, user) in &step.users {
                renamed = true;
                users.retain(|user| user.id != *id);
                if let Some(user) = user {
                    place(&mut users, user.clone(), |user| user.id);
                }
            }
            if let Some(settings) = &step.settings {
                let config = &self.inner.config;
                dns = DnsSettings::in_force(&config.dns, &settings.dns, &config.base_domain);
                zones = settings.zones.clone();
            }
        }
        if renamed {
            login_names = self::login_names(&users);
        }
        Snapshot {
            generation,
            nodes,
            waiting,
            users,
            login_names,
            dns,
            zones,
            policy: tokio::sync::Mutex::new(policy.into_inner().before(changed)),
        }
    }

    /// Panic if `stepped` is not what the store holds. Only in builds
    /// with debug assertions, which is every test of the workspace: a
    /// write to the store that [`crate::watch`] does not note would
    /// otherwise show as clients being told of an older tailnet.
    #[cfg(debug_assertions)]
    async fn check_against_the_store(&self, stepped: &Snapshot) -> CoreResult<()> {
        let store = self.store();
        // Taken first: a row written after this is either in what is
        // read next or still among these.
        let unseen = self.inner.steps.unseen();
        let (nodes, users, settings) = read_all(store).await?;
        let unseen_after = self.inner.steps.unseen();
        if store.generation().await? != stepped.generation {
            // Overtaken; the next one is checked.
            return Ok(());
        }
        let read = self.snapshot_of(stepped.generation, nodes, users, &settings);
        assert!(
            stepped.shows_what(&read, &unseen.rows().and(&unseen_after.rows())),
            "the snapshot made from the changes the core saw is not what the store holds.\n\
             from changes: {stepped:#?}\nfrom the store: {read:#?}"
        );
        Ok(())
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
        if let Answered::Yes(answer) = &*answered
            && answer.version == version
        {
            return Ok(answer.clone());
        }
        let view = snapshot.view();
        let policy = match &self.plugins.policy {
            Some(engine) => engine.evaluate(ctx, view)?,
            None => Arc::new(AllowAll::new(view)),
        };
        // An answer by another policy was about these same nodes.
        let before = std::mem::take(&mut *answered).before(BTreeSet::new());
        let as_before = |node: &Node, ipv4: Option<Ipv4Addr>| {
            let Answered::Before { told, changed } = &before else {
                return None;
            };
            if changed.contains(&node.id) {
                return None;
            }
            let at = told.binary_search_by_key(&node.id, |told| told.id).ok()?;
            // What a policy changes about how a node is told.
            (told[at].ipv4 == ipv4).then(|| Arc::clone(&told[at]))
        };
        let told = snapshot.nodes.iter().map(|node| {
            let ipv4 = match ipv4_switched_off(node, policy.attributes(node.id)) {
                true => None,
                false => node.ipv4,
            };
            let told = || Node {
                ipv4,
                last_seen: None,
                ..node.clone()
            };
            match as_before(node, ipv4) {
                Some(before) => {
                    debug_assert_eq!(*before, told(), "a node changed and no step said so");
                    before
                }
                None => Arc::new(told()),
            }
        });
        let answer = PolicyAnswer {
            version,
            told: told.collect(),
            policy,
        };
        *answered = Answered::Yes(answer.clone());
        Ok(answer)
    }
}

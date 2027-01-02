//! Notes what every change to the store changed, so that the tailnet's
//! next [`Snapshot`](crate::Snapshot) is made from the last one and the
//! rows that changed, not by reading every node and user again.
//!
//! The core wraps the store it is given in [`watched`]. Whoever writes
//! through the [`Tailnet`](crate::Tailnet), front ends and plugins
//! included, is watched. A write that reaches the store some other way
//! is not: the generation it moves has no [`Step`], and the snapshot
//! after it is read in full.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustscale_plugin_api::{PluginResult, Store, StoreOps, Transaction, async_trait};
use rustscale_types::{Node, NodeId, TailnetSettings, User, UserId};

/// How many rows a transaction may have changed for its [`Step`] to be
/// kept. Past that, reading them one by one costs more than reading the
/// tailnet once.
pub(crate) const MAX_ROWS: usize = 64;

/// How many steps are kept for a snapshot nobody has asked for yet.
const MAX_STEPS: usize = 256;

/// What took the tailnet from one generation to a later one: the rows
/// of the snapshot that were written in between, as they were at the
/// end, all committed together.
#[derive(Debug)]
pub(crate) struct Step {
    pub(crate) to: u64,
    /// `None` for a node that is gone.
    pub(crate) nodes: Vec<(NodeId, Option<Node>)>,
    /// `None` for a user who is gone.
    pub(crate) users: Vec<(UserId, Option<User>)>,
    /// The settings, if they were written.
    pub(crate) settings: Option<TailnetSettings>,
}

/// Something a call on the store says of what it changed.
#[derive(Debug, Clone, Copy)]
enum Noted {
    Node(NodeId),
    User(UserId),
    Settings,
    /// The generation was moved to this one.
    Generation(u64),
}

/// The rows of a snapshot that were written.
#[derive(Debug, Default, Clone)]
pub(crate) struct Rows {
    pub(crate) nodes: BTreeSet<NodeId>,
    pub(crate) users: BTreeSet<UserId>,
    pub(crate) settings: bool,
}

impl Rows {
    fn note(&mut self, noted: Noted) {
        match noted {
            Noted::Node(id) => {
                self.nodes.insert(id);
            }
            Noted::User(id) => {
                self.users.insert(id);
            }
            Noted::Settings => self.settings = true,
            Noted::Generation(_) => {}
        }
    }

    fn add(&mut self, other: &Rows) {
        self.nodes.extend(&other.nodes);
        self.users.extend(&other.users);
        self.settings |= other.settings;
    }

    /// These rows and those of `other`.
    #[cfg(debug_assertions)]
    pub(crate) fn and(mut self, other: &Rows) -> Rows {
        self.add(other);
        self
    }

    fn len(&self) -> usize {
        self.nodes.len() + self.users.len()
    }
}

/// The rows written without the generation moving, each with the number
/// of the write that last named it. A row read for a snapshot is only
/// done with if nothing has named it since it was taken to be read: a
/// set could not tell a row written once from one written again.
#[derive(Debug, Default, Clone)]
pub(crate) struct Unseen {
    /// How many writes have been noted.
    writes: u64,
    nodes: BTreeMap<NodeId, u64>,
    users: BTreeMap<UserId, u64>,
    settings: Option<u64>,
}

impl Unseen {
    fn note(&mut self, noted: Noted) {
        self.writes += 1;
        match noted {
            Noted::Node(id) => {
                self.nodes.insert(id, self.writes);
            }
            Noted::User(id) => {
                self.users.insert(id, self.writes);
            }
            Noted::Settings => self.settings = Some(self.writes),
            Noted::Generation(_) => {}
        }
    }

    fn add(&mut self, rows: &Rows) {
        self.writes += 1;
        self.nodes
            .extend(rows.nodes.iter().map(|id| (*id, self.writes)));
        self.users
            .extend(rows.users.iter().map(|id| (*id, self.writes)));
        if rows.settings {
            self.settings = Some(self.writes);
        }
    }

    /// Forget the rows of `taken` that nothing has named since.
    fn forget(&mut self, taken: &Unseen) {
        self.nodes.retain(|id, at| taken.nodes.get(id) != Some(at));
        self.users.retain(|id, at| taken.users.get(id) != Some(at));
        if self.settings.is_some() && self.settings == taken.settings {
            self.settings = None;
        }
    }

    /// The rows named.
    pub(crate) fn rows(&self) -> Rows {
        Rows {
            nodes: self.nodes.keys().copied().collect(),
            users: self.users.keys().copied().collect(),
            settings: self.settings.is_some(),
        }
    }
}

/// The steps the tailnet took since the snapshot that is held.
#[derive(Debug, Default)]
pub(crate) struct Steps {
    /// By the generation each starts from.
    taken: Mutex<BTreeMap<u64, Arc<Step>>>,
    /// Rows written without the generation moving. They are no part of
    /// any step yet, and a snapshot read in full would hold them, so the
    /// next step takes them along, unless one is read in full first.
    unseen: Mutex<Unseen>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Steps {
    /// The steps that lead from generation `from` to `to` or past it, in
    /// order. `None` if a generation in between was reached by something
    /// that was not watched, or by too large a change.
    pub(crate) fn between(&self, from: u64, to: u64) -> Option<Vec<Arc<Step>>> {
        let taken = lock(&self.taken);
        let mut steps = Vec::new();
        let mut at = from;
        while at < to {
            let step = taken.get(&at)?;
            at = step.to;
            steps.push(Arc::clone(step));
        }
        Some(steps)
    }

    /// Forget the steps that start before `generation`: the snapshot
    /// held is of that generation.
    pub(crate) fn forget_before(&self, generation: u64) {
        lock(&self.taken).retain(|from, _| *from >= generation);
    }

    /// The rows written since the last step without the generation
    /// moving.
    pub(crate) fn unseen(&self) -> Unseen {
        lock(&self.unseen).clone()
    }

    /// Note that a snapshot holds the rows of `taken` as they were
    /// written: it was read from the store after [`Self::unseen`] named
    /// them. A row written again since stays, for what was read of it
    /// may be from before.
    pub(crate) fn seen(&self, taken: &Unseen) {
        lock(&self.unseen).forget(taken);
    }

    fn keep(&self, from: u64, step: Step) {
        let mut taken = lock(&self.taken);
        taken.insert(from, Arc::new(step));
        while taken.len() > MAX_STEPS {
            taken.pop_first();
        }
    }
}

/// `store`, with what each change to it changed noted in `steps`.
pub(crate) fn watched(store: Arc<dyn Store>, steps: Arc<Steps>) -> Arc<dyn Store> {
    Arc::new(Watched {
        inner: store,
        steps,
        written: Mutex::default(),
    })
}

/// A store or a transaction whose writes are noted.
#[derive(Debug)]
struct Watched<S> {
    inner: S,
    steps: Arc<Steps>,
    /// In a transaction: what it has written so far, and the generations
    /// it moved the tailnet from and to, if it did.
    written: Mutex<(Rows, Option<(u64, u64)>)>,
}

/// What is wrapped: a store or a transaction.
trait Inner: Send + Sync + std::fmt::Debug {
    fn ops(&self) -> &dyn StoreOps;

    /// Whether writes take effect only with a commit.
    const TRANSACTION: bool;
}

impl Inner for Arc<dyn Store> {
    fn ops(&self) -> &dyn StoreOps {
        &**self
    }

    const TRANSACTION: bool = false;
}

impl Inner for Box<dyn Transaction> {
    fn ops(&self) -> &dyn StoreOps {
        &**self
    }

    const TRANSACTION: bool = true;
}

impl<S: Inner> Watched<S> {
    fn note(&self, noted: Option<Noted>) {
        let Some(noted) = noted else {
            return;
        };
        if !S::TRANSACTION {
            // A write of its own. If it moved the generation, nothing
            // says what else belongs to that move: no step is kept, and
            // the snapshot is read in full.
            lock(&self.steps.unseen).note(noted);
            return;
        }
        let mut written = lock(&self.written);
        written.0.note(noted);
        if let Noted::Generation(to) = noted {
            let from = written.1.map_or(to - 1, |(from, _)| from);
            written.1 = Some((from, to));
        }
    }
}

/// What a call is about to change, as far as its arguments say. A
/// method that is not named here changes no row of a snapshot, or says
/// what it changed in what it returns (see [`made`]).
///
/// `mark_seen` is left out on purpose: when a node or a user was last
/// seen is no part of a generation (see `Tailnet::presence`), and it is
/// written for every connected node at once.
macro_rules! changing {
    (update_node($node:ident)) => {
        Some(Noted::Node($node.id))
    };
    (delete_node($id:ident)) => {
        Some(Noted::Node($id))
    };
    (set_user_role($id:ident, $role:ident)) => {
        Some(Noted::User($id))
    };
    (set_user_profile($id:ident, $profile:ident)) => {
        Some(Noted::User($id))
    };
    (rename_user($id:ident, $name:ident)) => {
        Some(Noted::User($id))
    };
    (delete_user($id:ident)) => {
        Some(Noted::User($id))
    };
    (set_tailnet_settings($settings:ident)) => {
        Some(Noted::Settings)
    };
    ($other:ident($( $arg:ident ),*)) => {
        None
    };
}

/// What a call changed, as far as what it returned says.
macro_rules! made {
    (create_node, $node:ident) => {
        Some(Noted::Node($node.id))
    };
    (create_user, $user:ident) => {
        Some(Noted::User($user.id))
    };
    (upsert_provider_user, $user:ident) => {
        Some(Noted::User($user.id))
    };
    (bump_generation, $generation:ident) => {
        Some(Noted::Generation(*$generation))
    };
    ($other:ident, $returned:ident) => {{
        let _ = $returned;
        None
    }};
}

/// Implements [`StoreOps`] for [`Watched`]: each method is passed on to
/// what is wrapped, and what it changes is noted.
macro_rules! watched_store {
    ($( $name:ident ( $( $arg:ident : $ty:ty ),* ) -> $ret:ty; )*) => {
        #[async_trait]
        impl<S: Inner> StoreOps for Watched<S> {
            fn name(&self) -> &'static str {
                self.inner.ops().name()
            }

            $(
                async fn $name(&self, $( $arg: $ty ),*) -> PluginResult<$ret> {
                    let changing: Option<Noted> = changing!($name($( $arg ),*));
                    // Noted before the call, so that a step committed
                    // while this write waits its turn does not miss it,
                    // and after, so that a step or a read that took the
                    // row before it was written does not count it as
                    // seen.
                    self.note(changing);
                    let returned = self.inner.ops().$name($( $arg ),*).await;
                    self.note(changing);
                    if let Ok(returned) = &returned {
                        self.note(made!($name, returned));
                    }
                    returned
                }
            )*
        }
    };
}

rustscale_plugin_api::store_ops!(watched_store);

#[async_trait]
impl Store for Watched<Arc<dyn Store>> {
    async fn begin(&self) -> PluginResult<Box<dyn Transaction>> {
        Ok(Box::new(Watched {
            inner: self.inner.begin().await?,
            steps: Arc::clone(&self.steps),
            written: Mutex::default(),
        }))
    }
}

#[async_trait]
impl Transaction for Watched<Box<dyn Transaction>> {
    async fn commit(self: Box<Self>) -> PluginResult<()> {
        let Watched {
            inner,
            steps,
            written,
        } = *self;
        let (mut rows, moved) = written.into_inner().unwrap_or_else(PoisonError::into_inner);
        let Some((from, to)) = moved else {
            inner.commit().await?;
            lock(&steps.unseen).add(&rows);
            return Ok(());
        };
        // Left where they are until the step is kept: if this is given
        // up on halfway, the next step still takes them.
        let unseen = lock(&steps.unseen).clone();
        rows.add(&unseen.rows());
        // Read in the transaction, so as they are at `to`. A failure to
        // read costs the step, not the operation.
        let step = match rows.len() <= MAX_ROWS {
            true => read(&*inner, to, &rows).await.ok(),
            false => None,
        };
        inner.commit().await?;
        if let Some(step) = step {
            steps.keep(from, step);
            steps.seen(&unseen);
        }
        Ok(())
    }
}

/// The step to generation `to` in which `rows` were written, read from
/// the transaction that wrote them.
async fn read(tx: &dyn StoreOps, to: u64, rows: &Rows) -> PluginResult<Step> {
    let mut step = Step {
        to,
        nodes: Vec::with_capacity(rows.nodes.len()),
        users: Vec::with_capacity(rows.users.len()),
        settings: None,
    };
    for id in &rows.nodes {
        step.nodes.push((*id, tx.get_node(*id).await?));
    }
    for id in &rows.users {
        step.users.push((*id, tx.get_user(*id).await?));
    }
    if rows.settings {
        step.settings = Some(tx.tailnet_settings().await?);
    }
    Ok(step)
}

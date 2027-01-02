//! Checks a device's SSH server asks the control server for.
//!
//! A `check` rule makes a device hold a connection and ask whether the
//! person behind it has proved who they are lately. If not, the person is
//! sent off to prove it and the device waits for the outcome.
//!
//! That a person proved themselves is kept in the store, so that a
//! restart does not ask everyone again. The sign-ins that wait live in
//! memory: after a restart a held connection is handed a new one.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use rustscale_plugin_api::{PluginError, PluginResult, RegistrationId, SshCheckProof};
use rustscale_types::{
    Action, Actor, MachineKey, Node, NodeId, NodeKey, ProviderIdentity, SshAction, SshRule, User,
    UserId,
};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::audit::{Target, audit};
use crate::credentials::still_may;
use crate::users::user_of;
use crate::{CoreError, CoreResult, Tailnet, key_expired, pending, within};

/// Sign-ins waiting at once, over all devices. Each is under a kilobyte.
const MAX_WAITING: usize = 10_000;
/// Sign-ins waiting at once for connections to one device, so that one
/// device cannot take every slot.
const MAX_WAITING_PER_DEVICE: usize = 64;
/// Sign-ins waiting at once for connections from one device, so that one
/// source cannot take every slot of the devices it may connect to. One
/// more replaces an older one, as for a pair.
const MAX_WAITING_PER_SOURCE: usize = 16;
/// Sign-ins waiting at once for connections from one device to another.
/// One more replaces the oldest: a person who tries again has given up
/// on the earlier attempt.
const MAX_WAITING_PER_PAIR: usize = 4;
/// Login names are short everywhere; anything longer is not one.
const MAX_USER_CHARS: usize = 255;
/// How long a proof stands for a check rule that names no period, as on
/// Tailscale.
pub const DEFAULT_CHECK_PERIOD: Duration = Duration::from_secs(12 * 60 * 60);
/// No check period is longer, so an older proof is of no use.
const PROOF_LIFETIME: Duration = Duration::from_secs(168 * 60 * 60);

/// A connection a device's SSH server is holding, as the device
/// describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConnection {
    /// The node connecting.
    pub source: NodeId,
    /// The node holding the connection, the one that asks.
    pub destination: NodeId,
    /// The login name the connection asked for.
    pub ssh_user: String,
    /// The local user the device's rule turned that name into.
    pub local_user: String,
}

/// What a device is told to do with a connection it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshCheckAnswer {
    /// Let it in.
    Accept,
    /// Turn it away.
    Refuse(SshCheckRefusal),
    /// Keep holding it and ask again, naming this sign-in, which the
    /// person connecting has to complete.
    SignIn(RegistrationId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshCheckRefusal {
    /// The policy has no check rule for the connection: the device acts
    /// on rules it has since been told to drop, or the source's key has
    /// expired.
    NoRule,
    /// The sign-in was refused.
    Denied,
    /// Nobody completed the sign-in while it was open.
    TimedOut,
    /// The sign-in gave way to a newer one from the same source.
    Replaced,
    /// Too many sign-ins are waiting.
    Busy,
}

/// What came of a person deciding a sign-in themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshCheckDecision {
    Decided,
    /// The sign-in is not waiting any more.
    Gone,
    /// The connection is from a node of another user.
    NotTheirs,
}

/// A sign-in that is waiting, as shown to whoever is to complete it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSshCheck {
    pub id: RegistrationId,
    pub source: Node,
    /// The user the source belongs to, the one who has to sign in.
    pub user: User,
    pub destination: Node,
    pub ssh_user: String,
    pub local_user: String,
    /// The period the rule named when the connection was held, which
    /// says how far an approval reaches. `None` if it named none: the
    /// approval then also lets the source in to other devices under
    /// such rules, for [`DEFAULT_CHECK_PERIOD`].
    pub period: Option<Duration>,
}

#[derive(Debug)]
struct Entry {
    connection: SshConnection,
    /// What the source node was when the connection was held: who is
    /// shown as the person to vouch for.
    holder: Holder,
    /// The period the rule named when the connection was held.
    period: Option<Duration>,
    expires: Instant,
    /// `Some` once decided: whether to let the connection in.
    verdict: watch::Sender<Option<bool>>,
}

/// What a source node was when its user proved themselves. A proof stops
/// counting when any of it changes: the node went to someone else, or
/// logged in again, or was expired by hand, each of which ends what the
/// person vouched for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Holder {
    /// `None` for a tagged node nobody logged in on: there is nobody
    /// to prove themselves, and no proof was ever given from it.
    user: Option<UserId>,
    node_key: NodeKey,
    key_expiry: Option<SystemTime>,
}

impl Holder {
    fn of(node: &Node) -> Self {
        Self {
            user: node.user,
            node_key: node.node_key,
            key_expiry: node.key_expiry,
        }
    }

    /// Whether `proof` was given from the node as this describes it.
    fn gave(&self, proof: &SshCheckProof) -> bool {
        self.user == Some(proof.user)
            && self.node_key == proof.node_key
            && self.key_expiry == proof.key_expiry
    }
}

/// Whether something that happened at `at` happened less than `period`
/// ago. The clock a proof is read by may not be the one it was written
/// by: one that claims to be from the future counts for nothing.
fn given_within(at: SystemTime, period: Duration) -> bool {
    SystemTime::now()
        .duration_since(at)
        .is_ok_and(|ago| ago < period)
}

#[derive(Debug, Default)]
pub(crate) struct SshChecks {
    waiting: Mutex<HashMap<RegistrationId, Entry>>,
}

impl SshChecks {
    fn waiting(&self) -> std::sync::MutexGuard<'_, HashMap<RegistrationId, Entry>> {
        // Every change is a single insert or remove; a poisoned lock
        // still guards a consistent map.
        let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        waiting.retain(|_, e| e.expires > now);
        waiting
    }

    /// Open a sign-in for `connection`, held while its source is
    /// `holder`. `None` when too many are waiting.
    fn open(
        &self,
        connection: &SshConnection,
        holder: Holder,
        period: Option<Duration>,
    ) -> PluginResult<Option<RegistrationId>> {
        let id = RegistrationId::from_bytes(crate::random()?);
        let mut waiting = self.waiting();
        let same_pair = |c: &SshConnection| {
            c.source == connection.source && c.destination == connection.destination
        };
        let from_source = |e: &&Entry| e.connection.source == connection.source;
        let oldest_to = |destination: NodeId| {
            waiting
                .iter()
                .filter(|(_, e)| from_source(e) && e.connection.destination == destination)
                .min_by_key(|(_, e)| e.expires)
                .map(|(id, e)| (id.clone(), e.connection.destination))
        };
        // A pair at its limit gives up its oldest sign-in for the new
        // one. A source at its limit gives up the oldest to the device
        // that holds most of its sign-ins: the devices do the asking, so
        // this keeps a few of them from using up a source's share and
        // shutting it out of every other device.
        let replaced = if waiting
            .values()
            .filter(|e| same_pair(&e.connection))
            .count()
            >= MAX_WAITING_PER_PAIR
        {
            oldest_to(connection.destination)
        } else if waiting.values().filter(from_source).count() >= MAX_WAITING_PER_SOURCE {
            let mut held: HashMap<NodeId, usize> = HashMap::new();
            for entry in waiting.values().filter(from_source) {
                *held.entry(entry.connection.destination).or_default() += 1;
            }
            held.into_iter()
                // The most sign-ins; among equals the lowest id, so that
                // the choice does not depend on the map's order.
                .max_by_key(|(device, count)| (*count, std::cmp::Reverse(*device)))
                .and_then(|(device, _)| oldest_to(device))
        } else {
            None
        };
        // The oldest goes only if the new one is then let in: the limits
        // count as if it were gone already.
        let freed = usize::from(replaced.is_some());
        let freed_here = usize::from(
            replaced
                .as_ref()
                .is_some_and(|(_, device)| *device == connection.destination),
        );
        let to_device = waiting
            .values()
            .filter(|e| e.connection.destination == connection.destination)
            .count();
        if waiting.len() - freed >= MAX_WAITING || to_device - freed_here >= MAX_WAITING_PER_DEVICE
        {
            return Ok(None);
        }
        if let Some((oldest, _)) = replaced {
            // Dropping it ends the wait of whoever still holds on to it.
            waiting.remove(&oldest);
        }
        waiting.insert(
            id.clone(),
            Entry {
                connection: connection.clone(),
                holder,
                period,
                expires: Instant::now() + pending::LIFETIME,
                verdict: watch::channel(None).0,
            },
        );
        Ok(Some(id))
    }

    /// Wait on the sign-in `id`, if it was opened for `connection`.
    fn wait(
        &self,
        id: &RegistrationId,
        connection: &SshConnection,
    ) -> Option<(watch::Receiver<Option<bool>>, Instant, Holder)> {
        let waiting = self.waiting();
        let entry = waiting.get(id)?;
        (&entry.connection == connection).then(|| {
            (
                entry.verdict.subscribe(),
                entry.expires,
                entry.holder.clone(),
            )
        })
    }

    /// Remove a decided sign-in, so that it lets one connection in.
    /// Gives the verdict, what the source was when it was opened and
    /// the period the rule named then.
    fn take(&self, id: &RegistrationId) -> Option<(bool, Holder, Option<Duration>)> {
        let mut waiting = self.waiting();
        let verdict = (*waiting.get(id)?.verdict.borrow())?;
        let entry = waiting.remove(id)?;
        Some((verdict, entry.holder, entry.period))
    }

    fn get(&self, id: &RegistrationId) -> Option<Held> {
        let waiting = self.waiting();
        let entry = waiting.get(id)?;
        // Decided once: after that it only waits to be collected.
        entry
            .verdict
            .borrow()
            .is_none()
            .then(|| Held::of(id, entry))
    }

    fn undecided(&self) -> Vec<Held> {
        self.waiting()
            .iter()
            .filter(|(_, e)| e.verdict.borrow().is_none())
            .map(|(id, e)| Held::of(id, e))
            .collect()
    }

    /// Decide the sign-in `id`. `false` if it is not waiting any more.
    fn decide(&self, id: &RegistrationId, allow: bool) -> bool {
        self.waiting().get(id).is_some_and(|entry| {
            entry.verdict.send_if_modified(|verdict| {
                let undecided = verdict.is_none();
                if undecided {
                    *verdict = Some(allow);
                }
                undecided
            })
        })
    }
}

/// A waiting sign-in, as kept.
struct Held {
    id: RegistrationId,
    connection: SshConnection,
    holder: Holder,
    period: Option<Duration>,
}

impl Held {
    fn of(id: &RegistrationId, entry: &Entry) -> Self {
        Self {
            id: id.clone(),
            connection: entry.connection.clone(),
            holder: entry.holder.clone(),
            period: entry.period,
        }
    }
}

/// The local user `rule` turns the login name `ssh_user` into, as a
/// device's SSH server works it out. `None` if the rule refuses the name.
fn local_user<'a>(rule: &'a SshRule, ssh_user: &'a str) -> Option<&'a str> {
    let local = rule
        .ssh_users
        .get(ssh_user)
        .or_else(|| rule.ssh_users.get("*"))?;
    match local.as_str() {
        "" => None,
        "=" => Some(ssh_user),
        local => Some(local),
    }
}

/// A connection the policy wants checked.
struct Checked {
    /// The period the rule names, if it names one; zero asks every time.
    period: Option<Duration>,
    holder: Holder,
}

impl Tailnet {
    /// The check the policy asks of `connection` now, if any. The device
    /// tries its rules in order and acts on the first that covers the
    /// source and the login name, so the same is done here: what the
    /// device says about the rule it used is never taken on trust.
    async fn checked(&self, connection: &SshConnection) -> CoreResult<Option<Checked>> {
        let Some(source) = self.store().get_node(connection.source).await? else {
            return Ok(None);
        };
        // A node that is cut off, by an expired key or because its
        // device waits for approval, has no connection to be checked.
        if key_expired(&source, self.ctx().now()) || !source.approved {
            return Ok(None);
        }
        // A check asks a person to sign in. A node that belongs to its
        // tags alone has nobody behind it, so no check lets it in.
        if source.user.is_none() {
            return Ok(None);
        }
        let Some(netmap) = self.netmap(connection.destination).await? else {
            return Ok(None);
        };
        let from_source = |rule: &&SshRule| {
            rule.principals.iter().any(|ip| match ip {
                std::net::IpAddr::V4(ip) => source.ipv4 == Some(*ip),
                std::net::IpAddr::V6(ip) => source.ipv6 == Some(*ip),
            })
        };
        let rule = netmap
            .ssh
            .iter()
            .filter(from_source)
            .find(|rule| local_user(rule, &connection.ssh_user).is_some());
        Ok(rule
            .filter(|rule| {
                rule.action == SshAction::Check
                    && local_user(rule, &connection.ssh_user) == Some(&connection.local_user)
            })
            .map(|rule| Checked {
                period: rule.check_period,
                holder: Holder::of(&source),
            }))
    }

    /// Answer a device that holds `connection` under a check rule.
    /// `machine_key` is the key that authenticated the asking session; it
    /// has to be the destination's, since the answer lets a connection
    /// into that device and a proof given for it counts from then on.
    /// `None` if it is not.
    ///
    /// `waiting_on` is the sign-in the device was told to wait for, when
    /// it asks again. The call then returns once that sign-in is decided
    /// or has run out of time.
    pub async fn ssh_check(
        &self,
        machine_key: &MachineKey,
        connection: &SshConnection,
        waiting_on: Option<&RegistrationId>,
    ) -> CoreResult<Option<SshCheckAnswer>> {
        let destination = self.store().get_node(connection.destination).await?;
        if !destination.is_some_and(|node| &node.machine_key == machine_key) {
            return Ok(None);
        }
        let refuse = |why| Ok(Some(SshCheckAnswer::Refuse(why)));
        if connection.ssh_user.chars().count() > MAX_USER_CHARS
            || connection.local_user.chars().count() > MAX_USER_CHARS
        {
            return refuse(SshCheckRefusal::NoRule);
        }
        let checks = &self.inner.ssh_checks;

        if let Some((mut verdict, deadline, holder)) =
            waiting_on.and_then(|id| checks.wait(id, connection))
        {
            // A sign-in opened for a node that has logged in again
            // since can no longer be answered, so nobody is kept waiting
            // on it: it is dropped, and the check starts over below.
            // That is looked at now, and whenever something changes
            // while the device waits.
            let mut changes = self.subscribe();
            let timeout = tokio::time::sleep_until(deadline);
            tokio::pin!(timeout);
            loop {
                if self.held_by_another(connection, &holder).await? {
                    if let Some(id) = waiting_on {
                        checks.waiting().remove(id);
                    }
                    break;
                }
                // `None` for a change to look at; else whether the
                // sign-in was decided, or is gone.
                let decided = tokio::select! {
                    () = &mut timeout => return refuse(SshCheckRefusal::TimedOut),
                    seen = async { verdict.wait_for(Option::is_some).await.is_ok() } => Some(seen),
                    changed = changes.changed() => match changed {
                        Ok(()) => None,
                        Err(_) => return refuse(SshCheckRefusal::TimedOut),
                    },
                };
                match decided {
                    Some(true) => break,
                    // The sign-in is gone: it gave way to a newer one
                    // from the same source, unless the node changed.
                    Some(false) if self.held_by_another(connection, &holder).await? => break,
                    Some(false) => return refuse(SshCheckRefusal::Replaced),
                    None => {}
                }
            }
            // Whoever takes the verdict acts on it. Anyone else who
            // waited on the same sign-in starts over below.
            match waiting_on.and_then(|id| checks.take(id)) {
                Some((true, vouched_for, shown)) => {
                    // The policy may have changed while the person
                    // signed in.
                    let Some(checked) = self.checked(connection).await? else {
                        return refuse(SshCheckRefusal::NoRule);
                    };
                    // So may the node: whoever was vouched for was the
                    // person behind it when the connection was held. If
                    // it has logged in again or gone to another user
                    // since, nobody has vouched for who is behind it
                    // now, and the check starts over below.
                    if checked.holder == vouched_for {
                        // It reaches other devices only if whoever
                        // vouched was shown that it would, and the rule
                        // still says so.
                        let wide = shown.is_none() && checked.period.is_none();
                        // Nor does it count for longer than they were
                        // shown, or than the rule now gives.
                        let period = shown
                            .unwrap_or(DEFAULT_CHECK_PERIOD)
                            .min(checked.period.unwrap_or(DEFAULT_CHECK_PERIOD));
                        match self.prove(connection, checked.holder, period, wide).await {
                            Ok(()) => {}
                            // The node went while the answer was on its
                            // way.
                            Err(CoreError::Plugin(PluginError::NotFound(_))) => {
                                return refuse(SshCheckRefusal::NoRule);
                            }
                            Err(e) => return Err(e),
                        }
                        return Ok(Some(SshCheckAnswer::Accept));
                    }
                }
                Some((false, ..)) => return refuse(SshCheckRefusal::Denied),
                None => {}
            }
        }

        let Some(checked) = self.checked(connection).await? else {
            return refuse(SshCheckRefusal::NoRule);
        };
        // As on Tailscale: under a rule that names a period, a proof
        // counts for the device it was given for, and for that long.
        // Under a rule that names none, a proof counts for the default
        // period, and one the person gave under such a rule for any
        // device counts for all of them.
        let proofs = self.store().ssh_check_proofs(connection.source).await?;
        // A proof for this device counts for as long as it was given
        // for, and no longer than this rule lets one count: the rule a
        // login falls under may not be the one the proof was given
        // under.
        let asked = checked.period.unwrap_or(DEFAULT_CHECK_PERIOD);
        let recently = proofs.iter().any(|proof| {
            let here = proof.destination == connection.destination;
            checked.holder.gave(proof)
                && (here && given_within(proof.at, proof.period.min(asked))
                    || checked.period.is_none()
                        && proof
                            .for_every_device
                            .is_some_and(|at| given_within(at, DEFAULT_CHECK_PERIOD)))
        });
        if recently {
            return Ok(Some(SshCheckAnswer::Accept));
        }
        match checks.open(connection, checked.holder, checked.period)? {
            Some(id) => Ok(Some(SshCheckAnswer::SignIn(id))),
            None => refuse(SshCheckRefusal::Busy),
        }
    }

    /// Record that the person behind the source of `connection`, which
    /// is the node `holder` describes, has proved who they are. The
    /// proof is stored, so that a restart does not ask everyone again.
    /// It counts for `period` on this device, and if `wide` for other
    /// devices too.
    async fn prove(
        &self,
        connection: &SshConnection,
        holder: Holder,
        period: Duration,
        wide: bool,
    ) -> CoreResult<()> {
        // Nobody is behind a node without a user; see `checked`.
        let Some(user) = holder.user else {
            return Ok(());
        };
        let now = SystemTime::now();
        let tx = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            // No check period is longer than a proof is kept.
            if let Some(cut_off) = now.checked_sub(PROOF_LIFETIME) {
                tx.delete_ssh_check_proofs_before(cut_off).await?;
            }
            // One proof is kept for each pair. A new one does not undo
            // an earlier one from the same node that counts for longer,
            // or that counts for every device.
            let before = tx.ssh_check_proofs(connection.source).await?;
            let before = before
                .into_iter()
                .find(|proof| proof.destination == connection.destination)
                .filter(|proof| holder.gave(proof));
            let outlasts = |proof: &&SshCheckProof| {
                now.duration_since(proof.at)
                    .is_ok_and(|ago| proof.period.saturating_sub(ago) > period)
            };
            let (at, period) = match before.as_ref().filter(outlasts) {
                Some(longer) => (longer.at, longer.period),
                None => (now, period),
            };
            let for_every_device = match wide {
                true => Some(now),
                false => before.and_then(|proof| proof.for_every_device),
            };
            tx.put_ssh_check_proof(SshCheckProof {
                source: connection.source,
                destination: connection.destination,
                user,
                node_key: holder.node_key,
                key_expiry: holder.key_expiry,
                at,
                period,
                for_every_device,
            })
            .await?;
            Ok(tx)
        })
        .await?;
        self.save_unseen(tx, async {}).await
    }

    /// Whether the source of `connection` is no longer the node that
    /// `holder` describes: it logged in again, changed hands or is gone.
    async fn held_by_another(
        &self,
        connection: &SshConnection,
        holder: &Holder,
    ) -> CoreResult<bool> {
        let source = self.store().get_node(connection.source).await?;
        Ok(source.is_none_or(|node| &Holder::of(&node) != holder))
    }

    /// A waiting sign-in as shown to whoever decides it. `None` once
    /// the source is no longer the node it was when the connection was
    /// held: approving it would let nothing in.
    async fn describe_ssh_check(&self, held: Held) -> CoreResult<Option<PendingSshCheck>> {
        let Held {
            id,
            connection,
            holder,
            period,
        } = held;
        let store = self.store();
        let (Some(source), Some(destination)) = (
            store.get_node(connection.source).await?,
            store.get_node(connection.destination).await?,
        ) else {
            return Ok(None);
        };
        if Holder::of(&source) != holder {
            return Ok(None);
        }
        let Some(user) = user_of(store, &source).await? else {
            return Ok(None);
        };
        Ok(Some(PendingSshCheck {
            id,
            user,
            source,
            destination,
            ssh_user: connection.ssh_user,
            local_user: connection.local_user,
            period,
        }))
    }

    /// The sign-in `id`, while it waits to be decided.
    pub async fn pending_ssh_check(
        &self,
        id: &RegistrationId,
    ) -> CoreResult<Option<PendingSshCheck>> {
        match self.inner.ssh_checks.get(id) {
            Some(held) => self.describe_ssh_check(held).await,
            None => Ok(None),
        }
    }

    /// Every sign-in waiting to be decided.
    pub async fn pending_ssh_checks(&self) -> CoreResult<Vec<PendingSshCheck>> {
        let mut pending = Vec::new();
        for held in self.inner.ssh_checks.undecided() {
            pending.extend(self.describe_ssh_check(held).await?);
        }
        pending.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
        Ok(pending)
    }

    /// Decide the sign-in `id` for the person connecting: an
    /// administrator vouches for them, or turns them away. `false` if no
    /// such sign-in is waiting, or if the node it was held for has
    /// since logged in again: an answer about who was behind it then
    /// would let nothing in, and must not be taken as given.
    ///
    /// `by` has to have the right to change the policy: vouching lets
    /// in what the policy's rule held back. Nothing is stored, so that
    /// is asked as the decision is made, and the decision is recorded.
    pub async fn decide_ssh_check(
        &self,
        by: Actor,
        id: &RegistrationId,
        allow: bool,
    ) -> CoreResult<bool> {
        still_may(self.store(), by, Action::WritePolicy).await?;
        let Some(check) = self.pending_ssh_check(id).await? else {
            return Ok(false);
        };
        let decided = self.inner.ssh_checks.decide(id, allow);
        if decided {
            let entry = audit!(
                by,
                "ssh-check.decide",
                Target::Node(check.destination.id),
                source = check.source.id.0,
                user = check.user.id.0,
                allow,
                "SSH check decided by an administrator"
            );
            self.record(entry).await;
        }
        Ok(decided)
    }

    /// Decide the sign-in `id` as the person a login provider says is
    /// `identity`. Only the user the connecting node belongs to may: a
    /// check asks for the person behind that node, and someone else
    /// signing in proves nothing about them.
    pub async fn decide_ssh_check_as(
        &self,
        id: &RegistrationId,
        identity: &ProviderIdentity,
        allow: bool,
    ) -> CoreResult<SshCheckDecision> {
        let Some(check) = self.pending_ssh_check(id).await? else {
            return Ok(SshCheckDecision::Gone);
        };
        if check.user.provider != *identity {
            return Ok(SshCheckDecision::NotTheirs);
        }
        Ok(match self.inner.ssh_checks.decide(id, allow) {
            true => SshCheckDecision::Decided,
            false => SshCheckDecision::Gone,
        })
    }
}

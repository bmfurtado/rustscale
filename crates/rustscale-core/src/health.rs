//! Whether the routers of a shared subnet still answer the server.
//!
//! A router can keep its map stream open and yet be of no use: its
//! process hangs, or the machine is frozen while the connection stays
//! up. The server therefore asks every router that shares a subnet with
//! another to call it back, and one that does not answer in time is
//! marked unhealthy: [`crate::routes::elect`] passes it over until it
//! answers again or connects anew.

use std::collections::{BTreeSet, HashMap};

use rustscale_types::{MachineKey, NodeId};
use tokio::sync::oneshot;

/// What a round of probes found of one router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub(crate) healthy: bool,
    /// The session of the router that was probed. A verdict says nothing
    /// of a session that began after it.
    pub(crate) session: u64,
}

/// A probe that waits for its answer.
#[derive(Debug)]
struct Waiting {
    node: NodeId,
    /// The machine the node runs on, which is what a caller proves.
    machine: MachineKey,
    answered: oneshot::Sender<()>,
}

#[derive(Debug, Default)]
pub(crate) struct Health {
    /// Numbers the sessions.
    started: u64,
    /// The session of each connected node: the number its latest map
    /// stream was opened under.
    sessions: HashMap<NodeId, u64>,
    /// The session each router was last probed in.
    probed: HashMap<NodeId, u64>,
    /// Routers that did not answer their last probe.
    unhealthy: BTreeSet<NodeId>,
    waiting: HashMap<String, Waiting>,
}

impl Health {
    /// A map stream of `node` opened. A node that connects has just
    /// shown it is alive, so it starts over as healthy. Returns whether
    /// it had been marked unhealthy.
    pub(crate) fn connected(&mut self, node: NodeId) -> bool {
        self.started += 1;
        self.sessions.insert(node, self.started);
        self.unhealthy.remove(&node)
    }

    /// The last map stream of `node` closed.
    pub(crate) fn disconnected(&mut self, node: NodeId) {
        self.sessions.remove(&node);
        self.probed.remove(&node);
        self.unhealthy.remove(&node);
    }

    pub(crate) fn session(&self, node: NodeId) -> Option<u64> {
        self.sessions.get(&node).copied()
    }

    pub(crate) fn is_unhealthy(&self, node: NodeId) -> bool {
        self.unhealthy.contains(&node)
    }

    pub(crate) fn unhealthy(&self) -> &BTreeSet<NodeId> {
        &self.unhealthy
    }

    /// Forget what is kept about every node that is not in `routers`,
    /// the connected nodes with a subnet to serve. Returns whether a
    /// mark was dropped.
    pub(crate) fn keep_only(&mut self, routers: &BTreeSet<NodeId>) -> bool {
        self.probed.retain(|node, _| routers.contains(node));
        let before = self.unhealthy.len();
        self.unhealthy.retain(|node| routers.contains(node));
        self.unhealthy.len() != before
    }

    /// Note that `node` is probed in `session`. Returns whether it was
    /// already probed in that session, so that this is not its first
    /// probe since it connected.
    pub(crate) fn probing(&mut self, node: NodeId, session: u64) -> bool {
        self.probed.insert(node, session) == Some(session)
    }

    /// Wait for `node` to answer the probe `id`.
    pub(crate) fn wait(
        &mut self,
        id: String,
        node: NodeId,
        machine: MachineKey,
    ) -> oneshot::Receiver<()> {
        let (answered, answer) = oneshot::channel();
        self.waiting.insert(
            id,
            Waiting {
                node,
                machine,
                answered,
            },
        );
        answer
    }

    /// Stop waiting for the probe `id`.
    pub(crate) fn give_up(&mut self, id: &str) {
        self.waiting.remove(id);
    }

    /// The probe `id` was answered from `machine`. Returns the node it
    /// was sent to, or `None` if nobody waits for it or it was sent to a
    /// node on another machine; such an answer leaves the probe waiting.
    pub(crate) fn answered(&mut self, id: &str, machine: &MachineKey) -> Option<NodeId> {
        if self.waiting.get(id)?.machine != *machine {
            return None;
        }
        let waiting = self.waiting.remove(id)?;
        // The round may have given up at this very moment.
        let _ = waiting.answered.send(());
        Some(waiting.node)
    }

    /// Take over what a round found. A verdict on a session that has
    /// ended is dropped. Returns whether any router's mark changed.
    pub(crate) fn apply(&mut self, verdicts: &[(NodeId, Verdict)]) -> bool {
        let mut changed = false;
        for (node, verdict) in verdicts {
            if self.session(*node) != Some(verdict.session) {
                continue;
            }
            changed |= if verdict.healthy {
                self.unhealthy.remove(node)
            } else {
                self.unhealthy.insert(*node)
            };
        }
        changed
    }
}

/// A name for a probe that nobody can guess: 128 random bits in hex, or
/// `None` where the operating system gives no randomness.
pub(crate) fn probe_id() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(byte: u8) -> MachineKey {
        MachineKey::from_bytes([byte; 32])
    }

    #[test]
    fn a_verdict_on_a_session_that_ended_is_dropped() {
        let mut health = Health::default();
        health.connected(NodeId(1));
        let old = health.session(NodeId(1)).unwrap();
        let unhealthy = |session| {
            [(
                NodeId(1),
                Verdict {
                    healthy: false,
                    session,
                },
            )]
        };
        // The node connected again while its probe ran.
        health.connected(NodeId(1));
        assert!(!health.apply(&unhealthy(old)));
        assert!(!health.is_unhealthy(NodeId(1)));

        let current = health.session(NodeId(1)).unwrap();
        assert!(health.apply(&unhealthy(current)));
        assert!(health.is_unhealthy(NodeId(1)));
        // Marked already: nothing changed.
        assert!(!health.apply(&unhealthy(current)));

        // Connecting anew clears the mark, and so does going away.
        assert!(health.connected(NodeId(1)));
        assert!(!health.is_unhealthy(NodeId(1)));
        let current = health.session(NodeId(1)).unwrap();
        health.apply(&unhealthy(current));
        health.disconnected(NodeId(1));
        assert!(!health.is_unhealthy(NodeId(1)));
        assert!(!health.apply(&unhealthy(current)));
    }

    #[test]
    fn only_the_machine_a_probe_was_sent_to_can_answer_it() {
        let mut health = Health::default();
        let mut answer = health.wait("abc".into(), NodeId(1), machine(1));
        assert_eq!(health.answered("abc", &machine(2)), None);
        assert_eq!(health.answered("other", &machine(1)), None);
        assert!(answer.try_recv().is_err());
        assert_eq!(health.answered("abc", &machine(1)), Some(NodeId(1)));
        assert!(answer.try_recv().is_ok());
        // A probe is answered once.
        assert_eq!(health.answered("abc", &machine(1)), None);

        let _answer = health.wait("late".into(), NodeId(1), machine(1));
        health.give_up("late");
        assert_eq!(health.answered("late", &machine(1)), None);
    }

    #[test]
    fn the_first_probe_of_a_session_is_told_apart() {
        let mut health = Health::default();
        assert!(!health.probing(NodeId(1), 7));
        assert!(health.probing(NodeId(1), 7));
        assert!(!health.probing(NodeId(1), 8));
        // A node that is no router any more starts over.
        health.keep_only(&BTreeSet::new());
        assert!(!health.probing(NodeId(1), 8));
    }

    #[test]
    fn probe_ids_differ() {
        let (a, b) = (probe_id().unwrap(), probe_id().unwrap());
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }
}

//! What every [`PolicyEngine`] must do, whatever its policies look like.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

use rustscale_types::{FilterRule, IpNet, Node, NodeId, User, UserId};

use super::store::new_node;
use crate::{
    AllowAll, Ctx, PluginError, PluginResult, PolicyEngine, RequestId, TagGiver, TailnetPolicy,
    TailnetView,
};

/// An engine no policy has been set on, and policies in its own language.
pub trait Policies: Send + Sync {
    fn engine(&self) -> &dyn PolicyEngine;
    /// A policy that lets every node reach every other.
    fn open(&self) -> &str;
    /// A policy that lets no node reach one of another user. A user's own
    /// nodes may still see each other, as they do under Tailscale.
    fn closed(&self) -> &str;
    /// Something the engine does not accept as a policy.
    fn refused(&self) -> &str;
}

/// Holds a [`PolicyEngine`] to everything in this module: one test per
/// case. The argument makes an `Arc<dyn Policies>` and may await.
#[macro_export]
macro_rules! policy_engine_tests {
    ($($plugin:tt)+) => {
        $crate::plugin_tests! {
            policy_engine: $crate::testing::policy_engine::Policies = $($plugin)+;
            a_refused_policy_leaves_the_one_in_force,
            checking_a_policy_applies_nothing,
            removing_the_policy_brings_the_default_back,
            an_answer_does_not_change_once_given,
            peers_are_the_other_nodes_of_the_tailnet,
        }
    };
}

/// An engine for tests that are not about its policies: it accepts every
/// policy and every tag, and lets every node reach every other, except
/// where `T` has it [do otherwise](Differs). `Permissive(())` never does.
#[derive(Debug, Clone, Copy, Default)]
pub struct Permissive<T>(pub T);

/// What a [`Permissive`] engine does differently, if anything. The methods
/// are those of [`PolicyEngine`].
pub trait Differs: fmt::Debug + Send + Sync {
    fn set_policy(&self, _policy: Option<&str>) {}

    fn check_tags(
        &self,
        _users: &[User],
        _by: TagGiver<'_>,
        _tags: &BTreeSet<String>,
    ) -> PluginResult<()> {
        Ok(())
    }

    fn auto_approved_routes(&self, _tailnet: TailnetView<'_>, _node: NodeId) -> Vec<IpNet> {
        Vec::new()
    }

    fn evaluate(&self, tailnet: TailnetView<'_>) -> Arc<dyn TailnetPolicy> {
        Arc::new(AllowAll::new(tailnet))
    }
}

impl Differs for () {}

impl<T: Differs> PolicyEngine for Permissive<T> {
    fn name(&self) -> &'static str {
        "permissive"
    }

    fn check(&self, _: &Ctx, _: Option<TailnetView<'_>>, _: &str) -> PluginResult<()> {
        Ok(())
    }

    fn set_policy(&self, _: &Ctx, policy: Option<&str>) -> PluginResult<()> {
        self.0.set_policy(policy);
        Ok(())
    }

    fn check_tags(
        &self,
        _: &Ctx,
        users: &[User],
        by: TagGiver<'_>,
        tags: &BTreeSet<String>,
    ) -> PluginResult<()> {
        self.0.check_tags(users, by, tags)
    }

    fn auto_approved_routes(
        &self,
        _: &Ctx,
        tailnet: TailnetView<'_>,
        node: NodeId,
    ) -> PluginResult<Vec<IpNet>> {
        Ok(self.0.auto_approved_routes(tailnet, node))
    }

    fn evaluate(&self, _: &Ctx, tailnet: TailnetView<'_>) -> PluginResult<Arc<dyn TailnetPolicy>> {
        Ok(self.0.evaluate(tailnet))
    }
}

fn ctx() -> Ctx {
    Ctx::start(RequestId(0))
}

static NO_ZONES: BTreeSet<String> = BTreeSet::new();

/// Two users, one with two nodes and one with one.
struct Tailnet {
    users: Vec<User>,
    nodes: Vec<Node>,
}

impl Tailnet {
    fn new() -> Self {
        let node = |id: u8, user: u64| Node {
            ipv4: Some([100, 64, 0, id].into()),
            created_at: SystemTime::UNIX_EPOCH,
            ..new_node(UserId(user), id).into_node(NodeId(u64::from(id)))
        };
        Self {
            users: vec![
                User::local(UserId(1), "alice"),
                User::local(UserId(2), "bob"),
            ],
            nodes: vec![node(1, 1), node(2, 1), node(3, 2)],
        }
    }

    fn view(&self) -> TailnetView<'_> {
        TailnetView {
            users: &self.users,
            nodes: &self.nodes,
            zones: &NO_ZONES,
        }
    }

    fn evaluate(&self, engine: &dyn PolicyEngine) -> Arc<dyn TailnetPolicy> {
        engine
            .evaluate(&ctx(), self.view())
            .expect("evaluating the policy in force")
    }

    /// What an answer says each node may see and let in.
    fn meaning(&self, answer: &dyn TailnetPolicy) -> Vec<(Vec<NodeId>, Vec<FilterRule>)> {
        let of = |node: &Node| {
            let mut peers = answer.visible_peers(node.id);
            peers.sort();
            (peers, answer.filter_for(node.id))
        };
        self.nodes.iter().map(of).collect()
    }

    /// What the policy in force means.
    fn in_force(&self, engine: &dyn PolicyEngine) -> Vec<(Vec<NodeId>, Vec<FilterRule>)> {
        self.meaning(&*self.evaluate(engine))
    }
}

fn set(engine: &dyn PolicyEngine, text: Option<&str>) {
    let set = engine.set_policy(&ctx(), text);
    set.unwrap_or_else(|e| panic!("setting {text:?}: {e}"));
}

/// A policy the engine does not accept is refused with a message for its
/// author, by the check and when it is set, and changes nothing.
pub async fn a_refused_policy_leaves_the_one_in_force(policies: Arc<dyn Policies>) {
    let (engine, tailnet) = (policies.engine(), Tailnet::new());
    for text in [None, Some(policies.open()), Some(policies.closed())] {
        set(engine, text);
        let before = tailnet.in_force(engine);
        for refusal in [
            engine.check(&ctx(), None, policies.refused()),
            engine.check(&ctx(), Some(tailnet.view()), policies.refused()),
            engine.set_policy(&ctx(), Some(policies.refused())),
        ] {
            assert!(
                matches!(refusal, Err(PluginError::Invalid(_))),
                "{refusal:?}"
            );
        }
        assert_eq!(tailnet.in_force(engine), before, "with {text:?} in force");
    }
}

/// Checking a policy that is accepted does not put it in force.
pub async fn checking_a_policy_applies_nothing(policies: Arc<dyn Policies>) {
    let (engine, tailnet) = (policies.engine(), Tailnet::new());
    set(engine, Some(policies.closed()));
    let closed = tailnet.in_force(engine);
    engine
        .check(&ctx(), Some(tailnet.view()), policies.open())
        .expect("checking a good policy");
    engine
        .check(&ctx(), None, policies.open())
        .expect("checking a good policy without a tailnet");
    assert_eq!(tailnet.in_force(engine), closed);
    set(engine, Some(policies.open()));
    assert_ne!(tailnet.in_force(engine), closed);
}

/// Without a policy the engine does what it did before the first one was
/// set, whichever came in between.
pub async fn removing_the_policy_brings_the_default_back(policies: Arc<dyn Policies>) {
    let (engine, tailnet) = (policies.engine(), Tailnet::new());
    let default = tailnet.in_force(engine);
    for text in [policies.open(), policies.closed()] {
        set(engine, Some(text));
        set(engine, None);
        assert_eq!(tailnet.in_force(engine), default, "after {text:?}");
    }
}

/// An answer is about the policy that was in force when it was asked for,
/// also after another is set: a map is never made from two policies.
pub async fn an_answer_does_not_change_once_given(policies: Arc<dyn Policies>) {
    let (engine, tailnet) = (policies.engine(), Tailnet::new());
    set(engine, Some(policies.open()));
    let answer = tailnet.evaluate(engine);
    let before = tailnet.meaning(&*answer);
    set(engine, Some(policies.closed()));
    let closed = tailnet.in_force(engine);
    assert_ne!(closed, before);
    assert_eq!(tailnet.meaning(&*answer), before);
}

/// An open policy shows each node all the others and never itself, a
/// closed one shows it none of another user, and the answer follows the tailnet.
pub async fn peers_are_the_other_nodes_of_the_tailnet(policies: Arc<dyn Policies>) {
    let (engine, mut tailnet) = (policies.engine(), Tailnet::new());
    let peers = |tailnet: &Tailnet| -> Vec<Vec<u64>> {
        let seen = tailnet.in_force(engine).into_iter();
        seen.map(|(peers, _)| peers.into_iter().map(|id| id.0).collect())
            .collect()
    };
    set(engine, Some(policies.open()));
    assert_eq!(peers(&tailnet), [[2, 3], [1, 3], [1, 2]]);
    let gone = tailnet.nodes.pop();
    assert_eq!(peers(&tailnet), [[2], [1]]);
    tailnet.nodes.extend(gone);
    set(engine, Some(policies.closed()));
    let closed = peers(&tailnet);
    assert!(
        !closed[0].contains(&3) && !closed[1].contains(&3),
        "{closed:?}"
    );
    assert_eq!(closed[2], [0; 0]);
}

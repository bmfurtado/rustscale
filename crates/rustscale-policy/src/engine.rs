//! The policy engine as a rustscale plugin.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};

use rustscale_plugin_api::{
    AllowAll, Ctx, PluginError, PluginResult, PolicyEngine, RouterRoutes, TagGiver, TailnetPolicy,
    TailnetView, tags_not_permitted,
};
use rustscale_types::{DerpMap, FilterRule, IpNet, NodeId, SshRule, User};

use crate::{Evaluation, Policy, PolicyNode, PolicyUser, Router, Tailnet};

/// The tailnet an [`Evaluation`] was computed for.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    users: Vec<PolicyUser>,
    nodes: Vec<PolicyNode>,
}

impl Snapshot {
    fn of(view: TailnetView<'_>) -> Self {
        Self {
            users: policy_users(view.users),
            nodes: view
                .nodes
                .iter()
                .map(|node| PolicyNode {
                    id: node.id.0,
                    user: node.user.map(|user| user.0),
                    tags: node.tags.clone(),
                    zone: node.zone.clone(),
                    ips: node
                        .ipv4
                        .map(IpAddr::V4)
                        .into_iter()
                        .chain(node.ipv6.map(IpAddr::V6))
                        .collect(),
                    // Only what the node both advertises and is approved
                    // for: an approval alone forwards nothing.
                    approved_routes: node.routes(),
                })
                .collect(),
        }
    }
}

/// A policy names a local user as `<name>@local` or `<name>@`, and a
/// user from an identity provider by email, or by issuer and subject
/// written out; never by a name they picked there.
fn policy_users(users: &[User]) -> Vec<PolicyUser> {
    users
        .iter()
        .map(|user| PolicyUser {
            id: user.id.0,
            name: match user.provider.is_local() {
                true => user.name.clone(),
                false => user.provider.to_string(),
            },
            // Only an address an identity provider vouched for names a
            // user. One an administrator noted on a local user is for
            // people to read.
            local: user.provider.is_local(),
            email: user.vouched_email().map(str::to_owned),
            role: user.role,
        })
        .collect()
}

/// What one policy means for one tailnet.
#[derive(Debug)]
struct InForce {
    policy: Arc<Policy>,
    evaluation: Evaluation,
}

impl TailnetPolicy for InForce {
    fn visible_peers(&self, node: NodeId) -> Vec<NodeId> {
        self.evaluation.peers(node.0).map(NodeId).collect()
    }

    fn filter_for(&self, node: NodeId) -> Vec<FilterRule> {
        self.evaluation.filter(node.0).to_vec()
    }

    fn ssh_rules_for(&self, node: NodeId) -> Vec<SshRule> {
        self.evaluation.ssh(node.0).to_vec()
    }

    fn peer_routes(&self, node: NodeId, routers: &[RouterRoutes]) -> BTreeMap<NodeId, Vec<IpNet>> {
        let routers: Vec<Router> = routers
            .iter()
            .map(|router| Router {
                id: router.node.0,
                serving: router.serving.clone(),
                standby: router.standby.clone(),
            })
            .collect();
        self.evaluation
            .peer_routes(node.0, &routers)
            .into_iter()
            .map(|(peer, routes)| (NodeId(peer), routes))
            .collect()
    }

    fn attributes(&self, node: NodeId) -> Option<&BTreeSet<String>> {
        self.evaluation.attributes().get(&node.0)
    }

    fn derp_map(&self, configured: DerpMap) -> DerpMap {
        self.policy.relays.apply(configured)
    }
}

/// Nodes reach nothing, see no peers and are told of no routes.
#[derive(Debug)]
struct Nothing;

impl TailnetPolicy for Nothing {
    fn visible_peers(&self, _node: NodeId) -> Vec<NodeId> {
        Vec::new()
    }

    fn filter_for(&self, _node: NodeId) -> Vec<FilterRule> {
        Vec::new()
    }

    fn peer_routes(&self, _: NodeId, _: &[RouterRoutes]) -> BTreeMap<NodeId, Vec<IpNet>> {
        BTreeMap::new()
    }
}

/// An evaluation and the tailnet it was computed from.
#[derive(Debug)]
struct Cached {
    snapshot: Snapshot,
    in_force: Arc<InForce>,
}

/// What nodes may do while no policy has been set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DefaultPolicy {
    /// Every node may reach every other.
    #[default]
    AllowAll,
    /// Nodes reach nothing and see no peers.
    DenyAll,
}

/// Enforces a Tailscale policy file's `acls` and `grants`.
///
/// With no policy set, the [`DefaultPolicy`] applies. Once one is set,
/// only what it accepts is allowed, whatever the default.
#[derive(Debug, Default)]
pub struct AclPolicyEngine {
    default: DefaultPolicy,
    policy: RwLock<Option<Arc<Policy>>>,
    /// The last evaluation. Most changes to the tailnet, such as a node's
    /// new endpoint, leave everything a policy goes by as it was.
    cache: Mutex<Option<Cached>>,
}

impl AclPolicyEngine {
    /// An engine with no policy, allowing everything until one is set.
    pub fn new() -> Self {
        Self::default()
    }

    /// An engine with no policy, where `default` applies until one is set.
    pub fn with_default(default: DefaultPolicy) -> Self {
        Self {
            default,
            ..Self::default()
        }
    }

    fn policy(&self) -> Option<Arc<Policy>> {
        // Each lock guards a plain value swap, so a poisoned one still
        // holds a whole value.
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

fn parse(text: &str) -> PluginResult<Policy> {
    let policy = Policy::parse(text).map_err(|e| PluginError::Invalid(e.to_string()))?;
    Ok(policy)
}

impl PolicyEngine for AclPolicyEngine {
    fn name(&self) -> &'static str {
        "acl"
    }

    fn check(&self, _ctx: &Ctx, view: Option<TailnetView<'_>>, text: &str) -> PluginResult<()> {
        // As for a tag nobody defined: a rule for it would silently mean
        // nothing. Asked first, and of a policy that is refused if new but
        // kept in force if stored too, since a zone is deleted only if this
        // has nothing against it.
        if let Some(view) = view
            && let Ok((policy, _)) = Policy::parse_stored(text)
            && let Some(zone) = policy.zones().difference(view.zones).next()
        {
            return Err(PluginError::Invalid(format!(
                "zone not found: \"zone:{zone}\" (create it with `rustscale zones create`)"
            )));
        }
        let policy = parse(text)?;
        let failed = |e: crate::TestsFailed| PluginError::Invalid(e.to_string());
        match view {
            Some(view) => {
                let snapshot = Snapshot::of(view);
                policy
                    .run_all_tests(Tailnet {
                        users: &snapshot.users,
                        nodes: &snapshot.nodes,
                    })
                    .map_err(failed)
            }
            // Away from a server the tests run in a tailnet made up from
            // the policy itself, unless that cannot answer them.
            None if policy.tests_depend_on_zones() => Ok(()),
            None => {
                let (users, nodes) = policy.stand_in_tailnet();
                policy
                    .run_all_tests(Tailnet {
                        users: &users,
                        nodes: &nodes,
                    })
                    .map_err(failed)
            }
        }
    }

    fn set_policy(&self, _ctx: &Ctx, text: Option<&str>) -> PluginResult<()> {
        // What `check` refuses never gets here as a new policy. A policy
        // stored by a version that knew fewer of Tailscale's refusals
        // does, and keeps working, or upgrading would stop the server.
        let policy = match text {
            Some(text) => {
                let (policy, notes) =
                    Policy::parse_stored(text).map_err(|e| PluginError::Invalid(e.to_string()))?;
                for note in notes {
                    tracing::warn!(
                        "the policy in force has an entry that is refused in a new policy; \
                         correct it with `rustscale policy set`: {note}"
                    );
                }
                if policy.states_no_access_rules() {
                    tracing::warn!(
                        "the policy in force has neither acls nor grants: everything in \
                         the tailnet may reach everything; add \"acls\": [] to it to \
                         allow nothing"
                    );
                }
                Some(Arc::new(policy))
            }
            None => None,
        };
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
        Ok(())
    }

    fn check_tags(
        &self,
        _ctx: &Ctx,
        users: &[User],
        by: TagGiver<'_>,
        tags: &BTreeSet<String>,
    ) -> PluginResult<()> {
        let Some(policy) = self.policy() else {
            // Without a policy nothing defines tags, so nothing refuses
            // one, except to someone who gives only what they hold.
            return match by {
                TagGiver::Holding(held) if !tags.is_subset(held) => {
                    Err(tags_not_permitted(tags.difference(held)))
                }
                _ => Ok(()),
            };
        };
        let checked = match by {
            TagGiver::Admin => policy.check_tags(&policy_users(users), None, tags),
            TagGiver::User(id) => policy.check_tags(&policy_users(users), Some(id.0), tags),
            TagGiver::Holding(held) => policy.check_tags_held(held, tags),
        };
        checked.map_err(|e| PluginError::Invalid(e.to_string()))
    }

    fn evaluate(&self, _ctx: &Ctx, view: TailnetView<'_>) -> PluginResult<Arc<dyn TailnetPolicy>> {
        let Some(policy) = self.policy() else {
            return Ok(match self.default {
                DefaultPolicy::AllowAll => Arc::new(AllowAll::new(view)),
                DefaultPolicy::DenyAll => Arc::new(Nothing),
            });
        };
        let snapshot = Snapshot::of(view);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = &*cache
            && Arc::ptr_eq(&cached.in_force.policy, &policy)
            && cached.snapshot == snapshot
        {
            return Ok(Arc::clone(&cached.in_force) as _);
        }
        let evaluation = policy.evaluate(Tailnet {
            users: &snapshot.users,
            nodes: &snapshot.nodes,
        });
        let in_force = Arc::new(InForce { policy, evaluation });
        *cache = Some(Cached {
            snapshot,
            in_force: Arc::clone(&in_force),
        });
        Ok(in_force)
    }

    fn auto_approved_routes(
        &self,
        _ctx: &Ctx,
        view: TailnetView<'_>,
        node: NodeId,
    ) -> PluginResult<Vec<IpNet>> {
        // Without a policy there are no `autoApprovers`, whatever the
        // default lets nodes reach.
        let Some(policy) = self.policy() else {
            return Ok(Vec::new());
        };
        let Some(advertised) = view
            .nodes
            .iter()
            .find(|n| n.id == node)
            .map(|n| n.advertised_routes())
            .filter(|routes| !routes.is_empty())
        else {
            return Ok(Vec::new());
        };
        let snapshot = Snapshot::of(view);
        let tailnet = Tailnet {
            users: &snapshot.users,
            nodes: &snapshot.nodes,
        };
        let Some(device) = snapshot.nodes.iter().find(|n| n.id == node.0) else {
            return Ok(Vec::new());
        };
        Ok(advertised
            .into_iter()
            .filter(|route| policy.auto_approves(tailnet, device, *route))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use rustscale_plugin_api::testing::policy_engine::Policies;
    use std::time::SystemTime;

    use rustscale_types::{MachineKey, Node, NodeKey, User, UserId};

    use super::*;

    fn ctx() -> Ctx {
        Ctx::start(rustscale_plugin_api::RequestId(0))
    }

    static NO_ZONES: BTreeSet<String> = BTreeSet::new();

    fn node(id: u8, user: u64, tags: &[&str]) -> Node {
        Node {
            id: NodeId(u64::from(id)),
            user: Some(UserId(user)),
            hostname: format!("node-{id}"),
            given_name: format!("node-{id}"),
            zone: None,
            machine_key: MachineKey::from_bytes([id; 32]),
            node_key: NodeKey::from_bytes([id; 32]),
            disco_key: None,
            ipv4: Some([100, 64, 0, id].into()),
            ipv6: Some([0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, u16::from(id)].into()),
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            endpoints: Vec::new(),
            hostinfo: None,
            ephemeral: false,
            created_at: SystemTime::UNIX_EPOCH,
            key_expiry: None,
            paused_key_expiry: None,
            approved_routes: Vec::new(),
            name_chosen: false,
            tags_given: false,
            approved: true,
            cap_version: None,
            last_seen: None,
        }
    }

    impl Policies for AclPolicyEngine {
        fn engine(&self) -> &dyn PolicyEngine {
            self
        }

        fn open(&self) -> &str {
            r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#
        }

        fn closed(&self) -> &str {
            r#"{"acls": []}"#
        }

        fn refused(&self) -> &str {
            r#"{"acls": [{"action": "accept", "src": ["nobody@"], "dst": 5}]}"#
        }
    }

    rustscale_plugin_api::policy_engine_tests!(Arc::new(AclPolicyEngine::new()));

    fn users() -> Vec<User> {
        vec![
            User::local(UserId(1), "alice"),
            User::local(UserId(2), "bob@example.com"),
        ]
    }

    const POLICY: &str = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [
            {"action": "accept", "src": ["alice@"], "dst": ["tag:web:443"]},
            {"action": "accept", "src": ["bob@example.com"], "dst": ["tag:web:80"]},
        ],
    }"#;

    fn peers(engine: &AclPolicyEngine, view: TailnetView<'_>, node: u64) -> Vec<u64> {
        let peers = engine
            .evaluate(&ctx(), view)
            .unwrap()
            .visible_peers(NodeId(node));
        peers.into_iter().map(|id| id.0).collect()
    }

    fn sources(engine: &AclPolicyEngine, view: TailnetView<'_>, node: u64) -> Vec<Vec<String>> {
        let rules = engine
            .evaluate(&ctx(), view)
            .unwrap()
            .filter_for(NodeId(node));
        rules.into_iter().map(|rule| rule.src_ips).collect()
    }

    #[test]
    fn without_a_policy_everyone_reaches_everyone() {
        let (users, nodes) = (users(), [node(1, 1, &[]), node(2, 2, &[]), node(3, 1, &[])]);
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &NO_ZONES,
        };
        let engine = AclPolicyEngine::new();
        assert_eq!(peers(&engine, view, 2), [1, 3]);
        assert_eq!(
            engine.evaluate(&ctx(), view).unwrap().filter_for(NodeId(2)),
            [FilterRule::allow_all()]
        );

        // The same again after a policy was set and then removed.
        engine.set_policy(&ctx(), Some(POLICY)).unwrap();
        assert!(peers(&engine, view, 2).is_empty());
        engine.set_policy(&ctx(), None).unwrap();
        assert_eq!(peers(&engine, view, 2), [1, 3]);
    }

    #[test]
    fn a_deny_all_default_applies_only_while_no_policy_is_set() {
        let (users, nodes) = (users(), [node(1, 1, &[]), node(3, 1, &["tag:web"])]);
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &NO_ZONES,
        };
        let engine = AclPolicyEngine::with_default(DefaultPolicy::DenyAll);
        assert!(peers(&engine, view, 3).is_empty());
        assert!(
            engine
                .evaluate(&ctx(), view)
                .unwrap()
                .filter_for(NodeId(3))
                .is_empty()
        );

        // A policy is enforced as written, not narrowed by the default.
        engine.set_policy(&ctx(), Some(POLICY)).unwrap();
        assert_eq!(peers(&engine, view, 3), [1]);
        assert_eq!(
            sources(&engine, view, 3),
            [["100.64.0.1", "fd7a:115c:a1e0::1"]]
        );

        // A refused policy does not bring the default back either.
        assert!(engine.set_policy(&ctx(), Some("{")).is_err());
        assert_eq!(peers(&engine, view, 3), [1]);

        engine.set_policy(&ctx(), None).unwrap();
        assert!(peers(&engine, view, 3).is_empty());
    }

    #[test]
    fn tags_must_be_defined_by_the_policy_in_force() {
        let tags = |names: &[&str]| -> BTreeSet<String> {
            names.iter().map(|t| (*t).to_owned()).collect()
        };
        let engine = AclPolicyEngine::with_default(DefaultPolicy::DenyAll);
        // No policy defines tags, so none is refused, whatever the default.
        engine
            .check_tags(&ctx(), &[], TagGiver::Admin, &tags(&["tag:anything"]))
            .unwrap();

        engine.set_policy(&ctx(), Some(POLICY)).unwrap();
        engine
            .check_tags(&ctx(), &[], TagGiver::Admin, &tags(&[]))
            .unwrap();
        engine
            .check_tags(&ctx(), &[], TagGiver::Admin, &tags(&["tag:web"]))
            .unwrap();
        let err = engine
            .check_tags(&ctx(), &[], TagGiver::Admin, &tags(&["tag:web", "tag:db"]))
            .unwrap_err();
        assert!(
            matches!(&err, PluginError::Invalid(m) if m == "tag:db is not defined in the policy's tagOwners"),
            "{err}"
        );

        // The answer follows the policy as it is replaced.
        engine
            .set_policy(&ctx(), Some(r#"{"tagOwners": {"tag:db": []}, "acls": []}"#))
            .unwrap();
        engine
            .check_tags(&ctx(), &[], TagGiver::Admin, &tags(&["tag:db"]))
            .unwrap();
        assert!(
            engine
                .check_tags(&ctx(), &[], TagGiver::Admin, &tags(&["tag:web"]))
                .is_err()
        );
    }

    #[test]
    fn tags_are_checked_against_who_asks_and_their_role_today() {
        use rustscale_types::Role;

        let engine = AclPolicyEngine::new();
        let web = BTreeSet::from(["tag:web".to_owned()]);
        let mut users = users();
        let (alice, bob) = (TagGiver::User(UserId(1)), TagGiver::User(UserId(2)));
        let ask = |users: &[User], by| engine.check_tags(&ctx(), users, by, &web);

        // Without a policy nobody is refused anything.
        ask(&users, bob).unwrap();

        // `POLICY` gives the tag to alice alone.
        engine.set_policy(&ctx(), Some(POLICY)).unwrap();
        ask(&users, TagGiver::Admin).unwrap();
        ask(&users, alice).unwrap();
        let err = ask(&users, bob).unwrap_err();
        assert!(
            matches!(&err, PluginError::Invalid(m) if m == "requested tags [tag:web] are invalid or not permitted"),
            "{err}"
        );
        // A user who no longer exists hands out nothing.
        assert!(ask(&users[1..], alice).is_err());

        // A role that applies any tag does, for as long as it is held.
        users[1].role = Role::NetworkAdmin;
        ask(&users, bob).unwrap();
        users[1].role = Role::ItAdmin;
        assert!(ask(&users, bob).is_err());

        // A user from an identity provider owns what names their e-mail,
        // never what names the name they chose there.
        let mut posing = User::local(UserId(3), "alice");
        posing.provider = rustscale_types::ProviderIdentity::new("https://idp.example", "sub-3");
        posing.email = Some("mallory@example.com".into());
        users.push(posing);
        assert!(ask(&users, TagGiver::User(UserId(3))).is_err());
        ask(&users, alice).unwrap();
    }

    #[test]
    fn a_tag_is_given_only_by_its_owners() {
        let tags = |names: &[&str]| -> BTreeSet<String> {
            names.iter().map(|t| (*t).to_owned()).collect()
        };
        let users = users();
        let engine = AclPolicyEngine::new();
        let may = |user: u64, wanted: &[&str]| {
            engine.check_tags(&ctx(), &users, TagGiver::User(UserId(user)), &tags(wanted))
        };
        engine
            .set_policy(
                &ctx(),
                Some(
                    r#"{
                        "groups": {"group:ops": ["bob@example.com"]},
                        "tagOwners": {
                            "tag:web": ["alice@"],
                            "tag:db": ["group:ops"],
                            "tag:any": ["autogroup:member"],
                            "tag:child": ["tag:web"],
                            "tag:nobodys": [],
                            "tag:admins": ["autogroup:admin"],
                            "tag:shared": ["autogroup:tagged"],
                        },
                        "acls": [],
                    }"#,
                ),
            )
            .unwrap();
        // By name, through a group, and as any member of the tailnet.
        may(1, &["tag:web", "tag:any"]).unwrap();
        may(2, &["tag:db", "tag:any"]).unwrap();
        // Every tag refused is named, one that is not defined among
        // them, and one is enough to refuse.
        let err = may(2, &["tag:any", "tag:web", "tag:nobodys", "tag:undefined"]).unwrap_err();
        assert!(
            matches!(&err, PluginError::Invalid(m) if m == "requested tags [tag:nobodys tag:undefined tag:web] are invalid or not permitted"),
            "{err}"
        );
        assert!(may(1, &["tag:db"]).is_err());
        assert!(may(1, &["tag:admins"]).is_err());
        // Someone the tailnet does not know owns nothing.
        assert!(may(9, &["tag:web"]).is_err());
        assert!(may(9, &["tag:any"]).is_err());
        // Owning a tag does not give the tags that tag owns.
        assert!(may(1, &["tag:child"]).is_err());
        assert!(may(1, &["tag:shared"]).is_err());
        // Whoever holds a tag gives what it owns, and what every tag of
        // the policy owns. A tag that is not defined is none of them.
        let holding = |held: &[&str], wanted: &[&str]| {
            engine.check_tags(
                &ctx(),
                &users,
                TagGiver::Holding(&tags(held)),
                &tags(wanted),
            )
        };
        holding(&["tag:web"], &["tag:web", "tag:child", "tag:shared"]).unwrap();
        holding(&["tag:db"], &["tag:shared"]).unwrap();
        assert!(holding(&["tag:db"], &["tag:child"]).is_err());
        assert!(holding(&["tag:undefined"], &["tag:shared"]).is_err());
        assert!(holding(&[], &["tag:shared"]).is_err());
        // The administrator is told which tag is not defined.
        let err = engine
            .check_tags(&ctx(), &users, TagGiver::Admin, &tags(&["tag:undefined"]))
            .unwrap_err();
        assert!(
            matches!(&err, PluginError::Invalid(m) if m == "tag:undefined is not defined in the policy's tagOwners"),
            "{err}"
        );
        // Asking for nothing is refused nobody.
        may(9, &[]).unwrap();
    }

    #[test]
    fn users_are_matched_by_name_and_tagged_nodes_by_tag() {
        let (users, nodes) = (
            users(),
            [node(1, 1, &[]), node(2, 2, &[]), node(3, 1, &["tag:web"])],
        );
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &NO_ZONES,
        };
        let engine = AclPolicyEngine::new();
        engine.set_policy(&ctx(), Some(POLICY)).unwrap();

        assert_eq!(
            sources(&engine, view, 3),
            [
                ["100.64.0.1", "fd7a:115c:a1e0::1"],
                ["100.64.0.2", "fd7a:115c:a1e0::2"]
            ]
        );
        assert_eq!(peers(&engine, view, 3), [1, 2]);
        assert_eq!(peers(&engine, view, 1), [3]);
        assert!(sources(&engine, view, 1).is_empty());
        // A node the tailnet does not contain is told nothing.
        assert!(sources(&engine, view, 9).is_empty());
        assert!(peers(&engine, view, 9).is_empty());
    }

    #[test]
    fn a_provider_user_is_named_by_email_never_by_a_chosen_name() {
        // Both come from an identity provider. One picked the name the
        // policy gives rights to; the other has the email it names.
        let mut posing = User::local(UserId(1), "alice");
        posing.provider = rustscale_types::ProviderIdentity::new("https://idp.example", "sub-1");
        let mut bob = User::local(UserId(2), "bob");
        bob.provider = rustscale_types::ProviderIdentity::new("https://idp.example", "sub-2");
        bob.email = Some("bob@example.com".into());
        let users = [posing, bob];
        let nodes = [node(1, 1, &[]), node(2, 2, &[]), node(3, 1, &["tag:web"])];
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &NO_ZONES,
        };
        let engine = AclPolicyEngine::new();
        engine.set_policy(&ctx(), Some(POLICY)).unwrap();
        assert_eq!(peers(&engine, view, 3), [2]);
        assert!(peers(&engine, view, 1).is_empty());
    }

    #[test]
    fn an_address_noted_on_a_local_user_does_not_name_them() {
        // The policy gives rights to bob@example.com. An administrator
        // wrote that address on a local user; the provider says it of
        // another.
        let mut local = User::local(UserId(1), "robert");
        local.email = Some("bob@example.com".into());
        let mut bob = User::local(UserId(2), "bob");
        bob.provider = rustscale_types::ProviderIdentity::new("https://idp.example", "sub-2");
        bob.email = Some("bob@example.com".into());
        let nodes = [node(1, 1, &[]), node(2, 2, &[]), node(3, 1, &["tag:web"])];
        let engine = AclPolicyEngine::new();
        engine.set_policy(&ctx(), Some(POLICY)).unwrap();

        // The provider's user is still the one named, unambiguously.
        let users = [local.clone(), bob];
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &NO_ZONES,
        };
        assert_eq!(peers(&engine, view, 3), [2]);
        assert!(peers(&engine, view, 1).is_empty());
        // Alone, the local user is not named by the address at all.
        let users = [local];
        let nodes = [node(1, 1, &[]), node(3, 1, &["tag:web"])];
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &NO_ZONES,
        };
        assert!(peers(&engine, view, 3).is_empty());
        assert!(sources(&engine, view, 3).is_empty());
        // Nothing the policy is judged by holds the address: not user
        // aliases, and not the SSH logins made from a user's address.
        let seen = policy_users(&users);
        assert_eq!((&*seen[0].name, &seen[0].email), ("robert", &None));
    }

    #[test]
    fn logging_in_with_an_address_that_is_a_local_name_takes_nothing_from_that_user() {
        // The policy names a local user who is called like an address.
        let policy = r#"{"acls": [{"action": "accept",
            "src": ["alice@example.com"], "dst": ["tag:web:*"]}],
            "tagOwners": {"tag:web": []}}"#;
        let local = User::local(UserId(1), "alice@example.com");
        let mut provider = User::local(UserId(2), "alice");
        provider.provider = rustscale_types::ProviderIdentity::new("https://idp.example", "sub-1");
        provider.email = Some("alice@example.com".into());
        let users = [local, provider];
        let nodes = [node(1, 1, &[]), node(2, 2, &[]), node(3, 1, &["tag:web"])];
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &NO_ZONES,
        };
        let engine = AclPolicyEngine::new();
        engine.set_policy(&ctx(), Some(policy)).unwrap();
        // The local user keeps the rule; the login gains nothing from it.
        assert_eq!(peers(&engine, view, 3), [1]);
        assert!(peers(&engine, view, 2).is_empty());
    }

    #[test]
    fn a_local_user_is_named_with_or_without_local() {
        let from = |source: &str| {
            let engine = AclPolicyEngine::new();
            let policy = format!(
                r#"{{"groups": {{"group:g": ["{source}"]}},
                    "tagOwners": {{"tag:web": ["{source}"]}},
                    "acls": [{{"action": "accept", "src": ["group:g"], "dst": ["tag:web:*"]}}]}}"#
            );
            engine.set_policy(&ctx(), Some(&policy)).unwrap();
            engine
        };
        let seen_by_web = |source: &str, users: &[User]| {
            let nodes = [node(1, 1, &[]), node(2, 2, &[]), node(3, 1, &["tag:web"])];
            let nodes: &[Node] = &nodes;
            let engine = from(source);
            for user in users {
                let owns = engine.check_tags(
                    &ctx(),
                    users,
                    TagGiver::User(user.id),
                    &BTreeSet::from(["tag:web".to_owned()]),
                );
                let reaches = peers(
                    &engine,
                    TailnetView {
                        users,
                        nodes,
                        zones: &BTreeSet::new(),
                    },
                    3,
                );
                assert_eq!(owns.is_ok(), reaches.contains(&user.id.0), "{source}");
            }
            peers(
                &engine,
                TailnetView {
                    users,
                    nodes,
                    zones: &BTreeSet::new(),
                },
                3,
            )
        };
        let alice = User::local(UserId(1), "alice");
        let mut posing = User::local(UserId(2), "alice");
        posing.provider = rustscale_types::ProviderIdentity::new("https://idp.example", "sub-2");
        posing.email = Some("alice@local".into());

        // The same user either way, and never whoever a provider says has
        // that address.
        let users = [alice.clone(), posing.clone()];
        assert_eq!(seen_by_web("alice@", &users), [1]);
        assert_eq!(seen_by_web("alice@local", &users), [1]);
        let users = [User::local(UserId(1), "bob"), posing];
        assert!(seen_by_web("alice@local", &users).is_empty());
        // Everyone in the domain is no owner, and in a group nobody.
        let engine = AclPolicyEngine::new();
        let owner = r#"{"tagOwners": {"tag:web": ["user:*@local@"]}}"#;
        assert!(engine.set_policy(&ctx(), Some(owner)).is_err());
        let member = r#"{"groups": {"group:g": ["user:*@local@"]}, "tagOwners": {"tag:web": []},
            "acls": [{"action": "accept", "src": ["group:g"], "dst": ["tag:web:*"]}]}"#;
        engine.set_policy(&ctx(), Some(member)).unwrap();
        let nodes = [node(1, 1, &[]), node(2, 2, &[]), node(3, 1, &["tag:web"])];
        let (users, nodes): (&[User], &[Node]) = (&users, &nodes);
        assert!(
            peers(
                &engine,
                TailnetView {
                    users,
                    nodes,
                    zones: &BTreeSet::new()
                },
                3
            )
            .is_empty()
        );

        // From before names were limited: a user called what alice is
        // known by. Alone, the policy that names them still does. With
        // alice there, the name fits two users and means neither.
        let old = User::local(UserId(2), "alice@local");
        let users = [User::local(UserId(1), "bob"), old.clone()];
        assert_eq!(seen_by_web("alice@local", &users), [2]);
        let users = [alice, old];
        assert!(seen_by_web("alice@local", &users).is_empty());
        assert_eq!(seen_by_web("alice@", &users), [1]);
    }

    #[test]
    fn a_policy_names_the_devices_in_a_dns_zone() {
        let in_zone = |id, zone: &str, tags: &[&str]| Node {
            zone: Some(zone.into()),
            ..node(id, u64::from(id), tags)
        };
        let users = [1, 2, 3, 4].map(|id| User::local(UserId(id), format!("user{id}")));
        let mut nodes = [
            in_zone(1, "lisbon", &[]),
            in_zone(2, "lisbon", &["tag:web"]),
            in_zone(3, "porto", &[]),
            node(4, 4, &[]),
        ];
        let zones = BTreeSet::from(["lisbon".to_owned(), "porto".to_owned()]);
        let engine = AclPolicyEngine::new();
        let reached = |engine: &AclPolicyEngine, rules: &str, nodes: &[Node]| {
            let text = format!(r#"{{"tagOwners": {{"tag:web": []}}, {rules}}}"#);
            let view = TailnetView {
                users: &users,
                nodes,
                zones: &zones,
            };
            engine.check(&ctx(), Some(view), &text).unwrap();
            engine.set_policy(&ctx(), Some(&text)).unwrap();
            [1, 2, 3, 4].map(|id| peers(engine, view, id))
        };

        // As a source and as a destination, tagged devices included.
        let to_porto =
            r#""acls": [{"action": "accept", "src": ["zone:lisbon"], "dst": ["zone:porto:22"]}]"#;
        let expected = [vec![3], vec![3], vec![1, 2], vec![]];
        assert_eq!(reached(&engine, to_porto, &nodes), expected);
        let grant = r#""grants": [{"src": ["zone:lisbon"], "dst": ["zone:porto"], "ip": ["22"]}]"#;
        assert_eq!(reached(&engine, grant, &nodes), expected);
        let within =
            r#""acls": [{"action": "accept", "src": ["zone:lisbon"], "dst": ["zone:lisbon:*"]}]"#;
        assert_eq!(
            reached(&engine, within, &nodes),
            [vec![2], vec![1], vec![], vec![]]
        );

        // A device that moves takes its access from its new zone.
        nodes[3].zone = Some("lisbon".into());
        nodes[0].zone = None;
        assert_eq!(
            reached(&engine, to_porto, &nodes),
            [vec![], vec![3], vec![2, 4], vec![3]]
        );

        // The policy's own tests name zones too, and so do attributes.
        let tested = r#""nodeAttrs": [{"target": ["zone:lisbon"], "attr": ["example-attr"]}],
            "acls": [{"action": "accept", "src": ["zone:lisbon"], "dst": ["zone:porto:22"]}],
            "tests": [{"src": "zone:lisbon", "accept": ["zone:porto:22"], "deny": ["zone:porto:80"]}]"#;
        reached(&engine, tested, &nodes);
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &zones,
        };
        let in_force = engine.evaluate(&ctx(), view).unwrap();
        let has = |id| {
            let attributes = in_force.attributes(NodeId(id));
            attributes.is_some_and(|all| all.contains("example-attr"))
        };
        assert_eq!([1, 2, 3, 4].map(has), [false, true, false, true]);
    }

    #[test]
    fn tests_about_dns_zones_are_left_to_the_server() {
        let engine = AclPolicyEngine::new();
        let zones = BTreeSet::from(["lisbon".to_owned()]);
        let users = [User::local(UserId(1), "alice")];
        let check = |tags: &[&str], rules: &str| {
            let device = Node {
                zone: Some("lisbon".into()),
                ..node(1, 1, tags)
            };
            let view = TailnetView {
                users: &users,
                nodes: &[device, node(2, 2, &["tag:web"])],
                zones: &zones,
            };
            let text = format!(r#"{{"tagOwners": {{"tag:web": [], "tag:nas": []}}, {rules}}}"#);
            [None, Some(view)].map(|view| engine.check(&ctx(), view, &text).is_ok())
        };
        // Whose devices are in the zone decides each of these.
        let people = r#""acls": [{"action": "accept", "src": ["autogroup:member"],
            "dst": ["tag:web:22"]}], "tests": [{"src": "zone:lisbon", "accept": ["tag:web:22"]}]"#;
        assert_eq!(check(&[], people), [true, true]);
        assert_eq!(check(&["tag:nas"], people), [true, false]);
        let alice = r#""acls": [{"action": "accept", "src": ["zone:lisbon"],
            "dst": ["tag:web:22"]}], "tests": [{"src": "alice@", "accept": ["tag:web:22"]}]"#;
        assert_eq!(check(&[], alice), [true, true]);
        let ssh = r#""ssh": [{"action": "accept", "src": ["zone:lisbon"], "dst": ["tag:web"],
            "users": ["root"]}], "sshTests": [{"src": "alice@", "dst": ["tag:web"], "accept": ["root"]}]"#;
        assert_eq!(check(&[], ssh), [true, true]);

        let own = r#""acls": [{"action": "accept", "src": ["*"], "dst": ["autogroup:self-zone:22"]}],
            "tests": [{"src": "alice@", "deny": ["tag:web:22"]}, {"src": "alice@", "accept": ["alice@:22"]}]"#;
        assert_eq!(check(&[], own), [true, true]);

        // Attributes give no access, so the tests still run.
        let wrong = r#""nodeAttrs": [{"target": ["zone:lisbon"], "attr": ["example-attr"]}],
            "acls": [], "tests": [{"src": "alice@", "accept": ["tag:web:22"]}]"#;
        assert_eq!(check(&[], wrong), [false, false]);
    }

    #[test]
    fn a_rule_to_the_sources_own_zone_opens_each_zone_to_itself() {
        let in_zone = |id, zone: &str, tags: &[&str]| Node {
            zone: Some(zone.into()),
            ..node(id, u64::from(id), tags)
        };
        let users = [1, 2, 3, 4, 5, 6].map(|id| User::local(UserId(id), format!("user{id}")));
        let mut nodes = [
            in_zone(1, "lisbon", &[]),
            in_zone(2, "lisbon", &["tag:web"]),
            in_zone(3, "porto", &[]),
            in_zone(4, "porto", &["tag:web"]),
            node(5, 5, &[]),
            node(6, 6, &["tag:web"]),
        ];
        let zones = BTreeSet::from(["lisbon".to_owned(), "porto".to_owned()]);
        let engine = AclPolicyEngine::new();
        let reached = |rules: &str, nodes: &[Node]| {
            let text = format!(r#"{{"tagOwners": {{"tag:web": []}}, {rules}}}"#);
            let view = TailnetView {
                users: &users,
                nodes,
                zones: &zones,
            };
            engine.check(&ctx(), Some(view), &text).unwrap();
            engine.set_policy(&ctx(), Some(&text)).unwrap();
            [1, 2, 3, 4, 5, 6].map(|id| peers(&engine, view, id))
        };

        // The two devices in no zone do not reach each other.
        let each_site = [vec![2], vec![1], vec![4], vec![3], vec![], vec![]];
        let acl =
            r#""acls": [{"action": "accept", "src": ["*"], "dst": ["autogroup:self-zone:*"]}]"#;
        assert_eq!(reached(acl, &nodes), each_site);
        let grant = r#""grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self-zone"],
            "app": {"example.com/cap/a": [{}]}, "ip": ["22"]}]"#;
        assert_eq!(reached(grant, &nodes), each_site);
        // Who the sources leave out reaches nothing by it, and what
        // stands beside it is open to all sources as before.
        let from_lisbon = r#""acls": [{"action": "accept", "src": ["zone:lisbon"],
            "dst": ["autogroup:self-zone:*"]}]"#;
        assert_eq!(
            reached(from_lisbon, &nodes),
            [vec![2], vec![1], vec![], vec![], vec![], vec![]]
        );
        let beside = r#""grants": [{"src": ["zone:lisbon", "zone:porto"],
            "dst": ["autogroup:self-zone", "user5@"], "ip": ["22"]}]"#;
        assert_eq!(
            reached(beside, &nodes),
            [
                vec![2, 5],
                vec![1, 5],
                vec![4, 5],
                vec![3, 5],
                vec![1, 2, 3, 4],
                vec![]
            ]
        );

        // The packet filter keeps the zones apart too.
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &zones,
        };
        reached(acl, &nodes);
        assert_eq!(
            sources(&engine, view, 4).concat()[..2],
            ["100.64.0.3", "100.64.0.4"]
        );
        // The policy's own tests can hold it to that.
        let tested = format!(
            r#"{acl}, "tests": [{{"src": "user1@", "accept": ["100.64.0.2:22"],
                "deny": ["100.64.0.4:22"]}}]"#
        );
        reached(&tested, &nodes);

        // A new zone needs no new rule.
        nodes[4].zone = Some("faro".into());
        nodes[5].zone = Some("faro".into());
        assert_eq!(reached(acl, &nodes)[4..], [vec![6], vec![5]]);
    }

    #[test]
    fn the_sources_own_zone_is_a_destination_alone() {
        let engine = AclPolicyEngine::new();
        for rules in [
            r#""acls": [{"action": "accept", "src": ["autogroup:self-zone"], "dst": ["*:*"]}]"#,
            r#""grants": [{"src": ["autogroup:self-zone"], "dst": ["*"], "ip": ["*"]}]"#,
            r#""nodeAttrs": [{"target": ["autogroup:self-zone"], "attr": ["example-attr"]}]"#,
            r#""tagOwners": {"tag:web": ["autogroup:self-zone"]}"#,
            r#""tests": [{"src": "autogroup:self-zone", "deny": ["100.64.0.1:22"]}]"#,
        ] {
            match engine.check(&ctx(), None, &format!("{{{rules}}}")) {
                Err(PluginError::Invalid(reason)) => {
                    assert!(reason.contains("autogroup:self-zone"), "{rules}: {reason}");
                }
                other => panic!("{rules}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_policy_that_names_an_unknown_dns_zone_is_refused() {
        let engine = AclPolicyEngine::new();
        let zones = BTreeSet::from(["lisbon".to_owned()]);
        let refused = |rules: &str| {
            let view = TailnetView {
                users: &[],
                nodes: &[],
                zones: &zones,
            };
            let text = format!("{{{rules}}}");
            match engine.check(&ctx(), Some(view), &text) {
                Err(PluginError::Invalid(reason)) => reason,
                other => panic!("{rules}: {other:?}"),
            }
        };
        let accept = |src: &str, dst: &str| {
            format!(r#""acls": [{{"action": "accept", "src": ["{src}"], "dst": ["{dst}:*"]}}]"#)
        };
        for rules in [
            accept("zone:porto", "zone:lisbon"),
            accept("zone:lisbon", "zone:porto"),
            r#""grants": [{"src": ["*"], "dst": ["zone:porto"], "ip": ["*"]}]"#.to_owned(),
            r#""nodeAttrs": [{"target": ["zone:porto"], "attr": ["example-attr"]}]"#.to_owned(),
            r#""tests": [{"src": "zone:lisbon", "deny": ["zone:porto:22"]}]"#.to_owned(),
            r#""ssh": [{"action": "accept", "src": ["zone:porto"], "dst": ["zone:lisbon"], "users": ["root"]}]"#.to_owned(),
            r#""sshTests": [{"src": "zone:lisbon", "dst": ["zone:porto"], "deny": ["root"]}]"#.to_owned(),
        ] {
            let reason = refused(&rules);
            assert!(
                reason.contains(r#"zone not found: "zone:porto""#),
                "{rules}: {reason}"
            );
        }
        // Also by one that is refused anyway but stays in force if stored:
        // its zone is not to be deleted either.
        let kept = |zone: &str| {
            format!(
                r#""acls": [{{"action": "accept", "src": ["zone:{zone}"], "dst": ["0.0.0.0/0:*"]}}]"#
            )
        };
        assert!(Policy::parse_stored(&format!("{{{}}}", kept("porto"))).is_ok());
        assert!(refused(&kept("porto")).contains(r#"zone not found: "zone:porto""#));
        assert!(!refused(&kept("lisbon")).contains("zone not found"));
        // A zone is no list of people, so its devices have no `self`.
        assert!(refused(&accept("zone:lisbon", "autogroup:self")).contains("autogroup:self"));
        assert!(refused(&accept("zone:", "*")).contains("zone:"));
    }

    #[test]
    fn a_policy_names_every_local_user_by_their_domain() {
        let mut posing = User::local(UserId(3), "carol");
        posing.provider = rustscale_types::ProviderIdentity::new("https://idp.example", "sub-3");
        posing.email = Some("carol@local".into());
        // An address an administrator noted puts nobody in its domain.
        let mut noted = User::local(UserId(2), "bob");
        noted.email = Some("bob@example.com".into());
        let users = [User::local(UserId(1), "alice"), noted, posing];
        let nodes = [
            node(1, 1, &[]),
            node(2, 2, &[]),
            node(3, 3, &[]),
            node(4, 1, &["tag:web"]),
        ];
        let seen_by_web = |source: &str| {
            let engine = AclPolicyEngine::new();
            let policy = format!(
                r#"{{"tagOwners": {{"tag:web": []}},
                    "acls": [{{"action": "accept", "src": ["{source}"], "dst": ["tag:web:*"]}}]}}"#
            );
            engine.set_policy(&ctx(), Some(&policy)).unwrap();
            let view = TailnetView {
                users: &users,
                nodes: &nodes,
                zones: &NO_ZONES,
            };
            peers(&engine, view, 4)
        };
        assert_eq!(seen_by_web("user:*@local"), [1, 2]);
        assert_eq!(seen_by_web("user:*@LOCAL"), [1, 2]);
        assert!(seen_by_web("user:*@example.com").is_empty());
    }

    #[test]
    fn subjects_that_differ_by_local_are_two_users_to_an_ssh_rule() {
        let engine = AclPolicyEngine::new();
        let policy = |source: &str, destination: &str| {
            format!(
                r#"{{"groups": {{"group:g": ["{source}"]}},
                    "ssh": [{{"action": "accept", "src": ["group:g"],
                        "dst": ["{destination}"], "users": ["root"]}}]}}"#
            )
        };
        let (one, other) = ("https://idp.example#sub@local", "https://idp.example#sub@");
        for (source, destination) in [(one, other), (other, one)] {
            let policy = policy(source, destination);
            assert!(engine.check(&ctx(), None, &policy).is_err(), "{policy}");
            assert!(engine.set_policy(&ctx(), Some(&policy)).is_err());
        }
        engine.check(&ctx(), None, &policy(one, one)).unwrap();
    }

    #[test]
    fn an_ssh_rule_never_opens_the_devices_of_another_user_with_a_similar_name() {
        let mut provider = User::local(UserId(1), "bob");
        provider.provider = rustscale_types::ProviderIdentity::new("https://idp.example", "sub-1");
        provider.email = Some("bob@example.com".into());
        // A name from before they were limited.
        let old = User::local(UserId(2), "bob@example.com@local");
        let users = [provider, old];
        let nodes = [
            node(1, 1, &[]),
            node(2, 1, &[]),
            node(3, 2, &[]),
            node(4, 2, &[]),
        ];
        let opened = |source: &str, destination: &str| -> Vec<u64> {
            let engine = AclPolicyEngine::new();
            let policy = format!(
                r#"{{"ssh": [{{"action": "accept", "src": ["{source}"],
                    "dst": ["{destination}"], "users": ["root"]}}]}}"#
            );
            engine.set_policy(&ctx(), Some(&policy)).unwrap();
            let view = TailnetView {
                users: &users,
                nodes: &nodes,
                zones: &NO_ZONES,
            };
            (1..=4)
                .filter(|id| {
                    let rules = engine
                        .evaluate(&ctx(), view)
                        .unwrap()
                        .ssh_rules_for(NodeId(*id));
                    !rules.is_empty()
                })
                .collect()
        };
        let (one, other) = ("bob@example.com", "bob@example.com@local");
        assert_eq!(opened(one, one), [1, 2]);
        assert_eq!(opened(other, other), [3, 4]);
        assert_eq!(opened(one, other), [0; 0]);
        assert_eq!(opened(other, one), [0; 0]);
    }

    #[test]
    fn the_local_domain_gives_nobody_an_ssh_login() {
        let from_provider = |id: u64, name: &str, email: &str| {
            let mut user = User::local(UserId(id), name);
            let subject = format!("sub-{id}");
            user.provider = rustscale_types::ProviderIdentity::new("https://idp.example", subject);
            user.email = Some(email.into());
            user
        };
        let mut noted = User::local(UserId(2), "bob");
        noted.email = Some("bob@local".into());
        let users = [
            User::local(UserId(1), "alice"),
            noted,
            from_provider(3, "carol", "carol@local"),
            from_provider(4, "dave", "dave@example.com"),
        ];
        let nodes = [
            node(1, 1, &[]),
            node(2, 2, &[]),
            node(3, 3, &[]),
            node(4, 4, &[]),
            node(5, 1, &["tag:web"]),
        ];
        let logins = |domain: &str| -> Vec<String> {
            let engine = AclPolicyEngine::new();
            let policy = format!(
                r#"{{"tagOwners": {{"tag:web": []}},
                    "ssh": [{{"action": "accept", "src": ["autogroup:member"],
                        "dst": ["tag:web"], "users": ["localpart:*@{domain}"]}}]}}"#
            );
            engine.set_policy(&ctx(), Some(&policy)).unwrap();
            let view = TailnetView {
                users: &users,
                nodes: &nodes,
                zones: &NO_ZONES,
            };
            let rules = engine
                .evaluate(&ctx(), view)
                .unwrap()
                .ssh_rules_for(NodeId(5));
            (rules.iter())
                .flat_map(|rule| rule.ssh_users.values())
                .filter(|login| !login.is_empty())
                .cloned()
                .collect()
        };
        assert_eq!(logins("example.com"), ["dave"]);
        assert!(logins("local").is_empty());
        assert!(logins("LOCAL").is_empty());
    }

    #[test]
    fn both_ways_to_name_a_local_user_are_one_user_to_a_policy_checked_alone() {
        // Checked without a tailnet, against users made up from the
        // names in the file.
        let policy = |ssh_destination: &str| {
            format!(
                r#"{{"acls": [{{"action": "accept", "src": ["alice@"], "dst": ["10.1.0.1:22"]}}],
                    "tests": [{{"src": "alice@local", "accept": ["10.1.0.1:22"]}}],
                    "ssh": [{{"action": "accept", "src": ["alice@"],
                        "dst": ["{ssh_destination}"], "users": ["root"]}}]}}"#
            )
        };
        let engine = AclPolicyEngine::new();
        engine.check(&ctx(), None, &policy("alice@local")).unwrap();
        // Someone else's devices are still no SSH destination.
        assert!(engine.check(&ctx(), None, &policy("bob@local")).is_err());
    }

    #[test]
    fn an_address_and_a_local_user_called_like_it_are_two_users_to_a_policy_checked_alone() {
        let policy = r#"{"groups": {"group:g": ["bob@example.com@local"]},
            "acls": [
                {"action": "accept", "src": ["user:*@example.com"], "dst": ["10.1.0.1:22"]},
                {"action": "accept", "src": ["group:g"], "dst": ["10.1.0.2:22"]},
                {"action": "accept", "src": ["user:*@local"], "dst": ["10.1.0.3:22"]}],
            "tests": [
                {"src": "bob@example.com", "accept": ["10.1.0.1:22"],
                    "deny": ["10.1.0.2:22", "10.1.0.3:22"]},
                {"src": "bob@example.com@local", "accept": ["10.1.0.2:22", "10.1.0.3:22"],
                    "deny": ["10.1.0.1:22"]}]}"#;
        let engine = AclPolicyEngine::new();
        engine.check(&ctx(), None, policy).unwrap();
    }

    #[test]
    fn an_address_in_another_case_of_local_is_no_local_user_to_a_policy_checked_alone() {
        let policy = r#"{"acls": [{"action": "accept",
                "src": ["user:*@local"], "dst": ["10.1.0.1:22"]}],
            "tests": [{"src": "alice@LOCAL", "deny": ["10.1.0.1:22"]},
                {"src": "alice@local", "accept": ["10.1.0.1:22"]}]}"#;
        let engine = AclPolicyEngine::new();
        engine.check(&ctx(), None, policy).unwrap();
    }

    #[test]
    fn a_provider_identity_is_no_local_user_to_a_policy_checked_alone() {
        let engine = AclPolicyEngine::new();
        for identity in [
            "https://idp.example#sub-1@",
            "https://idp.example#sub@local",
        ] {
            let check = |source: &str, expected: &str| {
                let policy = format!(
                    r#"{{"acls": [{{"action": "accept", "src": ["{source}"], "dst": ["10.1.0.1:22"]}}],
                        "tests": [{{"src": "{identity}", "{expected}": ["10.1.0.1:22"]}}]}}"#
                );
                engine.check(&ctx(), None, &policy)
            };
            check(identity, "accept").unwrap();
            check("user:*@local", "deny").unwrap();
        }
    }

    #[test]
    fn answers_follow_the_tailnet_and_the_policy_as_they_change() {
        let users = users();
        let before = [node(1, 1, &[]), node(3, 1, &["tag:web"])];
        let engine = AclPolicyEngine::new();
        engine.set_policy(&ctx(), Some(POLICY)).unwrap();
        let view = TailnetView {
            users: &users,
            nodes: &before,
            zones: &NO_ZONES,
        };
        assert_eq!(peers(&engine, view, 3), [1]);
        assert_eq!(peers(&engine, view, 3), [1]);

        // A node joins.
        let joined = [node(1, 1, &[]), node(2, 2, &[]), node(3, 1, &["tag:web"])];
        let view = TailnetView {
            users: &users,
            nodes: &joined,
            zones: &NO_ZONES,
        };
        assert_eq!(peers(&engine, view, 3), [1, 2]);

        // A node loses its tag: same ids, different meaning.
        let untagged = [node(1, 1, &[]), node(2, 2, &[]), node(3, 1, &[])];
        let view = TailnetView {
            users: &users,
            nodes: &untagged,
            zones: &NO_ZONES,
        };
        // No rule reaches it any more; it is listed to alice's other
        // device only because both are hers.
        assert_eq!(peers(&engine, view, 3), [1]);

        // A user is renamed, so the policy's name no longer matches.
        let view = TailnetView {
            users: &users,
            nodes: &joined,
            zones: &NO_ZONES,
        };
        assert_eq!(peers(&engine, view, 3), [1, 2]);
        let mut renamed = users.clone();
        renamed[0].name = "alicia".into();
        let view = TailnetView {
            users: &renamed,
            nodes: &joined,
            zones: &NO_ZONES,
        };
        assert_eq!(peers(&engine, view, 3), [2]);

        // The policy is replaced while the tailnet stays the same.
        engine
            .set_policy(
                &ctx(),
                Some(r#"{"tagOwners": {"tag:web": []}, "acls": []}"#),
            )
            .unwrap();
        assert!(peers(&engine, view, 3).is_empty());
    }

    /// Whoever holds an answer goes on being told what it said, and a
    /// change that means nothing to the policy gives the same one.
    #[test]
    fn an_answer_is_of_one_policy_and_one_tailnet() {
        let (users, mut nodes) = (users(), [node(1, 1, &[]), node(3, 1, &["tag:web"])]);
        let engine = AclPolicyEngine::new();
        engine.set_policy(&ctx(), Some(POLICY)).unwrap();
        let ask = |nodes: &[Node]| {
            let view = TailnetView {
                users: &users,
                nodes,
                zones: &NO_ZONES,
            };
            engine.evaluate(&ctx(), view).unwrap()
        };
        let first = ask(&nodes);
        nodes[0].endpoints = vec!["192.0.2.1:41641".parse().unwrap()];
        assert!(Arc::ptr_eq(&first, &ask(&nodes)));

        engine
            .set_policy(
                &ctx(),
                Some(r#"{"tagOwners": {"tag:web": []}, "acls": []}"#),
            )
            .unwrap();
        let second = ask(&nodes);
        assert_eq!(first.visible_peers(NodeId(3)), [NodeId(1)]);
        assert_eq!(first.filter_for(NodeId(3)).len(), 1);
        assert!(second.visible_peers(NodeId(3)).is_empty());
        assert!(second.filter_for(NodeId(3)).is_empty());
    }

    #[test]
    fn a_refused_policy_leaves_the_current_one_in_force() {
        let (users, nodes) = (users(), [node(1, 1, &[]), node(3, 1, &["tag:web"])]);
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &NO_ZONES,
        };
        let engine = AclPolicyEngine::new();
        engine.set_policy(&ctx(), Some(POLICY)).unwrap();

        for bad in [
            "{",
            r#"{"acls": [{"action": "deny"}]}"#,
            r#"{"grants": [{}]}"#,
        ] {
            assert!(matches!(
                engine.check(&ctx(), None, bad),
                Err(PluginError::Invalid(_))
            ));
            assert!(matches!(
                engine.set_policy(&ctx(), Some(bad)),
                Err(PluginError::Invalid(_))
            ));
            assert_eq!(peers(&engine, view, 3), [1], "{bad}");
        }
        assert!(engine.check(&ctx(), None, POLICY).is_ok());
    }

    #[test]
    fn auto_approvers_approve_advertised_routes_of_the_policy_in_force() {
        let advertises = |routes: &[&str]| Some(serde_json::json!({"RoutableIPs": routes}));
        let mut router = node(3, 1, &["tag:web"]);
        router.hostinfo = advertises(&[
            "10.1.0.0/16",
            "10.2.0.0/16",
            "192.168.0.0/24",
            "0.0.0.0/0",
            "::/0",
        ]);
        let mut laptop = node(1, 1, &[]);
        laptop.hostinfo = advertises(&["10.1.0.0/16", "192.168.0.0/24", "0.0.0.0/0", "::/0"]);
        let (users, nodes) = (users(), [laptop, router]);
        let view = TailnetView {
            users: &users,
            nodes: &nodes,
            zones: &NO_ZONES,
        };
        let approved = |engine: &AclPolicyEngine, node: u64| -> Vec<String> {
            let routes = engine.auto_approved_routes(&ctx(), view, NodeId(node));
            routes.unwrap().iter().map(IpNet::to_string).collect()
        };

        // No policy has no `autoApprovers`, though it allows everything.
        let engine = AclPolicyEngine::new();
        assert!(approved(&engine, 3).is_empty());

        engine
            .set_policy(
                &ctx(),
                Some(
                    r#"{
                        "tagOwners": {"tag:web": []},
                        "autoApprovers": {
                            "routes": {"10.0.0.0/8": ["tag:web"], "192.168.0.0/24": ["alice@"]},
                            "exitNode": ["tag:web"],
                        },
                    }"#,
                ),
            )
            .unwrap();
        assert_eq!(
            approved(&engine, 3),
            ["0.0.0.0/0", "10.1.0.0/16", "10.2.0.0/16", "::/0"]
        );
        assert_eq!(approved(&engine, 1), ["192.168.0.0/24"]);
        // A node that is not in the tailnet is approved nothing.
        assert!(approved(&engine, 9).is_empty());

        engine.set_policy(&ctx(), None).unwrap();
        assert!(approved(&engine, 3).is_empty());
    }

    #[test]
    fn what_the_policy_says_of_routes_attributes_and_relays_is_passed_on() {
        let (users, mut nodes) = (users(), [node(1, 1, &[]), node(2, 2, &[]), node(3, 2, &[])]);
        let route: IpNet = "10.1.0.0/16".parse().unwrap();
        nodes[2].hostinfo = Some(serde_json::json!({"RoutableIPs": [route]}));
        nodes[2].approved_routes = vec![route];
        let engine = AclPolicyEngine::new();
        engine
            .set_policy(
                &ctx(),
                Some(
                    r#"{
                        "acls": [{"action": "accept", "src": ["alice@"], "dst": ["10.1.0.0/16:*"]}],
                        "nodeAttrs": [{"target": ["alice@"], "attr": ["drive:share"]}],
                        "derpMap": {"Regions": {"1": null}},
                    }"#,
                ),
            )
            .unwrap();
        let policy = engine
            .evaluate(
                &ctx(),
                TailnetView {
                    users: &users,
                    nodes: &nodes,
                    zones: &BTreeSet::new(),
                },
            )
            .unwrap();

        let router = RouterRoutes {
            node: NodeId(3),
            serving: vec![route],
            standby: Vec::new(),
        };
        assert_eq!(
            policy.peer_routes(NodeId(1), std::slice::from_ref(&router)),
            BTreeMap::from([(NodeId(3), vec![route])])
        );

        let given = |node| {
            let given = policy.attributes(NodeId(node)).into_iter().flatten();
            given.cloned().collect::<Vec<_>>()
        };
        assert_eq!(given(1), ["drive:share"]);
        assert!(given(2).is_empty());

        let region = |id| rustscale_types::DerpRegion {
            id,
            code: format!("r{id}"),
            name: String::new(),
            avoid: false,
            no_measure_no_home: false,
            nodes: Vec::new(),
        };
        let configured = DerpMap {
            regions: vec![region(1), region(2)],
        };
        assert_eq!(policy.derp_map(configured).regions, [region(2)]);
    }

    #[test]
    fn without_a_policy_only_someone_known_by_their_tags_is_refused_others() {
        let engine = AclPolicyEngine::new();
        let tags = |tags: &[&str]| tags.iter().map(|tag| (*tag).to_owned()).collect();
        let (held, more): (BTreeSet<String>, _) = (tags(&["tag:a", "tag:b"]), tags(&["tag:c"]));
        let holding = TagGiver::Holding(&held);
        assert!(engine.check_tags(&ctx(), &[], holding, &held).is_ok());
        assert!(
            engine
                .check_tags(&ctx(), &[], holding, &tags(&["tag:a"]))
                .is_ok()
        );
        let refused = engine.check_tags(&ctx(), &[], holding, &more);
        assert!(refused.unwrap_err().to_string().contains("tag:c"));
        assert!(
            engine
                .check_tags(&ctx(), &[], TagGiver::Admin, &more)
                .is_ok()
        );
    }
}

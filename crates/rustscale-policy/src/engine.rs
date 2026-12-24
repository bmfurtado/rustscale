//! The policy engine as a plugin: holds the policy in effect and answers
//! the core's questions about it.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, RwLock};

use rustscale_plugin_api::{PluginError, PluginResult, PolicyEngine, TagRequest, TailnetView};
use rustscale_types::{FilterRule, NodeId};

use crate::compile::{
    Compiled, DefaultPolicy, Snapshot, SnapshotNode, SnapshotUser, Wildcard, may_assign_tag,
};
use crate::policy::{Policy, PolicyError};

/// A [`PolicyEngine`] for Tailscale policy files.
#[derive(Debug)]
pub struct AclEngine {
    default: DefaultPolicy,
    wildcard: Wildcard,
    policy: RwLock<Option<Arc<Policy>>>,
    /// The last compilation and what it was compiled from. Every node's
    /// map is rebuilt after a change, all from the same snapshot, so one
    /// entry saves all but the first compilation.
    cache: Mutex<Option<Cached>>,
}

#[derive(Debug)]
struct Cached {
    policy: Option<Arc<Policy>>,
    snapshot: Snapshot,
    compiled: Arc<Compiled>,
}

impl AclEngine {
    /// An engine with no policy yet. `default` decides what applies until
    /// one is set; `wildcard` is the address space `*` stands for.
    pub fn new(default: DefaultPolicy, wildcard: Wildcard) -> Self {
        Self {
            default,
            wildcard,
            policy: RwLock::new(None),
            cache: Mutex::new(None),
        }
    }

    fn current(&self) -> Option<Arc<Policy>> {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn compiled(&self, view: TailnetView<'_>) -> (Arc<Compiled>, Snapshot) {
        let policy = self.current();
        let snapshot = snapshot(view);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = cache.as_ref()
            && same_policy(&cached.policy, &policy)
            && cached.snapshot == snapshot
        {
            return (Arc::clone(&cached.compiled), snapshot);
        }
        let compiled = Arc::new(Compiled::new(
            policy.as_deref(),
            self.default,
            &snapshot,
            &self.wildcard,
        ));
        *cache = Some(Cached {
            policy,
            snapshot: snapshot.clone(),
            compiled: Arc::clone(&compiled),
        });
        (compiled, snapshot)
    }
}

fn same_policy(a: &Option<Arc<Policy>>, b: &Option<Arc<Policy>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

fn snapshot(view: TailnetView<'_>) -> Snapshot {
    Snapshot {
        users: view
            .users
            .iter()
            .map(|u| SnapshotUser {
                id: u.id.0,
                name: u.name.clone(),
            })
            .collect(),
        nodes: view
            .nodes
            .iter()
            .map(|n| SnapshotNode {
                id: n.id.0,
                user: n.user.0,
                tags: n.tags.clone(),
                ipv4: n.ipv4,
                ipv6: n.ipv6,
                // TODO(#20): pass the node's approved routes once nodes
                // have them.
                approved_routes: Vec::new(),
            })
            .collect(),
    }
}

fn invalid(error: PolicyError) -> PluginError {
    PluginError::Invalid(error.to_string())
}

fn node<'a>(snapshot: &'a Snapshot, id: NodeId) -> PluginResult<&'a SnapshotNode> {
    snapshot
        .nodes
        .iter()
        .find(|n| n.id == id.0)
        .ok_or_else(|| PluginError::NotFound(format!("node {}", id.0)))
}

impl PolicyEngine for AclEngine {
    fn name(&self) -> &'static str {
        "acl"
    }

    fn filter_for(&self, view: TailnetView<'_>, id: NodeId) -> PluginResult<Vec<FilterRule>> {
        let (compiled, snapshot) = self.compiled(view);
        Ok(compiled.filter_for(node(&snapshot, id)?))
    }

    fn visible_peers(&self, view: TailnetView<'_>, id: NodeId) -> PluginResult<Vec<NodeId>> {
        let (compiled, snapshot) = self.compiled(view);
        Ok(compiled
            .visible_peers(&snapshot, node(&snapshot, id)?)
            .into_iter()
            .map(NodeId)
            .collect())
    }

    fn check_policy(&self, text: &str) -> PluginResult<()> {
        Policy::parse_enforceable(text).map(drop).map_err(invalid)
    }

    fn set_policy(&self, text: Option<&str>) -> PluginResult<()> {
        let policy = match text {
            Some(text) => Some(Arc::new(Policy::parse_enforceable(text).map_err(invalid)?)),
            None => None,
        };
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
        Ok(())
    }

    fn check_tags(&self, view: TailnetView<'_>, request: TagRequest<'_>) -> PluginResult<()> {
        // Without a policy nothing says who owns which tag.
        let Some(policy) = self.current() else {
            return Ok(());
        };
        let snapshot = snapshot(view);
        let tags: &BTreeSet<String> = request.tags;
        for tag in tags {
            if !policy.tag_owners.contains_key(tag) {
                return Err(PluginError::Invalid(format!(
                    "{tag} is not defined in the policy's tagOwners"
                )));
            }
            if !may_assign_tag(&policy, &snapshot, request.user.0, request.by_admin, tag) {
                let user = view
                    .users
                    .iter()
                    .find(|u| u.id == request.user)
                    .map_or_else(|| format!("user {}", request.user.0), |u| u.name.clone());
                return Err(PluginError::Invalid(format!(
                    "{user} is not an owner of {tag} in the policy's tagOwners"
                )));
            }
        }
        Ok(())
    }
}

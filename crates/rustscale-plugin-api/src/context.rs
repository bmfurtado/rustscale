//! What the core hands a plugin with every call.

use std::collections::BTreeSet;
use std::fmt;
use std::time::{Instant, SystemTime};

use rustscale_types::Actor;

use crate::{PluginResult, PolicyEngine, StoreOps, TagGiver, tags_not_permitted};

/// Names one operation of the core in logs, across every plugin it calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId(pub u64);

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:08x}", self.0)
    }
}

/// The context every plugin call gets: which operation the call belongs
/// to, what time that operation runs at, and when it has to be done.
///
/// A plugin takes the time from here and not from the system clock, so
/// that every step of one operation agrees on what "now" is. That only
/// holds while operations are short: whoever makes a context makes it
/// after any long wait, never before, or expiry would be judged by a
/// time that has passed.
#[derive(Debug, Clone)]
pub struct Ctx {
    request: RequestId,
    now: SystemTime,
    deadline: Option<Instant>,
}

impl Ctx {
    /// The context of an operation that starts now and has no deadline.
    pub fn start(request: RequestId) -> Self {
        Self {
            request,
            now: SystemTime::now(),
            deadline: None,
        }
    }

    /// The same operation at another time.
    pub fn at(mut self, now: SystemTime) -> Self {
        self.now = now;
        self
    }

    /// The same operation, to be done by `deadline`.
    pub fn until(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    pub fn request(&self) -> RequestId {
        self.request
    }

    /// The time the operation runs at.
    pub fn now(&self) -> SystemTime {
        self.now
    }

    /// When the caller stops waiting, if it does. Work that cannot be
    /// done by then is better given up.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
}

/// The context of a call that may read or change tailnet state.
///
/// It carries the store the call must use, so a plugin keeps no handle to
/// the store of its own. When the core runs an operation in a
/// transaction, this store is that transaction: what the plugin writes
/// takes effect only if the whole operation does.
#[derive(Clone, Copy)]
pub struct StateCtx<'a> {
    base: &'a Ctx,
    store: &'a dyn StoreOps,
    policy: Option<&'a dyn PolicyEngine>,
}

impl<'a> StateCtx<'a> {
    pub fn new(
        base: &'a Ctx,
        store: &'a dyn StoreOps,
        policy: Option<&'a dyn PolicyEngine>,
    ) -> Self {
        Self {
            base,
            store,
            policy,
        }
    }

    pub fn base(&self) -> &'a Ctx {
        self.base
    }

    /// The store to use for this call.
    pub fn store(&self) -> &'a dyn StoreOps {
        self.store
    }

    /// Whether `by` may give a node `tags` under the policy in force at
    /// the moment of the call; see [`PolicyEngine::check_tags`]. Without
    /// a policy engine every tag is allowed.
    ///
    /// When the store of this context is the operation's transaction,
    /// the policy cannot change before the operation finishes: the core
    /// judges the whole operation by this one.
    pub async fn check_tags(&self, by: Actor, tags: &BTreeSet<String>) -> PluginResult<()> {
        match self.policy {
            // No tags, nothing to ask: most registrations carry none.
            Some(policy) if !tags.is_empty() => {
                let users = self.store.list_users().await?;
                let client = match by {
                    // A client that is gone gives nothing.
                    Actor::OAuthClient(id) => match self.store.get_oauth_client(id).await? {
                        Some(client) => Some(client),
                        None => return Err(tags_not_permitted(tags)),
                    },
                    Actor::Admin | Actor::User(_) => None,
                };
                let by = match (by, &client) {
                    (Actor::User(user), _) => TagGiver::User(user),
                    (_, Some(client)) => TagGiver::Holding(&client.tags),
                    (_, None) => TagGiver::Admin,
                };
                policy.check_tags(self.base, &users, by, tags)
            }
            // Without a policy nothing says who owns a tag. A client
            // still gives only what it holds, and one that is gone
            // gives nothing.
            _ => match by {
                Actor::OAuthClient(id) if !tags.is_empty() => {
                    match self.store.get_oauth_client(id).await? {
                        Some(client) if tags.is_subset(&client.tags) => Ok(()),
                        _ => Err(tags_not_permitted(tags)),
                    }
                }
                _ => Ok(()),
            },
        }
    }
}

impl fmt::Debug for StateCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateCtx")
            .field("base", self.base)
            .finish_non_exhaustive()
    }
}

//! How a client becomes a node: a registration is judged by the auth
//! providers, waits for a login or an administrator if none of them
//! decides, and then makes a node or renews one the machine has.

use std::collections::BTreeSet;
use std::time::SystemTime;

use rustscale_plugin_api::{
    AuthDecision, Ctx, Grant, Identity, NewNode, PluginError, PluginResult, RegistrationId,
    RegistrationRequest, StateCtx, StoreOps, TagGiver, tags_not_permitted,
};
use rustscale_types::{Actor, MachineKey, Node, NodeKey, User, UserId};

use crate::nodes::refuse_taken_name;
use crate::pending::Wait;
use crate::users::{keeps_email, user_of};
use crate::zones::check_placing;
use crate::{
    CoreConfig, CoreError, CoreResult, PendingRegistration, Source, Tailnet, dns, invalid_reason,
    key_expired, pending, within,
};

/// How the steps of a registration ended.
enum Registered {
    /// A node was stored; committing makes it so.
    Node {
        node: Box<Node>,
        user: Option<User>,
        /// A known machine came back, rather than one being admitted.
        reattached: bool,
    },
    /// Nothing is to be kept.
    Refused(RegisterOutcome),
    /// No credential was offered and no provider spoke up: the client is
    /// to wait for someone to log in or approve it.
    NeedsLogin,
}

/// A client's registration attempt, as decoded by the front end. The
/// machine key must come from the authenticated Noise session.
#[derive(Clone)]
pub struct RegisterInput {
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub hostname: String,
    pub hostinfo: Option<serde_json::Value>,
    pub auth_key: Option<String>,
    /// Requested key expiry. A time in the past is a logout.
    pub expiry: Option<SystemTime>,
    /// The pending registration the client is waiting on, from the login
    /// URL it was given.
    pub followup: Option<RegistrationId>,
}

impl std::fmt::Debug for RegisterInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterInput")
            .field("machine_key", &self.machine_key)
            .field("node_key", &self.node_key)
            .field("hostname", &self.hostname)
            .field("hostinfo", &self.hostinfo)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "(hidden)"))
            .field("expiry", &self.expiry)
            .field("followup", &self.followup)
            .finish()
    }
}

/// What lets a pending registration through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    /// The user logged in at the identity provider.
    Login(Identity),
    /// An administrator assigned the node to this user.
    Admin(UserId),
}

#[derive(Debug, Clone, PartialEq)]
pub enum RegisterOutcome {
    Authorized {
        node: Box<Node>,
        /// The user the node belongs to, if it has one; see
        /// [`Node::user`].
        user: Option<User>,
    },
    Interactive {
        url: String,
    },
    /// Nobody vouched for the client yet: it must send the user to the
    /// front end's login page for this registration and ask again with
    /// [`RegisterInput::followup`].
    Pending {
        registration: RegistrationId,
    },
    Denied {
        reason: String,
    },
    /// Too many clients wait for a login, here or at the address this
    /// one is at. Nothing is wrong with the request: the client may ask
    /// again later.
    Busy,
    LoggedOut,
}

impl Tailnet {
    /// Run the authentication chain for a registration attempt.
    ///
    /// Returns `Denied` if no provider handles the request, so a server with
    /// no auth providers configured accepts nobody.
    ///
    /// Whatever a provider writes, such as spending a single-use key,
    /// takes effect only if the chain authorizes the request.
    pub async fn authenticate(&self, request: &RegistrationRequest) -> CoreResult<AuthDecision> {
        let ctx = self.ctx();
        let (tx, decision) = within(&ctx, async {
            let tx = self.store().begin().await?;
            self.follow_stored_policy(&ctx, &*tx).await?;
            let decision = self.ask_providers(&ctx, &*tx, request).await?;
            Ok((tx, decision))
        })
        .await?;
        let decision = decision.unwrap_or_else(|| AuthDecision::Denied {
            reason: "no authentication method accepted this request".into(),
        });
        if matches!(decision, AuthDecision::Authorized(_)) {
            self.save_unseen(tx, async {}).await?;
        }
        Ok(decision)
    }

    /// The first answer in the chain, or `None` if no provider handles
    /// the request.
    async fn ask_providers(
        &self,
        ctx: &Ctx,
        store: &dyn StoreOps,
        request: &RegistrationRequest,
    ) -> PluginResult<Option<AuthDecision>> {
        let state = StateCtx::new(ctx, store, self.plugins.policy.as_deref());
        for provider in &self.plugins.auth {
            let decision = provider.authenticate(&state, request).await?;
            if decision != AuthDecision::NotHandled {
                tracing::debug!(provider = provider.name(), ?decision, "auth decision");
                return Ok(Some(decision));
            }
        }
        Ok(None)
    }

    /// Handle a registration request whose sender's address is not known.
    pub async fn register(&self, input: RegisterInput) -> CoreResult<RegisterOutcome> {
        self.register_from(input, None).await
    }

    /// Handle a registration request that came from `source`. Clients at
    /// one address can only have so many logins waiting.
    pub async fn register_from(
        &self,
        input: RegisterInput,
        source: Option<Source>,
    ) -> CoreResult<RegisterOutcome> {
        let store = self.store();

        if input.expiry.is_some_and(|t| t <= SystemTime::now()) {
            return self.logout(&input).await;
        }

        // A client that was sent to log in asks again and is kept waiting
        // until someone completes the registration. If it is gone
        // (expired, or the server restarted) the request is treated as a
        // new one, which hands the client a fresh login URL.
        if let Some(id) = &input.followup
            && let Some(outcome) = self.await_pending(id, &input).await
        {
            return Ok(outcome);
        }

        // The operation starts here, after the wait above, which can last
        // minutes: a key or credential that expired while the client
        // waited must be judged by the time now, not the time it asked.
        let ctx = self.ctx();

        // The rest is one transaction: what a provider writes while it
        // authenticates, such as spending a single-use key, takes effect
        // with the node being stored or not at all. Every outcome that
        // does not commit leaves the store as it was. While it is open
        // no other writer runs, so nothing read is stale by the time it
        // is written back.
        let (tx, registered) = within(&ctx, async {
            let tx = store.begin().await?;
            let registered = self.register_in(&ctx, &*tx, &input).await?;
            Ok((tx, registered))
        })
        .await?;
        match registered {
            Registered::Node {
                node,
                user,
                reattached,
            } => {
                let tailnet = self.clone();
                self.save(tx, async move {
                    if node.ephemeral {
                        // Counted from now, for a node that never opens
                        // a map stream.
                        let timeout = tailnet.inner.config.ephemeral_inactivity_timeout;
                        tailnet.start_inactivity_timeout(
                            node.id,
                            timeout.max(CoreConfig::EPHEMERAL_FIRST_CONNECTION_GRACE),
                        );
                    }
                    if !reattached {
                        log_registered(&node);
                    }
                    RegisterOutcome::Authorized { node, user }
                })
                .await
            }
            Registered::Refused(outcome) => Ok(outcome),
            Registered::NeedsLogin => {
                drop(tx);
                Ok(match self.inner.pending.insert(&input, source)? {
                    Some(registration) => RegisterOutcome::Pending { registration },
                    None => RegisterOutcome::Busy,
                })
            }
        }
    }

    /// The steps of a registration, in the transaction `state`.
    async fn register_in(
        &self,
        ctx: &Ctx,
        state: &dyn StoreOps,
        input: &RegisterInput,
    ) -> CoreResult<Registered> {
        let refused = |reason: String| Ok(Registered::Refused(RegisterOutcome::Denied { reason }));
        self.follow_stored_policy(ctx, state).await?;

        // A node key identifies one node to its peers. A machine asking
        // with another machine's key is refused outright rather than
        // offered a login.
        if node_key_in_use(state, &input.node_key, &input.machine_key).await? {
            return refused(CoreError::NodeKeyInUse.to_string());
        }

        // A known machine presenting its current node key is
        // re-attaching, not registering. Once its key has expired it has
        // to authenticate again, and so it does under a new node key,
        // whether or not it names the one it had: that is how `tailscale
        // up --force-reauth` arrives, and what it asks for is a new
        // login.
        //
        // An auth key vouches for a new node key. As on Tailscale, one
        // sent along with a node key that still stands is not judged,
        // used up or applied: programs that are given an auth key, such
        // as the official container, send it at every start, long after
        // a single-use one is spent.
        //
        // A machine may hold a node for each user who logged in on it;
        // the node key says which of them is coming back.
        if let Some(mut node) = state.node_by_node_key(&input.node_key).await?
            && node.machine_key == input.machine_key
            && !key_expired(&node, ctx.now())
        {
            if input.hostinfo.is_some() {
                node.hostinfo.clone_from(&input.hostinfo);
                self.approve_by_policy(ctx, state, &mut node).await?;
            }
            state.update_node(node.clone()).await?;
            let user = user_of(state, &node).await?;
            self.inner.pending.remove_machine(&input.machine_key);
            return Ok(Registered::Node {
                node: Box::new(node),
                user,
                reattached: true,
            });
        }

        let request = RegistrationRequest {
            machine_key: input.machine_key,
            node_key: input.node_key,
            hostname: input.hostname.clone(),
            auth_key: input.auth_key.clone(),
        };
        let grant = match self.ask_providers(ctx, state, &request).await? {
            Some(AuthDecision::Authorized(grant)) => grant,
            Some(AuthDecision::Interactive { url }) => {
                return Ok(Registered::Refused(RegisterOutcome::Interactive { url }));
            }
            Some(AuthDecision::Denied { reason }) => return refused(reason),
            // A credential nobody recognises is an error the user should
            // see, not a reason to offer a login.
            Some(AuthDecision::NotHandled) | None if input.auth_key.is_some() => {
                return refused("no authentication method accepted this request".into());
            }
            Some(AuthDecision::NotHandled) | None => return Ok(Registered::NeedsLogin),
        };
        // The policy, or the standing of whoever the tags come from, may
        // have changed since the credential was issued. Refusing here
        // undoes what the provider wrote: a single-use key is not used up.
        let asked = StateCtx::new(ctx, state, self.plugins.policy.as_deref());
        match asked.check_tags(grant.tags_by, &grant.tags).await {
            Ok(()) => {}
            Err(PluginError::Invalid(reason)) => return refused(reason),
            Err(e) => return Err(e.into()),
        }
        match check_placing(state, grant.tags_by, grant.zone.as_deref()).await {
            Ok(()) => {}
            Err(CoreError::Plugin(PluginError::Invalid(reason))) => return refused(reason),
            Err(e) => return Err(e),
        }
        // A credential says which tags its nodes get. A client that
        // asks for some of those same tags beside it asks for nothing
        // new, and gets what the credential gives. One that asks for
        // any other tag gets the tags it asked for in place of the
        // credential's, where the credential may give every one of
        // them, and is refused otherwise.
        let mut grant = grant;
        let requested = pending::requested_tags(input.hostinfo.as_ref());
        if requested.cut {
            return refused(invalid_reason(tags_not_permitted(&requested.tags)));
        }
        // Tags a user's credential gives because the client asked are
        // that user's choice, as at a login, and reach no further on
        // the machine than a login would.
        let mut as_login = false;
        if !requested.tags.is_subset(&grant.tags) {
            match self
                .tags_in_place_of(ctx, state, &grant, &requested.tags)
                .await
            {
                Ok(()) => {
                    as_login = grant.tags.is_empty();
                    grant.tags = requested.tags;
                }
                Err(CoreError::Plugin(PluginError::Invalid(reason))) => return refused(reason),
                Err(e) => return Err(e),
            }
        }

        let admitted = self
            .admit(
                ctx,
                state,
                input.machine_key,
                input.node_key,
                &input.hostname,
                input.hostinfo.clone(),
                grant,
                as_login,
                None,
            )
            .await;
        let node = match admitted {
            Ok(node) => node,
            // For the user to see and act on, like a refused credential.
            Err(
                e @ (CoreError::NodeKeyInUse
                | CoreError::AmbiguousMachine
                | CoreError::MachineTaggedByAnother
                | CoreError::NameTakenInZone { .. }),
            ) => {
                return refused(e.to_string());
            }
            Err(e) => return Err(e),
        };
        let user = user_of(state, &node).await?;
        Ok(Registered::Node {
            node: Box::new(node),
            user,
            reattached: false,
        })
    }

    /// Wait for the pending registration `id` to be completed. `None` if
    /// there is none for this machine, or it ended without a result.
    async fn await_pending(
        &self,
        id: &RegistrationId,
        input: &RegisterInput,
    ) -> Option<RegisterOutcome> {
        let Wait { mut done, deadline } =
            self.inner
                .pending
                .wait(id, &input.machine_key, input.node_key)?;
        tokio::time::timeout_at(deadline, done.wait_for(Option::is_some))
            .await
            .ok()?
            .ok()?
            .clone()
    }

    /// The registration waiting under `id`, for showing the user which
    /// device they are about to add.
    pub fn pending_registration(&self, id: &RegistrationId) -> Option<PendingRegistration> {
        self.inner.pending.get(id)
    }

    /// Admit the node of a pending registration and release the client
    /// waiting on it. Each registration can be completed once.
    pub async fn complete_registration(
        &self,
        id: &RegistrationId,
        approval: Approval,
    ) -> CoreResult<(Node, User)> {
        let ctx = self.ctx();
        // The client waiting on the registration, once it is taken out.
        let mut waiting = None;
        // In the transaction every admission runs in: a machine admitted
        // some other way since it asked has had its registration removed,
        // and none can be admitted between here and the commit below.
        let completed = within(&ctx, async {
            let tx = self.store().begin().await?;
            let state: &dyn StoreOps = &*tx;
            let mut role_changed = false;
            // Taken out first, so two completions cannot both admit a node.
            // If admitting fails the waiting client finds the registration
            // gone and is handed a new login URL, unless the failure is
            // one that asking again would only repeat.
            let (pending, done) = self
                .inner
                .pending
                .take(id)
                .ok_or(CoreError::NoSuchRegistration)?;
            let done = waiting.insert(done);
            self.follow_stored_policy(&ctx, state).await?;
            // An administrator who assigns a device to a user has looked
            // at it: that is the approval. A login is not.
            let by_administrator = matches!(approval, Approval::Admin(_));
            let (user, key_expiry) = match approval {
                Approval::Login(identity) => {
                    let before = state
                        .user_by_provider_identity(&identity.profile.identity)
                        .await?;
                    keeps_email(before.as_ref(), &identity)?;
                    let user = state.upsert_provider_user(identity.profile).await?;
                    state.mark_seen(&[], &[user.id], ctx.now()).await?;
                    // The provider's word on the role, where it has one,
                    // replaces what was stored: in the same transaction,
                    // so the node is never admitted under the old role.
                    if let Some(role) = identity.role.filter(|role| *role != user.role) {
                        state.set_user_role(user.id, role).await?;
                        tracing::info!(user = user.id.0, from = %user.role, to = %role, "role changed at login");
                        role_changed = true;
                    }
                    (user.id, identity.key_expiry)
                }
                Approval::Admin(user) => {
                    if state.get_user(user).await?.is_none() {
                        return Err(PluginError::NotFound(format!("user {}", user.0)).into());
                    }
                    (user, None)
                }
            };
            let tags = self
                .tags_for(
                    &ctx,
                    state,
                    user,
                    pending.request_tags,
                    pending.request_tags_cut,
                )
                .await?;
            let grant = Grant {
                tags,
                approves_device: by_administrator,
                ..Grant::user(user)
            };
            let node = self
                .admit(
                    &ctx,
                    state,
                    pending.machine_key,
                    pending.node_key,
                    &pending.hostname,
                    None,
                    grant,
                    true,
                    key_expiry,
                )
                .await?;
            // The approval named a user, whose node this is.
            let user = user_of(state, &node)
                .await?
                .ok_or_else(|| PluginError::NotFound(format!("the user of node {}", node.id.0)))?;
            Ok((tx, node, user, done.clone(), role_changed))
        })
        .await;
        let (tx, node, user, done, role_changed) = match completed {
            Ok(completed) => completed,
            Err(e) => {
                // The client is told what the approver is told, rather
                // than sent to log in again for the same refusal.
                let reason = match &e {
                    CoreError::Plugin(PluginError::Invalid(reason)) => Some(reason.clone()),
                    CoreError::AmbiguousMachine | CoreError::MachineTaggedByAnother => {
                        Some(e.to_string())
                    }
                    _ => None,
                };
                if let (Some(reason), Some(done)) = (reason, waiting) {
                    let _ = done.send(Some(RegisterOutcome::Denied { reason }));
                }
                return Err(e);
            }
        };
        let tailnet = self.clone();
        self.save(tx, async move {
            if role_changed {
                // The user's other nodes may now have routes approved
                // for them.
                tailnet.approve_under_new_role().await;
            }
            log_registered(&node);
            let _ = done.send(Some(RegisterOutcome::Authorized {
                node: Box::new(node.clone()),
                user: Some(user.clone()),
            }));
            (node, user)
        })
        .await
    }

    /// The tags a node gets because its client asked for them and `user`,
    /// who vouches for it, may give them: each must be theirs to give
    /// under the policy's `tagOwners`. One that is not refuses the whole
    /// registration with [`PluginError::Invalid`]. `store` is the
    /// caller's transaction.
    async fn tags_for(
        &self,
        ctx: &Ctx,
        store: &dyn StoreOps,
        user: UserId,
        requested: BTreeSet<String>,
        cut: bool,
    ) -> CoreResult<BTreeSet<String>> {
        // More was asked for than was kept: whoever approves would be
        // giving tags other than those the client named.
        if cut {
            return Err(tags_not_permitted(&requested).into());
        }
        if requested.is_empty() {
            return Ok(requested);
        }
        // Without a policy, or an engine to read it, nothing says who
        // owns a tag, and nobody does: giving a tag is a privilege a
        // policy grants, even where no policy lets everyone reach
        // everyone.
        let engine = self.plugins.policy.as_deref();
        if engine.is_none() || store.policy().await?.is_none() {
            return Err(tags_not_permitted(&requested).into());
        }
        StateCtx::new(ctx, store, engine)
            .check_tags(Actor::User(user), &requested)
            .await?;
        Ok(requested)
    }

    /// Whether a client that registers with a credential may have the
    /// tags it asked for, `requested`, in place of the tags the
    /// credential gives. As on Tailscale: a credential that gives tags
    /// may give those and the tags the policy lets one of them own; one
    /// that gives none may give the tags its user owns, and that the
    /// user who made it owns if that is someone else. A tag it may not
    /// give refuses the whole request with [`PluginError::Invalid`].
    /// `store` is the caller's transaction.
    async fn tags_in_place_of(
        &self,
        ctx: &Ctx,
        store: &dyn StoreOps,
        grant: &Grant,
        requested: &BTreeSet<String>,
    ) -> CoreResult<()> {
        // As for a login: without a policy nobody owns a tag, and a
        // credential gives only its own.
        let beyond = || tags_not_permitted(requested.difference(&grant.tags));
        let Some(engine) = self.plugins.policy.as_deref() else {
            return Err(beyond().into());
        };
        if store.policy().await?.is_none() {
            return Err(beyond().into());
        }
        if !grant.tags.is_empty() {
            let users = store.list_users().await?;
            engine.check_tags(ctx, &users, TagGiver::Holding(&grant.tags), requested)?;
            return Ok(());
        }
        match grant.user {
            Some(user) => {
                let asked = StateCtx::new(ctx, store, Some(engine));
                asked.check_tags(Actor::User(user), requested).await?;
                // A key made by one user for another gives nothing its
                // maker could not give.
                if let Actor::User(maker) = grant.tags_by
                    && maker != user
                {
                    asked.check_tags(Actor::User(maker), requested).await?;
                }
                Ok(())
            }
            None => Err(beyond().into()),
        }
    }

    /// Create a node for a machine, or renew the node the machine
    /// already has for whom the grant is for (see [`node_for_grant`]),
    /// keeping its id, name and addresses. `store` is the caller's
    /// transaction.
    ///
    /// `key_expiry` is when whoever vouched for the node wants its key
    /// to expire, if they said; otherwise the configured lifetime
    /// applies. Either way only to a node that belongs to a user: the
    /// key of a node that logs in with tags does not expire. A node an
    /// administrator tags later keeps the expiry it had, if any.
    #[allow(clippy::too_many_arguments)]
    async fn admit(
        &self,
        ctx: &Ctx,
        store: &dyn StoreOps,
        machine_key: MachineKey,
        node_key: NodeKey,
        hostname: &str,
        hostinfo: Option<serde_json::Value>,
        grant: Grant,
        by_login: bool,
        key_expiry: Option<SystemTime>,
    ) -> CoreResult<Node> {
        if grant.user.is_none() && grant.tags.is_empty() {
            return Err(PluginError::Invalid("a node without tags needs a user".into()).into());
        }
        let on_machine = store.nodes_by_machine_key(&machine_key).await?;
        let existing = node_for_grant(&on_machine, &grant, by_login)?.cloned();
        // Approval is the device's, not the node's. A grant that
        // approves the device does so for every node it has. Without
        // one, a device that has nodes keeps the decision made for it,
        // and a new device waits where new devices are to be approved.
        let approved = if grant.approves_device {
            let renewed = existing.as_ref().map(|node| node.id);
            let others = on_machine.iter().filter(|node| Some(node.id) != renewed);
            for mut sibling in others.filter(|node| !node.approved).cloned() {
                sibling.approved = true;
                // What it advertised while it waited is judged now.
                self.approve_by_policy(ctx, store, &mut sibling).await?;
                store.update_node(sibling).await?;
            }
            true
        } else {
            match on_machine.first() {
                Some(known) => known.approved,
                // Read with the registration, so that a device that
                // registers as the setting is switched on is not let in
                // by what the setting was a moment before.
                None => !store.tailnet_settings().await?.device_approval,
            }
        };
        // A node key names one node. Checked here, in the transaction: a
        // waiting registration can change its node key until the moment
        // it is completed. The key may be the one the node already has,
        // but not that of another machine's node, nor that of a node
        // another user has on this machine.
        if let Some(holder) = store.node_by_node_key(&node_key).await?
            && Some(holder.id) != existing.as_ref().map(|node| node.id)
        {
            return Err(CoreError::NodeKeyInUse);
        }
        let key_expiry = if grant.tags.is_empty() {
            // A lifetime too long to be a point in time is no expiry.
            let lifetime = self.inner.config.node_expiry;
            key_expiry.or_else(|| lifetime.and_then(|d| ctx.now().checked_add(d)))
        } else {
            None
        };
        let hostname = dns::sanitize_hostname(hostname);
        let taken = store.list_nodes().await?;
        let node = match existing {
            Some(mut node) => {
                // Placed by the grant, like a node that an administrator
                // moves; otherwise it stays where it is.
                let moves = grant.zone.is_some() && grant.zone != node.zone;
                let zone = if moves { grant.zone } else { node.zone.take() };
                let reserved = self.reserved_names(store, zone.as_deref()).await?;
                if moves && node.name_chosen {
                    refuse_taken_name(&node.given_name, zone.as_deref(), &taken, &reserved)
                        .map_err(|e| CoreError::NameTakenInZone {
                            zone: zone.clone().unwrap_or_default(),
                            reason: match e {
                                PluginError::Conflict(reason) => reason,
                                e => e.to_string(),
                            },
                        })?;
                } else {
                    let own = (!moves).then_some(&node);
                    node.given_name =
                        dns::given_name_for(&hostname, zone.as_deref(), own, &taken, &reserved);
                }
                node.zone = zone;
                // Routes were approved for the node as it was: under
                // another user or other tags it starts with none.
                if node.user != grant.user || node.tags != grant.tags {
                    node.approved_routes.clear();
                }
                node.user = grant.user;
                node.tags = grant.tags;
                node.tags_given = false;
                node.ephemeral = grant.ephemeral;
                node.node_key = node_key;
                node.hostname = hostname;
                if hostinfo.is_some() {
                    node.hostinfo = hostinfo;
                }
                node.key_expiry = key_expiry;
                node.paused_key_expiry = None;
                node.approved = approved;
                store.update_node(node.clone()).await?;
                node
            }
            None => {
                let config = &self.inner.config;
                let allocation = config.ip_allocation;
                let ipv4 = allocation.v4(config.ipv4_prefix, &taken);
                let ipv6 = allocation.v6(config.ipv6_prefix, &taken);
                let ipv4 = ipv4.ok_or(CoreError::AddressesExhausted)?;
                let ipv6 = ipv6.ok_or(CoreError::AddressesExhausted)?;
                store
                    .create_node(NewNode {
                        user: grant.user,
                        given_name: dns::given_name_for(
                            &hostname,
                            grant.zone.as_deref(),
                            None,
                            &taken,
                            &self.reserved_names(store, grant.zone.as_deref()).await?,
                        ),
                        zone: grant.zone,
                        hostname,
                        machine_key,
                        node_key,
                        disco_key: None,
                        ipv4: Some(ipv4),
                        ipv6: Some(ipv6),
                        tags: grant.tags,
                        endpoints: Vec::new(),
                        hostinfo,
                        ephemeral: grant.ephemeral,
                        created_at: ctx.now(),
                        key_expiry,
                        approved_routes: Vec::new(),
                        approved,
                    })
                    .await?
            }
        };
        // The routes it advertises that the policy approves for it as
        // it now is, with its user and tags.
        let mut node = node;
        self.follow_stored_policy(ctx, store).await?;
        if self.approve_by_policy(ctx, store, &mut node).await? {
            store.update_node(node.clone()).await?;
        }
        // Whatever this machine asked for before is settled: a login URL
        // it was given earlier must not move the node afterwards. Done
        // while the transaction is still open, so no completion can slip
        // in between; if the commit then fails, the client asks again and
        // is handed a new login URL.
        self.inner.pending.remove_machine(&machine_key);
        Ok(node)
    }

    /// Log out the node the request names, if it is this machine's.
    ///
    /// The node is kept with its key expired, so that it has its name and
    /// addresses back when someone logs in on the machine again; until
    /// then it is cut off like any node whose key ran out. An ephemeral
    /// node is removed instead. A node that logged in with tags is left
    /// as it is: it belongs to its tags and its key does not expire, so
    /// there is no login to end; the client forgets its key all the
    /// same. A node an administrator tagged after it logged in as its
    /// user still holds that login, and logging out ends it.
    async fn logout(&self, input: &RegisterInput) -> CoreResult<RegisterOutcome> {
        let ctx = self.ctx();
        let changed = within(&ctx, async {
            let tx = self.store().begin().await?;
            let Some(mut node) = tx
                .node_by_node_key(&input.node_key)
                .await?
                .filter(|node| node.machine_key == input.machine_key)
            else {
                return Ok(None);
            };
            if node.ephemeral {
                tx.delete_node(node.id).await?;
            } else if (node.tags.is_empty() || node.tags_given) && !key_expired(&node, ctx.now()) {
                node.key_expiry = Some(ctx.now());
                node.paused_key_expiry = None;
                tx.update_node(node.clone()).await?;
            } else {
                return Ok(None);
            }
            Ok(Some((tx, node.id)))
        })
        .await?;
        if let Some((tx, node)) = changed {
            self.save(tx, async move {
                tracing::info!(node = node.0, "node logged out");
            })
            .await?;
        }
        Ok(RegisterOutcome::LoggedOut)
    }
}

/// Whether `node_key` is the key of a node on a machine other than
/// `machine_key`.
async fn node_key_in_use(
    store: &dyn StoreOps,
    node_key: &NodeKey,
    machine_key: &MachineKey,
) -> CoreResult<bool> {
    let holder = store.node_by_node_key(node_key).await?;
    Ok(holder.is_some_and(|node| &node.machine_key != machine_key))
}

/// Which of the nodes a machine has, if any, a registration with `grant`
/// renews. Any other registration makes the machine a new node.
///
/// A machine has a node for each user who logged in on it, as with
/// Tailscale's fast user switching, and at most one tagged node, which
/// belongs to its tags whoever put it there. `by_login` says the grant
/// comes from a user logging in, whose tags, if any, are ones the client
/// asked for, or from a user's credential without tags beside which the
/// client asked for them; otherwise it comes from a credential such as
/// a pre-auth key, which an administrator made for that purpose:
///
/// - A login never touches another user's node. Without tags it renews
///   that user's node; failing that it takes back the tagged node, if
///   this user is the one who tagged it. With tags it renews the tagged
///   node this user put there, or else tags this user's own node. A
///   tagged node someone else put there is in the way, since a machine
///   has one tagged node, and the login is refused. Someone logging in
///   for the first time gets a node of their own and the others stay as
///   they are, each with its own addresses.
/// - A credential without tags follows the same rule as a login without.
/// - A credential with tags renews the tagged node. Failing that it takes
///   over the node of the user who gives the tags, or of the one user
///   who has a node there; with nodes of several other users it cannot
///   know which, and is refused.
fn node_for_grant<'a>(
    on_machine: &'a [Node],
    grant: &Grant,
    by_login: bool,
) -> CoreResult<Option<&'a Node>> {
    let tagged = on_machine.iter().find(|node| !node.tags.is_empty());
    let of_users: Vec<&Node> = on_machine
        .iter()
        .filter(|node| node.tags.is_empty())
        .collect();
    let own = of_users
        .iter()
        .find(|node| node.user == grant.user)
        .copied();
    // A tagged node nobody put there is nobody's to take back or renew
    // by logging in.
    let put_there_by_them = |node: &&Node| grant.user.is_some() && node.user == grant.user;
    if grant.tags.is_empty() {
        return Ok(own.or(tagged.filter(put_there_by_them)));
    }
    if by_login {
        return match tagged {
            Some(tagged) if put_there_by_them(&tagged) => Ok(Some(tagged)),
            Some(_) => Err(CoreError::MachineTaggedByAnother),
            None => Ok(own),
        };
    }
    match (tagged, of_users.as_slice()) {
        (Some(tagged), _) => Ok(Some(tagged)),
        (None, []) => Ok(None),
        (None, [only]) => Ok(Some(only)),
        (None, _) => own.map(Some).ok_or(CoreError::AmbiguousMachine),
    }
}

fn log_registered(node: &Node) {
    tracing::info!(node = node.id.0, name = %node.given_name, "node registered");
}

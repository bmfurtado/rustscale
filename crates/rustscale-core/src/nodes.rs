//! What is known and set of a node once it is registered: its key's
//! expiry, its device's approval, its name, tags and addresses, and what
//! its client reports.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::SystemTime;

use rustscale_plugin_api::{PluginError, PluginResult, StateCtx};
use rustscale_types::{Action, Actor, DiscoKey, MachineKey, Node, NodeId, NodeKey};

use crate::audit::{Target, audit};
use crate::credentials::still_may;
use crate::{CoreError, CoreResult, Tailnet, dns, within};

impl Tailnet {
    /// Set when the key of `node` expires: a time that has passed cuts
    /// the node off until someone logs in on it again, `None` lets the
    /// key live for good, until [`Self::resume_node_expiry`]. Returns the
    /// node as it now is, or `None` if there is no such node.
    pub async fn set_node_expiry(
        &self,
        by: Actor,
        node: NodeId,
        key_expiry: Option<SystemTime>,
    ) -> CoreResult<Option<Node>> {
        let found = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteDevices).await?;
            let Some(mut node) = tx.get_node(node).await? else {
                return Ok(None);
            };
            let before = (node.key_expiry, node.paused_key_expiry);
            node.paused_key_expiry = match key_expiry {
                Some(_) => None,
                None => node.key_expiry.or(node.paused_key_expiry),
            };
            node.key_expiry = key_expiry;
            if before == (node.key_expiry, node.paused_key_expiry) {
                return Ok(Some((None, node)));
            }
            tx.update_node(node.clone()).await?;
            Ok(Some((Some(tx), node)))
        })
        .await?;
        let Some((tx, node)) = found else {
            return Ok(None);
        };
        let Some(tx) = tx else {
            return Ok(Some(node));
        };
        let entry = audit!(by, "node.key-expiry.set", Target::Node(node.id), expiry = ?node.key_expiry, "node key expiry set");
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            Some(node)
        })
        .await
    }

    /// Let the key of `node` expire again, at the time it was to before
    /// that was switched off, which may have passed. A key that never
    /// was to expire, such as that of a node that logged in with tags,
    /// is given the configured lifetime from now. One that expires
    /// already keeps its time. Returns the node as it now is, or `None`
    /// if there is no such node.
    ///
    /// Fails with [`PluginError::Invalid`] if there is no time to give:
    /// keys do not expire here by configuration.
    pub async fn resume_node_expiry(&self, by: Actor, node: NodeId) -> CoreResult<Option<Node>> {
        let ctx = self.ctx();
        let found = within(&ctx, async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteDevices).await?;
            let Some(mut node) = tx.get_node(node).await? else {
                return Ok(None);
            };
            if node.key_expiry.is_some() {
                return Ok(Some((None, node)));
            }
            let lifetime = self.inner.config.node_expiry;
            let expiry = node
                .paused_key_expiry
                .take()
                .or_else(|| lifetime.and_then(|d| ctx.now().checked_add(d)));
            if expiry.is_none() {
                return Err(PluginError::Invalid(
                    "the server is configured to let node keys live for good, \
                     so there is no time for this one to expire"
                        .into(),
                )
                .into());
            }
            node.key_expiry = expiry;
            tx.update_node(node.clone()).await?;
            Ok(Some((Some(tx), node)))
        })
        .await?;
        let Some((changed, node)) = found else {
            return Ok(None);
        };
        let Some(tx) = changed else {
            return Ok(Some(node));
        };
        let entry = audit!(by, "node.key-expiry.resume", Target::Node(node.id), expiry = ?node.key_expiry, "node key expires again");
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            Some(node)
        })
        .await
    }

    /// Approve the device `node` runs on, or take its approval back.
    /// The decision is the device's: every node of the machine takes it,
    /// whoever they belong to. A device that is not approved stays
    /// registered and may stay connected, but is told about nobody, and
    /// nobody about it, until it is approved; no new login is needed
    /// then. Returns the node as it now is, or `None` if there is no
    /// such node.
    ///
    /// This holds whether or not new devices wait for approval
    /// ([`Tailnet::device_approval`]): that setting only says what
    /// happens to a device when it first registers.
    pub async fn set_node_approval(
        &self,
        by: Actor,
        node: NodeId,
        approved: bool,
    ) -> CoreResult<Option<Node>> {
        let ctx = self.ctx();
        let found = within(&ctx, async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteDevices).await?;
            let Some(mut node) = tx.get_node(node).await? else {
                return Ok(None);
            };
            self.follow_stored_policy(&ctx, &*tx).await?;
            let mut changed = Vec::new();
            for mut sibling in tx.nodes_by_machine_key(&node.machine_key).await? {
                if sibling.approved != approved {
                    sibling.approved = approved;
                    // The routes it advertised while it waited are
                    // judged by the policy now that it is let in.
                    self.approve_by_policy(&ctx, &*tx, &mut sibling).await?;
                    changed.push(sibling.id);
                    if sibling.id == node.id {
                        node = sibling.clone();
                    }
                    tx.update_node(sibling).await?;
                }
            }
            Ok(Some((tx, node, changed)))
        })
        .await?;
        let Some((tx, node, changed)) = found else {
            return Ok(None);
        };
        if changed.is_empty() {
            return Ok(Some(node));
        }
        let entry = audit!(by, "node.approval.set", Target::Node(node.id), nodes = ?changed, approved, "device approval changed");
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            Some(node)
        })
        .await
    }

    /// Whether a device that registers for the first time waits for an
    /// administrator's approval before it is part of the tailnet (see
    /// [`Node::approved`]).
    pub async fn device_approval(&self) -> CoreResult<bool> {
        within(&self.ctx(), async {
            Ok(self.store().tailnet_settings().await?.device_approval)
        })
        .await
    }

    /// Say whether new devices wait for approval from now on. It is kept
    /// in the store and holds across restarts. No device that is already
    /// registered changes: the ones that wait keep waiting when it is
    /// switched off, and the ones let in stay in when it is switched on.
    /// Returns whether the setting changed.
    pub async fn set_device_approval(&self, by: Actor, waits: bool) -> CoreResult<bool> {
        let changed = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteSettings).await?;
            let mut settings = tx.tailnet_settings().await?;
            if settings.device_approval == waits {
                return Ok(None);
            }
            settings.device_approval = waits;
            tx.set_tailnet_settings(&settings).await?;
            Ok(Some(tx))
        })
        .await?;
        let Some(tx) = changed else {
            return Ok(false);
        };
        let entry = audit!(
            by,
            "tailnet.device-approval.set",
            Target::Tailnet,
            waits,
            "device approval setting changed"
        );
        entry.store(&*tx).await?;
        self.save_unseen(tx, async move {
            entry.log();
            true
        })
        .await
    }

    /// The node a map request is for, if `node_key` belongs to the machine
    /// that authenticated the session.
    pub async fn node_for_session(
        &self,
        machine_key: &MachineKey,
        node_key: &NodeKey,
    ) -> CoreResult<Option<Node>> {
        Ok(self
            .store()
            .node_by_node_key(node_key)
            .await?
            .filter(|n| &n.machine_key == machine_key))
    }

    /// Record what a client reported in a map request. Notifies peers only
    /// if something they would see changed. A node whose device was given
    /// a new hostname is renamed to match.
    pub async fn update_endpoints(
        &self,
        node: NodeId,
        disco_key: Option<DiscoKey>,
        endpoints: Vec<SocketAddr>,
        hostinfo: Option<serde_json::Value>,
        cap_version: u32,
    ) -> CoreResult<()> {
        self.record_report(node, disco_key, endpoints, hostinfo, cap_version, false)
            .await
    }

    /// Record what a client said beside its request to open a map
    /// stream, where nothing was known of the node yet.
    ///
    /// Clients report changes in requests of their own, which overlap
    /// with this one. It may have been written before such a report and
    /// be handled after it, and the client does not repeat a report that
    /// was accepted, so nothing it says replaces what is stored.
    pub async fn fill_in_endpoints(
        &self,
        node: NodeId,
        disco_key: Option<DiscoKey>,
        endpoints: Vec<SocketAddr>,
        hostinfo: Option<serde_json::Value>,
        cap_version: u32,
    ) -> CoreResult<()> {
        self.record_report(node, disco_key, endpoints, hostinfo, cap_version, true)
            .await
    }

    /// `only_missing`: leave what is stored as it is.
    async fn record_report(
        &self,
        node: NodeId,
        disco_key: Option<DiscoKey>,
        endpoints: Vec<SocketAddr>,
        hostinfo: Option<serde_json::Value>,
        cap_version: u32,
        only_missing: bool,
    ) -> CoreResult<()> {
        // One transaction from reading the node to writing it back:
        // clients send map requests that overlap, and one working from an
        // older copy would otherwise undo a rename made by the other.
        // Names are chosen in it too, so two nodes cannot pick one at
        // once.
        let ctx = self.ctx();
        let changed = within(&ctx, async {
            let tx = self.store().begin().await?;
            let Some(mut current) = tx.get_node(node).await? else {
                return Ok(None);
            };
            let before = current.clone();
            // A client that reported its disco key reported its endpoints
            // with it, and having none is a report too.
            if !only_missing || before.disco_key.is_none() {
                current.endpoints = endpoints;
            }
            if disco_key.is_some() && (!only_missing || before.disco_key.is_none()) {
                current.disco_key = disco_key;
            }
            if hostinfo.is_some() && (!only_missing || before.hostinfo.is_none()) {
                current.hostinfo = hostinfo;
            }
            // A request that gives no version says nothing about the
            // client, and leaves what an earlier one said.
            if cap_version != 0 && (!only_missing || before.cap_version.is_none()) {
                current.cap_version = Some(cap_version);
            }
            let reported = current
                .hostinfo
                .as_ref()
                .and_then(|h| h.get("Hostname"))
                .and_then(|h| h.as_str())
                .filter(|h| !h.is_empty())
                .map(dns::sanitize_hostname);
            if let Some(hostname) = reported
                && hostname != current.hostname
            {
                let taken = tx.list_nodes().await?;
                let zone = current.zone.as_deref();
                let reserved = self.reserved_names(&*tx, zone).await?;
                current.given_name =
                    dns::given_name_for(&hostname, zone, Some(&current), &taken, &reserved);
                current.hostname = hostname;
                tracing::info!(node = node.0, name = %current.given_name, "node renamed");
            }
            if current == before {
                return Ok(None);
            }
            if current.hostinfo != before.hostinfo {
                self.follow_stored_policy(&ctx, &*tx).await?;
                self.approve_by_policy(&ctx, &*tx, &mut current).await?;
            }
            tx.update_node(current).await?;
            Ok(Some(tx))
        })
        .await?;
        if let Some(tx) = changed {
            self.save(tx, async {}).await?;
        }
        Ok(())
    }

    /// Remove a node. Its open map stream, if any, is told the node is
    /// gone. Returns whether the node existed.
    pub async fn delete_node(&self, by: Actor, node: NodeId) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteDevices).await?;
            // Once the node is gone, nothing says any more that its user
            // was here until now.
            if self.is_online(node)
                && let Some(user) = tx.get_node(node).await?.and_then(|n| n.person())
            {
                tx.mark_seen(&[], &[user], SystemTime::now()).await?;
            }
            Ok(tx.delete_node(node).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = deleted else {
            return Ok(false);
        };
        let entry = audit!(by, "node.delete", Target::Node(node), "node deleted");
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            true
        })
        .await
    }

    /// Give a node the name an administrator chose, or with `None` let
    /// its name follow the device's hostname again. Returns `None` if
    /// there is no such node.
    ///
    /// A chosen name is taken exactly or refused: with
    /// [`PluginError::Invalid`] if it is not a name the DNS can carry,
    /// with [`PluginError::Conflict`] if another node of its zone, an
    /// extra DNS record or a DNS zone has it. It then stays when the
    /// device changes its hostname, until an administrator hands the
    /// name back to the device.
    pub async fn rename_node(
        &self,
        by: Actor,
        id: NodeId,
        name: Option<&str>,
    ) -> CoreResult<Option<Node>> {
        let renamed = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteDevices).await?;
            let Some(mut node) = tx.get_node(id).await? else {
                return Ok(None);
            };
            let before = (node.given_name.clone(), node.name_chosen);
            let zone = node.zone.as_deref();
            if let Some(name) = name {
                let domain = dns::zone_domain(zone, &self.inner.config.base_domain);
                dns::check_given_name(name, &domain).map_err(PluginError::Invalid)?;
            }
            let reserved = self.reserved_names(&*tx, zone).await?;
            let mut others = tx.list_nodes().await?;
            others.retain(|n| n.id != id);
            match name {
                Some(name) => {
                    // A node sharing a record's name would be sent part
                    // of what was meant for the record.
                    if name != node.given_name {
                        refuse_taken_name(name, zone, &others, &reserved)?;
                    }
                    name.clone_into(&mut node.given_name);
                    node.name_chosen = true;
                }
                None if node.name_chosen => {
                    node.name_chosen = false;
                    node.given_name =
                        dns::given_name_for(&node.hostname, zone, None, &others, &reserved);
                }
                None => {}
            }
            if before == (node.given_name.clone(), node.name_chosen) {
                return Ok(Some((None, node)));
            }
            tx.update_node(node.clone()).await?;
            Ok(Some((Some(tx), node)))
        })
        .await?;
        let Some((tx, node)) = renamed else {
            return Ok(None);
        };
        let Some(tx) = tx else {
            return Ok(Some(node));
        };
        let entry = audit!(
            by,
            "node.rename",
            Target::Node(id),
            name = %node.given_name,
            chosen = node.name_chosen,
            "node renamed by an administrator"
        );
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            Some(node)
        })
        .await
    }

    /// Replace a node's tags with `tags`, which makes it a tagged node:
    /// one the policy treats as owned by its tags rather than its user.
    /// Returns `None` if there is no such node.
    ///
    /// The tags last until a login renews the node (see
    /// `node_for_grant`): a login carries its own tags, or none, and
    /// those replace these. The node still holds the login it had, with
    /// its key expiry, and logging out ends it. Its approved routes are
    /// not kept:
    /// as at a login that changes its tags, it keeps only those the
    /// policy approves for the tags it now has.
    ///
    /// Fails with [`PluginError::Invalid`] if `tags` is empty, since
    /// tags are not taken off a node this way; if one of them is not of
    /// the form `tag:name`; or if the policy in force does not define
    /// one of them. Fails with [`PluginError::Conflict`] if the machine
    /// already has a tagged node other than this one: a machine has at
    /// most one.
    ///
    /// On behalf of `by`: it also fails with [`PluginError::Invalid`] if
    /// one of the tags is not theirs to give.
    pub async fn set_node_tags(
        &self,
        by: Actor,
        id: NodeId,
        tags: BTreeSet<String>,
    ) -> CoreResult<Option<Node>> {
        if tags.is_empty() {
            return Err(PluginError::Invalid(
                "a node's tags cannot all be removed: name at least one tag".into(),
            )
            .into());
        }
        check_tag_names(&tags)?;
        let ctx = self.ctx();
        let tagged = within(&ctx, async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteDevices).await?;
            let Some(mut node) = tx.get_node(id).await? else {
                return Ok(None);
            };
            // Judged by the policy the store holds now, in the
            // transaction that writes the tags.
            self.follow_stored_policy(&ctx, &*tx).await?;
            StateCtx::new(&ctx, &*tx, self.plugins.policy.as_deref())
                .check_tags(by, &tags)
                .await?;
            if node.tags == tags {
                return Ok(Some((None, node)));
            }
            if node.tags.is_empty() {
                let on_machine = tx.nodes_by_machine_key(&node.machine_key).await?;
                if let Some(other) = on_machine.iter().find(|n| !n.tags.is_empty()) {
                    return Err(PluginError::Conflict(format!(
                        "node {} on the same machine is tagged already, and a machine has \
                         one tagged node at most",
                        other.id.0
                    ))
                    .into());
                }
            }
            // A node that logged in as its user holds that login still.
            node.tags_given = node.tags.is_empty() || node.tags_given;
            node.tags = tags;
            // As at a login that changes them: routes were approved for
            // the node as it was, and under other tags it starts with
            // those the policy approves for it now.
            node.approved_routes.clear();
            self.approve_by_policy(&ctx, &*tx, &mut node).await?;
            tx.update_node(node.clone()).await?;
            Ok(Some((Some(tx), node)))
        })
        .await?;
        let Some((tx, node)) = tagged else {
            return Ok(None);
        };
        let Some(tx) = tx else {
            return Ok(Some(node));
        };
        let entry =
            audit!(by, "node.tags.set", Target::Node(id), tags = ?node.tags, "node tags set");
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            Some(node)
        })
        .await
    }

    /// Give every node that lacks an IPv4 or an IPv6 address the next
    /// free one, as a node gets when it registers. Addresses nodes
    /// already have are left alone. Returns one line per address given.
    pub async fn backfill_addresses(&self, by: Actor) -> CoreResult<Vec<String>> {
        let config = &self.inner.config;
        let (tx, changes) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteDevices).await?;
            let mut nodes = tx.list_nodes().await?;
            let mut changes = Vec::new();
            for at in 0..nodes.len() {
                let (id, hostname) = (nodes[at].id.0, nodes[at].hostname.clone());
                let before = changes.len();
                if nodes[at].ipv4.is_none() {
                    let ip = config
                        .ip_allocation
                        .v4(config.ipv4_prefix, &nodes)
                        .ok_or(CoreError::AddressesExhausted)?;
                    nodes[at].ipv4 = Some(ip);
                    changes.push(format!("assigned IPv4 {ip} to node {id} ({hostname})"));
                }
                if nodes[at].ipv6.is_none() {
                    let ip = config
                        .ip_allocation
                        .v6(config.ipv6_prefix, &nodes)
                        .ok_or(CoreError::AddressesExhausted)?;
                    nodes[at].ipv6 = Some(ip);
                    changes.push(format!("assigned IPv6 {ip} to node {id} ({hostname})"));
                }
                if changes.len() > before {
                    tx.update_node(nodes[at].clone()).await?;
                }
            }
            Ok((tx, changes))
        })
        .await?;
        if changes.is_empty() {
            return Ok(changes);
        }
        let entry = audit!(
            by,
            "tailnet.addresses.backfill",
            Target::Tailnet,
            addresses = changes.len(),
            "addresses backfilled"
        );
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            changes
        })
        .await
    }
}

/// Whether `tag` has the form of an ACL tag, `tag:name`.
pub fn is_tag(tag: &str) -> bool {
    tag.strip_prefix("tag:")
        .is_some_and(|name| !name.is_empty())
}

/// Refuse `name` for a node in `zone` that one of `others` or something
/// `reserved` has there.
pub(crate) fn refuse_taken_name(
    name: &str,
    zone: Option<&str>,
    others: &[Node],
    reserved: &[String],
) -> PluginResult<()> {
    if reserved.iter().any(|r| r == name) {
        return Err(PluginError::Conflict(format!(
            "{name:?} is the name of an extra DNS record or a DNS zone"
        )));
    }
    let within = |n: &Node| n.zone.as_deref() == zone;
    if others.iter().any(|n| within(n) && n.given_name == name) {
        return Err(PluginError::Conflict(format!(
            "another node is named {name:?}"
        )));
    }
    Ok(())
}

/// Fails with [`PluginError::Invalid`] if one of `tags` does not have the
/// form of a tag.
pub(crate) fn check_tag_names(tags: &BTreeSet<String>) -> PluginResult<()> {
    match tags.iter().find(|tag| !is_tag(tag)) {
        Some(tag) => Err(PluginError::Invalid(format!(
            "tag {tag:?} must look like tag:name"
        ))),
        None => Ok(()),
    }
}

/// Whether the node's key has expired, so that it has to log in again
/// and peers must stop talking to it.
pub fn key_expired(node: &Node, now: SystemTime) -> bool {
    node.key_expiry.is_some_and(|t| t <= now)
}

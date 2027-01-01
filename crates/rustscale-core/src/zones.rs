//! DNS zones: subdomains of the base domain that devices are placed in.
//!
//! See `docs/decisions/0039-dns-zones.md`.

use std::collections::BTreeSet;

use rustscale_plugin_api::PluginError;
use rustscale_types::{Node, NodeId};

use crate::dns::{self, DnsSettings};
use crate::nodes::refuse_taken_name;
use crate::{CoreResult, Tailnet, within};

/// The longest domain nodes can be named under. Every label of 63
/// characters then still makes a name the DNS can carry.
const MAX_DOMAIN: usize = 189;

/// Whether a zone can be called `name`. Returns what is wrong.
fn check_zone_name(name: &str, base_domain: &str) -> Result<(), String> {
    if name.contains('.') || !dns::is_domain(name) {
        return Err(format!(
            "{name:?} cannot be a DNS zone: use one label of 1 to 63 lower-case letters, digits \
             and hyphens, with no hyphen at either end"
        ));
    }
    let domain = dns::zone_domain(Some(name), base_domain);
    if domain.len() > MAX_DOMAIN {
        return Err(format!(
            "{domain} is {} characters long; to leave room for the names of devices, a zone and \
             the base domain have at most {MAX_DOMAIN}",
            domain.len()
        ));
    }
    Ok(())
}

impl Tailnet {
    /// The DNS zones there are.
    pub async fn zones(&self) -> CoreResult<BTreeSet<String>> {
        within(&self.ctx(), async {
            Ok(self.store().tailnet_settings().await?.zones)
        })
        .await
    }

    /// Define the DNS zone `name`, which devices can then be placed in.
    /// Returns whether it is new.
    ///
    /// Fails with [`PluginError::Invalid`] if `name` is not a DNS label
    /// or too long with the base domain, and with
    /// [`PluginError::Conflict`] if a device outside any zone has the
    /// name or the DNS settings give the zone's domain nameservers.
    pub async fn create_zone(&self, name: &str) -> CoreResult<bool> {
        let config = self.config();
        check_zone_name(name, &config.base_domain).map_err(PluginError::Invalid)?;
        let created = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let mut settings = tx.tailnet_settings().await?;
            if !settings.zones.insert(name.to_owned()) {
                return Ok(None);
            }
            let nodes = tx.list_nodes().await?;
            if let Some(node) = nodes
                .iter()
                .find(|n| n.zone.is_none() && n.given_name == name)
            {
                return Err(PluginError::Conflict(format!(
                    "node {} is named {name:?}: rename it first",
                    node.id.0
                ))
                .into());
            }
            let dns = DnsSettings::in_force(&config.dns, &settings.dns, &config.base_domain);
            let new = BTreeSet::from([name.to_owned()]);
            if dns.magic_dns && dns::split_zone(&dns.split, &new, &config.base_domain).is_some() {
                return Err(PluginError::Conflict(format!(
                    "{name}.{} has nameservers of its own in the DNS settings",
                    config.base_domain
                ))
                .into());
            }
            tx.set_tailnet_settings(&settings).await?;
            Ok(Some(tx))
        })
        .await?;
        let Some(tx) = created else {
            return Ok(false);
        };
        let zone = name.to_owned();
        self.save(tx, async move {
            tracing::info!(zone, "DNS zone created");
            true
        })
        .await
    }

    /// Remove the DNS zone `name`. Returns whether there was one. Fails
    /// with [`PluginError::Conflict`] while a device is in it.
    pub async fn delete_zone(&self, name: &str) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let mut settings = tx.tailnet_settings().await?;
            if !settings.zones.remove(name) {
                return Ok(None);
            }
            let nodes = tx.list_nodes().await?;
            let inside = nodes
                .iter()
                .filter(|n| n.zone.as_deref() == Some(name))
                .count();
            if inside > 0 {
                return Err(PluginError::Conflict(format!(
                    "{inside} nodes are in the DNS zone {name:?}: move them out first"
                ))
                .into());
            }
            tx.set_tailnet_settings(&settings).await?;
            Ok(Some(tx))
        })
        .await?;
        let Some(tx) = deleted else {
            return Ok(false);
        };
        let zone = name.to_owned();
        self.save(tx, async move {
            tracing::info!(zone, "DNS zone deleted");
            true
        })
        .await
    }

    /// Place a node in `zone`, or with `None` directly under the base
    /// domain. Returns `None` if there is no such node.
    ///
    /// A name made from the device's hostname is made again for where the
    /// node now is, so the second `nas` of the tailnet is `nas` in a zone
    /// without one. A name an administrator chose is kept or the move is
    /// refused.
    ///
    /// Fails with [`PluginError::NotFound`] if there is no such zone, and
    /// with [`PluginError::Conflict`] if the node's chosen name is taken
    /// there.
    pub async fn set_node_zone(&self, id: NodeId, zone: Option<&str>) -> CoreResult<Option<Node>> {
        let moved = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let Some(mut node) = tx.get_node(id).await? else {
                return Ok(None);
            };
            if let Some(zone) = zone
                && !tx.tailnet_settings().await?.zones.contains(zone)
            {
                return Err(PluginError::NotFound(format!("DNS zone {zone:?}")).into());
            }
            if node.zone.as_deref() == zone {
                return Ok(Some((None, node)));
            }
            let reserved = self.reserved_names(&*tx, zone).await?;
            let mut others = tx.list_nodes().await?;
            others.retain(|n| n.id != id);
            if node.name_chosen {
                refuse_taken_name(&node.given_name, zone, &others, &reserved)?;
            } else {
                node.given_name =
                    dns::given_name_for(&node.hostname, zone, None, &others, &reserved);
            }
            node.zone = zone.map(str::to_owned);
            tx.update_node(node.clone()).await?;
            Ok(Some((Some(tx), node)))
        })
        .await?;
        let Some((tx, node)) = moved else {
            return Ok(None);
        };
        let Some(tx) = tx else {
            return Ok(Some(node));
        };
        self.save(tx, async move {
            tracing::info!(node = id.0, name = %node.short_name(), "node moved to another DNS zone");
            Some(node)
        })
        .await
    }
}

//! Node names and the DNS settings clients are sent.
//!
//! Everything that decides what a node is called in DNS lives here. The
//! zones nodes are placed in are in `zones.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ipnet::{Ipv4Net, Ipv6Net};
use rustscale_plugin_api::{PluginResult, StoreOps};
use rustscale_types::{Action, Actor, DnsChoices, Node, NodeId, Resolver, ResolverAddr};

use crate::audit::{Target, audit};
use crate::credentials::still_may;
use crate::{CoreError, CoreResult, Tailnet, within};

/// The longest DNS label.
const MAX_LABEL: usize = 63;

/// An address record clients answer themselves, next to the names of
/// their peers: an A record for an IPv4 address, an AAAA record for an
/// IPv6 one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// The full name, lowercase and without a trailing dot.
    pub name: String,
    pub addr: IpAddr,
}

/// The DNS settings of the tailnet in force, the same for every node.
/// Domains are lowercase and carry no trailing dot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSettings {
    /// Whether clients are told to resolve node names themselves (MagicDNS).
    pub magic_dns: bool,
    /// Resolvers for every name no other rule covers.
    pub nameservers: Vec<Resolver>,
    /// Whether `nameservers` replace the resolvers a device already has
    /// (from its network or its user), or are only used by devices that
    /// have none.
    pub override_local_dns: bool,
    /// Resolvers for the names under one domain (split DNS).
    pub split: BTreeMap<String, Vec<Resolver>>,
    /// Domains bare names are tried under, after the base domain.
    pub search_domains: Vec<String>,
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            magic_dns: true,
            nameservers: Vec::new(),
            override_local_dns: true,
            split: BTreeMap::new(),
            search_domains: Vec::new(),
        }
    }
}

impl DnsSettings {
    /// What is in force: each setting as the configuration file fixes
    /// it, else as it was `stored` while the server ran, else the
    /// default.
    pub(crate) fn in_force(fixed: &DnsChoices, stored: &DnsChoices, base_domain: &str) -> Self {
        let default = Self::default();
        let magic_dns = fixed
            .magic_dns
            .or(stored.magic_dns)
            .unwrap_or(default.magic_dns);
        let mut split = first(&fixed.split, &stored.split).unwrap_or_default();
        // A stored domain was allowed when it was set, and the file may
        // have come to say otherwise since. MagicDNS answers for the
        // base domain then.
        if magic_dns && fixed.split.is_none() {
            split.remove(base_domain);
        }
        Self {
            magic_dns,
            nameservers: first(&fixed.nameservers, &stored.nameservers).unwrap_or_default(),
            override_local_dns: fixed
                .override_local_dns
                .or(stored.override_local_dns)
                .unwrap_or(default.override_local_dns),
            split,
            search_domains: first(&fixed.search_domains, &stored.search_domains)
                .unwrap_or_default(),
        }
    }
}

fn first<T: Clone>(fixed: &Option<T>, stored: &Option<T>) -> Option<T> {
    fixed.as_ref().or(stored.as_ref()).cloned()
}

/// Take `wanted` for one setting: into `stored`, unless the file has it
/// `fixed`, where only the value it has already is accepted.
fn choose<T: PartialEq>(
    setting: &'static str,
    wanted: Option<T>,
    fixed: Option<&T>,
    stored: &mut Option<T>,
) -> CoreResult<()> {
    match (wanted, fixed) {
        (None, _) => Ok(()),
        (Some(wanted), Some(fixed)) if wanted == *fixed => Ok(()),
        (Some(_), Some(_)) => Err(CoreError::FixedInConfig(setting)),
        (Some(wanted), None) => {
            *stored = Some(wanted);
            Ok(())
        }
    }
}

/// Whether `domain` is a domain name as this server writes them:
/// lowercase letters, digits and hyphens in labels separated by dots,
/// without a trailing dot.
pub fn is_domain(domain: &str) -> bool {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= MAX_LABEL
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    domain.len() <= 253 && domain.split('.').all(label_ok)
}

/// What [`is_domain`] asks for, to tell a person.
pub const DOMAIN_RULES: &str = "use lowercase letters, digits and hyphens in labels separated by \
                                dots, without a trailing dot";

/// Whether clients could use what is asked for. Returns what is wrong.
fn check(
    settings: &DnsSettings,
    zones: &BTreeSet<String>,
    base_domain: &str,
) -> Result<(), String> {
    for domain in settings.search_domains.iter().chain(settings.split.keys()) {
        if !is_domain(domain) {
            return Err(format!("{domain:?} is not a domain name: {DOMAIN_RULES}"));
        }
    }
    for (domain, resolvers) in &settings.split {
        if resolvers.is_empty() {
            return Err(format!(
                "{domain} has no nameservers: give at least one, or leave the domain out"
            ));
        }
    }
    if settings.magic_dns && settings.split.contains_key(base_domain) {
        return Err(format!(
            "{base_domain} is the tailnet's own domain, which clients resolve themselves while \
             MagicDNS is on: it cannot have nameservers"
        ));
    }
    if settings.magic_dns
        && let Some(zone) = split_zone(&settings.split, zones, base_domain)
    {
        return Err(format!(
            "{zone}.{base_domain} is the DNS zone {zone:?} of the tailnet, which clients resolve \
             themselves while MagicDNS is on: it cannot have nameservers"
        ));
    }
    Ok(())
}

/// The first of `zones` whose domain `split` gives nameservers.
pub(crate) fn split_zone<'a>(
    split: &BTreeMap<String, Vec<Resolver>>,
    zones: &'a BTreeSet<String>,
    base_domain: &str,
) -> Option<&'a String> {
    zones
        .iter()
        .find(|zone| split.contains_key(&zone_domain(Some(zone), base_domain)))
}

impl Tailnet {
    /// The DNS settings in force. Extra records are apart, see
    /// [`Tailnet::extra_records`].
    pub async fn dns_settings(&self) -> CoreResult<DnsSettings> {
        Ok(self.snapshot().await?.dns.clone())
    }

    /// Change DNS settings while the server runs. `change` is given the
    /// ones in force and answers with those to set; what it leaves out
    /// stays. They are kept in the store, and connected clients are sent
    /// them. A setting the configuration file has cannot be given
    /// another value, and a change that cannot be made in full is not
    /// made at all. Returns the settings in force afterwards, and
    /// whether they differ from before.
    pub async fn change_dns(
        &self,
        by: Actor,
        change: impl FnOnce(&DnsSettings) -> DnsChoices + Send,
    ) -> CoreResult<(DnsSettings, bool)> {
        let config = self.config();
        let fixed = &config.dns;
        let (tx, now, changed) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteDns).await?;
            let mut settings = tx.tailnet_settings().await?;
            let before = DnsSettings::in_force(fixed, &settings.dns, &config.base_domain);
            let wanted = change(&before);
            let stored_before = settings.dns.clone();
            let stored = &mut settings.dns;
            // One that is passed over is nowhere to be seen, so it must
            // not get in the way of this change.
            if before.magic_dns
                && let Some(split) = &mut stored.split
            {
                split.remove(&config.base_domain);
                for zone in &settings.zones {
                    split.remove(&zone_domain(Some(zone), &config.base_domain));
                }
            }
            choose(
                "dns.magic_dns",
                wanted.magic_dns,
                fixed.magic_dns.as_ref(),
                &mut stored.magic_dns,
            )?;
            choose(
                "dns.nameservers.global",
                wanted.nameservers,
                fixed.nameservers.as_ref(),
                &mut stored.nameservers,
            )?;
            choose(
                "dns.override_local_dns",
                wanted.override_local_dns,
                fixed.override_local_dns.as_ref(),
                &mut stored.override_local_dns,
            )?;
            choose(
                "dns.nameservers.split",
                wanted.split,
                fixed.split.as_ref(),
                &mut stored.split,
            )?;
            choose(
                "dns.search_domains",
                wanted.search_domains,
                fixed.search_domains.as_ref(),
                &mut stored.search_domains,
            )?;
            // As asked for, before a domain that cannot be is passed over.
            let asked = DnsSettings {
                split: first(&fixed.split, &stored.split).unwrap_or_default(),
                ..DnsSettings::in_force(fixed, stored, &config.base_domain)
            };
            // What the file has is not this change's doing: a zone it gives
            // nameservers is passed over (`DnsConfig::placed_in`).
            let none = BTreeSet::new();
            let zones = match fixed.split {
                Some(_) => &none,
                None => &settings.zones,
            };
            check(&asked, zones, &config.base_domain).map_err(CoreError::UnusableDns)?;
            if settings.dns == stored_before {
                return Ok((None, before, false));
            }
            tx.set_tailnet_settings(&settings).await?;
            let changed = asked != before;
            Ok((Some(tx), asked, changed))
        })
        .await?;
        match tx {
            None => {}
            Some(tx) if changed => {
                let entry = audit!(by, "dns.set", Target::Tailnet, "DNS settings changed");
                entry.store(&*tx).await?;
                self.save(tx, async move {
                    entry.log();
                })
                .await?;
            }
            // A default was chosen by name; clients are told the same.
            Some(tx) => {
                let entry = audit!(
                    by,
                    "dns.set",
                    Target::Tailnet,
                    in_force = "unchanged",
                    "DNS settings stored"
                );
                entry.store(&*tx).await?;
                self.save_unseen(tx, async move {
                    entry.log();
                })
                .await?;
            }
        }
        Ok((now, changed))
    }
}

/// The DNS settings one node is sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsConfig {
    /// Whether the client should take over lookups under the base domain
    /// and answer them itself (MagicDNS). Clients build the records from
    /// the names of the nodes in their netmap, so a node can only look up
    /// peers it may see.
    pub magic_dns: bool,
    /// Domains the client tries a bare name under, most preferred first,
    /// without trailing dots.
    pub search_domains: Vec<String>,
    /// Resolvers the client uses instead of the device's own.
    pub resolvers: Vec<Resolver>,
    /// Resolvers the client uses only where the device has none.
    pub fallback_resolvers: Vec<Resolver>,
    /// Domains whose names are looked up at particular resolvers. A
    /// domain with no resolvers is one the client answers itself: with
    /// MagicDNS, the reverse-lookup zones of the address ranges nodes are
    /// numbered from, so that the name of a node's address is asked of
    /// the client and not of a nameserver that cannot know it.
    pub routes: BTreeMap<String, Vec<Resolver>>,
    /// Records the client answers itself.
    pub extra_records: Vec<DnsRecord>,
    /// The names the node may get a certificate for, with the server
    /// publishing the DNS records that prove it holds them: its own
    /// full name, or none.
    pub cert_domains: Vec<String>,
    /// Names an exit node does not look up for the clients using it:
    /// each is a suffix starting with a dot. With MagicDNS, the base
    /// domain, so that a device let through an exit node cannot ask it
    /// for the addresses behind the tailnet's names. Reverse lookups of
    /// tailnet addresses are left open on purpose, as Tailscale's
    /// service and Headscale leave them.
    pub exit_node_filtered: Vec<String>,
}

impl DnsConfig {
    pub(crate) fn for_node(
        base_domain: &str,
        prefixes: (Ipv4Net, Ipv6Net),
        settings: &DnsSettings,
        extra_records: &[DnsRecord],
    ) -> Self {
        let magic_dns = settings.magic_dns;
        // The base domain only helps as a search domain where something
        // answers for it, and only MagicDNS answers for it.
        let mut search_domains = Vec::new();
        let base = magic_dns.then(|| base_domain.to_owned());
        for domain in base
            .into_iter()
            .chain(settings.search_domains.iter().cloned())
        {
            if !search_domains.contains(&domain) {
                search_domains.push(domain);
            }
        }
        let (resolvers, fallback_resolvers) = if settings.override_local_dns {
            (settings.nameservers.clone(), Vec::new())
        } else {
            (Vec::new(), settings.nameservers.clone())
        };
        let mut routes = settings.split.clone();
        if magic_dns {
            let zones = reverse_zones_v4(prefixes.0)
                .into_iter()
                .chain(reverse_zones_v6(prefixes.1));
            for zone in zones {
                // Resolvers the administrator set for a zone stay.
                routes.entry(zone).or_default();
            }
        }
        Self {
            magic_dns,
            search_domains,
            resolvers,
            fallback_resolvers,
            routes,
            extra_records: extra_records.to_vec(),
            cert_domains: Vec::new(),
            // Without MagicDNS the base domain may be a public one whose
            // names clients rightly ask an exit node for.
            exit_node_filtered: if magic_dns && !base_domain.is_empty() {
                vec![format!(".{}", base_domain.to_lowercase())]
            } else {
                Vec::new()
            },
        }
    }

    /// These settings as a node in `zone` is sent them, where the tailnet
    /// has `zones`. Without MagicDNS nothing answers for zones, and they
    /// stay as they are.
    #[must_use]
    pub(crate) fn placed_in(
        mut self,
        zone: Option<&str>,
        zones: &BTreeSet<String>,
        base_domain: &str,
    ) -> Self {
        if !self.magic_dns {
            return self;
        }
        // Nobody can give a zone nameservers, but the configuration file
        // may come to after the zone was made.
        for zone in zones {
            self.routes.remove(&zone_domain(Some(zone), base_domain));
        }
        if let Some(zone) = zone {
            let domain = zone_domain(Some(zone), base_domain);
            self.search_domains.retain(|other| *other != domain);
            self.search_domains.insert(0, domain);
            // A client takes over lookups under the domain its own name
            // is in, here its zone. That it also answers for the rest of
            // the tailnet has to be said.
            self.routes.entry(base_domain.to_owned()).or_default();
        }
        self
    }
}

/// Where NextDNS answers DNS over HTTPS. A resolver is NextDNS's when its
/// URL is this, or this followed by a path or a query.
const NEXTDNS: &str = "https://dns.nextdns.io";

/// The policy attribute that names the NextDNS profile a node asks, as
/// `nextdns:<profile>`.
const ATTR_NEXTDNS: &str = "nextdns:";

/// The policy attribute that keeps a node's details from NextDNS.
const ATTR_NEXTDNS_NO_DEVICE_INFO: &str = "nextdns:no-device-info";

impl DnsConfig {
    /// These settings as `node` is sent them: every NextDNS resolver asks
    /// the profile the node's policy `attributes` name, if they name one,
    /// and is told which device is asking unless they say not to.
    /// Resolvers that are not NextDNS's stay as they are.
    #[must_use]
    pub(crate) fn asked_by(self, node: &Node, attributes: Option<&BTreeSet<String>>) -> Self {
        self.asked_by_device(&device_details(node), attributes)
    }

    /// As [`Self::asked_by`], for a device NextDNS is told `details` of.
    fn asked_by_device(
        mut self,
        details: &[(&'static str, String)],
        attributes: Option<&BTreeSet<String>>,
    ) -> Self {
        let profile = attributes.and_then(nextdns_profile);
        let tell = !attributes.is_some_and(|all| all.contains(ATTR_NEXTDNS_NO_DEVICE_INFO));
        let device = tell.then_some(details);
        let lists = [&mut self.resolvers, &mut self.fallback_resolvers]
            .into_iter()
            .chain(self.routes.values_mut());
        for resolver in lists.flatten() {
            let ResolverAddr::Https(url) = &mut resolver.addr else {
                continue;
            };
            if !is_nextdns(url) {
                continue;
            }
            if let Some(profile) = profile {
                *url = format!("{NEXTDNS}/{profile}");
            }
            if let Some(device) = device {
                *url = with_query(url, device);
            }
        }
        self
    }
}

/// Whether `url` is a NextDNS resolver. The whole host is compared, so a
/// look-alike such as `https://dns.nextdns.io.example.com/` is not one
/// and is never sent a device's details.
fn is_nextdns(url: &str) -> bool {
    url.strip_prefix(NEXTDNS)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?']))
}

/// The NextDNS profile `attributes` name. Of several, the first in order
/// wins, so the choice is the same every time. A name that could not be
/// a profile (anything but 1 to 64 letters, digits, `.`, `_` and `-`) is
/// passed over: it goes into a URL, where a `/` or `?` would mean
/// something else.
fn nextdns_profile(attributes: &BTreeSet<String>) -> Option<&str> {
    attributes
        .iter()
        .filter(|attribute| *attribute != ATTR_NEXTDNS_NO_DEVICE_INFO)
        .filter_map(|attribute| attribute.strip_prefix(ATTR_NEXTDNS))
        .find(|profile| {
            (1..=64).contains(&profile.len())
                && profile
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// What NextDNS is told about `node`, as query parameters: its id, the
/// name it has in the tailnet, its operating system and its first
/// address. These are what Tailscale's own service tells it.
fn device_details(node: &Node) -> Vec<(&'static str, String)> {
    let mut details = vec![
        ("device_id", node.id.0.to_string()),
        ("device_name", node.short_name()),
    ];
    let os = node
        .hostinfo
        .as_ref()
        .and_then(|hostinfo| hostinfo.get("OS"))
        .and_then(|os| os.as_str());
    if let Some(os) = os {
        details.push(("device_model", os.to_owned()));
    }
    let address = node.ipv4.map(IpAddr::V4).or(node.ipv6.map(IpAddr::V6));
    if let Some(address) = address {
        details.push(("device_ip", address.to_string()));
    }
    details
}

/// `url` with `parameters` in its query. Parameters the URL already has
/// stay, except those of the same name, and all are written in order of
/// name.
fn with_query(url: &str, parameters: &[(&'static str, String)]) -> String {
    let (url, fragment) = match url.split_once('#') {
        Some((url, fragment)) => (url, Some(fragment)),
        None => (url, None),
    };
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let mut pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .filter(|(name, _)| !parameters.iter().any(|(new, _)| new == name))
        .collect();
    pairs.extend(
        parameters
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone())),
    );
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    match fragment {
        Some(fragment) => format!("{base}?{query}#{fragment}"),
        None => format!("{base}?{query}"),
    }
}

/// The reverse-lookup zones that together hold exactly the addresses of
/// `prefix`, without trailing dots: `100.64.0.0/10` gives
/// `64.100.in-addr.arpa` to `127.100.in-addr.arpa`. A zone ends on a
/// whole octet, so a prefix that does not is covered by several.
fn reverse_zones_v4(prefix: Ipv4Net) -> Vec<String> {
    let octets = prefix.network().octets();
    let whole = usize::from(prefix.prefix_len() / 8);
    let zone = |labels: &[u8]| {
        let labels: Vec<String> = labels.iter().rev().map(u8::to_string).collect();
        format!("{}.in-addr.arpa", labels.join("."))
    };
    let spare = prefix.prefix_len() % 8;
    if whole == 0 && spare == 0 {
        return vec!["in-addr.arpa".to_owned()];
    }
    if spare == 0 {
        return vec![zone(&octets[..whole])];
    }
    let first = octets[whole];
    (0..1u16 << (8 - spare))
        .filter_map(|n| u8::try_from(u16::from(first) + n).ok())
        .map(|last| {
            let mut labels = octets[..whole].to_vec();
            labels.push(last);
            zone(&labels)
        })
        .collect()
}

/// As [`reverse_zones_v4`], for an IPv6 prefix: its zones end on a whole
/// hexadecimal digit. `fd7a:115c:a1e0::/48` gives
/// `0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa`.
fn reverse_zones_v6(prefix: Ipv6Net) -> Vec<String> {
    let digits: Vec<u8> = prefix
        .network()
        .octets()
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0xf])
        .collect();
    let whole = usize::from(prefix.prefix_len() / 4);
    let zone = |digits: &[u8]| {
        let labels: Vec<String> = digits.iter().rev().map(|d| format!("{d:x}")).collect();
        match labels.is_empty() {
            true => "ip6.arpa".to_owned(),
            false => format!("{}.ip6.arpa", labels.join(".")),
        }
    };
    let spare = prefix.prefix_len() % 4;
    if spare == 0 {
        return vec![zone(&digits[..whole])];
    }
    let first = digits[whole];
    (0..1u8 << (4 - spare))
        .map(|n| {
            let mut labels = digits[..whole].to_vec();
            labels.push(first + n);
            zone(&labels)
        })
        .collect()
}

/// The fully qualified name of `node`, without a trailing dot.
pub fn fqdn(node: &Node, base_domain: &str) -> String {
    format!("{}.{base_domain}", node.short_name())
}

/// The domain the nodes of `zone` are named directly under: the base
/// domain for those in none.
pub fn zone_domain(zone: Option<&str>, base_domain: &str) -> String {
    match zone {
        Some(zone) => format!("{zone}.{base_domain}"),
        None => base_domain.to_owned(),
    }
}

/// Lowercase DNS label: letters, digits and hyphens, at most 63 characters.
pub(crate) fn sanitize_hostname(raw: &str) -> String {
    let label: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let label = label.trim_matches('-');
    let label: String = label.chars().take(MAX_LABEL).collect();
    let label = label.trim_end_matches('-');
    if label.is_empty() {
        "node".into()
    } else {
        label.to_owned()
    }
}

/// The name a node with `hostname` gets: the hostname itself if it is
/// free, otherwise the hostname with the lowest free `-1`, `-2`, ...
/// appended, as Tailscale names a second `laptop` `laptop-1`. A name is
/// free if no node other than `own` has it and it is not `reserved`. A
/// node that already holds a name of that form keeps it, also when the
/// name was reserved after the node took it.
///
/// Only the names within `zone` count, which is the one the node is in:
/// two zones may each have a `laptop`. `reserved` are the names of that
/// zone ([`Tailnet::reserved_names`]).
///
/// A name an administrator chose for `own` is kept whatever the device
/// is called: it does not follow the hostname.
pub(crate) fn given_name_for(
    hostname: &str,
    zone: Option<&str>,
    own: Option<&Node>,
    nodes: &[Node],
    reserved: &[String],
) -> String {
    let own_id: Option<NodeId> = own.map(|n| n.id);
    let held = |name: &str| {
        nodes
            .iter()
            .any(|n| Some(n.id) != own_id && n.zone.as_deref() == zone && n.given_name == name)
    };
    let taken = |name: &str| held(name) || reserved.iter().any(|r| r == name);
    if let Some(own) = own
        && (own.hostname == hostname || own.name_chosen)
        && !own.given_name.is_empty()
        && !held(&own.given_name)
    {
        return own.given_name.clone();
    }
    if !taken(hostname) {
        return hostname.to_owned();
    }
    (1u64..)
        .map(|n| {
            let suffix = format!("-{n}");
            let stem: String = hostname.chars().take(MAX_LABEL - suffix.len()).collect();
            format!("{}{suffix}", stem.trim_end_matches('-'))
        })
        .find(|name| !taken(name))
        .expect("fewer nodes than integers")
}

/// The longest name the DNS allows, dots included.
const MAX_FQDN: usize = 255;

/// Whether an administrator may name a node `name` under `domain`, its
/// zone or the base domain.
/// The name is taken as typed or refused, never corrected: it must be a
/// DNS label in lower case, and short enough for the full name to be one
/// the DNS can carry. Returns what is wrong with it.
pub(crate) fn check_given_name(name: &str, domain: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_LABEL {
        return Err(format!(
            "a node name has 1 to {MAX_LABEL} characters, {name:?} has {}",
            name.len()
        ));
    }
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    if !name.chars().all(allowed) || name.starts_with('-') || name.ends_with('-') {
        return Err(format!(
            "{name:?} is not a DNS label: use lower-case letters, digits and hyphens, \
             with no hyphen at either end"
        ));
    }
    // With the dot between the two and the one at the end.
    let fqdn = name.len() + domain.len() + 2;
    if fqdn > MAX_FQDN {
        return Err(format!(
            "{name}.{domain} is {fqdn} characters long; a DNS name has at most {MAX_FQDN}"
        ));
    }
    Ok(())
}

/// The node names `records` use up in the zone of this `domain`, or
/// among the nodes in no zone for the base domain: the label of each
/// record that sits directly under it, where a node of that name would
/// share the record's full name. Clients answer a shared name with the
/// record's addresses and the node's together, so whoever names a device
/// after a record would receive part of what was meant for the record.
pub(crate) fn reserved_names(records: &[DnsRecord], domain: &str) -> Vec<String> {
    let mut names: Vec<String> = records
        .iter()
        .filter_map(|record| record.name.strip_suffix(domain)?.strip_suffix('.'))
        .filter(|label| !label.contains('.'))
        .map(str::to_owned)
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

impl Tailnet {
    /// Names no node in `zone` is given: those an extra DNS record has
    /// there, and directly under the base domain those of the zones.
    pub(crate) async fn reserved_names(
        &self,
        store: &dyn StoreOps,
        zone: Option<&str>,
    ) -> PluginResult<Vec<String>> {
        let domain = zone_domain(zone, &self.inner.config.base_domain);
        let mut names = reserved_names(&self.extra_records(), &domain);
        if zone.is_none() {
            names.extend(store.tailnet_settings().await?.zones);
        }
        Ok(names)
    }

    /// The extra DNS records clients are sent now.
    pub fn extra_records(&self) -> Vec<DnsRecord> {
        let records = self.inner.extra_records.read();
        records.unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replace the extra DNS records, and send connected clients the new
    /// ones. They are kept in memory: after a restart the tailnet has
    /// those of its configuration again. Returns whether they differ
    /// from the ones before.
    pub fn set_extra_records(&self, records: Vec<DnsRecord>) -> bool {
        {
            let current = self.inner.extra_records.write();
            let mut current = current.unwrap_or_else(|e| e.into_inner());
            if *current == records {
                return false;
            }
            *current = records;
        }
        self.notify_changed();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a client with `attributes` is sent for the nameserver `url`,
    /// set as a global nameserver, a fallback and for a split domain.
    fn asked(url: &str, attributes: &[&str]) -> String {
        let attributes: BTreeSet<String> = attributes.iter().map(|a| (*a).to_owned()).collect();
        let details = [
            ("device_id", "7".to_owned()),
            ("device_name", "Ana's laptop".to_owned()),
            ("device_model", "linux".to_owned()),
            ("device_ip", "100.64.0.7".to_owned()),
        ];
        let resolver = vec![Resolver::from(ResolverAddr::Https(url.to_owned()))];
        let sent = DnsConfig {
            magic_dns: false,
            search_domains: Vec::new(),
            resolvers: resolver.clone(),
            fallback_resolvers: resolver.clone(),
            routes: BTreeMap::from([("corp.example.com".to_owned(), resolver)]),
            extra_records: Vec::new(),
            cert_domains: Vec::new(),
            exit_node_filtered: Vec::new(),
        }
        .asked_by_device(&details, Some(&attributes));
        let ResolverAddr::Https(url) = &sent.resolvers[0].addr else {
            panic!("{sent:?}");
        };
        // The same is done wherever a nameserver is named.
        assert_eq!(sent.fallback_resolvers, sent.resolvers);
        assert_eq!(sent.routes["corp.example.com"], sent.resolvers);
        url.clone()
    }

    const DETAILS: &str =
        "device_id=7&device_ip=100.64.0.7&device_model=linux&device_name=Ana%27s+laptop";

    #[test]
    fn nextdns_is_told_which_device_asks_unless_the_policy_says_not_to() {
        assert_eq!(
            asked("https://dns.nextdns.io/abc123", &[]),
            format!("https://dns.nextdns.io/abc123?{DETAILS}")
        );
        assert_eq!(
            asked("https://dns.nextdns.io", &["drive:share"]),
            format!("https://dns.nextdns.io?{DETAILS}")
        );
        // Parameters the administrator wrote stay, apart from the ones
        // that say which device asks.
        assert_eq!(
            asked("https://dns.nextdns.io/abc123?b=1&device_name=x&a=2", &[]),
            format!("https://dns.nextdns.io/abc123?a=2&b=1&{DETAILS}")
        );
        assert_eq!(
            asked(
                "https://dns.nextdns.io/abc123?a=2",
                &["nextdns:no-device-info"]
            ),
            "https://dns.nextdns.io/abc123?a=2"
        );
        // Other resolvers are told nothing, look-alikes included.
        for other in [
            "https://dns.example/q",
            "https://dns.nextdns.io.example.com/abc123",
            "https://dns.nextdns.io:8443/abc123",
            "https://dns.nextdns.iox",
            "https://user@dns.nextdns.io/abc123",
        ] {
            assert_eq!(asked(other, &["nextdns:def456"]), other);
        }
    }

    #[test]
    fn a_nextdns_attribute_names_the_profile_a_node_asks() {
        // The profile replaces whatever the configuration names.
        assert_eq!(
            asked("https://dns.nextdns.io/abc123?a=2", &["nextdns:def456"]),
            format!("https://dns.nextdns.io/def456?{DETAILS}")
        );
        assert_eq!(
            asked(
                "https://dns.nextdns.io",
                &["nextdns:def456", "nextdns:no-device-info"]
            ),
            "https://dns.nextdns.io/def456"
        );
        // Of several, the first in order, every time.
        assert_eq!(
            asked(
                "https://dns.nextdns.io/abc123",
                &[
                    "nextdns:zzz",
                    "nextdns:no-device-info",
                    "nextdns:My.pro-file_1"
                ]
            ),
            "https://dns.nextdns.io/My.pro-file_1"
        );
        // A name that would change the URL's meaning is not a profile.
        let long = format!("nextdns:{}", "a".repeat(65));
        for bad in [
            "nextdns:",
            "nextdns:abc/def",
            "nextdns:abc?x=1",
            "nextdns:abc def",
            "nextdns:abc#d",
            "nextdns:abc%2Fdef",
            "nextdns:..//evil",
            long.as_str(),
        ] {
            assert_eq!(
                asked(
                    "https://dns.nextdns.io/abc123",
                    &[bad, "nextdns:no-device-info"]
                ),
                "https://dns.nextdns.io/abc123",
                "{bad}"
            );
        }
        let longest = "a".repeat(64);
        assert_eq!(
            asked(
                "https://dns.nextdns.io/abc123",
                &[&format!("nextdns:{longest}"), "nextdns:no-device-info"]
            ),
            format!("https://dns.nextdns.io/{longest}")
        );
    }

    #[test]
    fn nameservers_override_local_dns_or_stand_in_for_it() {
        let ip = |s: &str| Resolver::from(ResolverAddr::Ip(s.parse().unwrap()));
        let mut settings = DnsSettings {
            nameservers: vec![
                ip("9.9.9.9"),
                ResolverAddr::Https("https://dns.example/q".into()).into(),
            ],
            override_local_dns: true,
            split: BTreeMap::from([("corp.example.com".to_owned(), vec![ip("10.0.0.53")])]),
            search_domains: vec!["corp.example.com".into(), "ts.example.com".into()],
            ..DnsSettings::default()
        };
        let records = [DnsRecord {
            name: "grafana.ts.example.com".into(),
            addr: "100.64.0.9".parse().unwrap(),
        }];
        let prefixes = (
            "100.64.0.0/10".parse().unwrap(),
            "fd7a:115c:a1e0::/48".parse().unwrap(),
        );
        let sent = DnsConfig::for_node("ts.example.com", prefixes, &settings, &records);
        assert_eq!(sent.resolvers, settings.nameservers);
        assert_eq!(sent.fallback_resolvers, []);
        // The split domain keeps its resolvers; the zones for looking
        // up a node's address have none, so the client answers them.
        assert_eq!(sent.routes["corp.example.com"], [ip("10.0.0.53")]);
        assert_eq!(sent.routes["64.100.in-addr.arpa"], []);
        assert_eq!(sent.routes["127.100.in-addr.arpa"], []);
        assert_eq!(sent.routes["0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"], []);
        assert_eq!(sent.routes.len(), 1 + 64 + 1);
        assert_eq!(sent.extra_records, records);
        // The base domain comes first and is not repeated.
        assert_eq!(sent.search_domains, ["ts.example.com", "corp.example.com"]);

        settings.override_local_dns = false;
        settings.magic_dns = false;
        let sent = DnsConfig::for_node("ts.example.com", prefixes, &settings, &records);
        assert_eq!(sent.resolvers, []);
        assert_eq!(sent.fallback_resolvers, settings.nameservers);
        // Without MagicDNS the base domain is a search domain only if
        // the administrator lists it.
        assert_eq!(sent.search_domains, ["corp.example.com", "ts.example.com"]);
        // And nothing answers for the nodes' addresses.
        assert_eq!(sent.routes, settings.split);
        assert_eq!(sent.extra_records, records);
    }

    #[test]
    fn an_administrators_resolvers_for_a_reverse_zone_are_kept() {
        let ip = |s: &str| Resolver::from(ResolverAddr::Ip(s.parse().unwrap()));
        let settings = DnsSettings {
            split: BTreeMap::from([("64.100.in-addr.arpa".to_owned(), vec![ip("10.0.0.53")])]),
            ..DnsSettings::default()
        };
        let prefixes = (
            "100.64.0.0/10".parse().unwrap(),
            "fd7a:115c:a1e0::/48".parse().unwrap(),
        );
        let sent = DnsConfig::for_node("ts.example.com", prefixes, &settings, &[]);
        assert_eq!(sent.routes["64.100.in-addr.arpa"], [ip("10.0.0.53")]);
        assert_eq!(sent.routes["65.100.in-addr.arpa"], []);
    }

    #[test]
    fn reverse_zones_cover_exactly_the_prefix() {
        let v4 = |prefix: &str| reverse_zones_v4(prefix.parse().unwrap());
        let zones = v4("100.64.0.0/10");
        assert_eq!(zones.len(), 64);
        assert_eq!(zones[0], "64.100.in-addr.arpa");
        assert_eq!(zones[63], "127.100.in-addr.arpa");
        assert_eq!(v4("100.72.0.0/16"), ["72.100.in-addr.arpa"]);
        assert_eq!(v4("10.0.0.0/8"), ["10.in-addr.arpa"]);
        assert_eq!(
            v4("192.168.4.0/23"),
            ["4.168.192.in-addr.arpa", "5.168.192.in-addr.arpa"]
        );
        assert_eq!(v4("192.168.4.7/32"), ["7.4.168.192.in-addr.arpa"]);
        assert_eq!(v4("0.0.0.0/0"), ["in-addr.arpa"]);
        assert_eq!(v4("128.0.0.0/1").len(), 128);

        let v6 = |prefix: &str| reverse_zones_v6(prefix.parse().unwrap());
        assert_eq!(
            v6("fd7a:115c:a1e0::/48"),
            ["0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"]
        );
        assert_eq!(
            v6("fd7a:115c:a1e8::/46"),
            [
                "8.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa",
                "9.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa",
                "a.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa",
                "b.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa",
            ]
        );
        assert_eq!(v6("::/0"), ["ip6.arpa"]);
    }

    #[test]
    fn records_directly_under_the_base_domain_reserve_their_label() {
        let record = |name: &str| DnsRecord {
            name: name.into(),
            addr: "100.64.0.9".parse().unwrap(),
        };
        let records = [
            record("grafana.ts.example.com"),
            record("grafana.ts.example.com"),
            // Not names a node could have.
            record("a.b.ts.example.com"),
            record("ts.example.com"),
            record("wiki.example.com"),
            record("grafana.nots.example.com"),
        ];
        assert_eq!(reserved_names(&records, "ts.example.com"), ["grafana"]);
    }

    #[test]
    fn hostnames_become_dns_labels() {
        assert_eq!(
            sanitize_hostname("Bruno's MacBook Pro"),
            "bruno-s-macbook-pro"
        );
        assert_eq!(sanitize_hostname("--web_01.local--"), "web-01-local");
        assert_eq!(sanitize_hostname("…"), "node");
        assert_eq!(sanitize_hostname(""), "node");
        // Cut to a label's length, without leaving a hyphen at the end.
        let long = format!("{}-{}", "a".repeat(62), "b".repeat(10));
        assert_eq!(sanitize_hostname(&long), "a".repeat(62));
    }

    #[test]
    fn a_suffixed_name_still_fits_a_label() {
        let node = |id: u64, name: &str| {
            let mut node: Node = serde_json::from_value(serde_json::json!({
                "id": id, "user": 1, "hostname": "x", "given_name": name,
                "machine_key": format!("mkey:{}", "01".repeat(32)),
                "node_key": format!("nodekey:{}", "01".repeat(32)),
                "disco_key": null, "ipv4": null, "ipv6": null, "tags": [],
                "endpoints": [], "hostinfo": null, "ephemeral": false,
                "created_at": std::time::SystemTime::UNIX_EPOCH, "key_expiry": null,
            }))
            .unwrap();
            node.hostname = name.to_owned();
            node
        };
        let long = "a".repeat(63);
        let mut nodes = vec![node(1, &long)];
        let second = given_name_for(&long, None, None, &nodes, &[]);
        assert_eq!(second, format!("{}-1", "a".repeat(61)));
        nodes.push(node(2, &second));
        // Ten or more of them need a shorter stem still.
        for n in 2..=10 {
            let name = given_name_for(&long, None, None, &nodes, &[]);
            assert!(
                name.len() <= 63 && name.ends_with(&format!("-{n}")),
                "{name}"
            );
            nodes.push(node(n + 1, &name));
        }
        assert_eq!(nodes[10].given_name, format!("{}-10", "a".repeat(60)));
    }

    #[test]
    fn node_names_are_checked_not_corrected() {
        let base = "ts.example.com";
        for good in ["a", "web-01", "0", &"a".repeat(63)] {
            assert_eq!(check_given_name(good, base), Ok(()), "{good}");
        }
        for bad in [
            "",
            "Web",
            "web_01",
            "web.01",
            "-web",
            "web-",
            "wéb",
            "web 01",
            &"a".repeat(64),
        ] {
            assert!(check_given_name(bad, base).is_err(), "{bad:?}");
        }
        // A label that fits can still make the whole name too long.
        let base = format!("{}.example", "b".repeat(63)).repeat(3);
        assert_eq!(base.len(), 213);
        assert_eq!(check_given_name(&"a".repeat(40), &base), Ok(()));
        let why = check_given_name(&"a".repeat(41), &base).unwrap_err();
        assert!(why.contains("256 characters long"), "{why}");
    }
}

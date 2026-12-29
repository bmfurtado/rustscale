//! Node names and the DNS settings clients are sent.
//!
//! Everything that decides what a node is called in DNS lives here, so
//! that the naming scheme can change in one place (#33).

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use rustscale_types::{Node, NodeId};

/// The longest DNS label.
const MAX_LABEL: usize = 63;

/// A DNS server clients are told to send queries to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Resolver {
    /// Plain DNS on port 53 of this address.
    Ip(IpAddr),
    /// DNS over HTTPS at this `https://` URL.
    Https(String),
}

impl fmt::Display for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Https(url) => url.fmt(f),
        }
    }
}

/// An address record clients answer themselves, next to the names of
/// their peers: an A record for an IPv4 address, an AAAA record for an
/// IPv6 one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// The full name, lowercase and without a trailing dot.
    pub name: String,
    pub addr: IpAddr,
}

/// The DNS settings of the tailnet beyond node names, the same for every
/// node. Domains are lowercase and carry no trailing dot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsSettings {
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
    pub extra_records: Vec<DnsRecord>,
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
    /// Domains whose names are looked up at particular resolvers.
    pub routes: BTreeMap<String, Vec<Resolver>>,
    /// Records the client answers itself.
    pub extra_records: Vec<DnsRecord>,
}

impl DnsConfig {
    pub(crate) fn for_node(magic_dns: bool, base_domain: &str, settings: &DnsSettings) -> Self {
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
        Self {
            magic_dns,
            search_domains,
            resolvers,
            fallback_resolvers,
            routes: settings.split.clone(),
            extra_records: settings.extra_records.clone(),
        }
    }
}

/// The fully qualified name of `node`, without a trailing dot.
pub fn fqdn(node: &Node, base_domain: &str) -> String {
    format!("{}.{base_domain}", node.given_name)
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

/// The label names are derived from for a device called `hostname`.
/// Hostnames stored by earlier versions may end in a hyphen; a name does
/// not.
fn stem_of(hostname: &str) -> &str {
    match hostname.trim_end_matches('-') {
        "" => "node",
        stem => stem,
    }
}

/// `stem` with `-n` appended, shortened so the whole fits a DNS label.
fn numbered(stem: &str, n: &str) -> String {
    let head: String = stem.chars().take(MAX_LABEL - 1 - n.len()).collect();
    format!("{}-{n}", head.trim_end_matches('-'))
}

/// Whether `given_name` is one [`given_name_for`] derives from
/// `hostname`: the hostname itself, or with a number appended. Any other
/// name was chosen by an administrator.
///
/// Nothing records who chose a name, so one an administrator picked that
/// happens to have this form counts as derived. Headscale tells the two
/// apart the same way.
fn follows_hostname(given_name: &str, hostname: &str) -> bool {
    let stem = stem_of(hostname);
    if given_name == stem {
        return true;
    }
    given_name.rsplit_once('-').is_some_and(|(_, n)| {
        !n.is_empty()
            && !n.starts_with('0')
            && n.bytes().all(|b| b.is_ascii_digit())
            && n.len() < MAX_LABEL - 1
            && given_name == numbered(stem, n)
    })
}

/// The name a node with `hostname` gets: the hostname itself if it is
/// free, otherwise the hostname with the lowest free `-1`, `-2`, ...
/// appended, as Tailscale names a second `laptop` `laptop-1`. A name is
/// free if no node other than `own` has it and it is not `reserved`. A
/// node that already holds a name of that form keeps it, also when the
/// name was reserved after the node took it.
///
/// A name an administrator chose for `own` is kept whatever the device
/// is called: it stops following the hostname.
pub(crate) fn given_name_for(
    hostname: &str,
    own: Option<&Node>,
    nodes: &[Node],
    reserved: &[String],
) -> String {
    let own_id: Option<NodeId> = own.map(|n| n.id);
    let held = |name: &str| {
        nodes
            .iter()
            .any(|n| Some(n.id) != own_id && n.given_name == name)
    };
    let taken = |name: &str| held(name) || reserved.iter().any(|r| r == name);
    if let Some(own) = own
        && !own.given_name.is_empty()
        && (own.hostname == hostname || !follows_hostname(&own.given_name, &own.hostname))
        && !held(&own.given_name)
    {
        return own.given_name.clone();
    }
    if !taken(hostname) {
        return hostname.to_owned();
    }
    (1u64..)
        .map(|n| numbered(hostname, &n.to_string()))
        .find(|name| !taken(name))
        .expect("fewer nodes than integers")
}

/// The longest name the DNS allows, dots included.
const MAX_FQDN: usize = 255;

/// Whether an administrator may name a node `name` under `base_domain`.
/// The name is taken as typed or refused, never corrected: it must be a
/// DNS label in lower case, and short enough for the full name to be one
/// the DNS can carry. Returns what is wrong with it.
pub(crate) fn check_given_name(name: &str, base_domain: &str) -> Result<(), String> {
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
    let fqdn = name.len() + base_domain.len() + 2;
    if fqdn > MAX_FQDN {
        return Err(format!(
            "{name}.{base_domain} is {fqdn} characters long; a DNS name has at most {MAX_FQDN}"
        ));
    }
    Ok(())
}

/// The node names `records` use up: the label of each record that sits
/// directly under the base domain, where a node of that name would
/// share the record's full name. Clients answer a shared name with the
/// record's addresses and the node's together, so whoever names a device
/// after a record would receive part of what was meant for the record.
pub(crate) fn reserved_names(records: &[DnsRecord], base_domain: &str) -> Vec<String> {
    let mut names: Vec<String> = records
        .iter()
        .filter_map(|record| record.name.strip_suffix(base_domain)?.strip_suffix('.'))
        .filter(|label| !label.contains('.'))
        .map(str::to_owned)
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nameservers_override_local_dns_or_stand_in_for_it() {
        let ip = |s: &str| Resolver::Ip(s.parse().unwrap());
        let mut settings = DnsSettings {
            nameservers: vec![
                ip("9.9.9.9"),
                Resolver::Https("https://dns.example/q".into()),
            ],
            override_local_dns: true,
            split: BTreeMap::from([("corp.example.com".to_owned(), vec![ip("10.0.0.53")])]),
            search_domains: vec!["corp.example.com".into(), "ts.example.com".into()],
            extra_records: vec![DnsRecord {
                name: "grafana.ts.example.com".into(),
                addr: "100.64.0.9".parse().unwrap(),
            }],
        };
        let sent = DnsConfig::for_node(true, "ts.example.com", &settings);
        assert_eq!(sent.resolvers, settings.nameservers);
        assert_eq!(sent.fallback_resolvers, []);
        assert_eq!(sent.routes, settings.split);
        assert_eq!(sent.extra_records, settings.extra_records);
        // The base domain comes first and is not repeated.
        assert_eq!(sent.search_domains, ["ts.example.com", "corp.example.com"]);

        settings.override_local_dns = false;
        let sent = DnsConfig::for_node(false, "ts.example.com", &settings);
        assert_eq!(sent.resolvers, []);
        assert_eq!(sent.fallback_resolvers, settings.nameservers);
        // Without MagicDNS the base domain is a search domain only if
        // the administrator lists it.
        assert_eq!(sent.search_domains, ["corp.example.com", "ts.example.com"]);
        assert_eq!(sent.routes, settings.split);
        assert_eq!(sent.extra_records, settings.extra_records);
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
        let second = given_name_for(&long, None, &nodes, &[]);
        assert_eq!(second, format!("{}-1", "a".repeat(61)));
        nodes.push(node(2, &second));
        // Ten or more of them need a shorter stem still.
        for n in 2..=10 {
            let name = given_name_for(&long, None, &nodes, &[]);
            assert!(
                name.len() <= 63 && name.ends_with(&format!("-{n}")),
                "{name}"
            );
            nodes.push(node(n + 1, &name));
        }
        assert_eq!(nodes[10].given_name, format!("{}-10", "a".repeat(60)));
    }

    fn named(id: u64, hostname: &str, given_name: &str) -> Node {
        let mut node: Node = serde_json::from_value(serde_json::json!({
            "id": id, "user": 1, "hostname": hostname, "given_name": given_name,
            "machine_key": format!("mkey:{}", "01".repeat(32)),
            "node_key": format!("nodekey:{}", "01".repeat(32)),
            "disco_key": null, "ipv4": null, "ipv6": null, "tags": [],
            "endpoints": [], "hostinfo": null, "ephemeral": false,
            "created_at": std::time::SystemTime::UNIX_EPOCH, "key_expiry": null,
        }))
        .unwrap();
        node.id = NodeId(id);
        node
    }

    #[test]
    fn a_name_an_administrator_chose_does_not_follow_the_hostname() {
        // Derived names follow the device when it is renamed.
        for derived in ["laptop", "laptop-1", "laptop-12"] {
            let own = named(1, "laptop", derived);
            assert_eq!(
                given_name_for("desk", Some(&own), std::slice::from_ref(&own), &[]),
                "desk"
            );
        }
        // Chosen ones stay, also when the device registers again.
        for chosen in ["bruno", "laptop-x", "laptop-01", "my-laptop", "laptop-"] {
            let own = named(1, "laptop", chosen);
            let nodes = [own.clone(), named(2, "desk", "desk")];
            assert_eq!(given_name_for("desk", Some(&own), &nodes, &[]), chosen);
            assert_eq!(given_name_for("laptop", Some(&own), &nodes, &[]), chosen);
        }
        // A hostname cut to fit before its number is still recognised.
        let long = "a".repeat(63);
        let own = named(1, &long, &format!("{}-1", "a".repeat(61)));
        assert_eq!(
            given_name_for("desk", Some(&own), std::slice::from_ref(&own), &[]),
            "desk"
        );
        // So is the name of a hostname stored with a hyphen at its end.
        let own = named(1, "old-", "old");
        assert_eq!(
            given_name_for("new", Some(&own), std::slice::from_ref(&own), &[]),
            "new"
        );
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

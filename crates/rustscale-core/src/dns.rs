//! Node names and the DNS settings clients are sent.
//!
//! Everything that decides what a node is called in DNS lives here, so
//! that the naming scheme can change in one place (#33).

use rustscale_types::{Node, NodeId};

/// The longest DNS label.
const MAX_LABEL: usize = 63;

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
}

impl DnsConfig {
    pub(crate) fn for_node(magic_dns: bool, base_domain: &str) -> Self {
        Self {
            magic_dns,
            // The search domain only helps where something answers for
            // it, and only MagicDNS answers for the base domain.
            search_domains: if magic_dns {
                vec![base_domain.to_owned()]
            } else {
                Vec::new()
            },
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

/// The name a node with `hostname` gets: the hostname itself if no node
/// other than `own` has it, otherwise the hostname with the lowest free
/// `-1`, `-2`, ... appended, as Tailscale names a second `laptop`
/// `laptop-1`. A node that already holds a name of that form keeps it.
pub(crate) fn given_name_for(hostname: &str, own: Option<&Node>, nodes: &[Node]) -> String {
    let own_id: Option<NodeId> = own.map(|n| n.id);
    let taken = |name: &str| {
        nodes
            .iter()
            .any(|n| Some(n.id) != own_id && n.given_name == name)
    };
    if let Some(own) = own
        && own.hostname == hostname
        && !own.given_name.is_empty()
        && !taken(&own.given_name)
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let second = given_name_for(&long, None, &nodes);
        assert_eq!(second, format!("{}-1", "a".repeat(61)));
        nodes.push(node(2, &second));
        // Ten or more of them need a shorter stem still.
        for n in 2..=10 {
            let name = given_name_for(&long, None, &nodes);
            assert!(
                name.len() <= 63 && name.ends_with(&format!("-{n}")),
                "{name}"
            );
            nodes.push(node(n + 1, &name));
        }
        assert_eq!(nodes[10].given_name, format!("{}-10", "a".repeat(60)));
    }
}

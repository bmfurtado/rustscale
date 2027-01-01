//! Packet filters as Tailscale and Headscale write them, and a form of
//! them and of ours that can be compared.

// Each test that uses this module needs another part of it.
#![allow(dead_code)]

use rustscale_types::{CapMap, FilterRule};
use serde::Deserialize;

/// A filter rule as Tailscale serialises it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct WireRule {
    #[serde(rename = "SrcIPs", default, deserialize_with = "null_as_default")]
    src_ips: Vec<String>,
    #[serde(default)]
    dst_ports: Vec<WireDst>,
    #[serde(rename = "IPProto", default)]
    ip_proto: Vec<u8>,
    #[serde(default)]
    cap_grant: Vec<WireCapGrant>,
}

/// Go writes an empty list as `null`.
pub fn null_as_default<'de, D, T>(from: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(from)?.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct WireCapGrant {
    #[serde(default, deserialize_with = "null_as_default")]
    dsts: Vec<String>,
    cap_map: CapMap,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDst {
    #[serde(rename = "IP")]
    ip: String,
    #[serde(rename = "Ports")]
    ports: WirePorts,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct WirePorts {
    first: u16,
    last: u16,
}

/// A rule with the lists inside it sorted. The order of entries within a
/// rule carries no meaning to a client; the order of rules is compared.
#[derive(Debug, PartialEq, Eq)]
pub struct Normal {
    src_ips: Vec<String>,
    dst_ports: Vec<(String, u16, u16)>,
    ip_proto: Vec<u8>,
    /// In the order sent: it follows the grant's destinations.
    cap_grant: Vec<(Vec<String>, CapMap)>,
}

impl Normal {
    fn new(
        mut src_ips: Vec<String>,
        mut dst_ports: Vec<(String, u16, u16)>,
        mut ip_proto: Vec<u8>,
        cap_grant: Vec<(Vec<String>, CapMap)>,
    ) -> Self {
        src_ips.sort();
        dst_ports.sort();
        ip_proto.sort_unstable();
        Self {
            src_ips,
            dst_ports,
            ip_proto,
            cap_grant,
        }
    }

    pub fn of_wire(rule: &WireRule) -> Self {
        Self::new(
            rule.src_ips.clone(),
            rule.dst_ports
                .iter()
                .map(|d| (d.ip.clone(), d.ports.first, d.ports.last))
                .collect(),
            rule.ip_proto.clone(),
            rule.cap_grant
                .iter()
                .map(|grant| (grant.dsts.clone(), grant.cap_map.clone()))
                .collect(),
        )
    }

    pub fn of_rule(rule: &FilterRule) -> Self {
        Self::new(
            rule.src_ips.clone(),
            rule.dst_ports
                .iter()
                .map(|d| (d.ip.clone(), d.ports.first, d.ports.last))
                .collect(),
            rule.ip_proto.clone(),
            rule.cap_grant
                .iter()
                .map(|grant| (grant.dsts.clone(), grant.cap_map.clone()))
                .collect(),
        )
    }
}

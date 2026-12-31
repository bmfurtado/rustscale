//! The JSON form of a DERP map, as Tailscale's control plane serves it at
//! `/derpmap/default` and as `tailcfg.DERPMap` encodes.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use rustscale_types::{DerpMap, DerpNode, DerpRegion};
use serde::Deserialize;

/// Why a document is not a usable DERP map.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("not a DERP map: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the map has no regions")]
    Empty,
    #[error("region key {0:?} is not a region id between 1 and 4294967295")]
    RegionKey(String),
    #[error("region {key} says its RegionID is {id}")]
    RegionId { key: u32, id: i64 },
    #[error("region {0} has no nodes")]
    NoNodes(u32),
    #[error("two nodes of region {region} are named {node:?}")]
    NodeName { region: u32, node: String },
    #[error("node {node:?} of region {region} says its RegionID is {id}")]
    NodeRegion { region: u32, node: String, id: i64 },
    #[error("node {node:?} of region {region} has no HostName")]
    NoHostName { region: u32, node: String },
    #[error("node {node:?} of region {region} has {field} {value}, which is not a port")]
    Port {
        region: u32,
        node: String,
        field: &'static str,
        value: i64,
    },
}

// Fields this server does not pass on are left out, and unknown ones are
// ignored: Tailscale adds fields over time.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Map {
    #[serde(default)]
    regions: BTreeMap<String, Option<Region>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Region {
    #[serde(rename = "RegionID")]
    region_id: i64,
    #[serde(default)]
    region_code: String,
    #[serde(default)]
    region_name: String,
    #[serde(default)]
    avoid: bool,
    #[serde(default)]
    no_measure_no_home: bool,
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    #[serde(default)]
    name: String,
    #[serde(rename = "RegionID")]
    region_id: i64,
    #[serde(default)]
    host_name: String,
    #[serde(default)]
    cert_name: String,
    #[serde(rename = "IPv4", default)]
    ipv4: String,
    #[serde(rename = "IPv6", default)]
    ipv6: String,
    #[serde(rename = "STUNPort", default)]
    stun_port: i64,
    #[serde(rename = "STUNOnly", default)]
    stun_only: bool,
    #[serde(rename = "DERPPort", default)]
    derp_port: i64,
    #[serde(rename = "CanPort80", default)]
    can_port_80: bool,
}

/// Read a DERP map from its JSON form.
///
/// The whole map is refused if any region is inconsistent: clients look a
/// region up by its key and count a node's latency towards the node's
/// `RegionID`, so a map where those disagree misleads them.
///
/// An address that is present but not an IP address tells clients not
/// to use that address family for the node; by convention it is `"none"`,
/// but clients read any such text that way, and so does this.
/// `InsecureForTests` is never passed on: a fetched map cannot turn off
/// certificate checks.
pub fn parse(json: &[u8]) -> Result<DerpMap, ParseError> {
    let map: Map = serde_json::from_slice(json)?;
    let mut regions = Vec::new();
    for (key, region) in map.regions {
        // A null region is how a map removes a region of another map.
        // One fetched map has nothing to remove from.
        let Some(region) = region else { continue };
        let id = match key.parse::<u32>() {
            Ok(id) if id > 0 => id,
            _ => return Err(ParseError::RegionKey(key)),
        };
        if region.region_id != i64::from(id) {
            return Err(ParseError::RegionId {
                key: id,
                id: region.region_id,
            });
        }
        if region.nodes.is_empty() {
            return Err(ParseError::NoNodes(id));
        }
        let mut names = BTreeSet::new();
        if let Some(node) = region.nodes.iter().find(|node| !names.insert(&node.name)) {
            return Err(ParseError::NodeName {
                region: id,
                node: node.name.clone(),
            });
        }
        let nodes = region
            .nodes
            .into_iter()
            .map(|node| read_node(id, node))
            .collect::<Result<_, _>>()?;
        regions.push(DerpRegion {
            id,
            code: region.region_code,
            name: region.region_name,
            avoid: region.avoid,
            no_measure_no_home: region.no_measure_no_home,
            nodes,
        });
    }
    if regions.is_empty() {
        return Err(ParseError::Empty);
    }
    regions.sort_by_key(|r| r.id);
    Ok(DerpMap { regions })
}

fn read_node(region: u32, node: Node) -> Result<DerpNode, ParseError> {
    if node.region_id != i64::from(region) {
        return Err(ParseError::NodeRegion {
            region,
            node: node.name,
            id: node.region_id,
        });
    }
    if node.host_name.is_empty() {
        return Err(ParseError::NoHostName {
            region,
            node: node.name,
        });
    }
    let port = |field, value: i64| {
        u16::try_from(value)
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| ParseError::Port {
                region,
                node: node.name.clone(),
                field,
                value,
            })
    };
    // Tailscale's defaults: no DERPPort means 443, no STUNPort means 3478,
    // and a negative STUNPort that the node has no STUN server.
    let derp_port = match node.derp_port {
        0 => 443,
        value => port("DERPPort", value)?,
    };
    let stun_port = match node.stun_port {
        0 => Some(3478),
        value if value < 0 => None,
        value => Some(port("STUNPort", value)?),
    };
    let ipv4 = node.ipv4.parse::<Ipv4Addr>().ok();
    let ipv6 = node.ipv6.parse::<Ipv6Addr>().ok();
    Ok(DerpNode {
        no_ipv4: ipv4.is_none() && !node.ipv4.is_empty(),
        no_ipv6: ipv6.is_none() && !node.ipv6.is_empty(),
        ipv4,
        ipv6,
        cert_name: Some(node.cert_name).filter(|c| !c.is_empty()),
        name: node.name,
        host_name: node.host_name,
        derp_port,
        stun_port,
        stun_only: node.stun_only,
        can_port_80: node.can_port_80,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two regions in the shape Tailscale serves: ports left out, extra
    /// fields this server does not know, regions out of order.
    const UPSTREAM: &str = r#"{
        "HomeParams": {"RegionScore": {"1": 0.5}},
        "Regions": {
            "10": {
                "RegionID": 10, "RegionCode": "sea", "RegionName": "Seattle",
                "Latitude": 47.6, "Longitude": -122.3, "Avoid": true,
                "Nodes": [
                    {"Name": "10b", "RegionID": 10, "HostName": "derp10b.tailscale.com",
                     "IPv4": "192.73.240.161", "IPv6": "2607:f740:14::61c", "CanPort80": true},
                    {"Name": "10c", "RegionID": 10, "HostName": "derp10c.tailscale.com",
                     "IPv4": "none", "IPv6": "not an address", "STUNPort": -1, "DERPPort": 8443,
                     "CertName": "relay.example.com", "InsecureForTests": true}
                ]
            },
            "1": {
                "RegionID": 1, "RegionCode": "nyc", "RegionName": "New York City",
                "NoMeasureNoHome": true,
                "Nodes": [
                    {"Name": "1s", "RegionID": 1, "HostName": "stun1.example.com",
                     "STUNPort": 3479, "STUNOnly": true}
                ]
            },
            "7": null
        }
    }"#;

    #[test]
    fn tailscale_format_is_read_with_its_defaults() {
        let map = parse(UPSTREAM.as_bytes()).unwrap();
        let ids: Vec<_> = map.regions.iter().map(|r| r.id).collect();
        assert_eq!(ids, [1, 10]);

        let nyc = &map.regions[0];
        assert_eq!(
            (nyc.code.as_str(), nyc.name.as_str()),
            ("nyc", "New York City")
        );
        assert!(nyc.no_measure_no_home && !nyc.avoid);
        let stun = &nyc.nodes[0];
        assert!(stun.stun_only);
        assert_eq!((stun.derp_port, stun.stun_port), (443, Some(3479)));

        let sea = &map.regions[1];
        assert!(sea.avoid && !sea.no_measure_no_home);
        let b = &sea.nodes[0];
        assert_eq!(b.host_name, "derp10b.tailscale.com");
        assert_eq!(b.ipv4, Some("192.73.240.161".parse().unwrap()));
        assert_eq!(b.ipv6, Some("2607:f740:14::61c".parse().unwrap()));
        assert_eq!((b.derp_port, b.stun_port), (443, Some(3478)));
        assert!(b.can_port_80 && !b.stun_only);
        assert!(!b.no_ipv4 && !b.no_ipv6);
        assert_eq!(b.cert_name, None);

        let c = &sea.nodes[1];
        assert_eq!((c.derp_port, c.stun_port), (8443, None));
        assert_eq!(c.cert_name.as_deref(), Some("relay.example.com"));
        // "none", or anything else that is not an address, turns the
        // address family off for the node.
        assert_eq!((c.ipv4, c.ipv6), (None, None));
        assert!(c.no_ipv4 && c.no_ipv6);
        // A node that names no address is looked up by name.
        assert!(!stun.no_ipv4 && !stun.no_ipv6);
    }

    #[test]
    fn inconsistent_or_empty_maps_are_refused() {
        let node = r#"{"Name": "a", "RegionID": 1, "HostName": "h"}"#;
        let region = |key: &str, id: i64, nodes: &str| {
            format!(r#"{{"Regions": {{"{key}": {{"RegionID": {id}, "Nodes": [{nodes}]}}}}}}"#)
        };
        let err = |json: String| parse(json.as_bytes()).unwrap_err().to_string();

        assert!(parse(region("1", 1, node).as_bytes()).is_ok());
        assert!(err("<html>".into()).contains("not a DERP map"));
        for empty in ["{}", r#"{"Regions": {}}"#, r#"{"Regions": {"1": null}}"#] {
            assert_eq!(err(empty.into()), "the map has no regions");
        }
        for key in ["0", "-1", "x", "4294967296"] {
            assert!(err(region(key, 1, node)).contains("is not a region id"));
        }
        assert_eq!(err(region("2", 1, node)), "region 2 says its RegionID is 1");
        assert_eq!(err(region("1", 1, "")), "region 1 has no nodes");
        assert_eq!(
            err(region("1", 1, &format!("{node}, {node}"))),
            "two nodes of region 1 are named \"a\""
        );
        assert_eq!(
            err(region("2", 2, node)),
            "node \"a\" of region 2 says its RegionID is 1"
        );
        let nameless = r#"{"Name": "a", "RegionID": 1}"#;
        assert!(err(region("1", 1, nameless)).contains("has no HostName"));
        for bad in [
            r#""DERPPort": 70000"#,
            r#""DERPPort": -1"#,
            r#""STUNPort": 65536"#,
        ] {
            let node = format!(r#"{{"Name": "a", "RegionID": 1, "HostName": "h", {bad}}}"#);
            assert!(
                err(region("1", 1, &node)).contains("which is not a port"),
                "{bad}"
            );
        }
    }
}

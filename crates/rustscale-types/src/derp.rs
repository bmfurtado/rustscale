//! DERP relay map sent to clients.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// The set of DERP regions clients may use for relaying and NAT traversal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerpMap {
    pub regions: Vec<DerpRegion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerpRegion {
    pub id: u32,
    pub code: String,
    pub name: String,
    /// Clients pick another region as their home relay when they can.
    #[serde(default)]
    pub avoid: bool,
    /// Clients neither measure latency to this region nor make it their
    /// home relay; they still reach peers whose home it is.
    #[serde(default)]
    pub no_measure_no_home: bool,
    pub nodes: Vec<DerpNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerpNode {
    pub name: String,
    pub host_name: String,
    /// Name the relay's TLS certificate is checked against, when it is
    /// not `host_name`.
    #[serde(default)]
    pub cert_name: Option<String>,
    /// Fixed addresses, so clients need no DNS lookup.
    #[serde(default)]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(default)]
    pub ipv6: Option<Ipv6Addr>,
    /// Clients do not reach the node over IPv4 at all, not even by
    /// looking its name up. Has no meaning next to a fixed `ipv4`.
    #[serde(default)]
    pub no_ipv4: bool,
    /// The same for IPv6.
    #[serde(default)]
    pub no_ipv6: bool,
    pub derp_port: u16,
    /// UDP port of the node's STUN server; `None` if it has none. Written
    /// as in Tailscale's DERP maps: left out or 0 means 3478, and -1 that
    /// the node has no STUN server.
    #[serde(default = "default_stun_port", with = "stun_port")]
    pub stun_port: Option<u16>,
    /// The node answers STUN only and relays nothing.
    #[serde(default)]
    pub stun_only: bool,
    /// The node also answers plain HTTP on port 80, which clients use to
    /// detect captive portals.
    #[serde(default)]
    pub can_port_80: bool,
}

fn default_stun_port() -> Option<u16> {
    Some(3478)
}

mod stun_port {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(port: &Option<u16>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i32(port.map_or(-1, i32::from))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u16>, D::Error> {
        match i32::deserialize(deserializer)? {
            0 => Ok(super::default_stun_port()),
            port if port < 0 => Ok(None),
            port => u16::try_from(port)
                .map(Some)
                .map_err(|_| D::Error::custom(format!("{port} is not a port"))),
        }
    }
}

impl DerpMap {
    /// Merge several maps. A region id seen later replaces an earlier one, so
    /// local overrides can be listed after upstream maps.
    pub fn merge(maps: impl IntoIterator<Item = DerpMap>) -> DerpMap {
        let mut regions: Vec<DerpRegion> = Vec::new();
        for map in maps {
            for region in map.regions {
                match regions.iter_mut().find(|r| r.id == region.id) {
                    Some(existing) => *existing = region,
                    None => regions.push(region),
                }
            }
        }
        regions.sort_by_key(|r| r.id);
        DerpMap { regions }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(id: u32, code: &str) -> DerpRegion {
        DerpRegion {
            id,
            code: code.into(),
            name: code.into(),
            avoid: false,
            no_measure_no_home: false,
            nodes: vec![],
        }
    }

    #[test]
    fn stun_port_is_written_as_tailscale_writes_it() {
        let node = |stun: &str| {
            serde_json::from_str::<DerpNode>(&format!(
                r#"{{"name": "a", "host_name": "h", "derp_port": 443{stun}}}"#
            ))
        };
        assert_eq!(node("").unwrap().stun_port, Some(3478));
        assert_eq!(node(r#", "stun_port": 0"#).unwrap().stun_port, Some(3478));
        assert_eq!(
            node(r#", "stun_port": 3479"#).unwrap().stun_port,
            Some(3479)
        );
        assert_eq!(node(r#", "stun_port": -1"#).unwrap().stun_port, None);
        assert!(node(r#", "stun_port": 65536"#).is_err());

        // What is written reads back the same.
        for stun in ["", r#", "stun_port": -1"#, r#", "stun_port": 3479"#] {
            let node = node(stun).unwrap();
            let written = serde_json::to_string(&node).unwrap();
            assert_eq!(serde_json::from_str::<DerpNode>(&written).unwrap(), node);
        }
    }

    #[test]
    fn merge_lets_later_maps_override_regions() {
        let upstream = DerpMap {
            regions: vec![region(2, "sfo"), region(1, "nyc")],
        };
        let local = DerpMap {
            regions: vec![region(2, "own"), region(999, "embedded")],
        };
        let merged = DerpMap::merge([upstream, local]);
        let codes: Vec<_> = merged
            .regions
            .iter()
            .map(|r| (r.id, r.code.as_str()))
            .collect();
        assert_eq!(codes, vec![(1, "nyc"), (2, "own"), (999, "embedded")]);
    }
}

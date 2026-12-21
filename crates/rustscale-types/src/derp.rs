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
    pub nodes: Vec<DerpNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerpNode {
    pub name: String,
    pub host_name: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub derp_port: u16,
    pub stun_port: Option<u16>,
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
            nodes: vec![],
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

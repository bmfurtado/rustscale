//! The policy's `derpMap` section: relays the tailnet adds to, or removes
//! from, the ones the server is configured with.
//!
//! The section is a `tailcfg.DERPMap` as Tailscale's control plane decodes
//! it with Go's `encoding/json`: field names match whatever their case, a
//! field that does not exist is refused, and `null` leaves a field at its
//! zero value. The checks and their wording are Tailscale's, taken from
//! captures of its answers (see `tests/tailscale_captures.rs`).

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use rustscale_types::{DerpMap, DerpNode, DerpRegion};
use serde_json::{Map, Value};

use crate::model::{PolicyError, Tolerated, fields_tolerating, invalid, syntax};

/// Region ids a policy may add relays under. Tailscale keeps the ids
/// below for its own relays.
const OWN_REGIONS: std::ops::RangeInclusive<i64> = 900..=999;

/// What a policy's `derpMap` does to the relays a server is configured
/// with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Relays {
    /// `OmitDefaultRegions`: none of the configured regions is kept.
    pub omit_configured: bool,
    /// Regions written as `null`: these are taken out, whatever their id.
    pub removed: BTreeSet<u32>,
    /// Regions the policy adds, by id. One takes the place of a
    /// configured region with the same id.
    pub added: Vec<DerpRegion>,
}

impl Relays {
    /// The relays nodes are sent, `configured` being those the server has
    /// from its configuration.
    pub fn apply(&self, configured: DerpMap) -> DerpMap {
        let mut regions = match self.omit_configured {
            true => Vec::new(),
            false => configured.regions,
        };
        regions.retain(|region| {
            !self.removed.contains(&region.id) && self.added.iter().all(|r| r.id != region.id)
        });
        regions.extend(self.added.iter().cloned());
        regions.sort_by_key(|region| region.id);
        DerpMap { regions }
    }

    /// Whether the section changes nothing.
    pub fn is_empty(&self) -> bool {
        !self.omit_configured && self.removed.is_empty() && self.added.is_empty()
    }

    pub(crate) fn parse(value: &Value, tolerated: &mut Tolerated) -> Result<Self, PolicyError> {
        let mut relays = Relays::default();
        let Some(map) = object(value, "derpMap")? else {
            return Ok(relays);
        };
        let mut regions = None;
        for (key, value) in fields_tolerating(map, "derpMap", &[], tolerated)?.into_values() {
            match field(key, &["HomeParams", "Regions", "OmitDefaultRegions"])? {
                "HomeParams" => check_home_params(value, tolerated)?,
                "Regions" => regions = object(value, "derpMap.Regions")?,
                _ => relays.omit_configured = boolean(value, "derpMap.OmitDefaultRegions")?,
            }
        }

        // In the order of their ids, so the same policy is always refused
        // for the same region.
        let mut by_id = Vec::new();
        for (key, region) in regions.into_iter().flatten() {
            let Ok(id) = key.parse::<i64>() else {
                return syntax(format!("derpMap.Regions: {key:?} is not a region id"));
            };
            by_id.push((id, region));
        }
        by_id.sort_by_key(|(id, _)| *id);
        // "900" and "0900" name one region. Tailscale would take
        // whichever is written last; here it is said rather than
        // guessed.
        if let Some(pair) = by_id.windows(2).find(|pair| pair[0].0 == pair[1].0) {
            return invalid(format!(
                "derpMap.Regions names region {} more than once",
                pair[0].0
            ));
        }
        for (id, region) in by_id {
            if region.is_null() {
                // Removing a region that cannot exist removes nothing.
                relays.removed.extend(u32::try_from(id).ok());
                continue;
            }
            if !OWN_REGIONS.contains(&id) {
                return invalid(format!(
                    "invalid region ID {id}; must be in range [{},{}]",
                    OWN_REGIONS.start(),
                    OWN_REGIONS.end()
                ));
            }
            // In range, so it fits.
            relays
                .added
                .push(parse_region(id as u32, region, tolerated)?);
        }
        if relays.omit_configured && relays.added.is_empty() {
            return invalid("OmitDefaultRegions specified but no custom DERP regions specified");
        }
        Ok(relays)
    }
}

/// `HomeParams` is read and, as on Tailscale, never sent: its region
/// scores reach no device. It still has to be well-formed.
fn check_home_params(value: &Value, tolerated: &mut Tolerated) -> Result<(), PolicyError> {
    let at = "derpMap.HomeParams";
    let Some(params) = object(value, at)? else {
        return Ok(());
    };
    for (key, value) in fields_tolerating(params, at, &[], tolerated)?.into_values() {
        field(key, &["RegionScore"])?;
        let scores = object(value, "derpMap.HomeParams.RegionScore")?;
        for (region, score) in scores.into_iter().flatten() {
            if region.parse::<i64>().is_err() {
                return syntax(format!(
                    "derpMap.HomeParams.RegionScore: {region:?} is not a region id"
                ));
            }
            if !score.is_number() && !score.is_null() {
                return syntax(format!(
                    "derpMap.HomeParams.RegionScore[{region:?}] must be a number"
                ));
            }
        }
    }
    Ok(())
}

fn parse_region(
    id: u32,
    value: &Value,
    tolerated: &mut Tolerated,
) -> Result<DerpRegion, PolicyError> {
    let at = format!("derpMap.Regions[\"{id}\"]");
    let mut region = DerpRegion {
        id,
        code: String::new(),
        name: String::new(),
        avoid: false,
        no_measure_no_home: false,
        nodes: Vec::new(),
    };
    let mut region_id = 0;
    let mut nodes: &[Value] = &[];
    let written = match object(value, &at)? {
        Some(written) => fields_tolerating(written, &at, &[], tolerated)?,
        None => Default::default(),
    };
    for (key, value) in written.into_values() {
        let name = field(
            key,
            &[
                "RegionID",
                "RegionCode",
                "RegionName",
                "Latitude",
                "Longitude",
                "Avoid",
                "NoMeasureNoHome",
                "Nodes",
            ],
        )?;
        let at = format!("{at}.{name}");
        match name {
            "RegionID" => region_id = integer(value, &at)?,
            "RegionCode" => region.code = text(value, &at)?,
            "RegionName" => region.name = text(value, &at)?,
            // Where the relay is on the globe. Clients make no use of
            // it, and it is not passed on.
            "Latitude" | "Longitude" => {
                if !value.is_number() && !value.is_null() {
                    return syntax(format!("{at} must be a number"));
                }
            }
            "Avoid" => region.avoid = boolean(value, &at)?,
            "NoMeasureNoHome" => region.no_measure_no_home = boolean(value, &at)?,
            _ => {
                nodes = match value {
                    Value::Array(nodes) => nodes,
                    Value::Null => &[],
                    _ => return syntax(format!("{at} must be an array")),
                }
            }
        }
    }

    if region_id != i64::from(id) {
        return invalid(format!(
            "custom DERP Region {id} has RegionID {region_id} that doesn't match its key"
        ));
    }
    if nodes.is_empty() {
        return invalid(format!(
            "must specify at least one node in DERP Region {id}"
        ));
    }
    for (index, node) in nodes.iter().enumerate() {
        region.nodes.push(parse_node(
            id,
            node,
            &format!("{at}.Nodes[{index}]"),
            tolerated,
        )?);
    }
    Ok(region)
}

fn parse_node(
    region: u32,
    value: &Value,
    at: &str,
    tolerated: &mut Tolerated,
) -> Result<DerpNode, PolicyError> {
    let Some(written) = object(value, at)? else {
        return invalid(format!("null node in DERP Region {region}"));
    };
    let mut node = DerpNode {
        name: String::new(),
        host_name: String::new(),
        cert_name: None,
        ipv4: None,
        ipv6: None,
        no_ipv4: false,
        no_ipv6: false,
        derp_port: 443,
        stun_port: Some(3478),
        stun_only: false,
        can_port_80: false,
    };
    let mut region_id = 0;
    for (key, value) in fields_tolerating(written, at, &[], tolerated)?.into_values() {
        let name = field(
            key,
            &[
                "Name",
                "RegionID",
                "HostName",
                "CertName",
                "IPv4",
                "IPv6",
                "STUNPort",
                "STUNOnly",
                "DERPPort",
                "InsecureForTests",
                "STUNTestIP",
                "CanPort80",
            ],
        )?;
        let at = format!("{at}.{name}");
        match name {
            "Name" => node.name = text(value, &at)?,
            "RegionID" => region_id = integer(value, &at)?,
            "HostName" => node.host_name = text(value, &at)?,
            "CertName" => node.cert_name = Some(text(value, &at)?).filter(|name| !name.is_empty()),
            // An address that is written but is not one tells clients to
            // leave that address family alone for the node; by
            // convention it is "none".
            "IPv4" => {
                let address = text(value, &at)?;
                node.ipv4 = address.parse::<Ipv4Addr>().ok();
                node.no_ipv4 = node.ipv4.is_none() && !address.is_empty();
            }
            "IPv6" => {
                let address = text(value, &at)?;
                node.ipv6 = address.parse::<Ipv6Addr>().ok();
                node.no_ipv6 = node.ipv6.is_none() && !address.is_empty();
            }
            // Tailscale's defaults: 0 is port 3478, and a negative port
            // that the node has no STUN server.
            "STUNPort" => {
                node.stun_port = match integer(value, &at)? {
                    0 => Some(3478),
                    port if port < 0 => None,
                    port => Some(port_number(port, &at)?),
                }
            }
            "STUNOnly" => node.stun_only = boolean(value, &at)?,
            "DERPPort" => {
                node.derp_port = match integer(value, &at)? {
                    0 => 443,
                    port => port_number(port, &at)?,
                }
            }
            // Turns off the check of the relay's certificate. Nothing a
            // server sends does that, so it is refused rather than
            // dropped: the relay it was written for would not work.
            "InsecureForTests" => {
                if boolean(value, &at)? {
                    return invalid(format!(
                        "{at} is not supported: a relay's certificate is always checked"
                    ));
                }
            }
            // An address only Tailscale's own tests of STUN use.
            "STUNTestIP" => {
                text(value, &at)?;
            }
            _ => node.can_port_80 = boolean(value, &at)?,
        }
    }

    if region_id != i64::from(region) {
        return invalid(format!(
            "custom DERP Region {region} has node {:?} with RegionID {region_id} that doesn't \
             match its region",
            node.name
        ));
    }
    // Tailscale keeps the relays a tailnet adds off its own servers. It
    // compares the names as written, and so does this. It also refuses
    // the addresses of its relays, which takes its list of them.
    for name in [Some(&node.host_name), node.cert_name.as_ref()]
        .into_iter()
        .flatten()
    {
        if name == "tailscale.com" || name.ends_with(".tailscale.com") {
            return invalid(format!(
                "custom DERP Region {region} cannot use Tailscale hostname or subdomain {name:?}"
            ));
        }
    }
    Ok(node)
}

/// The field `key` names among `known`, as Go's JSON decoder matches
/// them: exactly, or else whatever the case.
fn field<'a>(key: &str, known: &[&'a str]) -> Result<&'a str, PolicyError> {
    known
        .iter()
        .find(|name| **name == key)
        .or_else(|| known.iter().find(|name| name.eq_ignore_ascii_case(key)))
        .copied()
        .ok_or_else(|| PolicyError::Invalid(format!("json: unknown field {key:?}")))
}

fn object<'a>(value: &'a Value, at: &str) -> Result<Option<&'a Map<String, Value>>, PolicyError> {
    match value {
        Value::Object(fields) => Ok(Some(fields)),
        Value::Null => Ok(None),
        _ => syntax(format!("{at} must be an object")),
    }
}

fn boolean(value: &Value, at: &str) -> Result<bool, PolicyError> {
    match value {
        Value::Bool(on) => Ok(*on),
        Value::Null => Ok(false),
        _ => syntax(format!("{at} must be true or false")),
    }
}

fn text(value: &Value, at: &str) -> Result<String, PolicyError> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Null => Ok(String::new()),
        _ => syntax(format!("{at} must be a string")),
    }
}

fn integer(value: &Value, at: &str) -> Result<i64, PolicyError> {
    match value {
        Value::Null => Ok(0),
        value => value
            .as_i64()
            .ok_or_else(|| PolicyError::Syntax(format!("{at} must be a whole number"))),
    }
}

fn port_number(port: i64, at: &str) -> Result<u16, PolicyError> {
    u16::try_from(port)
        .ok()
        .ok_or_else(|| PolicyError::Invalid(format!("{at}: {port} is not a port")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Policy;

    fn relays(section: &str) -> Result<Relays, PolicyError> {
        Policy::parse(&format!(r#"{{"derpMap": {section}}}"#)).map(|policy| policy.relays)
    }

    fn rejected(section: &str) -> String {
        relays(section).unwrap_err().to_string()
    }

    fn region(id: u32) -> DerpRegion {
        DerpRegion {
            id,
            code: format!("r{id}"),
            name: String::new(),
            avoid: false,
            no_measure_no_home: false,
            nodes: Vec::new(),
        }
    }

    fn ids(map: &DerpMap) -> Vec<u32> {
        map.regions.iter().map(|region| region.id).collect()
    }

    const OWN: &str = r#""900": {"RegionID": 900, "RegionCode": "own",
        "Nodes": [{"Name": "900a", "RegionID": 900, "HostName": "relay.example.com"}]}"#;

    #[test]
    fn a_policy_adds_removes_and_replaces_relay_regions() {
        let configured = || DerpMap {
            regions: vec![region(1), region(2), region(900)],
        };

        // Without the section, or with one that says nothing, the
        // configured relays are sent as they are.
        for nothing in [
            "null",
            "{}",
            r#"{"Regions": {}}"#,
            r#"{"HomeParams": null}"#,
        ] {
            let relays = relays(nothing).unwrap();
            assert!(relays.is_empty(), "{nothing}");
            assert_eq!(relays.apply(configured()), configured(), "{nothing}");
        }

        // A null region is taken out, also one outside the range a
        // policy may add in, and one that does not exist.
        let removing = relays(r#"{"Regions": {"1": null, "7": null}}"#).unwrap();
        assert_eq!(ids(&removing.apply(configured())), [2, 900]);
        assert!(!removing.is_empty());

        // An added region takes the place of a configured one with its id.
        let adding = relays(&format!(r#"{{"Regions": {{{OWN}, "2": null}}}}"#)).unwrap();
        let map = adding.apply(configured());
        assert_eq!(ids(&map), [1, 900]);
        assert_eq!(map.regions[1].code, "own");
        assert!(!adding.is_empty());

        // OmitDefaultRegions leaves only what the policy adds.
        let only = relays(&format!(
            r#"{{"OmitDefaultRegions": true, "Regions": {{{OWN}}}}}"#
        ))
        .unwrap();
        assert!(!only.is_empty());
        let map = only.apply(configured());
        assert_eq!(ids(&map), [900]);
        assert_eq!(map.regions[0].code, "own");
    }

    #[test]
    fn an_added_relay_is_read_with_tailscales_defaults() {
        let relays = relays(
            r#"{"Regions": {"950": {
                "RegionID": 950, "RegionCode": "own", "RegionName": "Our own",
                "Avoid": true, "NoMeasureNoHome": true, "Latitude": 59.9, "Longitude": 10.7,
                "Nodes": [
                    {"Name": "a", "RegionID": 950, "HostName": "a.example.com"},
                    {"Name": "b", "RegionID": 950, "HostName": "b.example.com",
                     "CertName": "relay.example.com", "IPv4": "192.0.2.1", "IPv6": "none",
                     "STUNPort": -1, "DERPPort": 8443, "CanPort80": true,
                     "InsecureForTests": false, "STUNTestIP": "192.0.2.2"},
                    {"name": "c", "regionid": 950, "hostname": "c.example.com",
                     "stunport": 3479, "stunonly": true}
                ]}}}"#,
        )
        .unwrap();
        let region = &relays.added[0];
        assert_eq!(
            (region.id, region.code.as_str(), region.name.as_str()),
            (950, "own", "Our own")
        );
        assert!(region.avoid && region.no_measure_no_home);

        let a = &region.nodes[0];
        assert_eq!((a.derp_port, a.stun_port), (443, Some(3478)));
        assert_eq!((a.ipv4, a.ipv6, &a.cert_name), (None, None, &None));
        assert!(!a.no_ipv4 && !a.no_ipv6 && !a.stun_only && !a.can_port_80);

        let b = &region.nodes[1];
        assert_eq!((b.derp_port, b.stun_port), (8443, None));
        assert_eq!(b.cert_name.as_deref(), Some("relay.example.com"));
        assert_eq!(b.ipv4, Some("192.0.2.1".parse().unwrap()));
        assert!(b.no_ipv6 && !b.no_ipv4 && b.can_port_80);

        // A null is a field left out, as in Go.
        let nulls = self::relays(
            r#"{"Regions": {"950": {
                "RegionID": 950, "RegionCode": "own", "RegionName": null, "Avoid": null,
                "Latitude": null,
                "Nodes": [{"Name": "a", "RegionID": 950, "HostName": "a.example.com",
                           "CertName": null, "IPv4": null, "IPv6": null, "STUNPort": null,
                           "STUNOnly": null}]}}}"#,
        )
        .unwrap();
        assert_eq!(nulls.added[0].nodes[0], region.nodes[0]);
        assert_eq!(nulls.added[0].name, "");
        assert!(!nulls.added[0].avoid);

        // Field names match whatever their case, as in Go.
        let c = &region.nodes[2];
        assert_eq!(
            (c.name.as_str(), c.host_name.as_str()),
            ("c", "c.example.com")
        );
        assert_eq!(c.stun_port, Some(3479));
        assert!(c.stun_only);
    }

    #[test]
    fn a_relay_section_tailscale_would_refuse_is_refused() {
        let with_node = |node: &str| {
            format!(r#"{{"Regions": {{"900": {{"RegionID": 900, "Nodes": [{node}]}}}}}}"#)
        };
        assert_eq!(
            rejected(r#"{"Regions": {"1": {"RegionID": 1, "Nodes": [{"RegionID": 1}]}}}"#),
            "invalid region ID 1; must be in range [900,999]"
        );
        assert_eq!(
            rejected(r#"{"Regions": {"900": {"RegionID": 901, "Nodes": [{"RegionID": 901}]}}}"#),
            "custom DERP Region 900 has RegionID 901 that doesn't match its key"
        );
        assert_eq!(
            rejected(r#"{"Regions": {"900": {"RegionID": 900}}}"#),
            "must specify at least one node in DERP Region 900"
        );
        assert_eq!(
            rejected(r#"{"Regions": {"900": {"RegionID": 900, "Nodes": null}}}"#),
            "must specify at least one node in DERP Region 900"
        );
        assert!(
            rejected(r#"{"Regions": {"900": {"RegionID": 900, "Latitude": "north"}}}"#)
                .ends_with("must be a number")
        );
        assert_eq!(rejected(&with_node("null")), "null node in DERP Region 900");
        assert_eq!(
            rejected(&with_node(r#"{"Name": "a", "RegionID": 7}"#)),
            "custom DERP Region 900 has node \"a\" with RegionID 7 that doesn't match its region"
        );
        assert_eq!(
            rejected(r#"{"OmitDefaultRegions": true, "Regions": {"1": null}}"#),
            "OmitDefaultRegions specified but no custom DERP regions specified"
        );
        // One region under two spellings of its id is neither both
        // regions nor a guess at which one was meant.
        for twice in [
            format!(r#"{{"Regions": {{{OWN}, "0900": null}}}}"#),
            format!(r#"{{"Regions": {{{OWN}, "+900": {{"RegionID": 900}}}}}}"#),
            r#"{"Regions": {"1": null, "01": null}}"#.to_owned(),
        ] {
            assert!(
                rejected(&twice).ends_with("more than once"),
                "{twice}: {}",
                rejected(&twice)
            );
        }
        for name in ["HostName", "CertName"] {
            for host in ["tailscale.com", "derp1.tailscale.com"] {
                let node = format!(r#"{{"RegionID": 900, "{name}": "{host}"}}"#);
                assert_eq!(
                    rejected(&with_node(&node)),
                    format!(
                        "custom DERP Region 900 cannot use Tailscale hostname or subdomain \
                         {host:?}"
                    )
                );
            }
        }
        // A name that only looks like Tailscale's is someone else's.
        assert!(
            relays(&with_node(
                r#"{"RegionID": 900, "HostName": "nottailscale.com"}"#
            ))
            .is_ok()
        );

        for unknown in [
            r#"{"Bogus": 1}"#.to_owned(),
            r#"{"HomeParams": {"Bogus": 1}}"#.to_owned(),
            r#"{"Regions": {"900": {"RegionID": 900, "Bogus": 1}}}"#.to_owned(),
            with_node(r#"{"RegionID": 900, "Bogus": 1}"#),
        ] {
            assert_eq!(
                rejected(&unknown),
                "json: unknown field \"Bogus\"",
                "{unknown}"
            );
        }
        for malformed in [
            r#"[1]"#.to_owned(),
            r#"{"Regions": {"nyc": null}}"#.to_owned(),
            r#"{"Regions": {"900": 1}}"#.to_owned(),
            r#"{"OmitDefaultRegions": "yes"}"#.to_owned(),
            r#"{"HomeParams": {"RegionScore": {"nyc": 0.5}}}"#.to_owned(),
            r#"{"HomeParams": {"RegionScore": {"1": "fast"}}}"#.to_owned(),
            with_node(r#"{"RegionID": "900"}"#),
            with_node(r#"{"RegionID": 900, "HostName": 1}"#),
            with_node(r#"{"RegionID": 900, "STUNPort": 1.5}"#),
        ] {
            assert!(
                rejected(&malformed).starts_with("policy syntax: derpMap"),
                "{malformed}: {}",
                rejected(&malformed)
            );
        }
    }

    #[test]
    fn a_relay_this_server_cannot_announce_is_refused() {
        let with_node = |fields: &str| {
            format!(
                r#"{{"Regions": {{"900": {{"RegionID": 900,
                    "Nodes": [{{"RegionID": 900, "HostName": "h", {fields}}}]}}}}}}"#
            )
        };
        for port in [
            r#""DERPPort": 65536"#,
            r#""DERPPort": -1"#,
            r#""STUNPort": 70000"#,
        ] {
            assert!(
                rejected(&with_node(port)).ends_with("is not a port"),
                "{port}"
            );
        }
        // Nothing this server sends turns off the check of a relay's
        // certificate.
        assert!(
            rejected(&with_node(r#""InsecureForTests": true"#))
                .contains("InsecureForTests is not supported")
        );
    }
}

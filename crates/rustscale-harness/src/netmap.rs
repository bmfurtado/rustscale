//! Comparing the network maps two clients hold.
//!
//! `tailscale debug netmap` prints the map a client has built from
//! everything its control server sent: itself, its peers, the packet
//! filter, DNS settings, relays and user profiles. Two clients in the
//! same position on two tailnets, one run by rustscale and one by the
//! reference Headscale, should hold the same map, apart from what differs
//! between any two tailnets: keys, addresses, ids and times.
//! [`comparable`] replaces those with stand-ins that say whose they are,
//! and [`differences`] lists what still differs.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{Map, Value, json};

/// `netmap`, as `tailscale debug netmap` printed it, with everything
/// that differs between any two tailnets replaced:
///
/// - A key, address or id is replaced by a stand-in naming the node it
///   belongs to (`nodekey:laptop`, `laptop.v4`), wherever it appears, so
///   the packet filter and the peer list still have to agree on who is
///   who. A node is named by the first label of its DNS name.
/// - A user id is replaced by the user's login name, and the user
///   profiles are listed by login name. The profile of a user with no
///   node in the map is left out: a client may go on holding the
///   profile of a peer that is gone, depending on how it was told.
/// - Times (`Created`, `LastSeen`, `KeyExpiry`) and endpoints are
///   replaced by a marker: whether one is set is compared, its value is
///   not.
/// - Peers are listed by name, and `AllowedIPs` sorted: the order of
///   either means nothing to a client.
/// - Of each node's `Hostinfo`, which the client writes and the server
///   passes on, three things are left out that change at moments of
///   the client's choosing, so that a peer may hold an older copy:
///   what the client measured about its network (`NetInfo`; the home
///   relay it leads to is compared as the node's `HomeDERP`), whether
///   it has stopped uploading logs (`NoLogsNoSupport`), and its log id.
///   The ports the client chose for its peer API are zeroed.
/// - `PacketFilterRules` is dropped. It is the filter as the server
///   wrote it; `PacketFilter`, the same filter as the client understood
///   it, is compared instead, so two ways of writing one address range
///   count as equal.
/// - The host name of each relay is replaced by a marker: the tests run
///   a relay of their own for each server.
pub fn comparable(netmap: &Value) -> Value {
    let mut map = netmap.clone();
    let logins = logins(&map);
    let mut stand_ins = BTreeMap::new();
    let nodes = map
        .get("SelfNode")
        .into_iter()
        .chain(map["Peers"].as_array().into_iter().flatten());
    for node in nodes {
        let name = node_name(node);
        for (field, kind) in [
            ("Key", "nodekey"),
            ("Machine", "mkey"),
            ("DiscoKey", "discokey"),
        ] {
            if let Some(key) = node[field].as_str() {
                stand_ins.insert(key.to_owned(), format!("{kind}:{name}"));
            }
        }
        for address in node["Addresses"].as_array().into_iter().flatten() {
            let ip = address.as_str().unwrap_or_default();
            let ip = ip.split('/').next().unwrap_or_default();
            let family = if ip.contains(':') { "v6" } else { "v4" };
            stand_ins.insert(ip.to_owned(), format!("{name}.{family}"));
        }
    }

    if let Some(node) = map.get_mut("SelfNode") {
        comparable_node(node, &logins);
    }
    let peers = map["Peers"].as_array_mut().map(std::mem::take);
    let mut by_name = Map::new();
    for mut peer in peers.unwrap_or_default() {
        comparable_node(&mut peer, &logins);
        by_name.insert(node_name(&peer), peer);
    }
    map["Peers"] = Value::Object(by_name);

    let owners: Vec<Value> = std::iter::once(&map["SelfNode"])
        .chain(
            map["Peers"]
                .as_object()
                .into_iter()
                .flat_map(|p| p.values()),
        )
        .map(|node| node["User"].clone())
        .collect();
    let profiles = map["UserProfiles"].as_object_mut().map(std::mem::take);
    let mut by_login = Map::new();
    for (_, mut profile) in profiles.unwrap_or_default() {
        let login = profile["LoginName"].as_str().unwrap_or_default().to_owned();
        if !owners.contains(&json!(login)) {
            continue;
        }
        profile["ID"] = json!(login);
        by_login.insert(login, profile);
    }
    map["UserProfiles"] = Value::Object(by_login);

    if let Some(top) = map.as_object_mut() {
        top.remove("PacketFilterRules");
    }
    // Older clients print these two as well: the node's own capabilities
    // as a set, in no order, and when its key expires.
    if let Some(caps) = map.get_mut("AllCaps").and_then(Value::as_array_mut) {
        caps.sort_by_key(ToString::to_string);
    }
    if map.get("Expiry").is_some_and(|expiry| !expiry.is_null()) {
        map["Expiry"] = json!("<time>");
    }
    let regions = map["DERPMap"]["Regions"].as_object_mut();
    for region in regions.into_iter().flat_map(|regions| regions.values_mut()) {
        for relay in region["Nodes"].as_array_mut().into_iter().flatten() {
            relay["HostName"] = json!("<relay>");
        }
    }

    replace_strings(&mut map, &stand_ins);
    sort_allowed_ips(&mut map["SelfNode"]);
    for peer in map["Peers"].as_object_mut().into_iter().flatten() {
        sort_allowed_ips(peer.1);
    }
    map
}

fn sort_allowed_ips(node: &mut Value) {
    if let Some(allowed) = node["AllowedIPs"].as_array_mut() {
        allowed.sort_by_key(|ip| ip.as_str().unwrap_or_default().to_owned());
    }
}

/// The first label of a node's DNS name: `laptop` for `laptop.ts.test.`.
fn node_name(node: &Value) -> String {
    let name = node["Name"].as_str().unwrap_or_default();
    name.split('.').next().unwrap_or_default().to_owned()
}

/// The login name of each user id in the map's profiles.
fn logins(map: &Value) -> BTreeMap<u64, String> {
    let profiles = map["UserProfiles"].as_object();
    profiles
        .into_iter()
        .flat_map(|profiles| profiles.values())
        .filter_map(|profile| {
            let login = profile["LoginName"].as_str()?;
            Some((profile["ID"].as_u64()?, login.to_owned()))
        })
        .collect()
}

fn comparable_node(node: &mut Value, logins: &BTreeMap<u64, String>) {
    let name = node_name(node);
    for field in ["ID", "StableID"] {
        if !node[field].is_null() {
            node[field] = json!(name);
        }
    }
    // A user without a profile in the map keeps its number, which then
    // shows in the comparison.
    if let Some(login) = node["User"].as_u64().and_then(|id| logins.get(&id)) {
        node["User"] = json!(login);
    }
    for field in ["Created", "LastSeen", "KeyExpiry"] {
        if !node[field].is_null() {
            node[field] = json!("<time>");
        }
    }
    if node["Endpoints"].as_array().is_some_and(|e| !e.is_empty()) {
        node["Endpoints"] = json!("<endpoints>");
    }
    let Some(hostinfo) = node.get_mut("Hostinfo").and_then(Value::as_object_mut) else {
        return;
    };
    for field in ["BackendLogID", "NetInfo", "NoLogsNoSupport"] {
        hostinfo.remove(field);
    }
    let services = hostinfo.get_mut("Services").and_then(Value::as_array_mut);
    for service in services.into_iter().flatten() {
        let peer_api = matches!(service["Proto"].as_str(), Some("peerapi4" | "peerapi6"));
        if peer_api {
            service["Port"] = json!(0);
        }
    }
}

/// Replace every string that is a key of `stand_ins`, or one followed by
/// a prefix length (`100.64.0.1/32`), by its stand-in.
fn replace_strings(value: &mut Value, stand_ins: &BTreeMap<String, String>) {
    match value {
        Value::String(text) => {
            let (head, tail) = match text.split_once('/') {
                Some((head, tail)) => (head, Some(tail)),
                None => (text.as_str(), None),
            };
            if let Some(stand_in) = stand_ins.get(text.as_str()) {
                *text = stand_in.clone();
            } else if let (Some(stand_in), Some(tail)) = (stand_ins.get(head), tail) {
                *text = format!("{stand_in}/{tail}");
            }
        }
        Value::Array(items) => {
            for item in items {
                replace_strings(item, stand_ins);
            }
        }
        Value::Object(fields) => {
            for field in fields.values_mut() {
                replace_strings(field, stand_ins);
            }
        }
        _ => {}
    }
}

/// One place where two maps differ.
#[derive(Debug, Clone, PartialEq)]
pub struct Difference {
    /// Where, from the top of the map: `["Peers", "router", "Cap"]`.
    pub path: Vec<String>,
    /// What the first map has there; `None` if nothing.
    pub ours: Option<Value>,
    /// What the second map has there; `None` if nothing.
    pub theirs: Option<Value>,
}

impl Difference {
    /// Whether this difference is exactly at `place`, the steps of a
    /// path such as `["Peers", "*", "Cap"]`, where `*` stands for any
    /// one step. A difference further inside `place` is not at it.
    pub fn is_at(&self, place: &[&str]) -> bool {
        place.len() == self.path.len()
            && place
                .iter()
                .zip(&self.path)
                .all(|(step, at)| *step == "*" || step == at)
    }
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |value: &Option<Value>| match value {
            Some(value) => value.to_string(),
            None => "nothing".to_owned(),
        };
        write!(
            f,
            "{}: {} here, {} on the reference",
            self.path.join("/"),
            show(&self.ours),
            show(&self.theirs)
        )
    }
}

/// Every place where `ours` and `theirs` differ, each as narrowly as it
/// can be told:
///
/// - Objects are compared field by field. A field only one side has is
///   a difference whatever its value: in a map keyed by data, such as
///   the DNS routes or a node's capabilities, the key being there is
///   what counts. Where both have the field, `null`, an empty list and
///   an empty object count as the same: clients treat them alike.
/// - A list of strings (routes, capabilities, tags) is compared by what
///   is in it: each string only one side has is a difference of its
///   own, with the string as the last step of its path. Two such lists
///   holding the same strings in another order differ as a whole. A
///   list one side lacks counts as empty here.
/// - Other lists of the same length are compared item by item, and
///   those of different lengths differ as a whole.
/// - A map one side lacks is compared field by field if it says things
///   by its keys (every value is `null` or a list, as in a node's
///   capabilities). Any other object one side lacks differs as a whole,
///   as a peer only one side has does.
pub fn differences(ours: &Value, theirs: &Value) -> Vec<Difference> {
    let mut found = Vec::new();
    compare(&mut Vec::new(), Some(ours), Some(theirs), &mut found);
    found
}

fn empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}

/// The strings of a list holding nothing else, or of a list that is
/// not there.
fn strings(value: Option<&Value>) -> Option<Vec<&str>> {
    match value {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(items)) => items.iter().map(Value::as_str).collect(),
        Some(_) => None,
    }
}

/// The fields of a map that says things by its keys: every value is
/// `null` or a list, as in a node's capabilities.
fn map_of_keys(value: Option<&Value>) -> Option<&Map<String, Value>> {
    let fields = value?.as_object()?;
    let by_key = |value: &Value| value.is_null() || value.is_array();
    fields.values().all(by_key).then_some(fields)
}

fn compare(
    path: &mut Vec<String>,
    ours: Option<&Value>,
    theirs: Option<&Value>,
    found: &mut Vec<Difference>,
) {
    let absent = |value: Option<&Value>| value.is_none_or(Value::is_null);
    let no_fields = Map::new();
    let mut fields_differ =
        |path: &mut Vec<String>, a: &Map<String, Value>, b: &Map<String, Value>| {
            let mut fields: Vec<&String> = a.keys().chain(b.keys()).collect();
            fields.sort();
            fields.dedup();
            for field in fields {
                path.push(field.clone());
                compare(path, a.get(field), b.get(field), found);
                path.pop();
            }
        };
    match (ours, theirs) {
        (Some(Value::Object(a)), Some(Value::Object(b))) => fields_differ(path, a, b),
        (a, b) if absent(a) && map_of_keys(b).is_some_and(|b| !b.is_empty()) => {
            fields_differ(path, &no_fields, map_of_keys(b).unwrap_or(&no_fields));
        }
        (a, b) if absent(b) && map_of_keys(a).is_some_and(|a| !a.is_empty()) => {
            fields_differ(path, map_of_keys(a).unwrap_or(&no_fields), &no_fields);
        }
        (Some(a), Some(b)) if a == b || (empty(a) && empty(b)) => {}
        (a, b)
            if strings(a).is_some_and(|a| !a.is_empty()) && strings(b).is_some()
                || strings(b).is_some_and(|b| !b.is_empty()) && strings(a).is_some() =>
        {
            let (ours, theirs) = (
                strings(a).unwrap_or_default(),
                strings(b).unwrap_or_default(),
            );
            let mut only_one_side = false;
            let mut all: Vec<&str> = ours.iter().chain(&theirs).copied().collect();
            all.sort_unstable();
            all.dedup();
            for item in all {
                let (here, there) = (ours.contains(&item), theirs.contains(&item));
                if here != there {
                    only_one_side = true;
                    let mut path = path.clone();
                    path.push(item.to_owned());
                    found.push(Difference {
                        path,
                        ours: here.then(|| json!(item)),
                        theirs: there.then(|| json!(item)),
                    });
                }
            }
            // The same strings, in another order or another number.
            if !only_one_side {
                found.push(Difference {
                    path: path.clone(),
                    ours: a.cloned(),
                    theirs: b.cloned(),
                });
            }
        }
        (Some(Value::Array(a)), Some(Value::Array(b))) if a.len() == b.len() => {
            for (at, (a, b)) in a.iter().zip(b).enumerate() {
                path.push(at.to_string());
                compare(path, Some(a), Some(b), found);
                path.pop();
            }
        }
        _ => found.push(Difference {
            path: path.clone(),
            ours: ours.cloned(),
            theirs: theirs.cloned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(kind: &str, byte: &str) -> String {
        format!("{kind}:{}", byte.repeat(32))
    }

    /// A two-node map as a client prints it, with every key, address and
    /// id made from `seed`, so that two seeds give two tailnets.
    fn netmap(seed: u64) -> Value {
        let hex = format!("{seed:02x}");
        let other = format!("{:02x}", seed + 1);
        let ip = |host: u64| format!("100.64.{seed}.{host}");
        json!({
            "NodeKey": key("nodekey", &hex),
            "SelfNode": {
                "ID": seed, "StableID": format!("n{seed}"), "Name": "laptop.ts.test.",
                "User": seed + 10, "Key": key("nodekey", &hex), "Machine": key("mkey", &hex),
                "DiscoKey": key("discokey", &hex),
                "Addresses": [format!("{}/32", ip(1)), format!("fd7a::{seed}:1/128")],
                "AllowedIPs": [format!("{}/32", ip(1)), format!("fd7a::{seed}:1/128")],
                "Created": format!("2026-01-0{seed}T00:00:00Z"),
                "Endpoints": [format!("172.18.0.{seed}:41641")],
                "Hostinfo": {
                    "BackendLogID": hex, "Hostname": "laptop",
                    "NetInfo": {"PreferredDERP": 999, "DERPLatency": {"999-v4": 0.1 * seed as f64}},
                    "Services": [{"Proto": "peerapi4", "Port": 40000 + seed}],
                },
            },
            "Peers": [{
                "ID": seed + 1, "StableID": format!("n{}", seed + 1), "Name": "router.ts.test.",
                "User": seed + 10, "Key": key("nodekey", &other), "Machine": key("mkey", &other),
                "Addresses": [format!("{}/32", ip(2))],
                "AllowedIPs": ["10.33.0.0/16", format!("{}/32", ip(2))],
                "Online": true,
            }],
            "PacketFilter": [{
                "Srcs": [format!("{}/32", ip(2))],
                "Dsts": [{"Net": format!("{}/32", ip(1)), "Ports": {"First": 22, "Last": 22}}],
            }],
            "PacketFilterRules": [{"SrcIPs": [ip(2)]}],
            "UserProfiles": {
                (seed + 10).to_string(): {"ID": seed + 10, "LoginName": "alice", "DisplayName": "Alice"},
                // Left from a peer that is gone.
                (seed + 20).to_string(): {"ID": seed + 20, "LoginName": format!("gone{seed}")},
            },
            "DERPMap": {"Regions": {"999": {"RegionID": 999, "Nodes": [
                {"Name": "999", "HostName": format!("relay{seed}"), "DERPPort": 8080},
            ]}}},
        })
    }

    #[test]
    fn the_same_map_on_two_tailnets_compares_equal() {
        let (ours, theirs) = (comparable(&netmap(1)), comparable(&netmap(5)));
        assert_eq!(differences(&ours, &theirs), [], "{ours:#}");
        // And what was replaced still says whose it was.
        assert_eq!(ours["NodeKey"], "nodekey:laptop");
        assert_eq!(ours["SelfNode"]["User"], "alice");
        assert_eq!(ours["SelfNode"]["ID"], "laptop");
        assert_eq!(ours["Peers"]["router"]["Key"], "nodekey:router");
        assert_eq!(ours["PacketFilter"][0]["Srcs"], json!(["router.v4/32"]));
        assert_eq!(ours["PacketFilter"][0]["Dsts"][0]["Net"], "laptop.v4/32");
        assert_eq!(
            ours["Peers"]["router"]["AllowedIPs"],
            json!(["10.33.0.0/16", "router.v4/32"])
        );
        assert_eq!(ours["UserProfiles"]["alice"]["DisplayName"], "Alice");
        assert_eq!(ours["UserProfiles"].as_object().unwrap().len(), 1);
        assert_eq!(
            ours["SelfNode"]["Hostinfo"],
            json!({"Hostname": "laptop", "Services": [{"Proto": "peerapi4", "Port": 0}]})
        );
    }

    #[test]
    fn what_the_server_decides_shows_as_a_difference() {
        let ours = netmap(1);
        let mut theirs = netmap(5);
        // Another route, a peer shown offline, a filter for another
        // node, a field only one side sends, and another user.
        theirs["Peers"][0]["AllowedIPs"][0] = json!("10.34.0.0/16");
        theirs["Peers"][0]["AllowedIPs"]
            .as_array_mut()
            .unwrap()
            .push(json!("0.0.0.0/0"));
        // Capabilities only one side sends at all.
        theirs["SelfNode"]["CapMap"] = json!({"ssh": [], "is-admin": null});
        theirs["AllCaps"] = json!(["is-admin", "ssh"]);
        theirs["Peers"][0]["Online"] = json!(false);
        theirs["PacketFilter"][0]["Srcs"][0] = theirs["SelfNode"]["Addresses"][0].clone();
        theirs["Peers"][0]["Cap"] = json!(130);
        theirs["UserProfiles"]["15"]["LoginName"] = json!("bob");
        // A key only one side has, though its value is empty: a DNS
        // route to no resolver is a route.
        theirs["DNS"] = json!({"Routes": {"64.100.in-addr.arpa": null}});
        let mut ours = ours;
        ours["DNS"] = json!({"Routes": {}});
        // Not differences: an empty list against null, where both have
        // the field.
        ours["Peers"][0]["Tags"] = json!(null);
        theirs["Peers"][0]["Tags"] = json!([]);

        let found = differences(&comparable(&ours), &comparable(&theirs));
        let places: Vec<String> = found.iter().map(|d| d.path.join("/")).collect();
        assert_eq!(
            places,
            [
                "AllCaps/is-admin",
                "AllCaps/ssh",
                "DNS/Routes/64.100.in-addr.arpa",
                "PacketFilter/0/Srcs/laptop.v4/32",
                "PacketFilter/0/Srcs/router.v4/32",
                "Peers/router/AllowedIPs/0.0.0.0/0",
                "Peers/router/AllowedIPs/10.33.0.0/16",
                "Peers/router/AllowedIPs/10.34.0.0/16",
                "Peers/router/Cap",
                "Peers/router/Online",
                "Peers/router/User",
                "SelfNode/CapMap/is-admin",
                "SelfNode/CapMap/ssh",
                "SelfNode/User",
                "UserProfiles/alice",
                "UserProfiles/bob",
            ]
        );
        let shown: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown[4],
            r#"PacketFilter/0/Srcs/router.v4/32: "router.v4/32" here, nothing on the reference"#
        );
        assert_eq!(
            shown[5],
            r#"Peers/router/AllowedIPs/0.0.0.0/0: nothing here, "0.0.0.0/0" on the reference"#
        );
        let cap = found.iter().find(|d| d.path.ends_with(&["Cap".into()]));
        let cap = cap.unwrap();
        assert_eq!(
            cap.to_string(),
            "Peers/router/Cap: nothing here, 130 on the reference"
        );
        assert!(cap.is_at(&["Peers", "*", "Cap"]) && cap.is_at(&["Peers", "router", "Cap"]));
        assert!(!cap.is_at(&["Peers", "*", "Online"]));
        assert!(!cap.is_at(&["Peers", "router", "Cap", "x"]));
        // Nor at a place it is only inside of.
        assert!(!cap.is_at(&["Peers"]) && !cap.is_at(&["Peers", "router"]));
        // A route is one step, whatever is in it.
        assert!(found[5].is_at(&["Peers", "router", "AllowedIPs", "0.0.0.0/0"]));
    }

    #[test]
    fn lists_of_strings_in_another_order_differ_as_a_whole() {
        let ours = json!({"Domains": ["ts.test", "corp.test"], "Tags": ["tag:a"]});
        let theirs = json!({"Domains": ["corp.test", "ts.test"], "Tags": ["tag:a"]});
        let found = differences(&ours, &theirs);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, ["Domains"]);
    }

    #[test]
    fn a_peer_only_one_side_has_differs_as_a_whole() {
        let ours = netmap(1);
        let mut theirs = netmap(5);
        theirs["Peers"] = json!([]);
        let found = differences(&comparable(&ours), &comparable(&theirs));
        // The filter still names the router's address, which now has
        // no node to be called after.
        assert_eq!(found.len(), 3, "{found:?}");
        assert_eq!(found[0].path[..3], ["PacketFilter", "0", "Srcs"]);
        assert_eq!(found[1].path[..3], ["PacketFilter", "0", "Srcs"]);
        assert_eq!(found[2].path, ["Peers", "router"]);
        assert!(found[2].theirs.is_none());
    }
}

//! Imports policy captures taken from Tailscale's hosted control plane.
//!
//! Headscale publishes these under `hscontrol/policy/v2/testdata/`
//! (BSD-3-Clause). A capture holds the whole netmap of every device, of
//! which the policy tests need only the packet filter, the list of peers,
//! for `nodeAttrs` the device's capabilities and for `derpMap` the relay
//! regions it was sent, so the import keeps those and drops the rest.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, bail};
use serde_json::{Value, json};

/// What the tests of a category compare, and so what its captures keep.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Keep {
    /// Each device's packet filter, peer list and peers' routes.
    Filters,
    /// Each device's SSH rules.
    SshRules,
    /// The names in each device's own capability map, and its addresses.
    Capabilities,
}

/// Capture directories in Headscale's testdata, the name of their
/// reduced form under `crates/rustscale-policy/testdata/tailscale/`, and
/// what is kept of each device.
const CATEGORIES: &[(&str, &str, Keep)] = &[
    ("acl_results", "acl", Keep::Filters),
    ("grant_results", "grant", Keep::Filters),
    ("nodeattrs_results", "nodeattrs", Keep::Capabilities),
    ("policytest_results", "policytest", Keep::Filters),
    ("routes_results", "routes", Keep::Filters),
    ("sshtest_results", "sshtest", Keep::SshRules),
    ("ssh_results", "ssh", Keep::SshRules),
    ("ssh_results/forwarding", "ssh-forwarding", Keep::SshRules),
];

pub fn import(root: &Path, headscale_testdata: &Path) -> anyhow::Result<()> {
    let target = root.join("crates/rustscale-policy/testdata/tailscale");
    fs::create_dir_all(&target)?;
    for (source, name, keep) in CATEGORIES {
        let from = headscale_testdata.join(source);
        let mut paths: Vec<_> = fs::read_dir(&from)
            .with_context(|| format!("reading {}", from.display()))?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<Result<_, _>>()?;
        paths.retain(|path| path.extension().is_some_and(|ext| ext == "hujson"));
        // Sorted, so importing the same captures gives the same file.
        paths.sort();

        // One capture per line.
        let mut lines = String::new();
        for path in &paths {
            let text = fs::read_to_string(path)?;
            let reduced =
                reduce(&text, *keep).with_context(|| format!("reducing {}", path.display()))?;
            lines.push_str(&serde_json::to_string(&reduced)?);
            lines.push('\n');
        }
        // Compressed, because the lines repeat each other heavily and a
        // megabyte of JSON would drown every diff and review it appears in.
        let packed = ruzstd::encoding::compress_to_vec(
            lines.as_bytes(),
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let to = target.join(format!("{name}.jsonl.zst"));
        fs::write(&to, &packed)?;
        println!(
            "{source}: {} captures, {} bytes of JSON, {} bytes in {}",
            paths.len(),
            lines.len(),
            packed.len(),
            to.display()
        );
    }
    Ok(())
}

fn reduce(text: &str, keep: Keep) -> anyhow::Result<Value> {
    let capture: Value = serde_json::from_str(&rustscale_policy::hujson::to_json(text)?)?;
    let input = &capture["input"];

    // The policy is kept as the text that was submitted, so the tests
    // parse exactly what Tailscale parsed.
    let policy = match &input["full_policy"] {
        Value::String(text) => text.clone(),
        object @ Value::Object(_) => serde_json::to_string(object)?,
        other => bail!("unexpected full_policy: {other}"),
    };
    let accepted = match input["api_response_code"].as_u64() {
        Some(200) => true,
        Some(400) => false,
        // Tailscale answered "internal server error": not accepted, but
        // with no message worth matching.
        Some(500) => false,
        other => bail!("unexpected api_response_code: {other:?}"),
    };

    // Filed with the `nodeAttrs` captures, but about the policy's
    // `derpMap` section.
    let about_relays = capture["test_id"]
        .as_str()
        .is_some_and(|id| id.starts_with("nodeattrs-derpmap-"));

    let mut devices = BTreeMap::new();
    // Devices captured after a rejected policy still show the previous
    // policy, so they say nothing about this one.
    if accepted {
        for (name, device) in capture["captures"].as_object().into_iter().flatten() {
            if keep == Keep::SshRules {
                let rules = match &device["ssh_rules"] {
                    Value::Null => json!([]),
                    rules => rules.clone(),
                };
                devices.insert(name.clone(), json!({ "ssh_rules": rules }));
                continue;
            }
            let peers: Vec<&str> = device["netmap"]["Peers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|peer| peer["Name"].as_str())
                .filter_map(|fqdn| fqdn.split('.').next())
                .collect();
            let mut peers = peers;
            peers.sort_unstable();
            // What this device was told each peer routes: the routes the
            // peer serves at all, and those of them this device may use.
            let mut peer_routes = BTreeMap::new();
            for peer in device["netmap"]["Peers"].as_array().into_iter().flatten() {
                let (Some(name), Some(allowed)) = (short_name(peer), routes_of(peer)) else {
                    continue;
                };
                let primary = match &peer["PrimaryRoutes"] {
                    Value::Null => json!([]),
                    routes => routes.clone(),
                };
                if !allowed.is_empty() || primary != json!([]) {
                    peer_routes.insert(name, json!({ "allowed": allowed, "primary": primary }));
                }
            }
            let rules = match &device["packet_filter_rules"] {
                Value::Null => json!([]),
                rules => rules.clone(),
            };
            let mut reduced = json!({
                "packet_filter_rules": rules,
                "peers": peers,
                "peer_routes": peer_routes,
            });
            if keep == Keep::Capabilities {
                // The filters of these captures are those of whatever
                // else the policy holds, which other captures cover.
                reduced = json!({});
                let Some(caps) = device["netmap"]["SelfNode"]["CapMap"].as_object() else {
                    // Captured without its netmap: it says nothing here.
                    continue;
                };
                // serde_json keeps object keys sorted.
                reduced["capabilities"] = json!(caps.keys().collect::<Vec<_>>());
                reduced["addresses"] = device["netmap"]["SelfNode"]["Addresses"].clone();
                if about_relays {
                    reduced["relays"] = relays(&device["netmap"]["DERPMap"]);
                }
            }
            devices.insert(name.clone(), reduced);
        }
    }

    // The topology block is written before route auto-approval settles, so
    // it sometimes lists an approved route as unapproved. What the control
    // plane actually sent is the better record.
    let mut nodes = capture["topology"]["nodes"].clone();
    if accepted {
        for (name, node) in nodes.as_object_mut().into_iter().flatten() {
            if let Some(routes) = observed_routes(&capture["captures"], name) {
                node["approved_routes"] = json!(routes);
            }
        }
    }

    let mut reduced = json!({
        "test_id": capture["test_id"],
        "captured_at": capture["captured_at"],
        "policy": policy,
        "accepted": accepted,
        "error": input["api_response_body"]["message"],
        "users": capture["topology"]["users"],
        "nodes": nodes,
        "devices": devices,
    });
    // For a policy refused over its `tests` section, which entries failed
    // and what Tailscale said about each.
    let failures = &input["api_response_body"]["data"];
    if !failures.is_null() {
        reduced["failures"] = failures.clone();
    }
    Ok(reduced)
}

/// What a device was told of relays, for the captures about the policy's
/// `derpMap`: the ids of the regions it was sent, in full those in the
/// range a policy may add (Tailscale's own regions are someone else's
/// servers and change over time), and whether it was sent `HomeParams`.
fn relays(map: &Value) -> Value {
    let mut ids = Vec::new();
    let mut added = BTreeMap::new();
    for (key, region) in map["Regions"].as_object().into_iter().flatten() {
        let Ok(id) = key.parse::<u32>() else { continue };
        ids.push(id);
        if (900..=999).contains(&id) {
            added.insert(key.clone(), region.clone());
        }
    }
    ids.sort_unstable();
    json!({
        "region_ids": ids,
        "added": added,
        "home_params": !map["HomeParams"].is_null(),
    })
}

/// The routes the control plane was serving for `name`: what it listed in
/// the device's `AllowedIPs` beyond the device's own addresses. Looks at
/// the device's own netmap first, then at how its peers were told about
/// it. `None` if no netmap mentions the device.
fn observed_routes(captures: &Value, name: &str) -> Option<Vec<String>> {
    let routes = routes_of;
    let is_named = |node: &&Value| short_name(node) == Some(name);

    let own = &captures[name]["netmap"]["SelfNode"];
    if let Some(found) = routes(own) {
        return Some(found);
    }
    captures
        .as_object()?
        .values()
        .flat_map(|device| device["netmap"]["Peers"].as_array().into_iter().flatten())
        .find(is_named)
        .and_then(routes)
}

/// The first label of a node's name in a netmap.
fn short_name(node: &Value) -> Option<&str> {
    node["Name"].as_str()?.split('.').next()
}

/// What a netmap lists in a node's `AllowedIPs` beyond the node's own
/// addresses.
fn routes_of(node: &Value) -> Option<Vec<String>> {
    let addresses = node["Addresses"].as_array()?;
    Some(
        node["AllowedIPs"]
            .as_array()?
            .iter()
            .filter(|ip| !addresses.contains(ip))
            .filter_map(|ip| ip.as_str().map(str::to_owned))
            .collect(),
    )
}

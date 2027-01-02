//! Reads the captures in `testdata/tailscale/`.

// Each test that uses this module needs another part of it.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;
use rustscale_policy::{PolicyNode, PolicyUser, Router};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::wire::null_as_default;

/// A capture whose devices each recorded a `D`.
#[derive(Debug, Deserialize)]
pub struct Capture<D> {
    pub test_id: String,
    pub policy: String,
    pub accepted: bool,
    pub error: Option<String>,
    pub users: Vec<CapturedUser>,
    pub nodes: BTreeMap<String, CapturedNode>,
    pub devices: BTreeMap<String, D>,
    /// The `tests` entries Tailscale found failing.
    #[serde(default)]
    pub failures: Vec<CapturedFailure>,
}

#[derive(Debug, Deserialize)]
pub struct CapturedFailure {
    pub user: String,
    pub errors: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CapturedUser {
    pub id: u64,
    pub name: String,
    pub email: String,
}

#[derive(Debug, Deserialize)]
pub struct CapturedNode {
    #[serde(default, deserialize_with = "null_as_default")]
    pub tags: BTreeSet<String>,
    pub ipv4: IpAddr,
    pub ipv6: IpAddr,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub routable_ips: Vec<IpNet>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub approved_routes: Vec<IpNet>,
}

pub fn load<D: DeserializeOwned>(category: &str) -> Vec<Capture<D>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/tailscale")
        .join(format!("{category}.jsonl.zst"));
    let packed = fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let mut lines = String::new();
    ruzstd::decoding::StreamingDecoder::new(packed.as_slice())
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .read_to_string(&mut lines)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    lines
        .lines()
        .enumerate()
        .map(|(index, line)| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("{} line {}: {e}", path.display(), index + 1))
        })
        .collect()
}

/// The capture's tailnet, and each device's id by name.
pub fn tailnet<D>(
    capture: &Capture<D>,
) -> (Vec<PolicyUser>, Vec<PolicyNode>, BTreeMap<String, u64>) {
    let mut users: Vec<PolicyUser> = capture
        .users
        .iter()
        .filter(|user| !user.email.is_empty())
        .map(|user| PolicyUser {
            id: user.id,
            name: user.name.clone(),
            local: false,
            email: Some(user.email.clone()),
            role: rustscale_types::Role::Member,
        })
        .collect();
    // Every capture was taken in the same tailnet of three users. Some
    // record only the ones with devices, or none of their addresses.
    for (id, name, email) in [
        (1, "odin", "odin@example.com"),
        (2, "thor", "thor@example.org"),
        (3, "freya", "freya@example.com"),
    ] {
        if !users.iter().any(|user| user.name == name) {
            users.push(PolicyUser {
                id: 100 + id,
                name: name.to_owned(),
                local: false,
                email: Some(email.to_owned()),
                role: rustscale_types::Role::Member,
            });
        }
    }

    let mut ids = BTreeMap::new();
    let mut nodes = Vec::new();
    for (index, (name, node)) in capture.nodes.iter().enumerate() {
        let id = index as u64 + 1;
        ids.insert(name.clone(), id);
        let user = node.user.as_ref().map(|name| {
            users
                .iter()
                .find(|u| &u.name == name)
                .unwrap_or_else(|| panic!("{}: unknown user {name}", capture.test_id))
                .id
        });
        nodes.push(PolicyNode {
            id,
            user,
            zone: None,
            tags: node.tags.clone(),
            ips: vec![node.ipv4, node.ipv6],
            // A route counts once it is both advertised and approved.
            approved_routes: node
                .approved_routes
                .iter()
                .filter(|route| node.routable_ips.contains(route))
                .copied()
                .collect(),
        });
    }
    (users, nodes, ids)
}

/// Capabilities Tailscale's service gives devices for reasons other than
/// `nodeAttrs`: the tailnet's settings, the role of the device's owner,
/// features every tailnet has. The policy engine has no say in them, so
/// they are left out on both sides of the comparison.
pub const NOT_FROM_NODE_ATTRS: &[&str] = &[
    "default-auto-update",
    "https://tailscale.com/cap/file-sharing",
    "https://tailscale.com/cap/is-admin",
    "https://tailscale.com/cap/is-owner",
    "https://tailscale.com/cap/ssh",
    "https://tailscale.com/cap/tailnet-lock",
    "never-gso-equal-tail",
    "probe-udp-lifetime",
    "ssh-behavior-v1",
    "ssh-env-vars",
    "store-appc-routes",
    "tailnet-display-name",
];

/// Gives the three users the roles they held in the tailnet the captures
/// were taken in, as the captures of role targets show them.
pub fn set_roles(users: &mut [PolicyUser]) {
    for user in users {
        user.role = match user.name.as_str() {
            "odin" => rustscale_types::Role::Owner,
            _ => rustscale_types::Role::Admin,
        };
    }
}

/// Peer lists left out of the comparison, as capture and device.
/// In these captures routers that overlap the tailnet's own address
/// range were sent every device as a peer, whatever the policy says,
/// which Tailscale's answer elsewhere contradicts. Headscale leaves the
/// same ones out of its own comparison for that reason. The test fails
/// once one of them matches.
pub const PEERS_NOT_COMPARED: &[(&str, &str)] = &[
    ("routes-t1-auto-v4-default", "ovl-r-ctrl"),
    ("routes-t1-auto-v4-default", "ovl-r-host4"),
    ("routes-t1-auto-v4-default", "ovl-r-host6"),
    ("routes-t1-auto-v4-default", "ovl-r-mapped"),
    ("routes-t1-auto-v4-default", "ovl-r-narrow"),
    ("routes-t1-auto-v4-default", "ovl-r-via"),
    ("routes-t1-auto-v4-default", "ovl-r-wide-in"),
    ("routes-t2-auto-v6-default", "ovl-r-ctrl"),
    ("routes-t2-auto-v6-default", "ovl-r-host4"),
    ("routes-t2-auto-v6-default", "ovl-r-host6"),
    ("routes-t2-auto-v6-default", "ovl-r-mapped"),
    ("routes-t2-auto-v6-default", "ovl-r-narrow"),
    ("routes-t2-auto-v6-default", "ovl-r-via"),
    ("routes-t3-auto-narrow-keys", "ovl-r-ctrl"),
    ("routes-t3-auto-narrow-keys", "ovl-r-host4"),
    ("routes-t3-auto-narrow-keys", "ovl-r-host6"),
    ("routes-t3-auto-narrow-keys", "ovl-r-mapped"),
    ("routes-t3-auto-narrow-keys", "ovl-r-narrow"),
    ("routes-t3-auto-narrow-keys", "ovl-r-via"),
    ("routes-t4-admin", "ovl-r-ctrl"),
    ("routes-t4-admin", "ovl-r-host4"),
    ("routes-t4-admin", "ovl-r-host6"),
    ("routes-t4-admin", "ovl-r-mapped"),
    ("routes-t4-admin", "ovl-r-narrow"),
    ("routes-t4-admin", "ovl-r-via"),
    ("routes-t5-oauth-routes-scope", "ovl-r-ctrl"),
    ("routes-t5-oauth-routes-scope", "ovl-r-host4"),
    ("routes-t5-oauth-routes-scope", "ovl-r-host6"),
    ("routes-t5-oauth-routes-scope", "ovl-r-mapped"),
    ("routes-t5-oauth-routes-scope", "ovl-r-narrow"),
    ("routes-t5-oauth-routes-scope", "ovl-r-via"),
];

#[derive(Debug, Deserialize)]
pub struct CapturedRoutes {
    /// What the peer's `AllowedIPs` held beyond its addresses.
    pub allowed: BTreeSet<IpNet>,
    /// The subnet routes the peer was serving at all.
    pub primary: BTreeSet<IpNet>,
}

/// What every router handed out when the capture was taken, worked out
/// from the routes each device was told its peers serve.
pub fn routers(
    nodes: &[PolicyNode],
    ids: &BTreeMap<String, u64>,
    told_by: &BTreeMap<&String, &BTreeMap<String, CapturedRoutes>>,
) -> Vec<Router> {
    // The router each subnet route was served by: the one some
    // device was told serves it. One that every device is to be kept
    // from is missed here, which the count of withheld routes
    // guards. A grant with `via` shows its sources a router of its
    // own choosing as the one serving a route, so where devices were
    // told of several, the one serving it for everyone is the one a
    // router standing by for the route was told of.
    let mut seen_by: BTreeMap<IpNet, BTreeMap<&String, Vec<&String>>> = BTreeMap::new();
    for (viewer, peer_routes) in told_by {
        for (peer, routes) in *peer_routes {
            for route in &routes.primary {
                seen_by
                    .entry(*route)
                    .or_default()
                    .entry(peer)
                    .or_default()
                    .push(viewer);
            }
        }
    }
    let mut serving: BTreeMap<&String, BTreeSet<IpNet>> = BTreeMap::new();
    for (route, routers) in seen_by {
        let routes_it = |name: &String| {
            nodes[ids[name] as usize - 1]
                .approved_routes
                .contains(&route)
        };
        let by_router = routers
            .iter()
            .find(|(_, viewers)| viewers.iter().any(|viewer| routes_it(viewer)));
        let (router, _) = match by_router {
            Some(found) if routers.len() > 1 => found,
            _ => routers.iter().next().expect("seen by someone"),
        };
        serving.entry(*router).or_default().insert(route);
    }
    ids.iter()
        .map(|(name, id)| {
            let node = &nodes[*id as usize - 1];
            let primary = serving.remove(name).unwrap_or_default();
            // An exit node is offered as one for both families or
            // not at all.
            let exit: Vec<IpNet> = node
                .approved_routes
                .iter()
                .filter(|route| route.prefix_len() == 0)
                .copied()
                .collect();
            let exit = exit.iter().filter(|_| exit.len() == 2).copied();
            Router {
                id: *id,
                standby: node
                    .approved_routes
                    .iter()
                    .filter(|route| route.prefix_len() != 0 && !primary.contains(route))
                    .copied()
                    .collect(),
                serving: primary.into_iter().chain(exit).collect(),
            }
        })
        .collect()
}

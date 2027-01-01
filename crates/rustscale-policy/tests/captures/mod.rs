//! Reads the captures in `testdata/tailscale/`.

// Each test that uses this module needs another part of it.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;
use rustscale_policy::{PolicyNode, PolicyUser};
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

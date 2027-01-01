//! Official Tailscale clients against a running rustscale server.
//!
//! Run with: cargo test -p rustscale-server -- --ignored

// The clients relay through the server's own relay.
#![cfg(feature = "derp-server")]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use rustscale_harness::{
    DerpRelay, EmbeddedRelay, GreetingHost, Headscale, HeadscaleSetup, LogSink, Nameserver,
    Network, RustscaleProcess, SERVERS_OWN_ALLOCATION, SshLogin, TailscaleNode, UpOutcome,
    eventually, require_docker, tailscale_is_at_least,
};

mod expiry;
mod files;
mod joining;
mod names;
mod policy;
mod presence;
mod relays;
mod reports;
mod routes;
mod ssh;
mod tags;
mod updates;
mod users;

/// A network, and a rustscale server that relays for its nodes itself.
fn setup() -> (Network, EmbeddedRelay, RustscaleProcess) {
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!("{}\n{}", nameserver_if_needed(), relay.rustscale_config());
    let server = RustscaleProcess::start(bin, &config).unwrap();
    (net, relay, server)
}

/// Whether the client under test looks names up when the server gives it
/// no nameserver. Before 1.96 a client in a container like the tests'
/// then drops all its DNS settings, whatever the server, because it
/// cannot read how the machine itself looks names up.
fn needs_no_nameserver() -> bool {
    tailscale_is_at_least(96)
}

/// Configuration for tests that look up the tailnet's own names: for a
/// client that needs one, a nameserver, at an address where there is
/// none since it has nothing to answer.
fn nameserver_if_needed() -> &'static str {
    if needs_no_nameserver() {
        ""
    } else {
        "[dns.nameservers]\nglobal = [\"192.0.2.53\"]"
    }
}

/// The server's entry for the node called `hostname`, if it has one.
fn listed(server: &RustscaleProcess, hostname: &str) -> Option<serde_json::Value> {
    let nodes = server.nodes().unwrap();
    nodes.into_iter().find(|n| n["hostname"] == hostname)
}

/// A router's id on the server, by the name of its device.
fn node_id(server: &RustscaleProcess, hostname: &str) -> u64 {
    let nodes = server.nodes().unwrap();
    let node = nodes.iter().find(|n| n["hostname"] == hostname);
    node.unwrap_or_else(|| panic!("no node {hostname}: {nodes:?}"))["id"]
        .as_u64()
        .unwrap()
}

/// A node as a control server's administrator sees it listed.
#[derive(Debug, Clone)]
struct Listed {
    hostname: String,
    id: u64,
    ipv4: String,
    /// Its key has expired.
    expired: bool,
}

fn rustscale_nodes(server: &RustscaleProcess) -> Vec<Listed> {
    let listed = |node: &serde_json::Value| {
        Some(Listed {
            hostname: node["hostname"].as_str()?.to_owned(),
            id: node["id"].as_u64()?,
            ipv4: node["ipv4"].as_str()?.to_owned(),
            expired: node["expired"].as_bool()?,
        })
    };
    let nodes = server.nodes().unwrap();
    nodes
        .iter()
        .map(|node| listed(node).unwrap_or_else(|| panic!("{node:#}")))
        .collect()
}

fn headscale_nodes(hs: &Headscale) -> Vec<Listed> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let listed = |node: &serde_json::Value| {
        // A node that never expires has no expiry, or the year 1.
        let expiry = node["expiry"]["seconds"].as_i64();
        Some(Listed {
            hostname: node["name"].as_str()?.to_owned(),
            id: node["id"].as_u64()?,
            ipv4: node["ip_addresses"][0].as_str()?.to_owned(),
            expired: expiry.is_some_and(|at| at > 0 && at.unsigned_abs() <= now),
        })
    };
    let nodes = hs.nodes().unwrap();
    nodes
        .iter()
        .map(|node| listed(node).unwrap_or_else(|| panic!("{node:#}")))
        .collect()
}

//! The subset of Tailscale's `tailcfg` wire types the control protocol uses.
//!
//! Field names follow the Go structs, since clients decode them with Go's
//! `encoding/json`. Unknown fields in requests are ignored, so newer clients
//! can send fields we do not know yet.
//!
//! Struct layouts follow Tailscale's `tailcfg` package (BSD-3-Clause,
//! Copyright (c) Tailscale Inc & AUTHORS).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::SystemTime;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// `GET /key` response: the server's Noise public key.
#[derive(Debug, Clone, Serialize)]
pub struct OverTlsPublicKeyResponse {
    #[serde(rename = "legacyPublicKey")]
    pub legacy_public_key: String,
    #[serde(rename = "publicKey")]
    pub public_key: String,
}

/// Sent by the server right after the Noise handshake, before HTTP/2.
#[derive(Debug, Clone, Serialize)]
pub struct EarlyNoise {
    #[serde(rename = "nodeKeyChallenge")]
    pub node_key_challenge: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RegisterRequest {
    pub version: u32,
    pub node_key: String,
    pub old_node_key: String,
    pub auth: Option<RegisterAuth>,
    #[serde(deserialize_with = "go_time")]
    pub expiry: Option<SystemTime>,
    pub followup: String,
    pub hostinfo: Option<serde_json::Value>,
    pub ephemeral: bool,
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RegisterAuth {
    pub auth_key: String,
}

impl std::fmt::Debug for RegisterAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RegisterAuth(hidden)")
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct RegisterResponse {
    pub user: TsUser,
    pub login: Login,
    pub node_key_expired: bool,
    pub machine_authorized: bool,
    #[serde(rename = "AuthURL")]
    pub auth_url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct TsUser {
    #[serde(rename = "ID")]
    pub id: u64,
    pub display_name: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Login {
    #[serde(rename = "ID")]
    pub id: u64,
    pub provider: String,
    pub login_name: String,
    pub display_name: String,
}

/// `tailcfg.SetDNSRequest`: a node asks for a DNS record to be published,
/// to prove to a certificate authority that it holds its name.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SetDnsRequest {
    pub version: u32,
    pub node_key: String,
    /// The record's name: `_acme-challenge.` and one of the names in
    /// `DnsConfig::cert_domains`.
    pub name: String,
    /// The record's type, `TXT`.
    #[serde(rename = "Type")]
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MapRequest {
    pub version: u32,
    pub compress: String,
    pub keep_alive: bool,
    pub node_key: String,
    pub disco_key: String,
    pub stream: bool,
    pub hostinfo: Option<serde_json::Value>,
    #[serde(deserialize_with = "null_as_default")]
    pub endpoints: Vec<SocketAddr>,
    pub omit_peers: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MapResponse {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub keep_alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<Node>,
    #[serde(rename = "DERPMap", skip_serializing_if = "Option::is_none")]
    pub derp_map: Option<DerpMap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<Arc<Node>>>,
    /// Ids of peers that are gone. Needed to empty the peer list, because
    /// clients read an empty `Peers` as "unchanged".
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peers_removed: Vec<u64>,
    /// Peers that are new, or changed in more than a patch can say. The
    /// client keeps every other peer as it has it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peers_changed: Vec<Arc<Node>>,
    /// Changes to single fields of peers the client already has.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peers_changed_patch: Vec<PeerChange>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_filter: Option<Vec<FilterRule>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub user_profiles: Vec<UserProfile>,
    /// `None` leaves the client's DNS settings as they are; an empty
    /// config clears them.
    #[serde(rename = "DNSConfig", skip_serializing_if = "Option::is_none")]
    pub dns_config: Option<DnsConfig>,
    /// `None` leaves the client's SSH rules as they are, so a full map
    /// always carries a policy: one without rules lets nobody in.
    #[serde(rename = "SSHPolicy", skip_serializing_if = "Option::is_none")]
    pub ssh_policy: Option<SshPolicy>,
    #[serde(
        serialize_with = "go_time_out",
        skip_serializing_if = "Option::is_none"
    )]
    pub control_time: Option<SystemTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug: Option<Debug>,
    /// A request for the client to call the server back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_request: Option<PingRequest>,
}

/// `tailcfg.PingRequest`, without the fields for pinging a peer.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PingRequest {
    #[serde(rename = "URL")]
    pub url: String,
    #[serde(rename = "URLIsNoise", skip_serializing_if = "std::ops::Not::not")]
    pub url_is_noise: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub log: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub types: String,
    /// The request of a `c2n` ping. Go writes a byte slice as base64.
    #[serde(serialize_with = "base64_out", skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<u8>,
}

fn base64_out<S: serde::Serializer>(bytes: &[u8], out: S) -> Result<S::Ok, S::Error> {
    use base64::Engine;
    out.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// `tailcfg.PeerChange`: the fields of one peer that changed. A field
/// left out stays as the client has it, so a patch can set a field but
/// never clear one.
///
/// `DERPRegion` is left out: a node's home relay is part of its
/// `Hostinfo`, which no patch carries, so a peer that changes relay is
/// always sent whole.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PeerChange {
    #[serde(rename = "NodeID")]
    pub node_id: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disco_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    /// Comes with `online: false`.
    #[serde(
        serialize_with = "go_time_out",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_seen: Option<SystemTime>,
    #[serde(
        serialize_with = "go_time_out",
        skip_serializing_if = "Option::is_none"
    )]
    pub key_expiry: Option<SystemTime>,
    /// The capability version of the peer's client, where it changed.
    #[serde(skip_serializing_if = "is_zero")]
    pub cap: u32,
}

impl PeerChange {
    /// The patch that turns `old` into `new`, if their difference is one
    /// a patch can say.
    pub fn between(old: &Node, new: &Node) -> Option<Self> {
        let changed = |differs: bool| differs.then_some(());
        let patch = Self {
            node_id: new.id,
            endpoints: changed(old.endpoints != new.endpoints)
                .map(|()| new.endpoints.clone())
                .unwrap_or_default(),
            key: changed(old.key != new.key).map(|()| new.key.clone()),
            disco_key: changed(old.disco_key != new.disco_key).and(new.disco_key.clone()),
            online: changed(old.online != new.online).and(new.online),
            last_seen: changed(old.last_seen != new.last_seen).and(new.last_seen),
            key_expiry: changed(old.key_expiry != new.key_expiry).and(new.key_expiry),
            cap: if old.cap != new.cap { new.cap } else { 0 },
        };
        (patch.applied_to(old) == *new).then_some(patch)
    }

    /// `node` as a client holds it after this patch.
    fn applied_to(&self, node: &Node) -> Node {
        let mut node = node.clone();
        if !self.endpoints.is_empty() {
            node.endpoints.clone_from(&self.endpoints);
        }
        if let Some(key) = &self.key {
            node.key.clone_from(key);
        }
        if self.disco_key.is_some() {
            node.disco_key.clone_from(&self.disco_key);
        }
        if self.online.is_some() {
            node.online = self.online;
        }
        if self.last_seen.is_some() {
            node.last_seen = self.last_seen;
        } else if self.online == Some(true) {
            // The client keeps the time it has, which no longer says
            // anything: it is told a new one when the peer goes offline.
            // Should the peer's key expire instead, which gives it no time,
            // `expired` changes too and the peer is sent whole.
            node.last_seen = None;
        }
        if self.key_expiry.is_some() {
            node.key_expiry = self.key_expiry;
        }
        if self.cap != 0 {
            node.cap = self.cap;
        }
        node
    }
}

/// The fields of `tailcfg.Debug` this server sets.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Debug {
    /// Tells the client to stop uploading its logs to Tailscale's log
    /// server. It holds until the client process restarts, and cannot be
    /// taken back by a later map.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub disable_log_tail: bool,
}

/// `tailcfg.SSHPolicy`: who the node's Tailscale SSH server lets in.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SshPolicy {
    /// Tried in order; the first match decides.
    pub rules: Vec<SshRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshRule {
    pub principals: Vec<SshPrincipal>,
    pub ssh_users: BTreeMap<String, String>,
    pub action: SshAction,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub accept_env: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SshPrincipal {
    #[serde(rename = "nodeIP")]
    pub node_ip: IpAddr,
}

/// The fields of `tailcfg.SSHAction` this server sets.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAction {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub reject: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub accept: bool,
    /// A URL the device fetches from this server over its Noise channel
    /// to learn what to do with the connection, which it holds meanwhile.
    /// The device fills in `$SRC_NODE_ID`, `$DST_NODE_ID`, `$SSH_USER`
    /// and `$LOCAL_USER`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hold_and_delegate: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_agent_forwarding: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_local_port_forwarding: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_remote_port_forwarding: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Node {
    #[serde(rename = "ID")]
    pub id: u64,
    #[serde(rename = "StableID")]
    pub stable_id: String,
    /// Fully qualified, with a trailing dot.
    pub name: String,
    pub user: u64,
    pub key: String,
    #[serde(
        serialize_with = "go_time_out",
        skip_serializing_if = "Option::is_none"
    )]
    pub key_expiry: Option<SystemTime>,
    pub machine: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disco_key: Option<String>,
    pub addresses: Vec<String>,
    /// The node's addresses, and the routes it serves: peers send it
    /// traffic for these.
    #[serde(rename = "AllowedIPs")]
    pub allowed_ips: Vec<String>,
    /// The subnet routes among `allowed_ips` that this node, of the
    /// nodes that could, is the one serving. Exit routes are never here.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub primary_routes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<SocketAddr>,
    #[serde(rename = "HomeDERP", skip_serializing_if = "is_zero")]
    pub home_derp: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostinfo: Option<serde_json::Value>,
    #[serde(
        serialize_with = "go_time_out",
        skip_serializing_if = "Option::is_none"
    )]
    pub created: Option<SystemTime>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    /// When a peer that is offline was last connected. Never there for
    /// one that is online, as on Tailscale, nor for the node itself.
    #[serde(
        serialize_with = "go_time_out",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_seen: Option<SystemTime>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub machine_authorized: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub expired: bool,
    /// The capability version of the node's client, once the server has
    /// heard it. Clients read it from a peer to tell whether the peer is
    /// new enough for a feature.
    #[serde(skip_serializing_if = "is_zero")]
    pub cap: u32,
    /// Capabilities of the node, each with its values: the node's own on
    /// the node a map is for, and on a peer the few a client reads from
    /// it, such as `suggest-exit-node`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub cap_map: BTreeMap<String, Vec<serde_json::Value>>,
}

/// The fields of `tailcfg.DNSConfig` this server sets.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct DnsConfig {
    /// Search domains, without trailing dots.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Turns MagicDNS on, despite the name.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub proxied: bool,
    /// Resolvers used instead of the device's own.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<Resolver>,
    /// Resolvers used only where the device has none of its own.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fallback_resolvers: Vec<Resolver>,
    /// Resolvers per domain suffix, without trailing dots (split DNS).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub routes: BTreeMap<String, Vec<Resolver>>,
    /// Records the client answers itself.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra_records: Vec<DnsRecord>,
    /// The names the node may get a certificate for, without trailing
    /// dots; see `SetDnsRequest`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cert_domains: Vec<String>,
    /// Suffixes of names an exit node refuses to look up for others.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exit_node_filtered_set: Vec<String>,
}

/// `dnstype.Resolver`: an IP address for plain DNS, or an `https://` URL
/// for DNS over HTTPS.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Resolver {
    pub addr: String,
    /// Whether a client that uses an exit node asks this resolver all
    /// the same. Clients know it from capability version 125 (v1.88).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub use_with_exit_node: bool,
}

/// `tailcfg.DNSRecord`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct DnsRecord {
    /// The full name, without a trailing dot.
    pub name: String,
    /// `A` or `AAAA`.
    #[serde(rename = "Type")]
    pub kind: &'static str,
    /// The address, as text.
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserProfile {
    #[serde(rename = "ID")]
    pub id: u64,
    pub login_name: String,
    pub display_name: String,
    #[serde(rename = "ProfilePicURL", skip_serializing_if = "String::is_empty")]
    pub profile_pic_url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct DerpMap {
    /// Keyed by region id; Go encodes integer map keys as strings.
    pub regions: BTreeMap<String, DerpRegion>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct DerpRegion {
    #[serde(rename = "RegionID")]
    pub region_id: u32,
    pub region_code: String,
    pub region_name: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub avoid: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub no_measure_no_home: bool,
    pub nodes: Vec<DerpNode>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct DerpNode {
    pub name: String,
    #[serde(rename = "RegionID")]
    pub region_id: u32,
    pub host_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cert_name: String,
    #[serde(rename = "IPv4", skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(rename = "IPv6", skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    /// 0 means 3478 to clients, and -1 that the node has no STUN server.
    #[serde(rename = "STUNPort", skip_serializing_if = "is_zero_i32")]
    pub stun_port: i32,
    #[serde(rename = "STUNOnly", skip_serializing_if = "std::ops::Not::not")]
    pub stun_only: bool,
    /// 0 means 443 to clients.
    #[serde(rename = "DERPPort", skip_serializing_if = "is_zero_i32")]
    pub derp_port: i32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub can_port80: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct FilterRule {
    #[serde(rename = "SrcIPs")]
    pub src_ips: Vec<String>,
    /// Left out of a rule that grants capabilities, as Tailscale does.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dst_ports: Vec<NetPortRange>,
    #[serde(rename = "IPProto", skip_serializing_if = "Vec::is_empty")]
    pub ip_proto: Vec<i32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cap_grant: Vec<CapGrant>,
}

/// Application capabilities the sources of a rule hold on `dsts`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CapGrant {
    pub dsts: Vec<String>,
    pub cap_map: rustscale_types::CapMap,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetPortRange {
    #[serde(rename = "IP")]
    pub ip: String,
    pub ports: PortRange,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// Go's `time.Time` in JSON: RFC 3339. The zero time (year 1) means unset.
fn go_time<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SystemTime>, D::Error> {
    let Some(text) = Option::<String>::deserialize(d)? else {
        return Ok(None);
    };
    let parsed = time::OffsetDateTime::parse(&text, &time::format_description::well_known::Rfc3339)
        .map_err(serde::de::Error::custom)?;
    if parsed.year() <= 1 {
        return Ok(None);
    }
    Ok(Some(parsed.into()))
}

fn go_time_out<S: Serializer>(t: &Option<SystemTime>, s: S) -> Result<S::Ok, S::Error> {
    match t {
        Some(t) => s.serialize_str(&format_time(*t)),
        None => s.serialize_none(),
    }
}

/// Format a time as RFC 3339 in UTC, as Go's `time.Time` marshals.
pub fn format_time(t: SystemTime) -> String {
    time::OffsetDateTime::from(t)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "0001-01-01T00:00:00Z".into())
}

/// Parse a time written in RFC 3339.
pub fn parse_time(text: &str) -> Option<SystemTime> {
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(SystemTime::from)
}

/// Parse a Tailscale key string, treating empty and all-zero keys as absent.
pub fn parse_key<K>(text: &str) -> Result<Option<K>, rustscale_types::KeyParseError>
where
    K: std::str::FromStr<Err = rustscale_types::KeyParseError> + AsRef<[u8; 32]>,
{
    if text.is_empty() {
        return Ok(None);
    }
    let key: K = text.parse()?;
    Ok((key.as_ref() != &[0u8; 32]).then_some(key))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustscale_types::NodeKey;

    use super::*;

    #[test]
    fn register_request_decodes_go_json() {
        let json = r#"{
            "Version": 130,
            "NodeKey": "nodekey:1111111111111111111111111111111111111111111111111111111111111111",
            "OldNodeKey": "nodekey:0000000000000000000000000000000000000000000000000000000000000000",
            "NLKey": "nlpub:00",
            "Auth": {"AuthKey": "rskey-auth-abc-def"},
            "Expiry": "0001-01-01T00:00:00Z",
            "Followup": "",
            "Hostinfo": {"Hostname": "laptop", "OS": "linux"},
            "Ephemeral": false,
            "NodeKeySignature": null
        }"#;
        let req: RegisterRequest = serde_json::from_str(json).unwrap();
        assert!(!format!("{req:?}").contains("abc-def"));
        assert_eq!(req.auth.unwrap().auth_key, "rskey-auth-abc-def");
        assert_eq!(req.expiry, None);
        assert!(parse_key::<NodeKey>(&req.old_node_key).unwrap().is_none());
        assert!(parse_key::<NodeKey>(&req.node_key).unwrap().is_some());
        assert_eq!(req.hostinfo.unwrap()["Hostname"], "laptop");
    }

    #[test]
    fn past_expiry_with_offset_parses() {
        let req: RegisterRequest =
            serde_json::from_str(r#"{"Expiry": "2001-02-03T04:05:06.789+01:00"}"#).unwrap();
        let t = req.expiry.unwrap();
        let secs = t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        assert_eq!(secs, 981_169_506);
    }

    #[test]
    fn map_request_accepts_null_endpoints() {
        let req: MapRequest =
            serde_json::from_str(r#"{"Stream": true, "Endpoints": null, "Compress": "zstd"}"#)
                .unwrap();
        assert!(req.stream && req.endpoints.is_empty());
        let req: MapRequest =
            serde_json::from_str(r#"{"Endpoints": ["172.17.0.2:41641", "[fd00::1]:41641"]}"#)
                .unwrap();
        assert_eq!(req.endpoints.len(), 2);
    }

    #[test]
    fn map_response_uses_go_names_and_omits_unset_fields() {
        let resp = MapResponse {
            node: Some(Node {
                id: 1,
                stable_id: "1".into(),
                name: "a.example.".into(),
                created: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1)),
                machine_authorized: true,
                ..Node::default()
            }),
            derp_map: Some(DerpMap::default()),
            ..MapResponse::default()
        };
        let v = serde_json::to_value(&resp).unwrap();
        assert_eq!(v["Node"]["ID"], 1);
        assert_eq!(v["Node"]["StableID"], "1");
        assert_eq!(v["Node"]["Created"], "1970-01-01T00:00:01Z");
        assert_eq!(v["Node"]["MachineAuthorized"], true);
        assert!(v["Node"].get("KeyExpiry").is_none());
        assert!(v.get("KeepAlive").is_none());
        assert!(v.get("Peers").is_none());
        assert_eq!(v["DERPMap"]["Regions"], serde_json::json!({}));
    }

    #[test]
    fn a_patch_sets_fields_and_cannot_clear_them() {
        let old = Node {
            id: 2,
            key: "nodekey:aa".into(),
            disco_key: Some("discokey:aa".into()),
            endpoints: vec!["192.0.2.2:41641".parse().unwrap()],
            home_derp: 7,
            online: Some(false),
            ..Node::default()
        };
        // Nothing but what changed is in the patch.
        let new = Node {
            online: Some(true),
            endpoints: vec!["192.0.2.9:41641".parse().unwrap()],
            ..old.clone()
        };
        let patch = PeerChange::between(&old, &new).unwrap();
        assert_eq!(
            serde_json::to_value(&patch).unwrap(),
            serde_json::json!({"NodeID": 2, "Online": true, "Endpoints": ["192.0.2.9:41641"]})
        );
        let new = Node {
            key: "nodekey:bb".into(),
            disco_key: Some("discokey:bb".into()),
            key_expiry: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1)),
            ..old.clone()
        };
        let patch = PeerChange::between(&old, &new).unwrap();
        assert_eq!(
            serde_json::to_value(&patch).unwrap(),
            serde_json::json!({
                "NodeID": 2, "Key": "nodekey:bb", "DiscoKey": "discokey:bb",
                "KeyExpiry": "1970-01-01T00:00:01Z",
            })
        );

        // A peer that is online has no time it was last seen: the client
        // keeps the one it had.
        let seen = Node {
            last_seen: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1)),
            ..old.clone()
        };
        let online = Node {
            online: Some(true),
            ..old.clone()
        };
        assert_eq!(
            serde_json::to_value(PeerChange::between(&seen, &online)).unwrap(),
            serde_json::json!({"NodeID": 2, "Online": true})
        );
        assert_eq!(
            serde_json::to_value(PeerChange::between(&online, &seen)).unwrap(),
            serde_json::json!({
                "NodeID": 2, "Online": false, "LastSeen": "1970-01-01T00:00:01Z",
            })
        );
        assert_eq!(PeerChange::between(&seen, &old), None);

        // The version of the peer's client, once it is heard or changes.
        let new = Node {
            cap: 130,
            ..old.clone()
        };
        let patch = PeerChange::between(&old, &new).unwrap();
        assert_eq!(
            serde_json::to_value(&patch).unwrap(),
            serde_json::json!({"NodeID": 2, "Cap": 130})
        );

        // A field that goes back to nothing, and any field a patch has
        // no place for, cannot be patched.
        let unpatchable = [
            Node {
                endpoints: vec![],
                ..old.clone()
            },
            Node {
                home_derp: 9,
                ..old.clone()
            },
            Node {
                disco_key: None,
                ..old.clone()
            },
            Node {
                online: None,
                ..old.clone()
            },
            Node {
                name: "other.example.".into(),
                ..old.clone()
            },
            Node {
                allowed_ips: vec!["10.0.0.0/8".into()],
                ..old.clone()
            },
            Node {
                tags: vec!["tag:web".into()],
                ..old.clone()
            },
            Node {
                expired: true,
                ..old.clone()
            },
        ];
        for new in unpatchable {
            assert_eq!(PeerChange::between(&old, &new), None, "{new:?}");
        }
        let expiring = Node {
            key_expiry: Some(SystemTime::UNIX_EPOCH),
            ..old.clone()
        };
        assert_eq!(PeerChange::between(&expiring, &old), None);
    }

    #[test]
    fn register_response_omits_empty_error() {
        let v = serde_json::to_value(RegisterResponse::default()).unwrap();
        assert!(v.get("Error").is_none());
        assert_eq!(v["AuthURL"], "");
    }
}

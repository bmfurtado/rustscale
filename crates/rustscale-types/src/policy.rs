//! Compiled packet-filter and SSH rules, the output of a policy engine.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// An inclusive port range. `PortRange::ANY` matches every port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    pub const ANY: PortRange = PortRange {
        first: 0,
        last: u16::MAX,
    };

    pub const fn single(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }

    pub const fn contains(&self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }
}

/// A destination of a rule: an address set and the ports open on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetPortRange {
    /// `*`, a bare address, or a CIDR prefix.
    pub ip: String,
    pub ports: PortRange,
}

/// Application capabilities by name. Each has a list of values the
/// application reads, or `None` where Tailscale sends `null`: a
/// capability that is only a marker.
pub type CapMap = BTreeMap<String, Option<Vec<serde_json::Value>>>;

/// Capabilities the sources of a rule hold towards some destinations. The
/// node enforces nothing here: an application on it asks which
/// capabilities a connecting peer has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapGrant {
    /// CIDR prefixes, always written with their length.
    pub dsts: Vec<String>,
    pub cap_map: CapMap,
}

/// One allow rule delivered to a node. Either traffic from any of
/// `src_ips` to any of `dst_ports` is accepted, or, when `cap_grant` is
/// set instead, `src_ips` hold the capabilities listed there. Tailscale's
/// filter is default-deny.
///
/// Addresses are kept in the textual forms clients accept, because sources
/// may be `first-last` ranges and `*`, which no prefix type can hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRule {
    /// Each entry is `*`, a bare address, a CIDR prefix, or a `first-last`
    /// address range.
    pub src_ips: Vec<String>,
    pub dst_ports: Vec<NetPortRange>,
    /// IANA protocol numbers the rule covers. Empty means the client's
    /// default set: TCP, UDP and ICMP.
    pub ip_proto: Vec<u8>,
    /// Empty for a rule about traffic.
    #[serde(default)]
    pub cap_grant: Vec<CapGrant>,
}

impl FilterRule {
    /// The rule that lets every address reach every address and port.
    pub fn allow_all() -> Self {
        Self {
            src_ips: vec!["*".to_owned()],
            dst_ports: vec![NetPortRange {
                ip: "*".to_owned(),
                ports: PortRange::ANY,
            }],
            ip_proto: Vec::new(),
            cap_grant: Vec::new(),
        }
    }
}

/// What a device's Tailscale SSH server does with a connection a rule
/// matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SshAction {
    /// Let the connection in.
    Accept,
    /// Hold the connection and ask the control server, which lets it in
    /// once the person connecting has recently proved who they are.
    Check,
}

/// One Tailscale SSH rule delivered to a device: connections from any of
/// `principals` may log in as the local users `ssh_users` allows. A
/// device's SSH server uses the first rule that matches and refuses a
/// connection no rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshRule {
    /// Tailnet addresses the rule applies to connections from. An address
    /// may be listed more than once, as Tailscale does.
    pub principals: Vec<IpAddr>,
    /// The login name asked for, to the local user it becomes. A key of
    /// `*` covers every name not listed; a value of `=` means the name
    /// asked for, and an empty value refuses the name.
    pub ssh_users: BTreeMap<String, String>,
    pub action: SshAction,
    /// On a check rule that names a period, how long a proof given for
    /// this device stands before the person is asked again; zero asks on
    /// every connection. `None` on a check rule that names none, where a
    /// proof given for any device counts for a period the server
    /// chooses, and on an accept rule.
    pub check_period: Option<Duration>,
    /// Names of environment variables the connecting side may set, where
    /// `*` and `?` are wildcards.
    pub accept_env: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_range_bounds_are_inclusive() {
        let r = PortRange {
            first: 80,
            last: 443,
        };
        assert!(r.contains(80) && r.contains(443));
        assert!(!r.contains(79) && !r.contains(444));
        assert!(PortRange::ANY.contains(0) && PortRange::single(22).contains(22));
    }
}

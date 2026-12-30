//! Tailscale policy files for rustscale: parsing, validation, and the
//! packet filter each node is sent.
//!
//! [`Policy`] is the engine itself and is pure: no I/O, no clock, no
//! async. Its behaviour is checked against packet filters captured from
//! Tailscale's hosted control plane (see `tests/tailscale_captures.rs`).
//! [`AclPolicyEngine`] plugs it into rustscale.

pub mod hujson;
pub mod ipset;

mod checks;
mod compile;
mod engine;
mod model;
mod relays;
mod ssh;
mod ssh_tests;

pub use checks::{FailedTest, TestsFailed};
pub use compile::{Evaluation, PolicyNode, PolicyUser, Router, TagsRefused, Tailnet};
pub use engine::{AclPolicyEngine, DefaultPolicy};
pub use model::{
    Acl, Alias, AutoApprovers, AutoGroup, Destination, Grant, NodeAttr, Owner, Policy, PolicyError,
    PolicyTest, ProtocolPorts,
};
pub use relays::Relays;
pub use ssh::{CheckPeriod, Ssh};
pub use ssh_tests::SshTest;

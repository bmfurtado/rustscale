//! Tailscale policy files for rustscale: reading, validating and compiling
//! them into the packet filter and peer list each node is sent.
//!
//! The crate does no I/O and nothing asynchronous. [`Policy::parse`] turns
//! policy text into a validated [`Policy`]; [`Compiled::new`] turns a policy
//! and a [`Snapshot`] of the tailnet into per-node results; [`AclEngine`]
//! wraps both behind the `PolicyEngine` plugin trait.
//!
//! Supported sections: `acls`, `groups`, `hosts` and `tagOwners`, with the
//! `member`, `tagged`, `self` and `internet` autogroups. A policy using any
//! other section is refused rather than partly enforced.

mod compile;
mod engine;
pub mod hujson;
mod policy;

pub use compile::{
    Compiled, DefaultPolicy, Snapshot, SnapshotNode, SnapshotUser, Wildcard, may_assign_tag,
};
pub use engine::AclEngine;
pub use policy::{
    Acl, Destination, Owner, Policy, PolicyError, Problem, Source, Target, Unsupported,
};

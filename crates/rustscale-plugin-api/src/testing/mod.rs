//! Conformance suites for plugin implementations, behind the `testing`
//! feature. A plugin crate calls each function from a test of its own, so
//! every implementation of a trait is held to the same behaviour.

pub mod auth;
pub mod store;

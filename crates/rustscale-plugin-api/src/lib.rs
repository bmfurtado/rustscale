//! The plugin API: every trait the core calls through.
//!
//! The core owns tailnet state and builds network maps. Anything that varies
//! between deployments (how users authenticate, where state is stored, how
//! policy is evaluated, where exit nodes and posture data come from, which
//! DERP relays exist) sits behind one of these traits.
//!
//! All traits live in this one crate so a plugin author depends on a single,
//! small, versioned API surface. Implementations live in their own crates
//! (`rustscale-store-memory`, later `rustscale-auth-oidc`, ...) and are
//! enabled with Cargo features and selected in the config file. See
//! `docs/decisions/0002-plugin-traits.md`.
//!
//! The traits use `async_trait` because the core holds plugins as
//! `Arc<dyn Trait>`, and native `async fn` in traits is not yet
//! dyn-compatible on stable Rust.

mod auth;
mod derp;
mod error;
mod exit_node;
mod policy;
mod posture;
mod store;

#[cfg(feature = "testing")]
pub mod testing;

pub use async_trait::async_trait;

pub use auth::{
    AuthDecision, AuthProvider, Grant, Identity, InteractiveAuth, LoginCallback, LoginOutcome,
    LoginStart, RegistrationId, RegistrationRequest,
};
pub use derp::{DerpSource, StaticDerpSource};
pub use error::{PluginError, PluginResult};
pub use exit_node::{ExitNodeProvider, ExternalExitNode};
pub use policy::{PolicyEngine, TailnetView};
pub use posture::{PostureProvider, PostureValue};
pub use store::{NewAuthKey, NewNode, Store, Transaction};

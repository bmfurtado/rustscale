//! The plugin API: every trait the core calls through.
//!
//! The core owns tailnet state and builds network maps. Anything that varies
//! between deployments (how users authenticate, where state is stored, how
//! policy is evaluated, where exit nodes and posture data come from, which
//! DERP relays exist, who writes public DNS records) sits behind one of
//! these traits.
//!
//! All traits live in this one crate so a plugin author depends on a single,
//! small, versioned API surface. Implementations live in their own crates
//! (`rustscale-store-memory`, later `rustscale-auth-oidc`, ...) and are
//! enabled with Cargo features and selected in the config file. See
//! `docs/decisions/0002-plugin-traits.md`.
//!
//! Every call starts with a context ([`Ctx`], or [`StateCtx`] where the
//! call may touch tailnet state), except on [`Store`], which is what a
//! [`StateCtx`] carries. See `docs/decisions/0007-transactions.md`.
//!
//! The traits use `async_trait` because the core holds plugins as
//! `Arc<dyn Trait>`, and native `async fn` in traits is not yet
//! dyn-compatible on stable Rust.

mod auth;
mod context;
mod derp;
mod dns;
mod error;
mod exit_node;
mod policy;
mod posture;
mod store;

#[cfg(feature = "testing")]
pub mod testing;

pub use async_trait::async_trait;

pub use auth::{
    AuthDecision, AuthProvider, Grant, Identity, InteractiveAuth, LoginAnswer, LoginOutcome,
    LoginPurpose, LoginRequest, LoginStart, RegistrationId, RegistrationRequest,
};
pub use context::{Ctx, RequestId, StateCtx};
pub use derp::{DerpSource, StaticDerpSource};
pub use dns::{DnsPropagation, DnsProvider, PublicRecord, TxtRecord};
pub use error::{PluginError, PluginResult};
pub use exit_node::{ExitNodeProvider, ExternalExitNode};
pub use policy::{
    AllowAll, PolicyEngine, RouterRoutes, TagGiver, TailnetPolicy, TailnetView, tags_not_permitted,
};
pub use posture::{PostureProvider, PostureValue};
pub use store::{
    LocalProfile, NewAuthKey, NewNode, NewOAuthClient, NewWebSession, SshCheckProof, Store,
    Transaction, WebSession, WebSessionId,
};

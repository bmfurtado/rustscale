//! The plugin API: every trait the core calls through.
//!
//! The core owns tailnet state and builds network maps. Anything that varies
//! between deployments (how users authenticate, where state is stored, how
//! policy is evaluated, which DERP relays exist, who writes public DNS
//! records) sits behind one of these traits.
//!
//! All traits live in this one crate so a plugin author depends on a single,
//! small, versioned API surface. Implementations live in their own crates
//! (`rustscale-store-memory`, `rustscale-auth-oidc`, ...) and are
//! enabled with Cargo features and selected in the config file. See
//! `docs/decisions/0002-plugin-traits.md`. A crate from elsewhere joins a
//! server as a [`Plugin`]; `docs/plugins.md` shows how.
//!
//! Every call starts with a context ([`Ctx`], or [`StateCtx`] where the
//! call may touch tailnet state), except on [`Store`], whose operations
//! are what a [`StateCtx`] carries. See `docs/decisions/0007-transactions.md`.
//!
//! The traits use `async_trait` because the core holds plugins as
//! `Arc<dyn Trait>`, and native `async fn` in traits is not yet
//! dyn-compatible on stable Rust.

mod auth;
mod context;
mod derp;
mod dns;
mod error;
mod plugin;
mod policy;
mod service;
mod store;

#[cfg(feature = "testing")]
pub mod testing;

pub use async_trait::async_trait;
/// The types the traits speak of, so that a plugin needs no second
/// rustscale crate of the same version.
pub use rustscale_types as types;

pub use auth::{
    AuthDecision, AuthProvider, Grant, Identity, InteractiveAuth, LoginAnswer, LoginOutcome,
    LoginPurpose, LoginRequest, LoginStart, RegistrationId, RegistrationRequest,
};
pub use context::{Ctx, RequestId, StateCtx};
pub use derp::{DerpSource, StaticDerpSource};
pub use dns::{DnsPropagation, DnsProvider, PublicRecord, TxtRecord};
pub use error::{PluginError, PluginResult};
pub use plugin::{Extension, OpenStore, Plugin, Settings, StorePurpose, parse_duration};
pub use policy::{
    AllowAll, PolicyEngine, RouterRoutes, TagGiver, TailnetPolicy, TailnetView, tags_not_permitted,
};
pub use service::{Host, HostOps, Service, Work};
pub use store::{
    AuditRecord, LocalProfile, NewAuditRecord, NewAuthKey, NewNode, NewOAuthClient, NewWebSession,
    SshCheckProof, Store, StoreOps, Transaction, WebSession, WebSessionId,
};

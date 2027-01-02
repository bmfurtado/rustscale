//! Shared domain types for rustscale.
//!
//! These types are the vocabulary shared by the core, the plugin API and the
//! front ends. They deliberately carry no behaviour beyond parsing and
//! formatting, so that plugin crates can depend on them without pulling in
//! the rest of the server.

mod derp;
mod dns;
mod hostinfo;
mod keys;
mod node;
mod policy;
mod settings;

pub use derp::{DerpMap, DerpNode, DerpRegion};
pub use dns::{DnsChoices, Resolver, ResolverAddr};
pub use hostinfo::{MalformedHostinfo, check_hostinfo};
pub use ipnet::IpNet;
pub use keys::{DiscoKey, KeyParseError, MachineKey, NodeKey, hex, unhex32};
pub use node::{
    Action, Actor, ApiToken, AuthKey, AuthKeyId, Node, NodeId, OAuthClient, OAuthClientId,
    PersonalToken, ProviderIdentity, Role, UnknownRole, User, UserId, UserProfile, is_exit_route,
    without_local,
};
pub use policy::{CapGrant, CapMap, FilterRule, NetPortRange, PortRange, SshAction, SshRule};
pub use settings::TailnetSettings;

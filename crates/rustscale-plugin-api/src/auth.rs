use std::collections::BTreeSet;

use rustscale_types::{MachineKey, NodeKey, UserId};

use crate::{PluginResult, async_trait};

/// What a client presents when it registers or re-registers.
#[derive(Debug, Clone)]
pub struct RegistrationRequest {
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub hostname: String,
    /// Pre-auth key from `tailscale up --authkey`, if any.
    pub auth_key: Option<String>,
}

/// What a successful authentication grants the registering node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The user the node belongs to. For a tagged node this is the user
    /// (or service identity) that minted the credential, kept for audit;
    /// policy treats the node as owned by its tags.
    pub user: UserId,
    /// ACL tags the node receives, e.g. from a tagged pre-auth key.
    pub tags: BTreeSet<String>,
    /// The credential's tags were chosen by a server administrator, not
    /// by `user`. The policy engine counts that towards tags owned by
    /// `autogroup:admin`.
    pub tags_set_by_admin: bool,
    /// Remove the node once it disconnects.
    pub ephemeral: bool,
}

impl Grant {
    pub fn user(user: UserId) -> Self {
        Self {
            user,
            tags: BTreeSet::new(),
            tags_set_by_admin: false,
            ephemeral: false,
        }
    }
}

/// A provider's answer to a registration request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    /// This provider does not handle this kind of request; ask the next one.
    NotHandled,
    /// Registration accepted.
    Authorized(Grant),
    /// The user must complete an interactive login at this URL.
    Interactive { url: String },
    /// This provider handles the request and rejects it.
    Denied { reason: String },
}

/// An authentication method: pre-auth keys, OIDC, OAuth clients, ...
///
/// The core asks providers in configured order and stops at the first
/// answer other than [`AuthDecision::NotHandled`].
#[async_trait]
pub trait AuthProvider: Send + Sync + std::fmt::Debug {
    /// Short identifier used in config and logs, e.g. `"preauth"`, `"oidc"`.
    fn name(&self) -> &'static str;

    async fn authenticate(&self, request: &RegistrationRequest) -> PluginResult<AuthDecision>;
}

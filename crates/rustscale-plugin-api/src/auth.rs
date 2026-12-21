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

/// Who a successfully authenticated registration belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// A node owned by a user.
    User(UserId),
    /// A node owned by tags (e.g. created by an OAuth client for the
    /// Kubernetes operator). `created_by` records the user or client that
    /// minted the credential, for audit.
    Tags {
        tags: Vec<String>,
        created_by: Option<UserId>,
    },
}

/// A provider's answer to a registration request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    /// This provider does not handle this kind of request; ask the next one.
    NotHandled,
    /// Registration accepted.
    Authorized(Identity),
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

use std::net::{IpAddr, SocketAddr};

use rustscale_types::NodeKey;
use serde::{Deserialize, Serialize};

use crate::{Ctx, PluginResult, async_trait};

/// An exit node that is not a tailnet device, such as a Mullvad WireGuard
/// server. It is injected into netmaps as a peer clients can select.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalExitNode {
    /// Provider-unique name, e.g. `se-got-wg-001`.
    pub name: String,
    pub country_code: String,
    pub city: String,
    pub wireguard_key: NodeKey,
    pub endpoints: Vec<SocketAddr>,
    /// Addresses the provider assigns to the client on this server.
    pub client_addresses: Vec<IpAddr>,
}

/// A source of external exit nodes (Mullvad first).
#[async_trait]
pub trait ExitNodeProvider: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    async fn exit_nodes(&self, ctx: &Ctx) -> PluginResult<Vec<ExternalExitNode>>;
}

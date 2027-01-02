//! What front ends show of the tailnet: its users, devices and
//! credentials as stored now.
//!
//! Front ends read here and never from the store. What belongs together
//! is read in one transaction, so that no listing shows a device whose
//! owner was deleted meanwhile, and a node is given as clients are told
//! of it (see [`Tailnet::as_served`]).

use std::time::SystemTime;

use rustscale_plugin_api::{AuditRecord, StoreOps};
use rustscale_types::{
    AuthKey, AuthKeyId, MachineKey, Node, NodeId, NodeKey, OAuthClient, PersonalToken, User, UserId,
};

use crate::{CoreResult, Tailnet};

/// The users and the nodes of the tailnet at one moment, the nodes that
/// wait for approval among them.
#[derive(Debug, Clone)]
pub struct Members {
    pub users: Vec<User>,
    pub nodes: Vec<Node>,
}

/// What lets someone in, and the users it is listed with, at one moment.
#[derive(Debug, Clone)]
pub struct Credentials {
    pub users: Vec<User>,
    pub auth_keys: Vec<AuthKey>,
    pub oauth_clients: Vec<OAuthClient>,
    pub personal_tokens: Vec<PersonalToken>,
}

impl Tailnet {
    /// The audit log from `from` up to and including `to`, oldest
    /// first: every change someone asked for and that was made. Records
    /// older than [`crate::AUDIT_LOG_KEPT`] are gone.
    pub async fn audit_log(
        &self,
        from: SystemTime,
        to: SystemTime,
    ) -> CoreResult<Vec<AuditRecord>> {
        Ok(self.store().audit_records(from, to).await?)
    }

    /// Every user.
    pub async fn users(&self) -> CoreResult<Vec<User>> {
        Ok(self.store().list_users().await?)
    }

    pub async fn user(&self, id: UserId) -> CoreResult<Option<User>> {
        Ok(self.store().get_user(id).await?)
    }

    /// Every user and every node, as of one moment.
    pub async fn members(&self) -> CoreResult<Members> {
        // Not committed: the transaction is only there so that both
        // lists are of one moment.
        let tx = self.store().begin().await?;
        let users = tx.list_users().await?;
        let nodes = self.nodes_in(&*tx).await?;
        Ok(Members { users, nodes })
    }

    /// Every node, the ones that wait for approval among them.
    pub async fn nodes(&self) -> CoreResult<Vec<Node>> {
        self.nodes_in(self.store()).await
    }

    async fn nodes_in(&self, store: &dyn StoreOps) -> CoreResult<Vec<Node>> {
        let mut nodes = store.list_nodes().await?;
        for node in &mut nodes {
            self.as_served(node);
        }
        Ok(nodes)
    }

    pub async fn node(&self, id: NodeId) -> CoreResult<Option<Node>> {
        let mut node = self.store().get_node(id).await?;
        if let Some(node) = &mut node {
            self.as_served(node);
        }
        Ok(node)
    }

    /// The node that has `key` now.
    pub async fn node_by_key(&self, key: &NodeKey) -> CoreResult<Option<Node>> {
        let mut node = self.store().node_by_node_key(key).await?;
        if let Some(node) = &mut node {
            self.as_served(node);
        }
        Ok(node)
    }

    /// Whether the tailnet has a node on the machine with `key`.
    pub async fn has_machine(&self, key: &MachineKey) -> CoreResult<bool> {
        Ok(!self.store().nodes_by_machine_key(key).await?.is_empty())
    }

    /// Every pre-auth key, OAuth client and personal access token, with
    /// the users there are, as of one moment. No secret is among them.
    pub async fn credentials(&self) -> CoreResult<Credentials> {
        // Not committed; see `members`.
        let tx = self.store().begin().await?;
        Ok(Credentials {
            users: tx.list_users().await?,
            auth_keys: tx.list_auth_keys().await?,
            oauth_clients: tx.list_oauth_clients().await?,
            personal_tokens: tx.list_personal_tokens().await?,
        })
    }

    pub async fn auth_key(&self, id: AuthKeyId) -> CoreResult<Option<AuthKey>> {
        Ok(self.store().get_auth_key(id).await?)
    }

    pub async fn oauth_clients(&self) -> CoreResult<Vec<OAuthClient>> {
        Ok(self.store().list_oauth_clients().await?)
    }

    /// The personal access token with the public part `prefix`.
    pub async fn personal_token(&self, prefix: &str) -> CoreResult<Option<PersonalToken>> {
        Ok(self.store().personal_token_by_prefix(prefix).await?)
    }
}

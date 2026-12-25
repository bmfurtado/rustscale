use std::collections::BTreeMap;

use rustscale_types::Node;
use serde::{Deserialize, Serialize};

use crate::{Ctx, PluginResult, async_trait};

/// A posture attribute value, matching the types Tailscale's posture
/// conditions compare against.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PostureValue {
    Bool(bool),
    Number(f64),
    String(String),
}

/// Supplies device posture attributes (`node:os`, `custom:...`, or data
/// pulled from an MDM/EDR system) that policy conditions can check.
#[async_trait]
pub trait PostureProvider: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    async fn attributes(
        &self,
        ctx: &Ctx,
        node: &Node,
    ) -> PluginResult<BTreeMap<String, PostureValue>>;
}

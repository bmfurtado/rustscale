//! The core: owns tailnet state and calls plugins through their traits.
//!
//! Holds the plugin set and runs the authentication chain.
//!
//! TODO(#3): node registration and IP allocation.
//! TODO(#4): netmap building and streaming.

use std::sync::Arc;

use rustscale_plugin_api::{
    AuthDecision, AuthProvider, DerpSource, ExitNodeProvider, PluginResult, PolicyEngine,
    PostureProvider, RegistrationRequest, Store,
};
use rustscale_types::DerpMap;

/// The plugins a running server uses, chosen from config at startup.
#[derive(Debug, Clone)]
pub struct Plugins {
    pub store: Arc<dyn Store>,
    /// Asked in order; the first answer other than `NotHandled` wins.
    pub auth: Vec<Arc<dyn AuthProvider>>,
    pub policy: Option<Arc<dyn PolicyEngine>>,
    pub exit_nodes: Vec<Arc<dyn ExitNodeProvider>>,
    pub posture: Vec<Arc<dyn PostureProvider>>,
    /// Merged in order; later sources override earlier regions with the same id.
    pub derp: Vec<Arc<dyn DerpSource>>,
}

impl Plugins {
    /// A plugin set with only a store; everything else empty.
    pub fn with_store(store: Arc<dyn Store>) -> Self {
        Self {
            store,
            auth: Vec::new(),
            policy: None,
            exit_nodes: Vec::new(),
            posture: Vec::new(),
            derp: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Tailnet {
    plugins: Plugins,
}

impl Tailnet {
    pub fn new(plugins: Plugins) -> Self {
        Self { plugins }
    }

    pub fn plugins(&self) -> &Plugins {
        &self.plugins
    }

    /// Run the authentication chain for a registration attempt.
    ///
    /// Returns `Denied` if no provider handles the request, so a server with
    /// no auth providers configured accepts nobody.
    pub async fn authenticate(&self, request: &RegistrationRequest) -> PluginResult<AuthDecision> {
        for provider in &self.plugins.auth {
            let decision = provider.authenticate(request).await?;
            if decision != AuthDecision::NotHandled {
                tracing::debug!(provider = provider.name(), ?decision, "auth decision");
                return Ok(decision);
            }
        }
        Ok(AuthDecision::Denied {
            reason: "no authentication method accepted this request".into(),
        })
    }

    /// The DERP map sent to clients, merged from all configured sources.
    pub async fn derp_map(&self) -> PluginResult<DerpMap> {
        let mut maps = Vec::with_capacity(self.plugins.derp.len());
        for source in &self.plugins.derp {
            maps.push(source.derp_map().await?);
        }
        Ok(DerpMap::merge(maps))
    }
}

#[cfg(test)]
mod tests {
    use rustscale_plugin_api::{Identity, StaticDerpSource, async_trait};
    use rustscale_store_memory::MemoryStore;
    use rustscale_types::{DerpRegion, MachineKey, NodeKey, UserId};

    use super::*;

    /// Answers only requests carrying a specific auth key.
    #[derive(Debug)]
    struct KeyAuth {
        key: &'static str,
        user: UserId,
    }

    #[async_trait]
    impl AuthProvider for KeyAuth {
        fn name(&self) -> &'static str {
            "test-key"
        }

        async fn authenticate(&self, r: &RegistrationRequest) -> PluginResult<AuthDecision> {
            Ok(match r.auth_key.as_deref() {
                Some(k) if k == self.key => AuthDecision::Authorized(Identity::User(self.user)),
                _ => AuthDecision::NotHandled,
            })
        }
    }

    #[derive(Debug)]
    struct Interactive;

    #[async_trait]
    impl AuthProvider for Interactive {
        fn name(&self) -> &'static str {
            "test-interactive"
        }

        async fn authenticate(&self, _: &RegistrationRequest) -> PluginResult<AuthDecision> {
            Ok(AuthDecision::Interactive {
                url: "https://login.example/abc".into(),
            })
        }
    }

    fn request(auth_key: Option<&str>) -> RegistrationRequest {
        RegistrationRequest {
            machine_key: MachineKey::from_bytes([1; 32]),
            node_key: NodeKey::from_bytes([2; 32]),
            hostname: "laptop".into(),
            auth_key: auth_key.map(str::to_owned),
        }
    }

    fn tailnet(auth: Vec<Arc<dyn AuthProvider>>) -> Tailnet {
        let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
        plugins.auth = auth;
        Tailnet::new(plugins)
    }

    #[tokio::test]
    async fn auth_chain_uses_first_provider_that_handles_request() {
        let net = tailnet(vec![
            Arc::new(KeyAuth {
                key: "k1",
                user: UserId(7),
            }),
            Arc::new(Interactive),
        ]);
        assert_eq!(
            net.authenticate(&request(Some("k1"))).await.unwrap(),
            AuthDecision::Authorized(Identity::User(UserId(7)))
        );
        assert!(matches!(
            net.authenticate(&request(Some("wrong"))).await.unwrap(),
            AuthDecision::Interactive { .. }
        ));
    }

    #[tokio::test]
    async fn auth_chain_denies_when_nothing_handles_request() {
        let net = tailnet(vec![Arc::new(KeyAuth {
            key: "k1",
            user: UserId(7),
        })]);
        assert!(matches!(
            net.authenticate(&request(None)).await.unwrap(),
            AuthDecision::Denied { .. }
        ));
        assert!(matches!(
            tailnet(vec![])
                .authenticate(&request(Some("k1")))
                .await
                .unwrap(),
            AuthDecision::Denied { .. }
        ));
    }

    #[tokio::test]
    async fn derp_sources_are_merged_in_order() {
        let region = |id, code: &str| DerpRegion {
            id,
            code: code.into(),
            name: code.into(),
            nodes: vec![],
        };
        let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
        plugins.derp = vec![
            Arc::new(StaticDerpSource(DerpMap {
                regions: vec![region(1, "upstream")],
            })),
            Arc::new(StaticDerpSource(DerpMap {
                regions: vec![region(1, "override")],
            })),
        ];
        let map = Tailnet::new(plugins).derp_map().await.unwrap();
        assert_eq!(map.regions.len(), 1);
        assert_eq!(map.regions[0].code, "override");
    }
}

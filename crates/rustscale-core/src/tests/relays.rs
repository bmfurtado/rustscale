//! The relay map clients are sent.

use super::*;

#[tokio::test]
async fn derp_sources_are_merged_in_order() {
    let region = |id, code: &str| DerpRegion {
        id,
        code: code.into(),
        name: code.into(),
        avoid: false,
        no_measure_no_home: false,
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

/// A policy engine that takes one relay region out of the configured
/// ones.
#[derive(Debug)]
struct RelayRemover(u32);

/// The answer of a [`RelayRemover`], which takes out this region.
#[derive(Debug)]
struct WithoutRelay(u32);

impl TailnetPolicy for WithoutRelay {
    fn visible_peers(&self, _: NodeId) -> Vec<NodeId> {
        Vec::new()
    }
    fn filter_for(&self, _: NodeId) -> Vec<rustscale_types::FilterRule> {
        Vec::new()
    }
    fn derp_map(&self, mut configured: DerpMap) -> DerpMap {
        configured.regions.retain(|region| region.id != self.0);
        configured
    }
}

impl Differs for RelayRemover {
    fn evaluate(&self, _: TailnetView<'_>) -> Arc<dyn TailnetPolicy> {
        Arc::new(WithoutRelay(self.0))
    }
}

#[tokio::test]
async fn the_policy_engine_has_the_last_word_on_the_relays_nodes_are_sent() {
    let region = |id| DerpRegion {
        id,
        code: format!("r{id}"),
        name: String::new(),
        avoid: false,
        no_measure_no_home: false,
        nodes: vec![],
    };
    let store: Arc<dyn Store> = Arc::new(MemoryStore::default());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(Arc::clone(&store));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    }));
    // Two sources, so the engine is asked about the merged map.
    plugins.derp = vec![
        Arc::new(StaticDerpSource(DerpMap {
            regions: vec![region(1)],
        })),
        Arc::new(StaticDerpSource(DerpMap {
            regions: vec![region(2)],
        })),
    ];
    plugins.policy = Some(Arc::new(Permissive(RelayRemover(2))));
    let net = Tailnet::new(plugins);

    let ids = |map: &DerpMap| map.regions.iter().map(|r| r.id).collect::<Vec<_>>();
    assert_eq!(ids(&net.derp_map().await.unwrap()), [1]);
    // What the configuration yields can still be told apart from what
    // the policy leaves of it.
    assert_eq!(ids(&net.configured_derp_map().await.unwrap()), [1, 2]);
    assert!(!net.warn_if_policy_leaves_no_relays().await);
    // A node's netmap carries the same map.
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let map = net.netmap(node.id).await.unwrap().unwrap();
    assert_eq!(ids(&map.derp), [1]);

    // An engine that takes the only configured relay away leaves
    // clients without one, which is reported as the policy's doing.
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::default()));
    plugins.derp = vec![Arc::new(StaticDerpSource(DerpMap {
        regions: vec![region(2)],
    }))];
    plugins.policy = Some(Arc::new(Permissive(RelayRemover(2))));
    let net = Tailnet::new(plugins);
    assert!(net.derp_map().await.unwrap().regions.is_empty());
    assert!(net.warn_if_policy_leaves_no_relays().await);
}

/// A relay source that answers with one region, or fails when told to.
#[derive(Debug, Default)]
struct Flaky {
    fails: std::sync::atomic::AtomicBool,
    region: std::sync::atomic::AtomicU32,
}

impl Flaky {
    fn answers(&self, region: u32) {
        use std::sync::atomic::Ordering::Relaxed;
        self.region.store(region, Relaxed);
        self.fails.store(false, Relaxed);
    }

    fn fails(&self) {
        self.fails.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[async_trait]
impl rustscale_plugin_api::DerpSource for Flaky {
    fn name(&self) -> &'static str {
        "flaky"
    }

    async fn derp_map(&self, _: &Ctx) -> PluginResult<DerpMap> {
        use std::sync::atomic::Ordering::Relaxed;
        if self.fails.load(Relaxed) {
            return Err(PluginError::Backend {
                plugin: "flaky",
                source: "no answer".into(),
            });
        }
        Ok(DerpMap {
            regions: vec![DerpRegion {
                id: self.region.load(Relaxed),
                code: String::new(),
                name: String::new(),
                avoid: false,
                no_measure_no_home: false,
                nodes: vec![],
            }],
        })
    }
}

#[tokio::test]
async fn a_relay_source_that_fails_is_taken_at_its_last_answer() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::default());
    let user = store.create_user("alice").await.unwrap().id;
    let mut plugins = Plugins::with_store(Arc::clone(&store));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant::user(user),
    }));
    let flaky = Arc::new(Flaky::default());
    plugins.derp = vec![
        flaky.clone(),
        Arc::new(StaticDerpSource(DerpMap {
            regions: vec![DerpRegion {
                id: 9,
                code: String::new(),
                name: String::new(),
                avoid: false,
                no_measure_no_home: false,
                nodes: vec![],
            }],
        })),
    ];
    let net = Tailnet::new(plugins);
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let relays = async || {
        let map = net.netmap(node.id).await?;
        let ids = map.unwrap().derp.regions.iter().map(|r| r.id).collect();
        Ok::<Vec<u32>, CoreError>(ids)
    };

    // Nobody knows the relays of a source that has never answered: a map
    // without them would be a map that takes them away.
    flaky.fails();
    assert!(relays().await.is_err());

    flaky.answers(1);
    assert_eq!(relays().await.unwrap(), [1, 9]);
    flaky.fails();
    assert_eq!(relays().await.unwrap(), [1, 9]);
    assert_eq!(net.configured_derp_map().await.unwrap().regions.len(), 2);

    // What it answers once it is back replaces what was kept, and is
    // what is kept from then on.
    flaky.answers(2);
    assert_eq!(relays().await.unwrap(), [2, 9]);
    flaky.fails();
    assert_eq!(relays().await.unwrap(), [2, 9]);
}

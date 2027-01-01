//! What every [`DerpSource`] must do.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::{Ctx, DerpSource, RequestId};

/// Holds a [`DerpSource`] to everything in this module: one test per case.
/// The argument makes an `Arc<dyn DerpSource>` that has at least one
/// region to give, and may await.
#[macro_export]
macro_rules! derp_source_tests {
    ($($plugin:tt)+) => {
        $crate::plugin_tests! {
            derp_source: $crate::DerpSource = $($plugin)+;
            regions_and_nodes_can_be_told_apart,
        }
    };
}

/// Clients name a region by its id and a node by its name, take id 0 for
/// no region, and need a host name to reach a node.
pub async fn regions_and_nodes_can_be_told_apart(source: Arc<dyn DerpSource>) {
    let ctx = Ctx::start(RequestId(0));
    let map = source.derp_map(&ctx).await.expect("asking for the map");
    assert!(!map.regions.is_empty(), "the source has no region to test");
    let mut regions = BTreeSet::new();
    for region in &map.regions {
        let id = region.id;
        assert_ne!(id, 0, "{region:?}");
        assert!(regions.insert(id), "two regions have the id {id}");
        let mut nodes = BTreeSet::new();
        for node in &region.nodes {
            assert!(!node.host_name.is_empty(), "{node:?}");
            assert!(
                nodes.insert(&node.name),
                "two nodes of region {id} are named {:?}",
                node.name
            );
        }
    }
}

//! HTTP front end of the rustscale control server.
//!
//! Serves `/health`. Every other path is logged and answered with 501, so
//! the conformance harness can see which control-protocol endpoints real
//! clients call before they are implemented.
//!
//! TODO(#2): serve `/key` and `/ts2021`.

pub mod config;

use std::sync::Arc;

use axum::Router;
use axum::http::{StatusCode, Uri};
use axum::routing::get;
use rustscale_core::{Plugins, Tailnet};
use rustscale_store_memory::MemoryStore;

use crate::config::{Config, StoreConfig};

/// Build the tailnet from config by instantiating the selected plugins.
pub fn build_tailnet(config: &Config) -> Tailnet {
    let store = match config.store {
        StoreConfig::Memory => Arc::new(MemoryStore::new()),
    };
    Tailnet::new(Plugins::with_store(store))
}

pub fn router(tailnet: Tailnet) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .fallback(unimplemented_endpoint)
        .with_state(tailnet)
}

async fn unimplemented_endpoint(uri: Uri) -> StatusCode {
    tracing::warn!(path = %uri.path(), "unimplemented control endpoint");
    StatusCode::NOT_IMPLEMENTED
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;

    fn app() -> Router {
        let cfg = Config::from_toml(r#"server_url = "http://localhost""#).unwrap();
        router(build_tailnet(&cfg))
    }

    #[tokio::test]
    async fn health_returns_ok() {
        let res = app()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn control_endpoints_are_not_implemented_yet() {
        let res = app()
            .oneshot(Request::get("/key?v=130").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_IMPLEMENTED);
    }
}

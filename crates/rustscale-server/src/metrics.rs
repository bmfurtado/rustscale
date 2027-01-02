//! Prometheus metrics, served at `/metrics` by [`crate::metrics_router`]
//! on a listener of their own.
//!
//! Label values come from fixed sets or from the server's own route
//! table, never from what a client sent, so a client cannot make the
//! number of time series grow.

mod store;

use std::sync::Arc;
use std::time::Instant;

use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::{Registry, Unit};
use rustscale_plugin_api::Store;

use crate::AppState;

/// The format `prometheus-client` writes. Prometheus reads it when told
/// so by this content type.
const OPENMETRICS: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Upper bounds, in seconds, of the request duration buckets.
const DURATION_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// The `path` of a request no route matched. The requested path is left
/// out: it is whatever the client chose to send.
const UNMATCHED: &str = "unmatched";

/// How a registration request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Registration {
    /// The node was admitted, or was already and came back.
    Authorized,
    /// The client was sent to a login page, or is still waiting at one.
    LoginRequired,
    /// The node logged out.
    LoggedOut,
    /// The request was refused, for instance over its auth key.
    Denied,
    /// The server failed to handle the request.
    Error,
}

/// What a map response carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MapResponse {
    /// The node's whole network map.
    Full,
    /// Only what changed in the map since the last response.
    Changes,
    /// Nothing; it keeps an idle stream open.
    KeepAlive,
    /// Word that the server no longer knows the node.
    NodeGone,
    /// A request for the node to call the server back.
    Ping,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
struct OutcomeLabels {
    outcome: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
struct KindLabels {
    kind: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
struct TaskLabels {
    task: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
struct WorkLabels {
    plugin: String,
    work: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
struct RequestLabels {
    method: &'static str,
    path: String,
    code: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
struct RouteLabels {
    method: &'static str,
    path: String,
}

/// The server's metrics. One per [`AppState`], so servers in one process
/// (tests) count separately.
#[derive(Debug)]
pub struct Metrics {
    registry: Registry,
    nodes_connected: Gauge,
    registrations: Family<OutcomeLabels, Counter>,
    map_responses: Family<KindLabels, Counter>,
    map_builds_failed: Counter,
    task_restarts: Family<TaskLabels, Counter>,
    http_requests: Family<RequestLabels, Counter>,
    http_duration: Family<RouteLabels, Histogram>,
    store_duration: store::Timings,
    plugin_work_failures: Family<WorkLabels, Counter>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        let mut registry = Registry::with_prefix("rustscale");
        let nodes_connected = Gauge::default();
        registry.register(
            "nodes_connected",
            "Nodes with a map stream open",
            nodes_connected.clone(),
        );
        let registrations = Family::<OutcomeLabels, Counter>::default();
        registry.register(
            "registrations",
            "Well-formed registration requests from clients, by how they ended",
            registrations.clone(),
        );
        let map_responses = Family::<KindLabels, Counter>::default();
        registry.register(
            "map_responses_sent",
            "Map responses sent to clients, by what they carried",
            map_responses.clone(),
        );
        let map_builds_failed = Counter::default();
        registry.register(
            "map_builds_failed",
            "Times a node's network map could not be built for its open map stream, \
             which stays open and tries again",
            map_builds_failed.clone(),
        );
        let task_restarts = Family::<TaskLabels, Counter>::default();
        registry.register(
            "background_task_restarts",
            "Times a piece of the server's recurring work ended or panicked \
             and was started again, by the task",
            task_restarts.clone(),
        );
        let http_requests = Family::<RequestLabels, Counter>::default();
        registry.register(
            "http_requests",
            "HTTP requests from clients, on the public listener and inside Noise sessions",
            http_requests.clone(),
        );
        let http_duration = Family::<RouteLabels, Histogram>::new_with_constructor(|| {
            Histogram::new(DURATION_BUCKETS)
        });
        registry.register_with_unit(
            "http_request_duration",
            "Time from an HTTP request to the start of its response; \
             a map stream goes on after that",
            Unit::Seconds,
            http_duration.clone(),
        );
        let store_duration = store::timings();
        registry.register_with_unit(
            "store_operation_duration",
            "Time each call on the store took, by the call; `begin` includes the wait \
             for another transaction to end",
            Unit::Seconds,
            store_duration.clone(),
        );
        let plugin_work_failures = Family::<WorkLabels, Counter>::default();
        registry.register(
            "plugin_work_failures",
            "Times the background work of a plugin failed or panicked and was started again",
            plugin_work_failures.clone(),
        );
        Self {
            registry,
            nodes_connected,
            registrations,
            map_responses,
            map_builds_failed,
            task_restarts,
            http_requests,
            http_duration,
            store_duration,
            plugin_work_failures,
        }
    }

    /// The work called `work` of `plugin` failed and is started again.
    pub(crate) fn plugin_work_failed(&self, plugin: &str, work: &'static str) {
        let labels = WorkLabels {
            plugin: plugin.to_owned(),
            work,
        };
        self.plugin_work_failures.get_or_create(&labels).inc();
    }

    /// `store`, with every call on it timed in these metrics.
    pub fn timed_store(&self, store: Arc<dyn Store>) -> Arc<dyn Store> {
        store::timed(store, self.store_duration.clone())
    }

    pub(crate) fn registration(&self, outcome: Registration) {
        let outcome = match outcome {
            Registration::Authorized => "authorized",
            Registration::LoginRequired => "login_required",
            Registration::LoggedOut => "logged_out",
            Registration::Denied => "denied",
            Registration::Error => "error",
        };
        self.registrations
            .get_or_create(&OutcomeLabels { outcome })
            .inc();
    }

    pub(crate) fn map_response(&self, kind: MapResponse) {
        let kind = match kind {
            MapResponse::Full => "full",
            MapResponse::Changes => "changes",
            MapResponse::KeepAlive => "keepalive",
            MapResponse::NodeGone => "node_gone",
            MapResponse::Ping => "ping",
        };
        self.map_responses.get_or_create(&KindLabels { kind }).inc();
    }

    pub(crate) fn map_build_failed(&self) {
        self.map_builds_failed.inc();
    }

    pub(crate) fn background_task_restarted(&self, task: &'static str) {
        self.task_restarts.get_or_create(&TaskLabels { task }).inc();
    }

    /// Everything, in the text format Prometheus scrapes.
    pub(crate) fn encode(&self) -> Result<String, std::fmt::Error> {
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &self.registry)?;
        Ok(text)
    }
}

/// The request methods the server has routes for; anything else a client
/// makes up is counted together.
fn method_label(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        Method::PATCH => "PATCH",
        _ => "other",
    }
}

/// Middleware that counts and times the requests of a router.
pub(crate) async fn track_http(
    State(metrics): State<Arc<Metrics>>,
    req: Request,
    next: Next,
) -> Response {
    let method = method_label(req.method());
    let path = match req.extensions().get::<MatchedPath>() {
        Some(route) => route.as_str().to_owned(),
        None => UNMATCHED.to_owned(),
    };
    let start = Instant::now();
    let res = next.run(req).await;
    metrics
        .http_duration
        .get_or_create(&RouteLabels {
            method,
            path: path.clone(),
        })
        .observe(start.elapsed().as_secs_f64());
    metrics
        .http_requests
        .get_or_create(&RequestLabels {
            method,
            path,
            code: res.status().as_u16(),
        })
        .inc();
    res
}

/// `GET /metrics`.
pub(crate) async fn serve(State(state): State<AppState>) -> Response {
    let connected = state.tailnet.connected_nodes();
    state
        .metrics
        .nodes_connected
        .set(i64::try_from(connected).unwrap_or(i64::MAX));
    match state.metrics.encode() {
        Ok(text) => (
            [(header::CONTENT_TYPE, HeaderValue::from_static(OPENMETRICS))],
            text,
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "encoding metrics");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// What a scrape of `state`'s metrics returns.
#[cfg(test)]
pub(crate) async fn scrape(state: &AppState) -> String {
    use tower::ServiceExt;

    let req = Request::get("/metrics")
        .body(axum::body::Body::empty())
        .unwrap();
    let res = crate::metrics_router(state.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_TYPE], OPENMETRICS);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// The value of one series in a scrape, written as it appears there:
/// `name{label="value"}`. `None` if the scrape does not have it.
#[cfg(test)]
pub(crate) fn sample(scrape: &str, series: &str) -> Option<f64> {
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .map(|value| value.parse().unwrap())
}

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use rustscale_plugin_api::testing::service::TestHost;
use rustscale_plugin_api::{DerpSource, RequestId};

use super::*;

/// What a test map server answers next, and how often it was asked.
#[derive(Debug, Clone)]
struct Served {
    answer: Arc<Mutex<(StatusCode, String)>>,
    requests: Arc<AtomicUsize>,
}

impl Served {
    fn set(&self, status: StatusCode, body: impl Into<String>) {
        *self.answer.lock().unwrap() = (status, body.into());
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

/// A map with one region `id` named `code`.
fn map_json(id: u32, code: &str) -> String {
    format!(
        r#"{{"Regions": {{"{id}": {{"RegionID": {id}, "RegionCode": "{code}",
            "RegionName": "{code}", "Nodes": [
                {{"Name": "{id}a", "RegionID": {id}, "HostName": "{code}.example.com"}}
            ]}}}}}}"#
    )
}

/// Serve `body` at `/map` on a local port; returns the URL.
async fn serve(body: String) -> (String, Served) {
    let served = Served {
        answer: Arc::new(Mutex::new((StatusCode::OK, body))),
        requests: Arc::default(),
    };
    let app = Router::new()
        .route(
            "/map",
            get(|State(served): State<Served>| async move {
                served.requests.fetch_add(1, Ordering::SeqCst);
                served.answer.lock().unwrap().clone()
            }),
        )
        // Takes the request and never answers.
        .route("/hang", get(std::future::pending::<()>))
        .route(
            "/moved",
            get(|| async { (StatusCode::FOUND, [("location", "/map")]) }),
        )
        .with_state(served.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/map"), served)
}

async fn codes(source: &UrlDerpSource) -> Vec<(u32, String)> {
    // Through the trait, as the core asks.
    let ctx = Ctx::start(RequestId(0));
    let map = source.derp_map(&ctx).await.unwrap();
    map.regions.into_iter().map(|r| (r.id, r.code)).collect()
}

fn region(id: u32, code: &str) -> (u32, String) {
    (id, code.to_owned())
}

/// A source that has fetched its map.
async fn fetched() -> Arc<UrlDerpSource> {
    let (first, _) = serve(map_json(1, "nyc")).await;
    let (second, _) = serve(map_json(2, "sfo")).await;
    let source = UrlDerpSource::new(&[first, second]).unwrap();
    source.refresh().await;
    Arc::new(source)
}

rustscale_plugin_api::derp_source_tests!(fetched().await);

#[tokio::test]
async fn a_fetched_map_is_served_and_follows_its_url() {
    let (url, served) = serve(map_json(1, "nyc")).await;
    let source = UrlDerpSource::new(&[url]).unwrap();
    assert_eq!(codes(&source).await, []);

    let first = source.refresh().await;
    assert_eq!(
        first,
        Refresh {
            changed: true,
            failed: 0
        }
    );
    assert_eq!(codes(&source).await, [region(1, "nyc")]);
    let node = &source.current().regions[0].nodes[0];
    assert_eq!(
        (node.host_name.as_str(), node.derp_port, node.stun_port),
        ("nyc.example.com", 443, Some(3478))
    );

    // The same answer again is no change.
    assert!(!source.refresh().await.changed);

    served.set(StatusCode::OK, map_json(2, "sfo"));
    assert!(source.refresh().await.changed);
    assert_eq!(codes(&source).await, [region(2, "sfo")]);
}

#[tokio::test]
async fn later_urls_override_regions_of_earlier_ones() {
    let (upstream, _) = serve(map_json(1, "upstream")).await;
    let (own, own_served) = serve(map_json(1, "own")).await;
    let source = UrlDerpSource::new(&[upstream, own]).unwrap();
    source.refresh().await;
    assert_eq!(codes(&source).await, [region(1, "own")]);

    own_served.set(StatusCode::OK, map_json(900, "own"));
    source.refresh().await;
    assert_eq!(
        codes(&source).await,
        [region(1, "upstream"), region(900, "own")]
    );
}

#[tokio::test]
async fn a_failed_fetch_keeps_the_last_map() {
    let (url, served) = serve(map_json(1, "nyc")).await;
    let source = UrlDerpSource::new(&[url]).unwrap();
    source.refresh().await;

    let oversized = format!("{}{}", map_json(2, "big"), " ".repeat(MAX_BODY_BYTES));
    let answers = [
        (StatusCode::INTERNAL_SERVER_ERROR, map_json(2, "error-page")),
        (StatusCode::NOT_FOUND, String::new()),
        (StatusCode::OK, "<html>maintenance</html>".into()),
        (StatusCode::OK, r#"{"Regions": {}}"#.into()),
        (StatusCode::OK, oversized),
    ];
    for (status, body) in answers {
        let shown: String = body.chars().take(40).collect();
        served.set(status, body);
        let refresh = source.refresh().await;
        assert_eq!(
            refresh,
            Refresh {
                changed: false,
                failed: 1
            },
            "{status} {shown}"
        );
        assert_eq!(codes(&source).await, [region(1, "nyc")], "{status} {shown}");
    }

    served.set(StatusCode::OK, map_json(3, "back"));
    assert!(source.refresh().await.changed);
    assert_eq!(codes(&source).await, [region(3, "back")]);
}

#[tokio::test]
async fn one_unreachable_url_does_not_hide_the_others() {
    let (good, _) = serve(map_json(1, "nyc")).await;
    // A port nothing listens on.
    let closed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}/map", listener.local_addr().unwrap())
    };
    let source = UrlDerpSource::new(&[closed, good]).unwrap();
    let refresh = source.refresh().await;
    assert_eq!(
        refresh,
        Refresh {
            changed: true,
            failed: 1
        }
    );
    assert_eq!(codes(&source).await, [region(1, "nyc")]);
    assert!(source.is_incomplete());
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let (url, served) = serve(map_json(1, "nyc")).await;
    let moved = url.replace("/map", "/moved");
    let source = UrlDerpSource::new(&[moved]).unwrap();
    assert_eq!(source.refresh().await.failed, 1);
    assert_eq!(codes(&source).await, []);
    assert_eq!(served.requests(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_refresh_task_reports_changes_and_retries_unread_urls_sooner() {
    let (url, served) = serve(map_json(1, "nyc")).await;
    served.set(StatusCode::SERVICE_UNAVAILABLE, "");
    let hour = Duration::from_secs(3600);
    let source = Arc::new(UrlDerpSource::new(&[url]).unwrap().refresh_every(hour));
    // A URL that cannot be read does not keep the server from starting.
    let server = TestHost::new();
    source.clone().start(server.host()).await.unwrap();
    assert_eq!(served.requests(), 1);
    assert_eq!(server.spawned(), ["refresh"]);
    // Let the task run up to its sleep, then move the clock by `time`
    // and let the fetch that follows finish. The clock only advances by
    // itself while every task is idle, which a fetch in flight is not.
    let pass = async |time: Duration| {
        tokio::time::sleep(time).await;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };

    // Not read yet: asked again after the retry interval, not after an hour.
    pass(RETRY_INTERVAL).await;
    assert_eq!(served.requests(), 2);
    assert_eq!(server.changes(), 0);

    served.set(StatusCode::OK, map_json(1, "nyc"));
    pass(RETRY_INTERVAL).await;
    assert_eq!(served.requests(), 3);
    assert_eq!(server.changes(), 1);
    assert_eq!(codes(&source).await, [region(1, "nyc")]);

    // Read once: from now on only every interval.
    pass(RETRY_INTERVAL * 4).await;
    assert_eq!(served.requests(), 3);
    served.set(StatusCode::OK, map_json(2, "sfo"));
    pass(hour).await;
    assert_eq!(served.requests(), 4);
    assert_eq!(server.changes(), 2);

    // An unchanged map is not reported.
    pass(hour).await;
    assert_eq!(served.requests(), 5);
    assert_eq!(server.changes(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_unread_url_is_retried_without_asking_the_others_more_often() {
    let (good, good_served) = serve(map_json(1, "nyc")).await;
    let (down, down_served) = serve(String::new()).await;
    down_served.set(StatusCode::SERVICE_UNAVAILABLE, "");
    let hour = Duration::from_secs(3600);
    let source = Arc::new(
        UrlDerpSource::new(&[good, down])
            .unwrap()
            .refresh_every(hour),
    );
    let server = TestHost::new();
    source.clone().start(server.host()).await.unwrap();
    assert_eq!((good_served.requests(), down_served.requests()), (1, 1));

    let pass = async |time: Duration| {
        tokio::time::sleep(time).await;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };

    // Ten retries of the URL that is down; the one already read is left
    // alone until its interval is over.
    for _ in 0..10 {
        pass(RETRY_INTERVAL).await;
    }
    assert_eq!(good_served.requests(), 1);
    assert!(down_served.requests() >= 10, "{}", down_served.requests());

    pass(hour).await;
    assert_eq!(good_served.requests(), 2);

    // Once it answers, the retries stop.
    down_served.set(StatusCode::OK, map_json(2, "sfo"));
    pass(RETRY_INTERVAL * 2).await;
    assert_eq!(codes(&source).await, [region(1, "nyc"), region(2, "sfo")]);
    let asked = down_served.requests();
    pass(RETRY_INTERVAL * 10).await;
    assert_eq!(down_served.requests(), asked);
}

#[test]
fn only_https_urls_and_http_on_this_machine_are_accepted() {
    for ok in [
        TAILSCALE_DERP_MAP_URL,
        "http://127.0.0.1:8080/derp.json",
        "http://localhost/derp.json",
        "http://[::1]:8080/derp.json",
        "https://example.com/map?token=abc",
        "https://10.0.0.1/map",
    ] {
        check_url(ok).unwrap();
    }
    for bad in [
        "",
        "controlplane.tailscale.com/derpmap/default",
        "file:///etc/derp.json",
        "ftp://example.com/map",
    ] {
        assert!(check_url(bad).is_err(), "{bad:?}");
    }
    // Plain http to another machine can be rewritten on the way.
    for remote in [
        "http://example.com/map",
        "http://10.0.0.1:8080/map",
        "http://localhost.example.com/map",
        "http://[2001:db8::1]/map",
    ] {
        let err = check_url(remote).unwrap_err().to_string();
        assert!(err.contains("plain http"), "{remote}: {err}");
    }
    // No error repeats a query, which may hold a token.
    for bad in [
        "htps//maps.example.com/derp?token=secret",
        "ftp://example.com/map?token=secret",
        "http://example.com/map?token=secret#secret",
    ] {
        let err = check_url(bad).unwrap_err().to_string();
        assert!(
            err.contains("example.com") && !err.contains("secret"),
            "{err}"
        );
    }
    let err = check_url("https://user:secret@example.com/map")
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("example.com") && !err.contains("secret"),
        "{err}"
    );
}

#[test]
fn logs_name_a_url_without_its_query() {
    let url = Url::parse("https://example.com/map?token=abc#x").unwrap();
    assert_eq!(label(&url), "https://example.com/map");
}

#[tokio::test(start_paused = true)]
async fn urls_that_do_not_answer_do_not_keep_a_server_from_starting() {
    let (good, _) = serve(map_json(1, "nyc")).await;
    let hangs = good.replace("/map", "/hang");
    // More of them than fit, one after the other, in the half minute a
    // server gives a service to start.
    let urls = [&hangs, &hangs, &hangs, &good, &hangs];
    let source = Arc::new(UrlDerpSource::new(&urls).unwrap());
    let server = TestHost::new();
    let began = tokio::time::Instant::now();
    source.clone().start(server.host()).await.unwrap();
    let took = began.elapsed();
    assert!(took < FETCH_TIMEOUT + Duration::from_secs(1), "{took:?}");
    assert_eq!(codes(&source).await, [region(1, "nyc")]);
    assert_eq!(server.spawned(), ["refresh"]);
}

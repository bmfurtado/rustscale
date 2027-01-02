//! DERP maps fetched from URLs and kept up to date, such as the list of
//! public relays Tailscale serves at
//! `https://controlplane.tailscale.com/derpmap/default`.

mod plugin;
mod wire;

use std::sync::{Arc, RwLock};
use std::time::Duration;

use reqwest::{StatusCode, Url};
use rustscale_plugin_api::{Ctx, DerpSource, Host, PluginResult, Service, async_trait};
use rustscale_types::DerpMap;

pub use plugin::{DerpUrl, Fetched};
pub use wire::{ParseError, parse};

/// The list of the DERP relays Tailscale runs for its own users.
pub const TAILSCALE_DERP_MAP_URL: &str = "https://controlplane.tailscale.com/derpmap/default";

/// How long one fetch may take, from connecting to the last byte.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest map accepted. Tailscale's is about 15 kB.
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// How often the URLs are read again unless
/// [`UrlDerpSource::refresh_every`] says otherwise. Headscale's default.
const REFRESH_INTERVAL: Duration = Duration::from_secs(3 * 3600);

/// How soon a URL that has not answered since startup is asked again.
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Why a source could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0:?} is not a URL: {1}")]
    Url(String, String),
    #[error("{0:?} is not an http or https URL")]
    Scheme(String),
    #[error(
        "the URL for {0} is plain http, which anyone on the way to that host can rewrite; \
         use https (http is accepted for this machine only)"
    )]
    PlainHttp(String),
    #[error("the URL for {0} carries a user name or password, which is not supported")]
    Credentials(String),
    #[error("setting up the HTTP client: {0}")]
    Client(String),
}

/// Why one fetch failed.
#[derive(Debug, thiserror::Error)]
enum FetchError {
    #[error("{0}")]
    Http(String),
    #[error("the server answered {0}")]
    Status(StatusCode),
    #[error("the answer is larger than {MAX_BODY_BYTES} bytes")]
    TooLarge,
    #[error(transparent)]
    Parse(#[from] ParseError),
}

/// What one round of fetching did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refresh {
    /// Whether the merged map differs from the one before.
    pub changed: bool,
    /// How many URLs could not be read this time.
    pub failed: usize,
}

/// Check that `url` is one a [`UrlDerpSource`] can fetch.
pub fn check_url(url: &str) -> Result<(), ConfigError> {
    parse_url(url).map(drop)
}

fn parse_url(text: &str) -> Result<Url, ConfigError> {
    // Errors name the URL without its query, which may hold a token.
    let shown = || text.split(['?', '#']).next().unwrap_or_default().to_owned();
    let url = Url::parse(text).map_err(|e| ConfigError::Url(shown(), e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(ConfigError::Scheme(shown()));
    }
    let host = url.host_str().unwrap_or_default();
    let loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if url.scheme() == "http" && !loopback {
        return Err(ConfigError::PlainHttp(
            url.host_str().unwrap_or_default().into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::Credentials(
            url.host_str().unwrap_or_default().into(),
        ));
    }
    Ok(url)
}

/// How a URL is named in logs: without its query, which may hold a token.
fn label(url: &Url) -> String {
    let mut shown = url.clone();
    shown.set_query(None);
    shown.set_fragment(None);
    shown.to_string()
}

/// DERP regions read from URLs.
///
/// The source serves what it last read and never fails a caller: a URL
/// that cannot be read keeps the map it served before, or adds nothing if
/// it has not been read yet. Later URLs override regions of earlier ones
/// that have the same id.
///
/// As a [`Service`] it reads every URL once when the server starts,
/// without failing the start for one that cannot be read, and again
/// every interval from then on, telling the server when the map changed.
#[derive(Debug)]
pub struct UrlDerpSource {
    /// For https URLs. Uses the proxy the environment names
    /// (`HTTPS_PROXY`), which carries TLS it cannot read or change.
    https: reqwest::Client,
    /// For plain http, which is this machine only: never through a proxy,
    /// or the map would cross the network unauthenticated after all.
    local: reqwest::Client,
    urls: Vec<Url>,
    interval: Duration,
    /// The last map read from each URL.
    maps: RwLock<Vec<Option<DerpMap>>>,
}

impl UrlDerpSource {
    /// A source for `urls` that has read nothing yet: start it as a
    /// [`Service`], or call [`refresh`](Self::refresh), before serving.
    pub fn new<S: AsRef<str>>(urls: &[S]) -> Result<Self, ConfigError> {
        let urls = urls
            .iter()
            .map(|u| parse_url(u.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        let client = || {
            reqwest::Client::builder()
                .user_agent(concat!("rustscale/", env!("CARGO_PKG_VERSION")))
                .timeout(FETCH_TIMEOUT)
                // The map decides which relays every client trusts with
                // its traffic. It comes from the configured place or not
                // at all.
                .redirect(reqwest::redirect::Policy::none())
        };
        let build = |builder: reqwest::ClientBuilder| {
            builder
                .build()
                .map_err(|e| ConfigError::Client(e.to_string()))
        };
        Ok(Self {
            https: build(client())?,
            local: build(client().no_proxy())?,
            maps: RwLock::new(vec![None; urls.len()]),
            urls,
            interval: REFRESH_INTERVAL,
        })
    }

    /// The same source, reading its URLs again every `interval` once it
    /// is started.
    pub fn refresh_every(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Fetch every URL once. Failures are logged and leave that URL's
    /// last map in place.
    pub async fn refresh(&self) -> Refresh {
        self.fetch_urls(false).await
    }

    /// Fetch only the URLs that have not been read since this source was
    /// made, so that one unreachable URL does not make the others be
    /// asked more often than their interval.
    pub async fn retry_unread(&self) -> Refresh {
        self.fetch_urls(true).await
    }

    async fn fetch_urls(&self, only_unread: bool) -> Refresh {
        let read: Vec<bool> = {
            let maps = self.maps.read().unwrap_or_else(|e| e.into_inner());
            maps.iter().map(Option::is_some).collect()
        };
        // All at once: together they take no longer than the slowest,
        // which the start of a server waits for.
        let asked = self.urls.iter().enumerate();
        let asked = asked.filter(|(index, _)| !(only_unread && read[*index]));
        let answers = asked.map(async |(index, url)| (index, url, self.fetch(url).await));
        let mut fetched = Vec::new();
        let mut failed = 0;
        for (index, url, answer) in futures_util::future::join_all(answers).await {
            match answer {
                Ok(map) => {
                    tracing::debug!(url = %label(url), regions = map.regions.len(), "read DERP map");
                    fetched.push((index, map));
                }
                Err(error) => {
                    tracing::warn!(url = %label(url), %error, "could not read DERP map");
                    failed += 1;
                }
            }
        }

        let mut maps = self.maps.write().unwrap_or_else(|e| e.into_inner());
        let before = merged(&maps);
        for (index, map) in fetched {
            maps[index] = Some(map);
        }
        Refresh {
            changed: merged(&maps) != before,
            failed,
        }
    }

    async fn fetch(&self, url: &Url) -> Result<DerpMap, FetchError> {
        let http_error = |e: reqwest::Error| {
            // The error's own text repeats the full URL, query included.
            FetchError::Http(error_chain(&e.without_url()))
        };
        let client = match url.scheme() {
            "https" => &self.https,
            _ => &self.local,
        };
        let mut response = client
            .get(url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(http_error)?;
        // An error page can be JSON too.
        if response.status() != StatusCode::OK {
            return Err(FetchError::Status(response.status()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(http_error)? {
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(FetchError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(parse(&body)?)
    }

    /// The regions read so far, merged.
    pub fn current(&self) -> DerpMap {
        let maps = self.maps.read().unwrap_or_else(|e| e.into_inner());
        merged(&maps)
    }

    /// Whether some URL has not been read since this source was made.
    fn is_incomplete(&self) -> bool {
        let maps = self.maps.read().unwrap_or_else(|e| e.into_inner());
        maps.iter().any(Option::is_none)
    }

    /// Fetch again every interval for as long as the server runs, and
    /// tell `host` whenever the map this source serves has changed. A
    /// URL that has never been read is retried sooner, on its own.
    async fn keep_fresh(&self, host: &Host) -> PluginResult<()> {
        use tokio::time::Instant;
        let mut next_full = Instant::now() + self.interval;
        loop {
            let retry_at = Instant::now() + RETRY_INTERVAL;
            let refresh = if self.is_incomplete() && retry_at < next_full {
                tokio::time::sleep_until(retry_at).await;
                self.retry_unread().await
            } else {
                tokio::time::sleep_until(next_full).await;
                next_full = Instant::now() + self.interval;
                self.refresh().await
            };
            if refresh.changed {
                tracing::info!("the fetched DERP map changed");
                host.changed();
            }
        }
    }
}

#[async_trait]
impl Service for UrlDerpSource {
    async fn start(self: Arc<Self>, host: Host) -> PluginResult<()> {
        // The server starts whether or not the maps can be read: they
        // are someone else's service, and nodes that are already
        // connected should not wait for it. However many URLs there
        // are, this takes no longer than one fetch may.
        let read = self.refresh().await;
        let regions = self.current().regions.len();
        tracing::info!(regions, failed_urls = read.failed, "fetched DERP maps");
        let spawner = host.clone();
        spawner.spawn("refresh", move || {
            let (source, host) = (Arc::clone(&self), host.clone());
            async move { source.keep_fresh(&host).await }
        });
        Ok(())
    }
}

fn merged(maps: &[Option<DerpMap>]) -> DerpMap {
    DerpMap::merge(maps.iter().flatten().cloned())
}

/// An error with its causes, which carry the useful part for HTTP errors
/// ("error sending request" is caused by "connection refused").
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[async_trait]
impl DerpSource for UrlDerpSource {
    fn name(&self) -> &'static str {
        "url"
    }

    async fn derp_map(&self, _ctx: &Ctx) -> PluginResult<DerpMap> {
        Ok(self.current())
    }
}

#[cfg(test)]
mod tests;

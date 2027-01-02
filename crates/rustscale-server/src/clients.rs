//! Telling clients apart by address, and limits on what those the server
//! does not know yet may hold of it.
//!
//! Behind a reverse proxy every connection comes from the proxy, which
//! names the client in `X-Forwarded-For`. Anyone can send that header,
//! so it counts only from the proxies in `trusted_proxies`; see
//! `docs/decisions/0034-limits-per-client-address.md`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ipnet::IpNet;
use rustscale_core::Source;
use tokio::time::Instant;

const X_FORWARDED_FOR: &str = "x-forwarded-for";
/// Headers a reverse proxy adds to what it passes on.
const PROXY_HEADERS: [&str; 3] = [X_FORWARDED_FOR, "forwarded", "x-real-ip"];

/// Where a request on the public listener comes from, which is `None`
/// when that cannot be told. It is an extension of every such request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CameFrom(pub(crate) Option<Source>);

/// The reverse proxies whose word on a client's address is taken.
#[derive(Debug, Default)]
pub(crate) struct Proxies {
    trusted: Vec<IpNet>,
    /// The log has said that there seems to be another one.
    told: AtomicBool,
}

impl Proxies {
    pub(crate) fn new(trusted: Vec<IpNet>) -> Self {
        Self {
            trusted,
            told: AtomicBool::new(false),
        }
    }

    fn trusts(&self, address: IpAddr) -> bool {
        self.trusted.iter().any(|net| net.contains(&address))
    }

    /// Whose request it is that came from `peer` with `headers`.
    fn source(&self, peer: IpAddr, headers: &HeaderMap) -> Option<Source> {
        let peer = peer.to_canonical();
        if self.trusts(peer) {
            return self.forwarded_for(headers).map(Source::from);
        }
        // From the internet, such a header says nothing: any client can
        // send it. In a network of our own it is most likely a proxy
        // that nobody named, and so is what connects from this machine,
        // with or without one. All its clients share its address, and
        // limiting them as one would let any of them lock out the rest.
        let has_header = || PROXY_HEADERS.iter().any(|name| headers.contains_key(*name));
        let none_named = self.trusted.is_empty();
        if (none_named && peer.is_loopback()) || (is_local(peer) && has_header()) {
            if !self.told.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    %peer,
                    "requests come from an address that looks like a reverse proxy's and is not \
                     in trusted_proxies; if it is one, add it there and have it send \
                     X-Forwarded-For, so that limits can tell its clients apart"
                );
            }
            if none_named {
                return None;
            }
        }
        Some(peer.into())
    }

    /// Whose connection it is that comes from `peer`, before it asks for
    /// anything. What may be a proxy's belongs to no one client.
    pub(crate) fn source_of_connection(&self, peer: IpAddr) -> Option<Source> {
        let peer = peer.to_canonical();
        let of_a_proxy = self.trusts(peer) || (self.trusted.is_empty() && is_local(peer));
        (!of_a_proxy).then(|| peer.into())
    }

    /// The client a trusted proxy names. Each proxy adds the address it
    /// was called from at the end, so the last one that is not a proxy's
    /// is the client's; what stands before it is the client's own claim.
    fn forwarded_for(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let mut client = None;
        for value in headers.get_all(X_FORWARDED_FOR).iter().rev() {
            // Read one by one: a client may have sent bytes that are not
            // text, and must not keep what follows them from being read.
            for address in value.as_bytes().rsplit(|byte| *byte == b',') {
                let text = std::str::from_utf8(address).ok();
                let Some(address) = text.and_then(|text| parse_address(text.trim())) else {
                    // Past a proxy's address this may be the claim of a
                    // client that has an address among the proxies' own.
                    return client;
                };
                let address = address.to_canonical();
                client = Some(address);
                if !self.trusts(address) {
                    return client;
                }
            }
        }
        client
    }
}

/// An address in `X-Forwarded-For`, to which some proxies add the port.
fn parse_address(text: &str) -> Option<IpAddr> {
    let with_port = || text.parse::<SocketAddr>().map(|a| a.ip()).ok();
    text.parse().ok().or_else(with_port)
}

/// Whether `address` is of this machine or a private network.
fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Middleware that tells the handlers where a request comes from.
pub(crate) async fn identify(
    State(proxies): State<Arc<Proxies>>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .copied();
    let source = peer.and_then(|ConnectInfo(peer)| proxies.source(peer.ip(), request.headers()));
    request.extensions_mut().insert(CameFrom(source));
    next.run(request).await
}

/// How often the log says that a limit is reached.
pub(crate) const SAY_AGAIN: Duration = Duration::from_secs(60);

/// A limit on how many of something are held at once, in all and for
/// clients at one address.
#[derive(Debug)]
pub(crate) struct Limit {
    /// What is limited, for the log.
    what: &'static str,
    in_all: usize,
    per_source: usize,
    held: Mutex<Held>,
}

#[derive(Debug, Default)]
struct Held {
    in_all: usize,
    by_source: HashMap<Source, usize>,
    said: Option<Instant>,
}

/// One of what a [`Limit`] counts. Dropping it gives it back.
#[derive(Debug)]
pub(crate) struct Slot {
    limit: Arc<Limit>,
    source: Option<Source>,
}

/// Why there is no [`Slot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Full {
    InAll,
    ForSource,
}

impl Limit {
    pub(crate) fn new(what: &'static str, in_all: usize, per_source: usize) -> Arc<Self> {
        Arc::new(Self {
            what,
            in_all,
            per_source,
            held: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take a slot for a client at `source`. One whose address is not
    /// known is held only to the limit in all.
    pub(crate) fn take(self: &Arc<Self>, source: Option<Source>) -> Result<Slot, Full> {
        let mut held = self.lock();
        let by_source = source.and_then(|source| held.by_source.get(&source));
        let full = if held.in_all >= self.in_all {
            Some(Full::InAll)
        } else if by_source.is_some_and(|held| *held >= self.per_source) {
            Some(Full::ForSource)
        } else {
            None
        };
        if let Some(full) = full {
            let now = Instant::now();
            if held.said.is_none_or(|said| now >= said + SAY_AGAIN) {
                held.said = Some(now);
                tracing::warn!(?source, limit = ?full, "refusing {}: too many at once", self.what);
            }
            return Err(full);
        }
        held.in_all += 1;
        if let Some(source) = source {
            *held.by_source.entry(source).or_default() += 1;
        }
        Ok(Slot {
            limit: Arc::clone(self),
            source,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self.limit.lock();
        held.in_all -= 1;
        let Some(source) = self.source else { return };
        if let Some(count) = held.by_source.get_mut(&source) {
            *count -= 1;
            if *count == 0 {
                held.by_source.remove(&source);
            }
        }
    }
}

impl IntoResponse for Full {
    fn into_response(self) -> Response {
        let status = match self {
            Full::InAll => StatusCode::SERVICE_UNAVAILABLE,
            Full::ForSource => StatusCode::TOO_MANY_REQUESTS,
        };
        let retry_after = [(header::RETRY_AFTER, "10")];
        (status, retry_after, "too many connections; try again later").into_response()
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(list: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in list {
            headers.append(*name, value.parse().unwrap());
        }
        headers
    }

    fn proxies(trusted: &[&str]) -> Proxies {
        Proxies::new(trusted.iter().map(|net| net.parse().unwrap()).collect())
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn source(text: &str) -> Option<Source> {
        Some(address(text).into())
    }

    #[test]
    fn only_a_trusted_proxy_says_who_the_client_is() {
        let proxies = proxies(&["10.0.0.0/24", "2001:db8::/64"]);
        let from = |peer: &str, list: &[&str]| {
            let list: Vec<_> = list.iter().map(|v| (X_FORWARDED_FOR, *v)).collect();
            proxies.source(address(peer), &headers(&list))
        };
        assert_eq!(from("10.0.0.1", &["192.0.2.7"]), source("192.0.2.7"));
        assert_eq!(from("::ffff:10.0.0.1", &["192.0.2.7"]), source("192.0.2.7"));
        assert_eq!(from("2001:db8::1", &["192.0.2.7"]), source("192.0.2.7"));
        // With a port, as some proxies write it.
        assert_eq!(from("10.0.0.1", &["192.0.2.7:5123"]), source("192.0.2.7"));
        let v6 = from("10.0.0.1", &["[2001:db8:9::7]:5123"]);
        assert_eq!(v6, source("2001:db8:9::7"));

        // Anyone else is who they connect as, whatever they claim.
        assert_eq!(from("192.0.2.9", &["192.0.2.7"]), source("192.0.2.9"));
        assert_eq!(from("10.0.1.1", &["192.0.2.7"]), source("10.0.1.1"));

        // What a client sent itself stands before what the proxies added,
        // in the same header or in one of its own.
        for list in [
            &["198.51.100.1, 192.0.2.7, 10.0.0.2"][..],
            &["198.51.100.1", "192.0.2.7", "10.0.0.2"],
            &["not an address, 192.0.2.7"],
        ] {
            assert_eq!(from("10.0.0.1", list), source("192.0.2.7"), "{list:?}");
        }
        // Also where the client sent something that is not text.
        let mut not_text = HeaderMap::new();
        let value = HeaderValue::from_bytes(b"\xff, 192.0.2.7").unwrap();
        not_text.insert(X_FORWARDED_FOR, value);
        let found = proxies.source(address("10.0.0.1"), &not_text);
        assert_eq!(found, source("192.0.2.7"));
        // A client in the proxies' own network.
        assert_eq!(from("10.0.0.1", &["10.0.0.9"]), source("10.0.0.9"));
        let claim = &["not an address, 10.0.0.9"];
        assert_eq!(from("10.0.0.1", claim), source("10.0.0.9"));
        // A proxy that does not say leaves it open.
        assert_eq!(from("10.0.0.1", &[]), None);
        assert_eq!(from("10.0.0.1", &["192.0.2.7, unknown"]), None);
    }

    #[test]
    fn clients_of_a_proxy_nobody_named_are_not_taken_for_one() {
        let unnamed = proxies(&[]);
        for header in PROXY_HEADERS {
            let sent = headers(&[(header, "192.0.2.7")]);
            for local in ["127.0.0.1", "172.17.0.1", "fd00::1"] {
                assert_eq!(unnamed.source(address(local), &sent), None);
            }
            // From the internet the header is no way around the limits.
            let peer = "198.51.100.1";
            assert_eq!(unnamed.source(address(peer), &sent), source(peer));
        }
        // A proxy on this machine may send none of them.
        let none = headers(&[]);
        for local in ["127.0.0.1", "::1"] {
            assert_eq!(unnamed.source(address(local), &none), None);
        }
        // A client in a private network is no proxy without one.
        assert_eq!(
            unnamed.source(address("10.0.0.5"), &none),
            source("10.0.0.5")
        );
    }

    #[test]
    fn a_connection_that_may_be_a_proxys_is_of_no_one_client() {
        let connection = |proxies: &Proxies, peer| proxies.source_of_connection(address(peer));
        let none_named = proxies(&[]);
        for local in ["127.0.0.1", "::ffff:172.17.0.1", "fd00::1"] {
            assert_eq!(connection(&none_named, local), None);
        }
        assert_eq!(connection(&none_named, "192.0.2.7"), source("192.0.2.7"));
        let named = proxies(&["192.0.2.0/24"]);
        assert_eq!(connection(&named, "::ffff:192.0.2.7"), None);
        assert_eq!(connection(&named, "10.0.0.5"), source("10.0.0.5"));
    }

    #[test]
    fn a_limit_holds_in_all_and_for_each_address() {
        let limit = Limit::new("tests", 4, 2);
        let (a, b) = (source("192.0.2.1"), source("192.0.2.2"));
        let first = limit.take(a).unwrap();
        let _second = limit.take(a).unwrap();
        assert_eq!(limit.take(a).unwrap_err(), Full::ForSource);
        let _other = limit.take(b).unwrap();
        drop(first);
        let _again = limit.take(a).unwrap();
        // Clients with no known address count in all, not as one.
        let unknown = limit.take(None).unwrap();
        assert_eq!(limit.take(b).unwrap_err(), Full::InAll);
        assert_eq!(limit.take(None).unwrap_err(), Full::InAll);
        drop(unknown);
        drop(limit.take(b).unwrap());
        drop((_second, _other, _again));
        assert_eq!(limit.lock().in_all, 0);
        assert!(limit.lock().by_source.is_empty());
    }
}

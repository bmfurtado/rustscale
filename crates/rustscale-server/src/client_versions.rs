//! The newest Tailscale clients, read from Tailscale's package server.
//!
//! Tailscale publishes which client is the newest stable one for each
//! kind of package. The server reads that list to tell an administrator
//! which devices could be updated; the tailnet itself learns nothing
//! from it and sends nothing about its devices.

use std::time::Duration;

use rustscale_core::{NewestClients, Tailnet};

/// How often the list is read again. A new client comes out every few
/// weeks.
const INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// How soon the list is read again while no read has worked yet.
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
/// How long one read may take.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The list is a few kilobytes; anything much longer is not it.
const MAX_BYTES: usize = 1024 * 1024;
/// The longest version taken from the list.
const MAX_VERSION_BYTES: usize = 64;

/// The fields of the list that name a version.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct Listed {
    #[serde(rename = "TarballsVersion")]
    tarballs: String,
    #[serde(rename = "MSIsVersion")]
    msis: String,
    #[serde(rename = "MacZipsVersion")]
    mac_zips: String,
    #[serde(rename = "SPKsVersion")]
    spks: String,
    #[serde(rename = "GAFsVersion")]
    gafs: String,
}

/// Check that `url` is one the list can be read from: `https`, or
/// `http` on this machine only, so that what is read cannot be changed
/// on the way.
pub fn check_url(url: &str) -> anyhow::Result<()> {
    let parsed = reqwest::Url::parse(url).map_err(|e| anyhow::anyhow!("{url:?}: {e}"))?;
    let host = parsed.host_str().unwrap_or_default();
    let loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match parsed.scheme() {
        "https" => {}
        "http" if loopback => {}
        "http" => anyhow::bail!("{url:?}: plain http is only read from this machine"),
        _ => anyhow::bail!("{url:?}: not an http or https URL"),
    }
    anyhow::ensure!(!host.is_empty(), "{url:?}: names no host");
    Ok(())
}

/// The versions in a list, read from its text. A version that is not
/// made like one is left out, as if the list did not name it.
fn parse(body: &[u8]) -> anyhow::Result<NewestClients> {
    let listed: Listed = serde_json::from_slice(body)?;
    let version = |text: String| {
        let plain = |b: u8| b.is_ascii_digit() || b == b'.';
        let fits = text.len() <= MAX_VERSION_BYTES && text.bytes().all(plain);
        if fits { text } else { String::new() }
    };
    let newest = NewestClients {
        tarballs: version(listed.tarballs),
        msis: version(listed.msis),
        mac_zips: version(listed.mac_zips),
        spks: version(listed.spks),
        gafs: version(listed.gafs),
    };
    anyhow::ensure!(
        newest != NewestClients::default(),
        "the list names no client version"
    );
    Ok(newest)
}

/// Read the list at `url` once.
pub async fn fetch(client: &reqwest::Client, url: &str) -> anyhow::Result<NewestClients> {
    let mut response = client.get(url).send().await?.error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            body.len() + chunk.len() <= MAX_BYTES,
            "the list is too long"
        );
        body.extend_from_slice(&chunk);
    }
    parse(&body)
}

/// Read the list at `url` now and every six hours for as long as the
/// process runs, and tell `tailnet` what it names. A read that fails
/// keeps what the last one that worked said; until one has worked, it is
/// tried again every 30 seconds. The server does not wait for the first
/// read: the list is someone else's service.
pub fn follow(tailnet: Tailnet, url: String) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    // Redirects are not followed: the list is read from where the
    // configuration says, not from wherever that place points.
    let client = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    Ok(tokio::spawn(repeat(async move || {
        match fetch(&client, &url).await {
            Ok(newest) => {
                tracing::debug!(?newest, "read the newest Tailscale clients");
                tailnet.set_newest_clients(newest);
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "reading the newest Tailscale clients failed");
                false
            }
        }
    })))
}

/// Call `read`, which says whether it worked, every [`INTERVAL`], and
/// every [`RETRY_INTERVAL`] until it has worked once.
async fn repeat(mut read: impl AsyncFnMut() -> bool) {
    let mut has_worked = false;
    loop {
        has_worked |= read().await;
        tokio::time::sleep(match has_worked {
            true => INTERVAL,
            false => RETRY_INTERVAL,
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_read_as_tailscale_writes_it() {
        let body = br#"{
            "Tarballs": {"amd64": "tailscale_1.92.3_amd64.tgz"},
            "TarballsVersion": "1.92.3",
            "MSIsVersion": "1.92.2",
            "MacZipsVersion": "1.92.1",
            "SPKsVersion": "1.92.0",
            "Version": "1.92.3"
        }"#;
        let newest = parse(body).unwrap();
        assert_eq!(newest.tarballs, "1.92.3");
        assert_eq!(newest.msis, "1.92.2");
        assert_eq!(newest.mac_zips, "1.92.1");
        assert_eq!(newest.spks, "1.92.0");
        assert_eq!(newest.gafs, "");
    }

    #[test]
    fn a_list_without_a_usable_version_is_no_list() {
        // What is not made like a version is not kept as one.
        let odd = br#"{"TarballsVersion": "1.92.3\u001b[2K", "MSIsVersion": "1.92.2"}"#;
        let newest = parse(odd).unwrap();
        assert_eq!(
            (newest.tarballs.as_str(), newest.msis.as_str()),
            ("", "1.92.2")
        );
        for body in [&b"{}"[..], b"not json", br#"{"TarballsVersion": "latest"}"#] {
            assert!(parse(body).is_err(), "{:?}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn the_list_is_only_read_over_https_or_from_this_machine() {
        for url in [
            crate::config::DEFAULT_CLIENT_VERSIONS_URL,
            "http://127.0.0.1:8080/list",
            "http://localhost/x",
            "http://[::1]/x",
        ] {
            check_url(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        }
        for url in [
            "http://pkgs.example.com/list",
            "ftp://example.com/x",
            "pkgs.example.com",
            "",
        ] {
            assert!(check_url(url).is_err(), "{url}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_list_is_read_again_soon_until_a_read_has_worked() {
        let started = tokio::time::Instant::now();
        let mut read_at = Vec::new();
        let mut answers = [false, false, true, false, true].into_iter();
        let reading = repeat(async || {
            read_at.push(started.elapsed());
            match answers.next() {
                Some(worked) => worked,
                None => std::future::pending().await,
            }
        });
        let _ = tokio::time::timeout(INTERVAL * 10, reading).await;
        let first = RETRY_INTERVAL * 2;
        assert_eq!(
            read_at,
            [
                Duration::ZERO,
                RETRY_INTERVAL,
                first,
                // A read that fails later does not bring the next forward.
                first + INTERVAL,
                first + INTERVAL * 2,
                first + INTERVAL * 3,
            ]
        );
    }

    async fn serve(body: &'static str, status: u16) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/stable/",
            axum::routing::get(move || async move {
                (axum::http::StatusCode::from_u16(status).unwrap(), body)
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/stable/?mode=json")
    }

    #[tokio::test]
    async fn fetching_reads_a_served_list_and_fails_on_an_error_or_an_endless_one() {
        let client = reqwest::Client::new();
        let url = serve(r#"{"TarballsVersion": "1.92.3"}"#, 200).await;
        assert_eq!(fetch(&client, &url).await.unwrap().tarballs, "1.92.3");

        let url = serve(r#"{"TarballsVersion": "1.92.3"}"#, 503).await;
        assert!(fetch(&client, &url).await.is_err());

        let long: &'static str = Box::leak(" ".repeat(MAX_BYTES + 1).into_boxed_str());
        let url = serve(long, 200).await;
        let refused = fetch(&client, &url).await.unwrap_err().to_string();
        assert!(refused.contains("too long"), "{refused}");
    }
}

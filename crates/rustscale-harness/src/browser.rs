//! A scripted browser for login tests: follows redirects, keeps cookies,
//! submits forms. It only does what a test tells it to, so a test can
//! also stop half way, as a user who closes the tab would.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, bail};

/// A page the browser ended up on after following redirects.
#[derive(Debug, Clone)]
pub struct Page {
    pub status: u16,
    /// The final URL, after redirects.
    pub url: String,
    pub body: String,
}

impl Page {
    /// The value of the form field `name` on this page.
    pub fn field(&self, name: &str) -> anyhow::Result<String> {
        let missing = || format!("no field {name:?} on {}:\n{}", self.url, self.body);
        let at = self
            .body
            .find(&format!("name=\"{name}\""))
            .with_context(missing)?;
        // The attributes of the tag the name is in, in any order.
        let start = self.body[..at].rfind('<').with_context(missing)?;
        let end = at + self.body[at..].find('>').with_context(missing)?;
        let (_, value) = self.body[start..end]
            .split_once("value=\"")
            .with_context(missing)?;
        Ok(value.split('"').next().unwrap_or_default().to_owned())
    }
}

#[derive(Debug)]
pub struct Browser {
    client: reqwest::blocking::Client,
}

impl Browser {
    /// A browser with an empty cookie jar. `local_names` are host names
    /// that containers use for services published on this machine, such
    /// as `host.docker.internal`; the browser reaches them on loopback.
    pub fn new(local_names: &[&str]) -> anyhow::Result<Self> {
        let mut builder = reqwest::blocking::Client::builder()
            .cookie_store(true)
            .timeout(Duration::from_secs(20));
        for name in local_names {
            // The port comes from the URL; only the address is overridden.
            builder = builder.resolve(name, SocketAddr::from(([127, 0, 0, 1], 0)));
        }
        Ok(Self {
            client: builder.build()?,
        })
    }

    fn page(response: reqwest::blocking::Response) -> anyhow::Result<Page> {
        Ok(Page {
            status: response.status().as_u16(),
            url: response.url().to_string(),
            body: response.text()?,
        })
    }

    pub fn get(&self, url: &str) -> anyhow::Result<Page> {
        Self::page(
            self.client
                .get(url)
                .send()
                .with_context(|| format!("GET {url}"))?,
        )
    }

    pub fn post_form(&self, url: &str, fields: &[(&str, &str)]) -> anyhow::Result<Page> {
        Self::page(
            self.client
                .post(url)
                .form(fields)
                .send()
                .with_context(|| format!("POST {url}"))?,
        )
    }

    /// A POST without a body, as a page's script makes it, with
    /// `headers`.
    pub fn post_with_headers(&self, url: &str, headers: &[(&str, &str)]) -> anyhow::Result<Page> {
        let mut request = self.client.post(url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        Self::page(request.send().with_context(|| format!("POST {url}"))?)
    }

    /// Press the button on rustscale's "Add this device?" page.
    pub fn confirm_device(&self, page: &Page) -> anyhow::Result<Page> {
        if !page.url.ends_with("/confirm") {
            bail!(
                "not a confirmation page: {} ({})\n{}",
                page.url,
                page.status,
                page.body
            );
        }
        let csrf = page.field("csrf")?;
        self.post_form(&page.url, &[("csrf", &csrf)])
    }
}

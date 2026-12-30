//! The login pages, driven the way a browser would, with a stand-in for
//! the identity provider. The OIDC plugin itself is tested in its crate,
//! and the two together against a real provider in
//! `tests/official_clients.rs`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use rustscale_core::{Plugins, RegisterInput, RegisterOutcome, Tailnet};
use rustscale_noise::ControlKey;
use rustscale_plugin_api::{
    Ctx, Identity, InteractiveAuth, LoginCallback, LoginOutcome, LoginStart, PluginResult,
    RegistrationId, async_trait,
};
use rustscale_store_memory::MemoryStore;
use rustscale_types::{MachineKey, NodeKey, UserProfile};
use tower::ServiceExt;

use crate::{AppState, router};

/// A provider that signs everyone in as alice, or refuses with `deny`.
/// Like a real one it finishes a login once, and only for the browser
/// that holds the secret.
#[derive(Debug, Default)]
struct StubProvider {
    logins: Mutex<HashMap<String, (RegistrationId, String)>>,
    deny: Option<String>,
    /// When the provider says the login runs out.
    key_expiry: Option<std::time::SystemTime>,
}

#[async_trait]
impl InteractiveAuth for StubProvider {
    fn name(&self) -> &'static str {
        "stub"
    }

    async fn begin(&self, _: &Ctx, registration: &RegistrationId) -> PluginResult<LoginStart> {
        let mut logins = self.logins.lock().unwrap();
        let n = logins.len() as u8 + 1;
        let state = format!("{n:02x}").repeat(32);
        let browser_secret = format!("{:02x}", n + 100).repeat(32);
        logins.insert(
            state.clone(),
            (registration.clone(), browser_secret.clone()),
        );
        Ok(LoginStart {
            url: format!("https://idp.example/authorize?state={state}"),
            state,
            browser_secret,
        })
    }

    async fn finish(&self, _: &Ctx, callback: LoginCallback) -> PluginResult<LoginOutcome> {
        let denied = |reason: &str| {
            Ok(LoginOutcome::Denied {
                reason: reason.to_owned(),
            })
        };
        let Some((registration, secret)) = self.logins.lock().unwrap().remove(&callback.state)
        else {
            return denied("unknown login");
        };
        if callback.browser_secret.as_deref() != Some(&secret) {
            return denied("wrong browser");
        }
        if let Some(reason) = &self.deny {
            return denied(reason);
        }
        Ok(LoginOutcome::Authenticated {
            registration,
            identity: Identity {
                profile: UserProfile {
                    identity: rustscale_types::ProviderIdentity::new(
                        "https://idp.example",
                        "alice",
                    ),
                    name: "alice".into(),
                    display_name: None,
                    email: Some("alice@example.com".into()),
                    profile_pic_url: None,
                },
                key_expiry: self.key_expiry,
                role: None,
            },
        })
    }
}

struct Site {
    app: Router,
    state: AppState,
}

fn site(server_url: &str, provider: Option<StubProvider>) -> Site {
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.interactive = provider.map(|p| Arc::new(p) as Arc<dyn InteractiveAuth>);
    let state = AppState::new(
        Tailnet::new(plugins),
        Arc::new(ControlKey::generate().unwrap()),
        server_url,
    );
    Site {
        app: router(state.clone()),
        state,
    }
}

struct Page {
    status: StatusCode,
    headers: header::HeaderMap,
    body: String,
}

impl Page {
    fn location(&self) -> &str {
        self.headers[header::LOCATION].to_str().unwrap()
    }

    /// The `Set-Cookie` lines that set (rather than clear) a cookie.
    fn new_cookies(&self) -> Vec<&str> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .filter(|c| !c.contains("Max-Age=0"))
            .collect()
    }

    /// The one cookie this response set, as a browser would send it back.
    fn cookie(&self) -> String {
        let cookies = self.new_cookies();
        assert_eq!(cookies.len(), 1, "{cookies:?}");
        cookies[0].split(';').next().unwrap().to_owned()
    }

    fn csrf(&self) -> &str {
        let (_, rest) = self.body.split_once("name=\"csrf\" value=\"").unwrap();
        rest.split('"').next().unwrap()
    }
}

impl Site {
    async fn send(&self, method: &str, path: &str, cookie: &str, form: Option<&str>) -> Page {
        let mut req = Request::builder().method(method).uri(path);
        if !cookie.is_empty() {
            req = req.header(header::COOKIE, cookie);
        }
        let body = match form {
            Some(form) => {
                req = req.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
                Body::from(form.to_owned())
            }
            None => Body::empty(),
        };
        let res = self
            .app
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        Page {
            status,
            headers,
            body: String::from_utf8(bytes.to_vec()).unwrap(),
        }
    }

    async fn get(&self, path: &str, cookie: &str) -> Page {
        self.send("GET", path, cookie, None).await
    }

    /// A device asks to join; returns its registration id.
    async fn device(&self, machine: u8, hostname: &str) -> RegistrationId {
        self.device_asking_for(machine, hostname, &[]).await
    }

    /// A device asks to join and to be given `tags`.
    async fn device_asking_for(
        &self,
        machine: u8,
        hostname: &str,
        tags: &[&str],
    ) -> RegistrationId {
        let input = RegisterInput {
            machine_key: MachineKey::from_bytes([machine; 32]),
            node_key: NodeKey::from_bytes([machine; 32]),
            hostname: hostname.into(),
            hostinfo: Some(serde_json::json!({"OS": "linux", "RequestTags": tags})),
            auth_key: None,
            expiry: None,
            followup: None,
        };
        match self.state.tailnet.register(input).await.unwrap() {
            RegisterOutcome::Pending { registration } => registration,
            other => panic!("expected a pending registration, got {other:?}"),
        }
    }

    /// Follow the login from the device's URL to the confirmation page.
    /// Returns the confirmation path, its cookie and the page.
    async fn log_in(&self, id: &RegistrationId) -> (String, String, Page) {
        let start = self.get(&format!("/register/{id}"), "").await;
        assert_eq!(start.status, StatusCode::FOUND);
        let state = start.location().rsplit('=').next().unwrap().to_owned();
        let back = self
            .get(
                &format!("/oidc/callback?state={state}&code=c"),
                &start.cookie(),
            )
            .await;
        assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.body);
        let path = back.location().to_owned();
        let cookie = back.cookie();
        let page = self.get(&path, &cookie).await;
        assert_eq!(page.status, StatusCode::OK);
        (path, cookie, page)
    }

    async fn nodes(&self) -> usize {
        let store = &self.state.tailnet.plugins().store;
        store.list_nodes().await.unwrap().len()
    }
}

#[tokio::test]
async fn login_confirm_and_join() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let id = site.device(1, "laptop").await;

    // The device's URL sends the browser to the provider with a cookie.
    let start = site.get(&format!("/register/{id}"), "").await;
    assert_eq!(start.status, StatusCode::FOUND);
    assert!(
        start
            .location()
            .starts_with("https://idp.example/authorize?state=")
    );
    let state = start.location().rsplit('=').next().unwrap().to_owned();
    let set = start.new_cookies()[0];
    assert!(
        set.starts_with(&format!("rs_login_{}=", &state[..16])),
        "{set}"
    );
    for attribute in [
        "HttpOnly",
        "SameSite=Lax",
        "Secure",
        "Path=/oidc/callback",
        "Max-Age=900",
    ] {
        assert!(
            set.split("; ").any(|a| a == attribute),
            "{attribute}: {set}"
        );
    }

    // The provider sends it back; the server asks for confirmation.
    let callback = format!("/oidc/callback?state={state}&code=c");
    let back = site.get(&callback, &start.cookie()).await;
    assert_eq!(back.status, StatusCode::SEE_OTHER);
    assert_eq!(back.location(), format!("/register/{id}/confirm"));
    let set = back.new_cookies()[0];
    for attribute in ["HttpOnly", "SameSite=Lax", "Secure", "Max-Age=600"] {
        assert!(
            set.split("; ").any(|a| a == attribute),
            "{attribute}: {set}"
        );
    }
    assert!(
        set.contains(&format!("Path=/register/{id}/confirm")),
        "{set}"
    );
    // The login cookie is cleared now that it has served.
    let all: Vec<_> = back.headers.get_all(header::SET_COOKIE).iter().collect();
    assert!(all.iter().any(|c| {
        let c = c.to_str().unwrap();
        c.starts_with("rs_login_") && c.contains("Max-Age=0")
    }));
    assert_eq!(site.nodes().await, 0, "signing in alone adds no device");

    let page = site.get(back.location(), &back.cookie()).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("alice@example.com"));
    assert!(page.body.contains("laptop") && page.body.contains("linux"));
    assert!(page.body.contains("mkey:0101"));

    let form = format!("csrf={}", page.csrf());
    let done = site
        .send("POST", back.location(), &back.cookie(), Some(&form))
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.body.contains("laptop"));

    let store = &site.state.tailnet.plugins().store;
    let nodes = store.list_nodes().await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].machine_key, MachineKey::from_bytes([1; 32]));
    let user = store.get_user(nodes[0].user).await.unwrap().unwrap();
    assert_eq!(
        user.provider,
        Some(rustscale_types::ProviderIdentity::new(
            "https://idp.example",
            "alice"
        ))
    );
    assert!(nodes[0].key_expiry.is_some());

    // Everything was single-use.
    let again = site
        .send("POST", back.location(), &back.cookie(), Some(&form))
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(
        site.get(&callback, &start.cookie()).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        site.get(&format!("/register/{id}"), "").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(site.nodes().await, 1);
}

#[tokio::test]
async fn tags_a_device_asks_for_are_shown_and_refused_unless_the_user_owns_them() {
    // No policy says who owns a tag here, so nobody does.
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let id = site
        .device_asking_for(1, "laptop", &["tag:server", "tag:<b>"])
        .await;
    let (path, cookie, page) = site.log_in(&id).await;
    assert!(
        page.body
            .contains("<dt>Tags it asks for</dt><dd>tag:&lt;b&gt;, tag:server</dd>"),
        "{}",
        page.body
    );
    // A device that asks for none is shown without the line.
    let plain = site.device(2, "phone").await;
    let (_, _, other) = site.log_in(&plain).await;
    assert!(!other.body.contains("Tags it asks for"));

    let form = format!("csrf={}", page.csrf());
    let done = site.send("POST", &path, &cookie, Some(&form)).await;
    assert_eq!(done.status, StatusCode::FORBIDDEN, "{}", done.body);
    assert!(
        done.body
            .contains("requested tags [tag:&lt;b&gt; tag:server] are invalid or not permitted"),
        "{}",
        done.body
    );
    assert_eq!(site.nodes().await, 0);
    // The user who logged in was not added for a device that was refused.
    let store = &site.state.tailnet.plugins().store;
    assert!(store.list_users().await.unwrap().is_empty());

    // A device that asks for more tags than are kept is shown as such.
    let many: Vec<String> = (0..40).map(|n| format!("tag:{n}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let greedy = site.device_asking_for(3, "greedy", &many).await;
    let (_, _, page) = site.log_in(&greedy).await;
    assert!(
        page.body.contains("so this device will be refused"),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn a_user_who_logs_in_gives_the_tags_they_own_under_the_policy() {
    // The provider says the login runs out in an hour.
    let provider = StubProvider {
        key_expiry: Some(std::time::SystemTime::now() + std::time::Duration::from_secs(3600)),
        ..StubProvider::default()
    };
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.interactive = Some(Arc::new(provider));
    plugins.policy = Some(Arc::new(rustscale_policy::AclPolicyEngine::new()));
    let state = AppState::new(
        Tailnet::new(plugins),
        Arc::new(ControlKey::generate().unwrap()),
        "https://ts.example.com",
    );
    let site = Site {
        app: router(state.clone()),
        state,
    };
    // The policy names alice by the address her provider gives; nobody
    // has logged in yet, so no such user exists.
    let policy = r#"{
        "tagOwners": {"tag:server": ["alice@example.com"], "tag:db": ["bob@example.com"]},
        "acls": [],
    }"#;
    site.state.tailnet.set_policy(policy).await.unwrap();
    let store = &site.state.tailnet.plugins().store;
    assert!(store.list_users().await.unwrap().is_empty());

    // A tag that is not hers refuses the device and leaves no user.
    let id = site.device_asking_for(1, "db", &["tag:db"]).await;
    let (path, cookie, page) = site.log_in(&id).await;
    let form = format!("csrf={}", page.csrf());
    let done = site.send("POST", &path, &cookie, Some(&form)).await;
    assert_eq!(done.status, StatusCode::FORBIDDEN, "{}", done.body);
    assert!(store.list_users().await.unwrap().is_empty());

    // Her own tag is given on her first login: the user made in that
    // login is the one the policy is asked about.
    let id = site.device_asking_for(2, "server", &["tag:server"]).await;
    let (path, cookie, page) = site.log_in(&id).await;
    assert!(
        page.body
            .contains("<dt>Tags it asks for</dt><dd>tag:server</dd>")
    );
    let form = format!("csrf={}", page.csrf());
    let done = site.send("POST", &path, &cookie, Some(&form)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let users = store.list_users().await.unwrap();
    let nodes = store.list_nodes().await.unwrap();
    assert_eq!((users.len(), nodes.len()), (1, 1));
    assert_eq!(nodes[0].tags, ["tag:server".to_owned()].into());
    assert_eq!(nodes[0].user, users[0].id);
    // A tagged node's key does not expire, whatever the provider said
    // about the login.
    assert_eq!(nodes[0].key_expiry, None);

    // Without tags the same login gives a node that does expire.
    let id = site.device(3, "laptop").await;
    let (path, cookie, page) = site.log_in(&id).await;
    let form = format!("csrf={}", page.csrf());
    let done = site.send("POST", &path, &cookie, Some(&form)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let nodes = store.list_nodes().await.unwrap();
    let laptop = nodes.iter().find(|node| node.tags.is_empty()).unwrap();
    assert!(laptop.key_expiry.is_some());
}

#[tokio::test]
async fn confirming_does_not_give_tags_asked_for_after_the_page_was_shown() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let id = site.device(1, "laptop").await;
    let (path, cookie, page) = site.log_in(&id).await;
    assert!(!page.body.contains("Tags it asks for"));

    // The device now asks for a tag. That is another registration, with
    // another URL, and the page that was shown confirms nothing.
    let changed = site.device_asking_for(1, "laptop", &["tag:prod"]).await;
    assert_ne!(changed, id);
    let form = format!("csrf={}", page.csrf());
    let done = site.send("POST", &path, &cookie, Some(&form)).await;
    assert_eq!(done.status, StatusCode::NOT_FOUND, "{}", done.body);
    assert_eq!(site.nodes().await, 0);
}

#[tokio::test]
async fn only_the_browser_that_logged_in_can_confirm() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let id = site.device(1, "laptop").await;
    let (path, cookie, page) = site.log_in(&id).await;
    let form = format!("csrf={}", page.csrf());

    // Knowing the registration id, as the device does, shows nothing and
    // confirms nothing.
    let peek = site.get(&path, "").await;
    assert_eq!(peek.status, StatusCode::NOT_FOUND);
    assert!(!peek.body.contains("csrf") && !peek.body.contains("alice"));
    let wrong_cookie = cookie.replace('=', "=0");
    for (cookie, form) in [
        ("", form.as_str()),
        (wrong_cookie.as_str(), form.as_str()),
        // The right browser, tricked into posting by another site, has
        // the cookie at most, never the token.
        (cookie.as_str(), "csrf="),
        (cookie.as_str(), "csrf=0000"),
        (cookie.as_str(), ""),
    ] {
        let res = site.send("POST", &path, cookie, Some(form)).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{cookie:?} {form:?}");
    }
    assert_eq!(site.nodes().await, 0);

    // A cookie from another registration's confirmation does not fit.
    let other = site.device(2, "phone").await;
    let (other_path, other_cookie, other_page) = site.log_in(&other).await;
    let crossed = format!("csrf={}", other_page.csrf());
    let res = site
        .send("POST", &path, &other_cookie, Some(&crossed))
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(site.nodes().await, 0);

    // Failed attempts did not spend the real confirmation.
    let done = site.send("POST", &path, &cookie, Some(&form)).await;
    assert_eq!(done.status, StatusCode::OK);
    let done = site
        .send("POST", &other_path, &other_cookie, Some(&crossed))
        .await;
    assert_eq!(done.status, StatusCode::OK);
    assert_eq!(site.nodes().await, 2);
}

#[tokio::test]
async fn a_callback_without_the_login_cookie_is_refused() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let id = site.device(1, "laptop").await;
    let start = site.get(&format!("/register/{id}"), "").await;
    let state = start.location().rsplit('=').next().unwrap().to_owned();
    let callback = format!("/oidc/callback?state={state}&code=c");

    // The link an attacker would send to someone else's browser.
    let res = site.get(&callback, "").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.new_cookies().is_empty());
    assert_eq!(site.nodes().await, 0);

    // Malformed states are rejected before they reach the provider.
    let long = "a".repeat(65);
    for state in ["", "abc", "zz", long.as_str(), "%00"] {
        let res = site
            .get(&format!("/oidc/callback?state={state}&code=c"), "")
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{state:?}");
    }
    let res = site.get("/oidc/callback", "").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_refused_login_shows_the_reason_and_adds_nothing() {
    let provider = StubProvider {
        deny: Some("<b>not allowed</b>".into()),
        ..StubProvider::default()
    };
    let site = site("https://ts.example.com", Some(provider));
    let id = site.device(1, "laptop").await;
    let start = site.get(&format!("/register/{id}"), "").await;
    let state = start.location().rsplit('=').next().unwrap().to_owned();
    let res = site
        .get(
            &format!("/oidc/callback?state={state}&code=c"),
            &start.cookie(),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(
        res.body.contains("&lt;b&gt;not allowed&lt;/b&gt;"),
        "{}",
        res.body
    );
    assert!(!res.body.contains("<b>"));
    assert!(res.new_cookies().is_empty());
    assert_eq!(site.nodes().await, 0);
    // The device can still try again with the same URL.
    assert!(site.state.tailnet.pending_registration(&id).is_some());
}

#[tokio::test]
async fn without_a_provider_the_page_tells_an_administrator_what_to_run() {
    let site = site("http://localhost", None);
    let id = site.device(1, "<script>alert(1)</script>").await;
    let page = site.get(&format!("/register/{id}"), "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains(&format!(
        "rustscale nodes register --user USERNAME --key {id}"
    )));
    assert!(page.body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!page.body.contains("<script>"));
    assert!(page.new_cookies().is_empty());

    // There is no provider to answer for.
    let res = site
        .get(
            &format!("/oidc/callback?state={}&code=c", "ab".repeat(32)),
            "",
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(
        site.get(&format!("/register/{id}/confirm"), "")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn unknown_or_malformed_registrations_show_the_expired_page() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let unknown = "ab".repeat(32);
    for id in [unknown.as_str(), "short", "..%2F..%2Fetc", &"AB".repeat(32)] {
        for path in [format!("/register/{id}"), format!("/register/{id}/confirm")] {
            let page = site.get(&path, "").await;
            assert_eq!(page.status, StatusCode::NOT_FOUND, "{path}");
            assert!(page.body.contains("no longer valid"), "{path}");
        }
    }
}

#[tokio::test]
async fn pages_cannot_be_framed_cached_or_load_anything() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let id = site.device(1, "laptop").await;
    let (_, _, page) = site.log_in(&id).await;
    let header = |name: &str| page.headers[name].to_str().unwrap();
    assert_eq!(header("x-frame-options"), "DENY");
    assert_eq!(header("cache-control"), "no-store");
    assert_eq!(header("referrer-policy"), "no-referrer");
    let csp = header("content-security-policy");
    for directive in [
        "default-src 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
    ] {
        assert!(csp.contains(directive), "{directive}: {csp}");
    }
}

#[tokio::test]
async fn cookies_are_not_marked_secure_on_plain_http() {
    // Browsers drop Secure cookies set over http, which would make
    // logging in impossible on a test setup without TLS.
    let site = site("http://localhost:8080/", Some(StubProvider::default()));
    let id = site.device(1, "laptop").await;
    let start = site.get(&format!("/register/{id}"), "").await;
    assert!(!start.new_cookies()[0].contains("Secure"));
}

#[tokio::test]
async fn oversized_confirmation_forms_are_rejected() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let id = site.device(1, "laptop").await;
    let (path, cookie, _) = site.log_in(&id).await;
    let huge = format!("csrf={}", "a".repeat(8192));
    let res = site.send("POST", &path, &cookie, Some(&huge)).await;
    assert_eq!(res.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(site.nodes().await, 0);
}

#[test]
fn followup_urls_yield_their_registration() {
    let id = RegistrationId::from_bytes([0xab; 32]);
    let url = super::register_url("https://ts.example.com", &id);
    assert_eq!(url, format!("https://ts.example.com/register/{id}"));
    assert_eq!(super::registration_in_url(&url), Some(id));
    for other in [
        "",
        "https://ts.example.com/register/",
        "https://ts.example.com/register/abc",
    ] {
        assert_eq!(super::registration_in_url(other), None, "{other}");
    }
}

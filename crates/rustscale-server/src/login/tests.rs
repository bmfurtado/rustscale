//! The login pages, driven the way a browser would, with a stand-in for
//! the identity provider. The OIDC plugin itself is tested in its crate,
//! and the two together against a real provider in
//! `tests/interactive_login.rs`.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use rustscale_core::{
    Plugins, RegisterInput, RegisterOutcome, SshCheckAnswer, SshCheckRefusal, SshConnection,
    Tailnet,
};
use rustscale_noise::ControlKey;
use rustscale_plugin_api::{
    Ctx, Identity, InteractiveAuth, LoginAnswer, LoginOutcome, LoginPurpose, LoginRequest,
    LoginStart, PluginResult, RegistrationId, async_trait,
};
use rustscale_store_memory::MemoryStore;
use rustscale_types::{Actor, MachineKey, NodeId, NodeKey, ProviderIdentity, UserProfile};
use tower::ServiceExt;

use crate::{AppState, router};

/// A provider that signs everyone in as alice (or as whoever the code
/// it is answered with names, other than `c`), or refuses with `deny`.
#[derive(Debug)]
pub(crate) struct StubProvider {
    pub(crate) name: &'static str,
    /// The issuer of the users it signs in, and of those it vouches for.
    /// They differ for a provider that oversteps.
    pub(crate) issuer: &'static str,
    pub(crate) vouches_for: &'static str,
    /// The parameters that carry the state and the code.
    pub(crate) state_parameter: &'static str,
    pub(crate) code_parameter: &'static str,
    pub(crate) deny: Option<String>,
    /// When the provider says the login runs out.
    pub(crate) key_expiry: Option<std::time::SystemTime>,
    /// The role the provider gives each person it has a word on, by the
    /// name it signs them in as.
    pub(crate) roles: HashMap<&'static str, rustscale_types::Role>,
}

impl Default for StubProvider {
    fn default() -> Self {
        Self {
            name: "stub",
            issuer: "https://idp.example",
            vouches_for: "https://idp.example",
            state_parameter: "state",
            code_parameter: "code",
            deny: None,
            key_expiry: None,
            roles: HashMap::new(),
        }
    }
}

#[async_trait]
impl InteractiveAuth for StubProvider {
    fn name(&self) -> &str {
        self.name
    }

    fn title(&self) -> &str {
        self.issuer
    }

    fn state_parameter(&self) -> &'static str {
        self.state_parameter
    }

    fn vouches_for(&self, identity: &ProviderIdentity) -> bool {
        identity.issuer == self.vouches_for
    }

    async fn begin(&self, _: &Ctx, login: &LoginRequest) -> PluginResult<LoginStart> {
        // The address says when the person is to sign in again.
        let page = match login.purpose {
            LoginPurpose::Join => "authorize",
            LoginPurpose::ProveNow => "authorize-again",
        };
        Ok(LoginStart {
            url: format!("{}/{page}?state={}", self.issuer, login.state),
            kept: format!("kept for {} by {}", login.callback_url, self.name),
        })
    }

    async fn finish(&self, _: &Ctx, answer: LoginAnswer) -> PluginResult<LoginOutcome> {
        let denied = |reason: &str| {
            Ok(LoginOutcome::Denied {
                reason: reason.to_owned(),
            })
        };
        // What the server kept comes back with the login it was for.
        let kept = format!("kept for {} by {}", answer.login.callback_url, self.name);
        assert_eq!(answer.kept, kept);
        if let Some(reason) = &self.deny {
            return denied(reason);
        }
        let who = match answer.parameter(self.code_parameter) {
            None => return denied("no code"),
            Some("c") => "alice",
            Some(who) => who,
        };
        // Signed in at a provider that then failed to say more.
        let (who, silent) = match who.strip_suffix("-unanswered") {
            Some(who) => (who, true),
            None => (who, false),
        };
        Ok(LoginOutcome::Authenticated(Identity {
            profile: UserProfile {
                identity: ProviderIdentity::new(self.issuer, who),
                name: who.into(),
                display_name: None,
                email: (!silent).then(|| format!("{who}@example.com")),
                profile_pic_url: None,
            },
            key_expiry: self.key_expiry,
            role: self.roles.get(who).copied(),
            email_unknown: silent,
        }))
    }
}

pub(crate) struct Site {
    pub(crate) app: Router,
    pub(crate) state: AppState,
}

pub(crate) fn site(server_url: &str, provider: Option<StubProvider>) -> Site {
    site_with(server_url, provider.into_iter().collect())
}

pub(crate) fn site_with(server_url: &str, providers: Vec<StubProvider>) -> Site {
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.policy = Some(Arc::new(rustscale_policy::AclPolicyEngine::with_default(
        rustscale_policy::DefaultPolicy::AllowAll,
    )));
    plugins.interactive = (providers.into_iter())
        .map(|p| Arc::new(p) as Arc<dyn InteractiveAuth>)
        .collect();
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

pub(crate) struct Page {
    pub(crate) status: StatusCode,
    pub(crate) headers: header::HeaderMap,
    pub(crate) body: String,
}

impl Page {
    pub(crate) fn location(&self) -> &str {
        self.headers[header::LOCATION].to_str().unwrap()
    }

    /// The `Set-Cookie` lines that set (rather than clear) a cookie.
    pub(crate) fn new_cookies(&self) -> Vec<&str> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .filter(|c| !c.contains("Max-Age=0"))
            .collect()
    }

    /// The one cookie this response set, as a browser would send it back.
    pub(crate) fn cookie(&self) -> String {
        let cookies = self.new_cookies();
        assert_eq!(cookies.len(), 1, "{cookies:?}");
        cookies[0].split(';').next().unwrap().to_owned()
    }

    pub(crate) fn csrf(&self) -> &str {
        let (_, rest) = self.body.split_once("name=\"csrf\" value=\"").unwrap();
        rest.split('"').next().unwrap()
    }
}

impl Site {
    pub(crate) async fn send(
        &self,
        method: &str,
        path: &str,
        cookie: &str,
        form: Option<&str>,
    ) -> Page {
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

    pub(crate) async fn get(&self, path: &str, cookie: &str) -> Page {
        self.send("GET", path, cookie, None).await
    }

    /// A device asks to join; returns its registration id.
    pub(crate) async fn device(&self, machine: u8, hostname: &str) -> RegistrationId {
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
    pub(crate) async fn log_in(&self, id: &RegistrationId) -> (String, String, Page) {
        let start = self.get(&format!("/register/{id}"), "").await;
        assert_eq!(start.status, StatusCode::FOUND);
        let state = start.location().rsplit('=').next().unwrap().to_owned();
        let back = self
            .get(
                &format!("/login/stub/callback?state={state}&code=c"),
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

    pub(crate) async fn nodes(&self) -> usize {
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
        "Path=/login/stub/callback",
        "Max-Age=900",
    ] {
        assert!(
            set.split("; ").any(|a| a == attribute),
            "{attribute}: {set}"
        );
    }

    // The provider sends it back; the server asks for confirmation.
    let callback = format!("/login/stub/callback?state={state}&code=c");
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
    let user = store
        .get_user(nodes[0].user.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        user.provider,
        ProviderIdentity::new("https://idp.example", "alice")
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
    plugins.interactive = vec![Arc::new(provider)];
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
    site.state
        .tailnet
        .set_policy(Actor::Admin, policy)
        .await
        .unwrap();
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
    assert_eq!(nodes[0].user, Some(users[0].id));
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
    let callback = format!("/login/stub/callback?state={state}&code=c");

    // The link an attacker would send to someone else's browser.
    let res = site.get(&callback, "").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.new_cookies().is_empty());
    assert_eq!(site.nodes().await, 0);

    // That attempt spent the login, for the right browser too.
    let res = site.get(&callback, &start.cookie()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // Malformed states are rejected before they reach the provider.
    let long = "a".repeat(65);
    for state in ["", "abc", "zz", long.as_str(), "%00"] {
        let res = site
            .get(&format!("/login/stub/callback?state={state}&code=c"), "")
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{state:?}");
    }
    let res = site.get("/login/stub/callback", "").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
}

/// The state in the address a login starts at.
fn state_of(start: &Page) -> String {
    start.location().rsplit('=').next().unwrap().to_owned()
}

// The stand-in provider keeps the rules of a real one.
rustscale_plugin_api::interactive_auth_tests!(Arc::new(StubProvider::default()));

#[tokio::test(start_paused = true)]
async fn a_login_is_answered_once_in_time_by_its_browser_and_not_after_a_later_one() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let id = site.device(1, "laptop").await;
    let other = site.device(2, "phone").await;
    let begin = async |id: &RegistrationId| {
        let start = site.get(&format!("/register/{id}"), "").await;
        let callback = format!("/login/stub/callback?state={}&code=c", state_of(&start));
        (callback, start.cookie())
    };

    // Opening the login URL again ends the login started before, even
    // for the browser that started it.
    let (first, first_cookie) = begin(&id).await;
    let (second, second_cookie) = begin(&id).await;
    let (others, others_cookie) = begin(&other).await;
    let res = site.get(&first, &first_cookie).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.body.contains("no longer valid"), "{}", res.body);
    let res = site.get(&second, &second_cookie).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    let res = site.get(&second, &second_cookie).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // The secret of another login, under this one's cookie name.
    let (third, third_cookie) = begin(&id).await;
    let (name, _) = third_cookie.split_once('=').unwrap();
    let (_, secret) = others_cookie.split_once('=').unwrap();
    let res = site.get(&third, &format!("{name}={secret}")).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.body.contains("another browser"), "{}", res.body);
    // None of this touched the login of the other device.
    let res = site.get(&others, &others_cookie).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);

    // An answer that comes too late. The device has stopped waiting by
    // then too, so the console's sign-in, which nobody waits for, shows
    // it: the login is what has run out.
    let start = site.get("/admin/login", "").await;
    let late = format!("/login/stub/callback?state={}&code=c", state_of(&start));
    tokio::time::advance(std::time::Duration::from_secs(15 * 60)).await;
    let res = site.get(&late, &start.cookie()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.body.contains("no longer valid"), "{}", res.body);
}

/// A provider that answers as SAML does: with a form another site posts,
/// and with field names of its own.
#[tokio::test]
async fn an_answer_posted_from_the_provider_is_posted_again_with_the_cookie() {
    let provider = StubProvider {
        name: "saml",
        state_parameter: "RelayState",
        code_parameter: "SAMLResponse",
        ..StubProvider::default()
    };
    let site = site("https://ts.example.com", Some(provider));
    let id = site.device(1, "laptop").await;
    let start = site.get(&format!("/register/{id}"), "").await;
    let cookie = start.cookie();
    let path = "/login/saml/callback";
    assert!(start.new_cookies()[0].contains(&format!("; Path={path};")));

    // The browser sends no cookie with it, so the server's own page
    // posts it again, unchanged down to how it was encoded.
    let answer = format!(
        "SAMLResponse=c&RelayState={}&x=%22+%0D%0A",
        state_of(&start)
    );
    let page = site.send("POST", path, "", Some(&answer)).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.headers.get(header::SET_COOKIE).is_none());
    let (_, field) = page.body.split_once("name=\"rs_answer\" value=\"").unwrap();
    let held = field.split('"').next().unwrap().replace("&amp;", "&");
    assert_eq!(held, answer);
    // The page may run the script that posts it and nothing else.
    let (_, script) = page.body.split_once("<script>").unwrap();
    let script = script.split("</script>").next().unwrap();
    let digest = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        super::hash(script),
    );
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains(&format!("script-src 'sha256-{digest}';")),
        "{csp}"
    );
    assert!(csp.contains("default-src 'none'") && !csp.contains("script-src 'unsafe"));

    let encoded = answer.replace('%', "%25").replace('&', "%26");
    let again = format!(
        "rs_answer={}",
        encoded.replace('=', "%3D").replace('+', "%2B")
    );
    let back = site.send("POST", path, &cookie, Some(&again)).await;
    assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.body);
    assert_eq!(back.location(), format!("/register/{id}/confirm"));

    // A browser that does not have the cookie then either did not start
    // the login. It is not asked to post for ever.
    let start = site.get(&format!("/register/{id}"), "").await;
    let answer = format!(
        "rs_answer=SAMLResponse%3Dc%26RelayState%3D{}",
        state_of(&start)
    );
    let back = site.send("POST", path, "", Some(&answer)).await;
    assert_eq!(back.status, StatusCode::FORBIDDEN);
    assert!(back.body.contains("another browser"), "{}", back.body);

    // What no login waits for is not shown back to anyone.
    let answer = format!("SAMLResponse=c&RelayState={}", "ab".repeat(32));
    let page = site.send("POST", path, "", Some(&answer)).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(!page.body.contains("rs_answer"));
    // Two states name no login, and an endless answer is not read.
    let answer = format!("{answer}&RelayState={}", "cd".repeat(32));
    let page = site.send("POST", path, "", Some(&answer)).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
    let page = site
        .send("POST", path, "", Some(&"x".repeat(300_000)))
        .await;
    assert_eq!(page.status, StatusCode::PAYLOAD_TOO_LARGE);
}

fn staff_and_partners() -> Vec<StubProvider> {
    let named = |name, issuer| StubProvider {
        name,
        issuer,
        vouches_for: issuer,
        ..StubProvider::default()
    };
    vec![
        named("oidc", "https://staff.example"),
        named("partners", "https://partners.example"),
    ]
}

#[tokio::test]
async fn with_several_providers_the_user_chooses_and_each_answers_at_its_own_address() {
    let site = site_with("https://ts.example.com", staff_and_partners());
    let id = site.device(1, "laptop").await;

    // Both places a login starts at ask, and start none before that.
    for path in [format!("/register/{id}"), "/admin/login".to_owned()] {
        for asked in [path.clone(), format!("{path}?provider=nobody")] {
            let page = site.get(&asked, "").await;
            assert_eq!(page.status, StatusCode::OK, "{asked}");
            assert!(page.new_cookies().is_empty());
            for link in [
                "<a href=\"?provider=oidc\">Sign in with https://staff.example</a>",
                "<a href=\"?provider=partners\">Sign in with https://partners.example</a>",
            ] {
                assert!(page.body.contains(link), "{asked}: {}", page.body);
            }
        }
    }

    // The provider of the `[oidc]` section keeps the address it had.
    let start = site.get("/admin/login?provider=oidc", "").await;
    assert!(
        start
            .location()
            .starts_with("https://staff.example/authorize?")
    );
    assert!(start.new_cookies()[0].contains("; Path=/oidc/callback;"));
    let query = format!("state={}&code=c", state_of(&start));
    let res = site
        .get(&format!("/login/oidc/callback?{query}"), &start.cookie())
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);

    let start = site
        .get(&format!("/register/{id}?provider=partners"), "")
        .await;
    assert!(
        start
            .location()
            .starts_with("https://partners.example/authorize?")
    );
    let query = format!("state={}&code=c", state_of(&start));
    // An answer at another provider's address reaches neither plugin and
    // leaves the login as it was.
    let res = site
        .get(&format!("/oidc/callback?{query}"), &start.cookie())
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let callback = format!("/login/partners/callback?{query}");
    let back = site.get(&callback, &start.cookie()).await;
    assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.body);
    let page = site.get(back.location(), &back.cookie()).await;
    let form = format!("csrf={}", page.csrf());
    let done = site
        .send("POST", back.location(), &back.cookie(), Some(&form))
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let users = (site.state.tailnet.plugins().store.list_users().await).unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(
        users[0].provider,
        ProviderIdentity::new("https://partners.example", "alice")
    );
}

#[tokio::test]
async fn a_provider_cannot_sign_people_in_as_the_users_of_another() {
    let mut providers = staff_and_partners();
    providers[1].issuer = "https://staff.example";
    let site = site_with("https://ts.example.com", providers);
    let id = site.device(1, "laptop").await;
    let start = site
        .get(&format!("/register/{id}?provider=partners"), "")
        .await;
    let callback = format!("/login/partners/callback?state={}&code=c", state_of(&start));
    let back = site.get(&callback, &start.cookie()).await;
    assert_eq!(back.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(back.new_cookies().is_empty());
    assert!(site.state.logins.lock().is_empty());
}

#[test]
fn providers_need_an_address_each() {
    let check = |url: &str, names: &[&'static str]| {
        let providers: Vec<Arc<dyn InteractiveAuth>> = (names.iter())
            .map(|&name| {
                Arc::new(StubProvider {
                    name,
                    ..StubProvider::default()
                }) as Arc<dyn InteractiveAuth>
            })
            .collect();
        super::check_providers(url, &providers).is_ok()
    };
    let url = "https://ts.example.com";
    assert!(check(url, &["oidc", "saml-2"]));
    assert!(!check(url, &["oidc", "oidc"]));
    for name in ["", "SAML", "a/b", "a b"] {
        assert!(!check(url, &[name]), "{name:?}");
    }
    assert!(!check("ts.example.com", &["oidc"]));
    // Without a provider nobody has to come back.
    assert!(check("ts.example.com", &[]));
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
            &format!("/login/stub/callback?state={state}&code=c"),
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
            &format!("/login/stub/callback?state={}&code=c", "ab".repeat(32)),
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

fn identity(subject: &str) -> Identity {
    Identity {
        profile: UserProfile {
            identity: ProviderIdentity::new("https://idp.example", subject),
            name: subject.into(),
            display_name: None,
            email: Some(format!("{subject}@example.com")),
            profile_pic_url: None,
        },
        key_expiry: None,
        role: None,
        email_unknown: false,
    }
}

impl Site {
    /// A node of the provider user `subject`, on machine `machine`.
    pub(crate) async fn node_of(&self, machine: u8, hostname: &str, subject: &str) -> NodeId {
        let id = self.device(machine, hostname).await;
        let approval = rustscale_core::Approval::Login(identity(subject));
        let (node, _) = self
            .state
            .tailnet
            .complete_registration(&id, approval)
            .await
            .unwrap();
        node.id
    }

    /// The device `to` holds a connection from `from` as `ops` and asks
    /// about it, naming the sign-in it waits on if it has one.
    async fn ask(
        &self,
        from: NodeId,
        to: (u8, NodeId),
        waiting_on: Option<&RegistrationId>,
    ) -> SshCheckAnswer {
        let connection = SshConnection {
            source: from,
            destination: to.1,
            ssh_user: "ops".into(),
            local_user: "ops".into(),
        };
        let machine = MachineKey::from_bytes([to.0; 32]);
        self.state
            .tailnet
            .ssh_check(&machine, &connection, waiting_on)
            .await
            .unwrap()
            .unwrap()
    }

    async fn held(&self, from: NodeId, to: (u8, NodeId)) -> RegistrationId {
        match self.ask(from, to, None).await {
            SshCheckAnswer::SignIn(id) => id,
            other => panic!("expected a sign-in, got {other:?}"),
        }
    }

    /// Follow the link a held connection shows through the sign-in at the
    /// provider, which says the person is alice. Returns the confirmation
    /// path, its cookie and the page.
    async fn sign_in_for(&self, id: &RegistrationId) -> (String, String, Page) {
        let back = self.sign_in_as("alice", id).await;
        assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.body);
        let path = back.location().to_owned();
        assert_eq!(path, format!("/ssh/check/{id}/confirm"));
        let cookie = back.cookie();
        let page = self.get(&path, &cookie).await;
        (path, cookie, page)
    }

    /// `who` follows the link for an SSH check and signs in: the page
    /// the provider sends their browser back to.
    async fn sign_in_as(&self, who: &str, id: &RegistrationId) -> Page {
        let start = self.get(&format!("/ssh/check/{id}"), "").await;
        assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
        // The provider is asked to have the person sign in again.
        assert!(
            start
                .location()
                .starts_with("https://idp.example/authorize-again?"),
            "{:?}",
            start.location()
        );
        let state = start.location().rsplit('=').next().unwrap().to_owned();
        self.get(
            &format!("/login/stub/callback?state={state}&code={who}"),
            &start.cookie(),
        )
        .await
    }
}

const CHECK_OWN_DEVICES: &str = r#"{"ssh": [{
    "action": "check", "src": ["autogroup:member"], "dst": ["autogroup:self"],
    "users": ["autogroup:nonroot"], "checkPeriod": "always",
}]}"#;

#[tokio::test]
async fn signing_in_again_lets_a_held_ssh_connection_in() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let laptop = site.node_of(1, "laptop", "alice").await;
    let desk = (2, site.node_of(2, "desk", "alice").await);
    site.state
        .tailnet
        .set_policy(Actor::Admin, CHECK_OWN_DEVICES)
        .await
        .unwrap();

    // The link sends alice to the provider and back to a page that
    // shows her what is waiting.
    let id = site.held(laptop, desk).await;
    let (path, cookie, page) = site.sign_in_for(&id).await;
    assert_eq!(page.status, StatusCode::OK);
    for shown in ["alice@example.com", "laptop", "desk", "ops"] {
        assert!(page.body.contains(shown), "{shown}: {}", page.body);
    }
    // Signing in decides nothing yet, and neither does someone who
    // knows the link but is not in the browser that signed in.
    assert!(
        site.state
            .tailnet
            .pending_ssh_check(&id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(site.get(&path, "").await.status, StatusCode::NOT_FOUND);
    let form = format!("csrf={}&decision=allow", page.csrf());
    let stranger = site.send("POST", &path, "", Some(&form)).await;
    assert_eq!(stranger.status, StatusCode::NOT_FOUND);
    let forged = site
        .send("POST", &path, &cookie, Some("csrf=0000&decision=allow"))
        .await;
    assert_eq!(forged.status, StatusCode::NOT_FOUND);
    assert!(
        site.state
            .tailnet
            .pending_ssh_check(&id)
            .await
            .unwrap()
            .is_some()
    );

    // Her yes lets the connection in.
    let done = site.send("POST", &path, &cookie, Some(&form)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.body.contains("let in"), "{}", done.body);
    assert_eq!(
        site.ask(laptop, desk, Some(&id)).await,
        SshCheckAnswer::Accept
    );
    // The form cannot be sent twice.
    let again = site.send("POST", &path, &cookie, Some(&form)).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);

    // Her no turns the next one away.
    let id = site.held(laptop, desk).await;
    let (path, cookie, page) = site.sign_in_for(&id).await;
    let form = format!("csrf={}&decision=refuse", page.csrf());
    let done = site.send("POST", &path, &cookie, Some(&form)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(
        site.ask(laptop, desk, Some(&id)).await,
        SshCheckAnswer::Refuse(SshCheckRefusal::Denied)
    );

    // A connection that stops waiting while she is at the provider
    // leaves her with a page that does not send her to register a
    // device.
    let id = site.held(laptop, desk).await;
    let start = site.get(&format!("/ssh/check/{id}"), "").await;
    let state = start.location().rsplit('=').next().unwrap().to_owned();
    assert!(
        site.state
            .tailnet
            .decide_ssh_check(Actor::Admin, &id, false)
            .await
            .unwrap()
    );
    let callback = format!("/login/stub/callback?state={state}&code=c");
    let back = site.get(&callback, &start.cookie()).await;
    assert_eq!(back.status, StatusCode::NOT_FOUND, "{}", back.body);
    assert!(back.body.contains("Start again from your device"));
    assert!(!back.body.contains("tailscale up"), "{}", back.body);
}

#[tokio::test]
async fn only_the_owner_of_the_connecting_device_can_confirm_an_ssh_check() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let laptop = site.node_of(1, "laptop", "carol").await;
    let desk = (2, site.node_of(2, "desk", "carol").await);
    site.state
        .tailnet
        .set_policy(Actor::Admin, CHECK_OWN_DEVICES)
        .await
        .unwrap();

    // The connection is carol's. Alice signs in for it and is turned
    // away as she comes back from the provider.
    let id = site.held(laptop, desk).await;
    let page = site.sign_in_as("alice", &id).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(
        page.body.contains("belongs to someone else"),
        "{}",
        page.body
    );
    // She is shown nothing about it, given no form to send and no
    // cookie to send one with, and nothing of her sign-in is kept.
    for hidden in ["laptop", "desk", "csrf"] {
        assert!(!page.body.contains(hidden), "{hidden}: {}", page.body);
    }
    assert!(page.new_cookies().is_empty(), "{:?}", page.new_cookies());
    assert!(!site.state.logins.lock().contains_key(&id));
    let path = format!("/ssh/check/{id}/confirm");
    assert_eq!(site.get(&path, "").await.status, StatusCode::NOT_FOUND);
    let sent = site
        .send("POST", &path, "", Some("csrf=x&decision=allow"))
        .await;
    assert_eq!(sent.status, StatusCode::NOT_FOUND, "{}", sent.body);

    // Nor does her sign-in take the place of carol's: carol, already
    // at the page, still decides.
    let back = site.sign_in_as("carol", &id).await;
    assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.body);
    let cookie = back.cookie();
    let page = site.get(&path, &cookie).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let turned_away = site.sign_in_as("alice", &id).await;
    assert_eq!(turned_away.status, StatusCode::FORBIDDEN);
    assert!(
        site.state
            .tailnet
            .pending_ssh_check(&id)
            .await
            .unwrap()
            .is_some()
    );
    let form = format!("csrf={}&decision=allow", page.csrf());
    let done = site.send("POST", &path, &cookie, Some(&form)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(
        site.ask(laptop, desk, Some(&id)).await,
        SshCheckAnswer::Accept
    );
}

#[tokio::test]
async fn an_ssh_check_goes_to_the_provider_that_knows_the_user() {
    let site = site_with("https://ts.example.com", staff_and_partners());
    let mut devices = Vec::new();
    for (machine, issuer) in [
        (1, "https://partners.example"),
        (2, "https://partners.example"),
        (3, "https://gone.example"),
        (4, "https://gone.example"),
    ] {
        let id = site.device(machine, "desk").await;
        let mut alice = identity("alice");
        alice.profile.identity = ProviderIdentity::new(issuer, "alice");
        let approval = rustscale_core::Approval::Login(alice);
        let admitted = site.state.tailnet.complete_registration(&id, approval);
        devices.push(admitted.await.unwrap().0.id);
    }
    site.state
        .tailnet
        .set_policy(Actor::Admin, CHECK_OWN_DEVICES)
        .await
        .unwrap();

    let id = site.held(devices[0], (2, devices[1])).await;
    let start = site.get(&format!("/ssh/check/{id}"), "").await;
    assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
    let address = "https://partners.example/authorize-again?";
    assert!(start.location().starts_with(address));

    // Nobody can vouch for a user whose provider is no longer set up.
    let id = site.held(devices[2], (4, devices[3])).await;
    let page = site.get(&format!("/ssh/check/{id}"), "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("rustscale ssh-checks approve"));
}

#[tokio::test]
async fn a_user_without_a_provider_is_shown_what_to_ask_an_administrator() {
    let site = site("https://ts.example.com", Some(StubProvider::default()));
    let store = &site.state.tailnet.plugins().store;
    let bob = store.create_user("bob").await.unwrap();
    let mut nodes = Vec::new();
    for (machine, name) in [(1, "laptop"), (2, "desk")] {
        let id = site.device(machine, name).await;
        let approval = rustscale_core::Approval::Admin(bob.id);
        let (node, _) = site
            .state
            .tailnet
            .complete_registration(&id, approval)
            .await
            .unwrap();
        nodes.push(node.id);
    }
    site.state
        .tailnet
        .set_policy(Actor::Admin, CHECK_OWN_DEVICES)
        .await
        .unwrap();

    let id = site.held(nodes[0], (2, nodes[1])).await;
    let page = site.get(&format!("/ssh/check/{id}"), "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.body
            .contains(&format!("rustscale ssh-checks approve {id}")),
        "{}",
        page.body
    );
    // A link that names nothing waiting shows nothing.
    let unknown = "0".repeat(64);
    for path in [
        format!("/ssh/check/{unknown}"),
        format!("/ssh/check/{unknown}/confirm"),
        "/ssh/check/nonsense".to_owned(),
    ] {
        assert_eq!(site.get(&path, "").await.status, StatusCode::NOT_FOUND);
    }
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

/// A provider that does not answer is still the way in: the person is
/// told that it is why they cannot log in now, not sent to ask an
/// administrator as on a server without one.
#[cfg(feature = "oidc")]
#[tokio::test]
async fn a_login_through_a_provider_that_does_not_answer_says_so() {
    // Nobody listens at the issuer.
    let settings = rustscale_auth_oidc::OidcConfig {
        name: "oidc".into(),
        title: Some("Example SSO".into()),
        issuer: "http://127.0.0.1:9".into(),
        client_id: "rustscale".into(),
        client_secret: "s".into(),
        scopes: vec![],
        extra_params: Default::default(),
        allowed_domains: vec![],
        allowed_users: vec![],
        allowed_groups: vec![],
        role_groups: Default::default(),
        require_verified_email: true,
        require_auth_time: true,
        use_expiry_from_token: false,
    };
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.interactive = vec![Arc::new(
        rustscale_auth_oidc::OidcLogin::new(settings).unwrap(),
    )];
    let state = AppState::new(
        Tailnet::new(plugins),
        Arc::new(ControlKey::generate().unwrap()),
        "https://rs.example",
    );
    let site = Site {
        app: router(state.clone()),
        state,
    };
    let id = site.device(1, "laptop").await;
    let page = site.get(&format!("/register/{id}"), "").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        page.body.contains("Example SSO does not answer"),
        "{}",
        page.body
    );
    // No login was begun.
    assert!(page.new_cookies().is_empty());
    // The device still waits, for the provider or an administrator.
    assert!(site.state.tailnet.pending_registration(&id).is_some());
}

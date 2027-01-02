//! Signing in to the console and using its session, driven the way a
//! browser would, with the stand-in identity provider of the login
//! tests. Against a real provider it is tested in
//! `tests/interactive_login.rs`.

use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use rustscale_types::{Actor, NodeId, Role, User};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{BACKGROUND_HEADER, CSRF_HEADER, SessionInfo};
use crate::login::tests::{Page, Site, StubProvider, site};

/// A provider that gives alice the role of an admin and has no word on
/// anyone else.
fn provider() -> StubProvider {
    StubProvider {
        roles: HashMap::from([("alice", Role::Admin)]),
        ..StubProvider::default()
    }
}

impl Site {
    /// A request as the console's script makes it: with `headers`.
    async fn request(
        &self,
        method: &str,
        path: &str,
        cookie: &str,
        headers: &[(&str, &str)],
    ) -> Page {
        let mut req = Request::builder().method(method).uri(path);
        if !cookie.is_empty() {
            req = req.header(header::COOKIE, cookie);
        }
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let res = self
            .app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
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

    /// A call to the API as the console's script makes it, or, without
    /// `csrf`, as another site's page could have the browser make it.
    /// `authorization` is what such a header of the request holds.
    async fn call(
        &self,
        (method, path): (&str, &str),
        cookie: &str,
        csrf: Option<&str>,
        authorization: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(path);
        if !cookie.is_empty() {
            req = req.header(header::COOKIE, cookie);
        }
        if let Some(csrf) = csrf {
            req = (req.header(CSRF_HEADER, csrf)).header("origin", &*self.state.server_url);
        }
        if let Some(authorization) = authorization {
            req = req.header(header::AUTHORIZATION, authorization);
        }
        let body = match body {
            Value::Null => Body::empty(),
            body => Body::from(body.to_string()),
        };
        let app = self.app.clone();
        let res = app.oneshot(req.body(body).unwrap()).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Sign the local user `name` in with a link: their session cookie
    /// and its anti-forgery token.
    async fn console_of(&self, name: &str) -> (String, String) {
        let path = self.link_for(name).await;
        let cookie = self.send("POST", &path, "", None).await.cookie();
        let csrf = self.session_info(&cookie).await.csrf;
        (cookie, csrf)
    }

    async fn given_name(&self, node: NodeId) -> String {
        let store = &self.state.tailnet.plugins().store;
        store.get_node(node).await.unwrap().unwrap().given_name
    }

    /// Sign in at the provider as `who`, up to the provider's answer.
    async fn provider_sign_in(&self, who: &str) -> Page {
        let start = self.get("/admin/login", "").await;
        assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
        assert!(
            start
                .location()
                .starts_with("https://idp.example/authorize?")
        );
        let state = start.location().rsplit('=').next().unwrap().to_owned();
        self.get(
            &format!("/login/stub/callback?state={state}&code={who}"),
            &start.cookie(),
        )
        .await
    }

    /// Sign in as `who` and return the session cookie.
    async fn signed_in(&self, who: &str) -> String {
        let back = self.provider_sign_in(who).await;
        assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.body);
        assert_eq!(back.location(), "/admin");
        back.cookie()
    }

    async fn session(&self, cookie: &str) -> Page {
        self.get("/admin/api/session", cookie).await
    }

    async fn session_info(&self, cookie: &str) -> SessionInfo {
        let page = self.session(cookie).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        serde_json::from_str(&page.body).unwrap()
    }

    async fn users(&self) -> Vec<User> {
        let store = &self.state.tailnet.plugins().store;
        store.list_users().await.unwrap()
    }

    /// A local user with `role`.
    async fn local_user(&self, name: &str, role: Role) -> User {
        let net = &self.state.tailnet;
        let user = net
            .create_user(Actor::Admin, name, Default::default())
            .await
            .unwrap();
        net.set_user_role(Actor::Admin, user.id, role)
            .await
            .unwrap();
        user
    }

    /// A request on the admin socket.
    async fn admin(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let req = Request::builder().method(method).uri(path);
        let req = match body {
            Some(body) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => req.body(Body::empty()),
        };
        let res = crate::admin_router(self.state.clone())
            .oneshot(req.unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// The path of a sign-in link made on the admin socket for `user`.
    async fn link_for(&self, user: &str) -> String {
        let (status, link) = self
            .admin("POST", "/v1/web/logins", Some(json!({"user": user})))
            .await;
        assert_eq!(status, StatusCode::OK, "{link}");
        assert_eq!(link["valid_secs"], 600);
        let url = link["url"].as_str().unwrap();
        url.strip_prefix(&*self.state.server_url)
            .unwrap()
            .to_owned()
    }
}

#[tokio::test]
async fn an_administrator_signs_in_at_the_provider_and_gets_a_session() {
    let site = site("https://rs.example", Some(provider()));
    // Nobody is signed in to begin with, and the console says so in a
    // way its script can tell from a failure.
    let nobody = site.session("").await;
    assert_eq!(nobody.status, StatusCode::UNAUTHORIZED);
    assert_eq!(nobody.headers[header::CACHE_CONTROL], "no-store");

    let back = site.provider_sign_in("alice").await;
    assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.body);
    assert_eq!(back.location(), "/admin");
    // The session cookie: for this host alone, unreadable to scripts,
    // never sent on another site's requests, for as long as a session
    // lasts.
    let cookies = back.new_cookies();
    assert_eq!(cookies.len(), 1, "{cookies:?}");
    let (pair, attributes) = cookies[0].split_once("; ").unwrap();
    let (name, token) = pair.split_once('=').unwrap();
    assert_eq!(name, "__Host-rs_session");
    assert_eq!(token.len(), 64);
    assert_eq!(
        attributes,
        "Path=/; Max-Age=2592000; HttpOnly; SameSite=Strict; Secure"
    );

    let info = site.session_info(&back.cookie()).await;
    assert_eq!(info.user.login, "alice@example.com");
    assert_eq!(info.user.role, Role::Admin);
    assert_eq!(info.user.email.as_deref(), Some("alice@example.com"));
    // The anti-forgery token is not the session token, and the page
    // that carries it is not kept by the browser.
    assert_eq!(info.csrf.len(), 64);
    assert_ne!(info.csrf, token);
    assert!(!site.session(&back.cookie()).await.body.contains(token));
    assert_eq!(
        site.session(&back.cookie()).await.headers[header::CACHE_CONTROL],
        "no-store"
    );

    // The first sign-in made the user, with the provider's role; only
    // the hash of the token is stored.
    let users = site.users().await;
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].role, Role::Admin);
    let store = &site.state.tailnet.plugins().store;
    let sessions = store.list_web_sessions().await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].user, users[0].id);
    assert_ne!(
        sessions[0]
            .token_hash
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        token
    );

    // A token nobody was given opens nothing.
    let guess = format!("__Host-rs_session={}", "ab".repeat(32));
    assert_eq!(site.session(&guess).await.status, StatusCode::UNAUTHORIZED);
    // Nor does the right token under the name used over plain HTTP.
    let renamed = format!("rs_session={token}");
    assert_eq!(
        site.session(&renamed).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn over_plain_http_the_session_cookie_is_not_marked_secure() {
    let site = site("http://rs.example:8080", Some(provider()));
    let back = site.provider_sign_in("alice").await;
    let cookies = back.new_cookies();
    assert_eq!(cookies.len(), 1, "{cookies:?}");
    assert!(cookies[0].starts_with("rs_session="), "{cookies:?}");
    assert!(
        cookies[0].ends_with("HttpOnly; SameSite=Strict"),
        "{cookies:?}"
    );
    assert_eq!(site.session(&back.cookie()).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_member_and_a_stranger_get_no_session() {
    let site = site("https://rs.example", Some(provider()));
    // Bob can log in at the provider, which has no word on his role,
    // and the tailnet has never seen him.
    let back = site.provider_sign_in("bob").await;
    assert_eq!(back.status, StatusCode::FORBIDDEN);
    assert!(back.body.contains("bob@example.com"), "{}", back.body);
    assert!(back.body.contains("for administrators"), "{}", back.body);
    assert!(back.new_cookies().is_empty());
    // Signing in left no user behind.
    assert_eq!(site.users().await, []);
    let store = &site.state.tailnet.plugins().store;
    assert_eq!(store.list_web_sessions().await.unwrap(), []);

    // Alice is an admin by the provider's word; made a member by hand
    // she would be let in again at her next sign-in, since the provider
    // is the authority over the roles it names.
    site.signed_in("alice").await;
    let alice = site.users().await.remove(0);
    let net = &site.state.tailnet;
    net.set_user_role(Actor::Admin, alice.id, Role::Member)
        .await
        .unwrap();
    site.signed_in("alice").await;
    assert_eq!(site.users().await[0].role, Role::Admin);
}

#[tokio::test]
async fn a_member_the_tailnet_knows_is_refused_and_keeps_their_user() {
    // A provider with no word on anyone's role.
    let site = site("https://rs.example", Some(StubProvider::default()));
    let net = &site.state.tailnet;
    let back = site.provider_sign_in("carol").await;
    assert_eq!(back.status, StatusCode::FORBIDDEN);
    assert_eq!(site.users().await, []);
    // Once an administrator gives carol a role she is let in, and loses
    // the console with the role, at once.
    let carol = site.local_user("carol", Role::Auditor).await;
    let path = site.link_for("carol").await;
    let done = site.send("POST", &path, "", None).await;
    let cookie = done.cookie();
    assert_eq!(site.session_info(&cookie).await.user.role, Role::Auditor);
    net.set_user_role(Actor::Admin, carol.id, Role::ItAdmin)
        .await
        .unwrap();
    assert_eq!(site.session_info(&cookie).await.user.role, Role::ItAdmin);
    net.set_user_role(Actor::Admin, carol.id, Role::Member)
        .await
        .unwrap();
    assert_eq!(site.session(&cookie).await.status, StatusCode::UNAUTHORIZED);
    // The role back does not bring the old browser back.
    net.set_user_role(Actor::Admin, carol.id, Role::Auditor)
        .await
        .unwrap();
    assert_eq!(site.session(&cookie).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn removing_the_user_ends_their_session() {
    let site = site("https://rs.example", None);
    let dave = site.local_user("dave", Role::Owner).await;
    let path = site.link_for("dave").await;
    let cookie = site.send("POST", &path, "", None).await.cookie();
    assert_eq!(site.session(&cookie).await.status, StatusCode::OK);
    assert!(
        site.state
            .tailnet
            .delete_user(Actor::Admin, dave.id)
            .await
            .unwrap()
    );
    assert_eq!(site.session(&cookie).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_request_that_changes_something_must_come_from_the_console() {
    let site = site("https://rs.example", Some(provider()));
    let cookie = site.signed_in("alice").await;
    let csrf = site.session_info(&cookie).await.csrf;
    let origin = ("origin", "https://rs.example");
    let token = (CSRF_HEADER, csrf.as_str());
    let refused = async |headers: &[(&str, &str)]| {
        let page = site
            .request("POST", "/admin/logout", &cookie, headers)
            .await;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{headers:?}");
        // Nothing was done: the session is still there.
        assert_eq!(site.session(&cookie).await.status, StatusCode::OK);
    };

    // The cookie alone is what another site's form would send.
    refused(&[]).await;
    refused(&[origin]).await;
    // A token that is not this session's, the session token included.
    let wrong = "cd".repeat(32);
    refused(&[origin, (CSRF_HEADER, wrong.as_str())]).await;
    let session_token = cookie.split_once('=').unwrap().1;
    refused(&[origin, (CSRF_HEADER, session_token)]).await;
    // The right token from a page of another origin, which the browser
    // names: another site, another port, plain HTTP, a sandboxed page.
    refused(&[token, ("origin", "https://evil.example")]).await;
    refused(&[token, ("origin", "https://rs.example:8443")]).await;
    refused(&[token, ("origin", "http://rs.example")]).await;
    refused(&[token, ("origin", "null")]).await;
    refused(&[token, origin, ("sec-fetch-site", "cross-site")]).await;
    refused(&[token, origin, ("sec-fetch-site", "same-site")]).await;

    // Without a session the answer is that nobody is signed in.
    let nobody = site
        .request("POST", "/admin/logout", "", &[token, origin])
        .await;
    assert_eq!(nobody.status, StatusCode::UNAUTHORIZED);

    // The console's own request: signed out, here and in the browser.
    let headers = [token, origin, ("sec-fetch-site", "same-origin")];
    let out = site
        .request("POST", "/admin/logout", &cookie, &headers)
        .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    let cleared = out.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(cleared.starts_with("__Host-rs_session=; "), "{cleared}");
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
    assert_eq!(site.session(&cookie).await.status, StatusCode::UNAUTHORIZED);
    let store = &site.state.tailnet.plugins().store;
    assert_eq!(store.list_web_sessions().await.unwrap(), []);
}

#[tokio::test]
async fn a_client_that_names_no_origin_needs_the_token_all_the_same() {
    let site = site("https://rs.example", Some(provider()));
    let cookie = site.signed_in("alice").await;
    let csrf = site.session_info(&cookie).await.csrf;
    let out = site
        .request("POST", "/admin/logout", &cookie, &[(CSRF_HEADER, &csrf)])
        .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_link_from_the_admin_socket_signs_in_once() {
    let site = site("https://rs.example", None);
    site.local_user("erin", Role::NetworkAdmin).await;
    site.local_user("mallory", Role::Member).await;

    // Without a provider the sign-in page says what to run.
    let page = site.get("/admin/login", "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.body.contains("rustscale web login --user"),
        "{}",
        page.body
    );

    // No link for a member, or for nobody.
    let (status, why) = site
        .admin("POST", "/v1/web/logins", Some(json!({"user": "mallory"})))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        why["error"].as_str().unwrap().contains("is a member"),
        "{why}"
    );
    let (status, _) = site
        .admin("POST", "/v1/web/logins", Some(json!({"user": "nobody"})))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let path = site.link_for("erin").await;
    assert!(path.starts_with("/admin/login/link/"), "{path}");
    // Opening the link shows who it is for and signs nobody in, however
    // often: a link preview does not spend it.
    for _ in 0..2 {
        let shown = site.get(&path, "").await;
        assert_eq!(shown.status, StatusCode::OK);
        assert!(
            shown.body.contains("<strong>erin@local</strong>"),
            "{}",
            shown.body
        );
        assert!(shown.new_cookies().is_empty());
        assert_eq!(shown.headers[header::CACHE_CONTROL], "no-store");
    }
    let done = site.send("POST", &path, "", None).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    assert_eq!(done.location(), "/admin");
    let info = site.session_info(&done.cookie()).await;
    assert_eq!(
        (info.user.login.as_str(), info.user.role),
        ("erin@local", Role::NetworkAdmin)
    );

    // Spent: neither the page nor the button works again.
    assert_eq!(site.get(&path, "").await.status, StatusCode::NOT_FOUND);
    let again = site.send("POST", &path, "", None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert!(again.new_cookies().is_empty());
    // A link nobody made, and one that is no token at all.
    let guess = format!("/admin/login/link/{}", "ef".repeat(32));
    assert_eq!(
        site.send("POST", &guess, "", None).await.status,
        StatusCode::NOT_FOUND
    );
    let junk = site.send("POST", "/admin/login/link/x", "", None).await;
    assert_eq!(junk.status, StatusCode::NOT_FOUND);

    // A link for someone who has lost the role since signs nobody in.
    let erin = site
        .users()
        .await
        .into_iter()
        .find(|u| u.name == "erin")
        .unwrap();
    let path = site.link_for("erin").await;
    let net = &site.state.tailnet;
    net.set_user_role(Actor::Admin, erin.id, Role::Member)
        .await
        .unwrap();
    let refused = site.send("POST", &path, "", None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.new_cookies().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_link_stops_working_after_ten_minutes() {
    let site = site("https://rs.example", None);
    site.local_user("erin", Role::Admin).await;
    let early = site.link_for("erin").await;
    tokio::time::advance(Duration::from_secs(9 * 60 + 59)).await;
    let late = site.link_for("erin").await;
    assert_eq!(site.get(&early, "").await.status, StatusCode::OK);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(site.get(&early, "").await.status, StatusCode::NOT_FOUND);
    let spent = site.send("POST", &early, "", None).await;
    assert_eq!(spent.status, StatusCode::NOT_FOUND);
    assert!(spent.new_cookies().is_empty());
    // Each link has its own ten minutes.
    assert_eq!(
        site.send("POST", &late, "", None).await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_at_the_provider_must_come_back_within_its_time_and_only_once() {
    let site = site("https://rs.example", Some(provider()));
    let start = site.get("/admin/login", "").await;
    let state = start.location().rsplit('=').next().unwrap().to_owned();
    let callback = format!("/login/stub/callback?state={state}&code=alice");
    tokio::time::advance(Duration::from_secs(15 * 60)).await;
    // The provider still answers, but the sign-in it answers is over.
    let late = site.get(&callback, &start.cookie()).await;
    assert_eq!(late.status, StatusCode::FORBIDDEN, "{}", late.body);
    assert!(late.body.contains("no longer valid"), "{}", late.body);
    assert!(late.new_cookies().is_empty());
    assert_eq!(site.users().await, []);

    // An answer in time is taken once.
    let start = site.get("/admin/login", "").await;
    let state = start.location().rsplit('=').next().unwrap().to_owned();
    let callback = format!("/login/stub/callback?state={state}&code=alice");
    let first = site.get(&callback, &start.cookie()).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER);
    let replay = site.get(&callback, &start.cookie()).await;
    assert_ne!(replay.status, StatusCode::SEE_OTHER);
    assert!(replay.new_cookies().is_empty());
}

/// The provider signs alice in and then does not answer about her: she
/// is asked to try again, and keeps what she had.
#[tokio::test]
async fn a_provider_that_does_not_answer_costs_nobody_their_session_or_email() {
    let site = site("https://rs.example", Some(provider()));
    let cookie = site.signed_in("alice").await;
    let before = site.users().await;

    let refused = site.provider_sign_in("alice-unanswered").await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused.body.contains("try again"), "{}", refused.body);
    assert!(refused.new_cookies().is_empty());

    assert_eq!(site.users().await, before);
    assert_eq!(site.session(&cookie).await.status, StatusCode::OK);
}

#[tokio::test]
async fn an_administrator_lists_and_revokes_sessions_on_the_socket() {
    let site = site("https://rs.example", Some(provider()));
    let cookie = site.signed_in("alice").await;
    let other = site.signed_in("alice").await;
    let (status, sessions) = site.admin("GET", "/v1/web/sessions", None).await;
    assert_eq!(status, StatusCode::OK);
    let sessions = sessions.as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0]["user"], "alice@example.com");
    assert_eq!(sessions[0]["role"], "admin");
    // What is listed opens nothing: no token and no hash of one.
    let token = cookie.split_once('=').unwrap().1;
    let listed = Value::Array(sessions.clone()).to_string();
    assert!(
        !listed.contains(token) && !listed.contains("hash"),
        "{listed}"
    );

    let id = sessions[0]["id"].as_u64().unwrap();
    let path = format!("/v1/web/sessions/{id}");
    assert_eq!(
        site.admin("DELETE", &path, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        site.admin("DELETE", &path, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(site.session(&cookie).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(site.session(&other).await.status, StatusCode::OK);
}

#[tokio::test]
async fn turned_off_the_console_serves_nothing_and_makes_no_links() {
    let on = site("https://rs.example", Some(provider()));
    let state = on.state.clone().with_web(false);
    let off = Site {
        app: crate::router(state.clone()),
        state,
    };
    off.local_user("erin", Role::Admin).await;
    // Clients still send people whose device waits for approval to
    // `/admin`, which then is about that alone.
    let page = off.get("/admin", "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.body.contains("rustscale nodes approve"),
        "{}",
        page.body
    );
    assert!(!page.body.contains("/admin/login"), "{}", page.body);
    for path in ["/admin/machines", "/admin/login", "/admin/api/session"] {
        assert_eq!(
            off.get(path, "").await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let out = off.request("POST", "/admin/logout", "", &[]).await;
    assert_eq!(out.status, StatusCode::NOT_FOUND);
    let (status, why) = off
        .admin("POST", "/v1/web/logins", Some(json!({"user": "erin"})))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        why["error"].as_str().unwrap().contains("turned off"),
        "{why}"
    );
}

#[tokio::test]
async fn sign_in_pages_cannot_be_framed_cached_or_load_anything() {
    let site = site("https://rs.example", None);
    site.local_user("erin", Role::Admin).await;
    let path = site.link_for("erin").await;
    for path in ["/admin/login", path.as_str()] {
        let page = site.get(path, "").await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        assert_eq!(page.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(page.headers[header::X_FRAME_OPTIONS], "DENY");
        let csp = page.headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'none'"), "{csp}");
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        assert_eq!(page.headers[header::REFERRER_POLICY], "no-referrer");
    }
}

#[test]
fn the_origin_is_the_server_url_as_browsers_write_it() {
    for (url, origin) in [
        ("https://rs.example", "https://rs.example"),
        ("https://rs.example:8443", "https://rs.example:8443"),
        ("http://localhost:8080", "http://localhost:8080"),
        ("https://rs.example/", "https://rs.example"),
        // Browsers leave out the port a scheme has by itself, and write
        // the host in lower case.
        ("https://rs.example:443", "https://rs.example"),
        ("http://rs.example:80", "http://rs.example"),
        ("https://rs.example:80", "https://rs.example:80"),
        ("https://RS.Example:8443", "https://rs.example:8443"),
        ("http://[::1]:8080", "http://[::1]:8080"),
    ] {
        let site = site(url, None);
        assert_eq!(super::own_origin(&site.state).as_deref(), Some(origin));
    }
}

#[test]
fn sign_ins_under_way_take_a_bounded_share_of_the_logins_in_progress() {
    let sign_ins = super::SignIns::default();
    let first = sign_ins.login_id(None, 3, 3).unwrap();
    let second = sign_ins.login_id(None, 3, 3).unwrap();
    let third = sign_ins.login_id(None, 3, 3).unwrap();
    assert!(first != second && second != third && first != third);
    // A fourth takes the name of one of those waiting. One login is kept
    // per name, so there are never more than three for the console
    // however many are started.
    let mut seen = std::collections::HashSet::from([first, second, third]);
    for _ in 0..50 {
        assert!(!seen.insert(sign_ins.login_id(None, 3, 3).unwrap()));
    }
    // Each is still a sign-in to the console, once.
    for id in &seen {
        assert!(sign_ins.take_login(id));
        assert!(!sign_ins.take_login(id));
    }
    // With room again, a new sign-in gets a name of its own.
    assert!(seen.insert(sign_ins.login_id(None, 3, 3).unwrap()));
}

/// Someone who starts sign-ins without end pushes out their own, not
/// those of an administrator somewhere else.
#[tokio::test]
async fn a_flood_of_sign_ins_from_one_address_leaves_the_others_alone() {
    let mut site = site("https://rs.example", Some(provider()));
    site.state = (site.state.clone()).with_trusted_proxies(vec!["127.0.0.1/32".parse().unwrap()]);
    site.app = crate::router(site.state.clone());
    let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let start = async |address: &str| {
        let req = Request::get("/admin/login")
            .header("x-forwarded-for", address)
            .extension(axum::extract::ConnectInfo(peer))
            .body(Body::empty())
            .unwrap();
        let res = site.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FOUND);
        Page {
            status: res.status(),
            headers: res.headers().clone(),
            body: String::new(),
        }
    };
    let finish = async |start: &Page| {
        let state = start.location().rsplit('=').next().unwrap().to_owned();
        let path = format!("/login/stub/callback?state={state}&code=alice");
        site.get(&path, &start.cookie()).await.status
    };
    let administrator = start("192.0.2.1").await;
    let first_of_flood = start("192.0.2.2").await;
    for _ in 0..super::MAX_LOGINS + 1 {
        start("192.0.2.2").await;
    }
    let last_of_flood = start("192.0.2.2").await;
    assert_eq!(finish(&administrator).await, StatusCode::SEE_OTHER);
    assert_ne!(finish(&first_of_flood).await, StatusCode::SEE_OTHER);
    assert_eq!(finish(&last_of_flood).await, StatusCode::SEE_OTHER);
    let waiting = site.state.console.logins.lock().unwrap().len();
    assert_eq!(waiting, super::MAX_LOGINS_PER_SOURCE - 1);
}

/// The console's page is served for every address under `/admin` that
/// is not a file or part of the API, and may load only what this server
/// serves. In a build without the console's files the address says how
/// to get them.
#[tokio::test]
async fn the_console_page_answers_its_addresses_and_loads_only_from_this_server() {
    let site = site("https://rs.example", None);
    // The API's addresses are never pages.
    for path in [
        "/admin/api",
        "/admin/api/no-such-thing",
        "/admin/assets/gone-1a2b.js",
    ] {
        assert_eq!(
            site.get(path, "").await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let page = site.get("/admin", "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(page.headers[header::X_FRAME_OPTIONS], "DENY");
    let csp = page.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(
        !csp.contains("unsafe-eval") && !csp.contains("http"),
        "{csp}"
    );
    #[cfg(feature = "web-ui")]
    if rustscale_web_ui::is_built() {
        assert!(
            csp.contains("script-src 'self'") && csp.contains("connect-src 'self'"),
            "{csp}"
        );
        assert!(!csp.contains("unsafe-inline"), "{csp}");
        // A browser must name the console's origin on its requests.
        assert_eq!(page.headers[header::REFERRER_POLICY], "same-origin");
        assert!(page.body.contains("<div id=\"root\">"), "{}", page.body);
        // Nothing inline for the policy to refuse.
        assert!(!page.body.contains("<style") && !page.body.contains("onclick"));
        // Every page of the console is this page.
        for path in ["/admin/", "/admin/machines", "/admin/machines/12"] {
            let same = site.get(path, "").await;
            assert_eq!(
                (same.status, &same.body),
                (StatusCode::OK, &page.body),
                "{path}"
            );
        }
        // What the page loads is served, to be kept: its name changes
        // with its contents.
        let script = page.body.split("src=\"").nth(1).unwrap();
        let script = script.split('"').next().unwrap();
        let file = site.get(script, "").await;
        assert_eq!(file.status, StatusCode::OK, "{script}");
        assert_eq!(
            file.headers[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            file.headers[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
        assert_eq!(file.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        return;
    }
    assert!(
        page.body.contains("built without the console"),
        "{}",
        page.body
    );
    assert!(page.body.contains("href=\"/admin/login\""), "{}", page.body);
}

/// The console's own refreshes are answered and are not use of the
/// session; a request that changes something is, whatever it says.
#[tokio::test]
async fn a_page_left_open_does_not_keep_its_session_in_use() {
    let site = site("https://rs.example", None);
    site.local_user("erin", Role::NetworkAdmin).await;
    let (cookie, csrf) = site.console_of("erin").await;
    let store = &site.state.tailnet.plugins().store;
    let id = store.list_web_sessions().await.unwrap()[0].id;
    let before = SystemTime::now() - Duration::from_secs(600);
    let validate = ("POST", "/api/v2/tailnet/-/acl/validate");
    for ((method, path), background, counts) in [
        (DEVICES, true, false),
        (("GET", "/admin/api/session"), true, false),
        (DEVICES, false, true),
        (validate, true, true),
    ] {
        store.touch_web_session(id, before).await.unwrap();
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &cookie)
            .header(CSRF_HEADER, &csrf);
        if background {
            req = req.header(BACKGROUND_HEADER, "1");
        }
        let req = req.body(Body::from("{}")).unwrap();
        let res = site.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{method} {path}");
        let seen = store.list_web_sessions().await.unwrap()[0].last_seen;
        assert_eq!(seen > before, counts, "{method} {path}");
    }
}

const DEVICES: (&str, &str) = ("GET", "/api/v2/tailnet/-/devices");

#[tokio::test]
async fn the_console_calls_the_api_as_the_person_signed_in() {
    let site = site("https://rs.example", None);
    let node = site.node_of(1, "laptop", "carol").await;
    let rename = format!("/api/v2/device/{}/name", node.0);
    let rename = ("POST", rename.as_str());
    let erin = site.local_user("erin", Role::ItAdmin).await;
    let (cookie, csrf) = site.console_of("erin").await;

    let (status, seen) = site.call(DEVICES, &cookie, None, None, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    assert_eq!(seen["devices"][0]["hostname"], "laptop");
    let (status, _) = site
        .call(rename, &cookie, Some(&csrf), None, json!({"name": "desk"}))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(site.given_name(node).await, "desk");

    // What the browser sends by itself is not enough to change anything,
    // whatever the endpoint.
    for csrf in [None, Some("cd".repeat(32))] {
        let body = json!({"name": "taken"});
        let (status, why) = site
            .call(rename, &cookie, csrf.as_deref(), None, body)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{why}");
        assert_eq!(why["message"], "the request does not come from the console");
        assert_eq!(site.given_name(node).await, "desk");
    }

    // The role is the one held now, not the one signed in with.
    let net = &site.state.tailnet;
    net.set_user_role(Actor::Admin, erin.id, Role::Auditor)
        .await
        .unwrap();
    let (status, _) = site.call(DEVICES, &cookie, None, None, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = site
        .call(rename, &cookie, Some(&csrf), None, json!({"name": "mine"}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(site.given_name(node).await, "desk");
    net.set_user_role(Actor::Admin, erin.id, Role::Member)
        .await
        .unwrap();
    let (status, _) = site.call(DEVICES, &cookie, None, None, Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_request_with_an_access_token_stands_or_falls_by_it() {
    let site = site("https://rs.example", None);
    site.local_user("erin", Role::Owner).await;
    let (cookie, _) = site.console_of("erin").await;
    let list = async |authorization: &str| {
        let answer = site.call(DEVICES, &cookie, None, Some(authorization), Value::Null);
        answer.await.0
    };
    let token = crate::api::tests::token(&site.state, &["auth_keys:read"], &[]).await;
    // The token may not read devices, and the session does not add to it.
    assert_eq!(
        list(&format!("Bearer {token}")).await,
        StatusCode::FORBIDDEN
    );
    let unknown = format!("Bearer {token}0");
    assert_eq!(list(&unknown).await, StatusCode::UNAUTHORIZED);
    // The password a reverse proxy asked for is not a token: the session
    // counts. On its own it opens nothing.
    let proxy = "Basic b3BzOnNlY3JldA==";
    assert_eq!(list(proxy).await, StatusCode::OK);
    let (status, _) = site.call(DEVICES, "", None, Some(proxy), Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_console_and_the_api_are_turned_off_apart_from_each_other() {
    let on = site("https://rs.example", None);
    on.local_user("erin", Role::Owner).await;
    let (cookie, _) = on.console_of("erin").await;
    let token = crate::api::tests::token(&on.state, &["all:read"], &[]).await;
    let bearer = format!("Bearer {token}");
    let with = |api: bool, web: bool| {
        let mut state = on.state.clone().with_web(web);
        state.api_enabled = api;
        Site {
            app: crate::router(state.clone()),
            state,
        }
    };
    let by_session = async |site: &Site| {
        let answer = site.call(DEVICES, &cookie, None, None, Value::Null);
        answer.await.0
    };
    let by_token = async |site: &Site| {
        let answer = site.call(DEVICES, "", None, Some(&bearer), Value::Null);
        answer.await.0
    };
    let no_api = with(false, true);
    assert_eq!(by_session(&no_api).await, StatusCode::OK);
    assert_eq!(by_token(&no_api).await, StatusCode::NOT_FOUND);
    let no_console = with(true, false);
    assert_eq!(by_session(&no_console).await, StatusCode::UNAUTHORIZED);
    assert_eq!(by_token(&no_console).await, StatusCode::OK);
    let neither = with(false, false);
    assert_eq!(by_session(&neither).await, StatusCode::NOT_FOUND);
    assert_eq!(by_token(&neither).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_console_is_told_what_its_person_may_do() {
    let site = site("https://rs.example", None);
    let may = async |name: &str, role| {
        site.local_user(name, role).await;
        let (cookie, _) = site.console_of(name).await;
        let page = site.session(&cookie).await;
        serde_json::from_str::<Value>(&page.body).unwrap()["may"].clone()
    };
    let reads = json!([
        "read-keys",
        "read-tokens",
        "read-devices",
        "read-routes",
        "read-policy",
        "read-settings",
        "read-dns",
        "read-users",
        "read-audit-log"
    ]);
    assert_eq!(may("ann", Role::Auditor).await, reads);
    let owner = may("olga", Role::Owner).await;
    assert_eq!(owner.as_array().unwrap().len(), 18, "{owner}");
}

#[tokio::test]
async fn a_client_is_asked_to_update_by_those_who_manage_devices() {
    let site = site("https://rs.example", None);
    let node = site.node_of(1, "laptop", "carol").await;
    site.local_user("erin", Role::ItAdmin).await;
    site.local_user("nora", Role::NetworkAdmin).await;
    let path = format!("/admin/api/devices/{}/update", node.0);
    let update = ("POST", path.as_str());

    let (cookie, csrf) = site.console_of("nora").await;
    let (status, _) = site
        .call(update, &cookie, Some(&csrf), None, Value::Null)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (cookie, csrf) = site.console_of("erin").await;
    let (status, why) = site.call(update, &cookie, None, None, Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{why}");
    let (status, why) = site
        .call(update, &cookie, Some(&csrf), None, Value::Null)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let why = why["message"].as_str().unwrap();
    assert!(why.contains("is not connected"), "{why}");
    for missing in ["99", "laptop"] {
        let path = format!("/admin/api/devices/{missing}/update");
        let (status, _) = site
            .call(("POST", &path), &cookie, Some(&csrf), None, Value::Null)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn a_person_makes_an_access_token_of_their_own_in_the_console() {
    let site = site("https://rs.example", None);
    let nora = site.local_user("nora", Role::NetworkAdmin).await;
    site.local_user("ann", Role::Auditor).await;
    let make = ("POST", "/admin/api/tokens");
    let wanted = json!({"description": "laptop", "days": 30});
    let (cookie, csrf) = site.console_of("nora").await;

    let (status, _) = site.call(make, &cookie, None, None, wanted.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for wrong in [
        json!({"days": 0}),
        json!({"days": 91}),
        json!({"description": "x"}),
        json!({"days": 1, "description": "x".repeat(51)}),
    ] {
        let (status, why) = site.call(make, &cookie, Some(&csrf), None, wrong).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{why}");
    }
    let store = &site.state.tailnet.plugins().store;
    assert_eq!(store.list_personal_tokens().await.unwrap(), []);

    let (status, made) = site
        .call(make, &cookie, Some(&csrf), None, wanted.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let bearer = format!("Bearer {}", made["key"].as_str().unwrap());
    // It speaks for the person who made it, and makes no other token.
    let keys = ("GET", "/api/v2/tailnet/-/keys");
    let (status, listed) = site.call(keys, "", None, Some(&bearer), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["keys"][0]["id"], made["id"]);
    assert_eq!(listed["keys"][0]["description"], "laptop");
    assert_eq!(listed["keys"][0]["userId"], nora.id.0.to_string());
    assert!(!listed.to_string().contains(made["key"].as_str().unwrap()));
    let (status, _) = site
        .call(make, "", None, Some(&bearer), wanted.clone())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (cookie, csrf) = site.console_of("ann").await;
    let (status, _) = site.call(make, &cookie, Some(&csrf), None, wanted).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(store.list_personal_tokens().await.unwrap().len(), 1);
}

#[tokio::test]
async fn the_console_is_told_which_dns_settings_the_file_has() {
    let mut site = site("https://rs.example", None);
    let file = crate::config::Config::from_toml(
        "server_url = \"https://rs.example\"\n[dns]\nbase_domain = \"ts.example.com\"\n\
         search_domains = []\n\
         extra_records = [{ name = \"wiki.example.com\", value = \"100.64.0.9\" }]\n\
         [dns.nameservers]\nglobal = [\"9.9.9.9\"]",
    )
    .unwrap();
    site.state.tailnet = rustscale_core::Tailnet::with_config(
        site.state.tailnet.plugins().clone(),
        rustscale_core::CoreConfig {
            base_domain: file.dns.base_domain.clone(),
            dns: file.dns.choices().unwrap(),
            extra_records: file.dns.records().unwrap(),
            ..Default::default()
        },
    );
    site.app = crate::router(site.state.clone());
    assert_eq!(
        site.get("/admin/api/dns", "").await.status,
        StatusCode::UNAUTHORIZED
    );
    site.local_user("ann", Role::Auditor).await;
    let (cookie, _) = site.console_of("ann").await;
    let page = site.get("/admin/api/dns", &cookie).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert_eq!(
        serde_json::from_str::<Value>(&page.body).unwrap(),
        json!({
            "base_domain": "ts.example.com",
            "fixed": ["nameservers", "search_domains"],
            "extra_records": [{"name": "wiki.example.com", "address": "100.64.0.9"}],
        })
    );
}

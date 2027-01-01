//! Signing in to the admin console, and the session a browser then
//! holds.
//!
//! A person signs in at the identity provider that logs devices in, or,
//! on a server without one, with a link an administrator makes on the
//! admin socket (`rustscale web login`). Either way the browser is
//! handed a random token in a cookie, and the store keeps only the
//! token's hash.
//!
//! The session says who the browser acts as. What that person may do is
//! their role at the moment of each request, so nothing here decides
//! it: [`Session`] hands the user to whoever does.
//!
//! Three things keep another site from acting through a signed-in
//! browser. The cookie is `SameSite=Strict`, so the browser does not
//! send it on a request another site started. A request that changes
//! something must carry, in a header, a token derived from the session
//! token, which only a page of this origin can have read. And where the
//! browser says which origin a request comes from, it must be ours.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use axum::extract::{DefaultBodyLimit, Extension, FromRequestParts, Path, Query, State};
use axum::http::header::{self, HeaderMap};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rustscale_core::{ConsoleSignIn, CoreError, SessionUse, Source};
use rustscale_plugin_api::{Identity, LoginPurpose, RegistrationId, WebSession};
use rustscale_secrets::{hash, hex};
use rustscale_types::{NodeId, Role, User, UserId};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::AppState;
use crate::admin::update_refusal;
use crate::api::auth::{Action, Caller, create_personal_token};
use crate::api::{ApiError, ApiJson, ApiResult, allow};
use crate::clients::CameFrom;
use crate::login::{
    Choice, HOW_TO_APPROVE_A_DEVICE, account_of, begin_login, chosen, cookie, escape, failed,
    is_token, message, page, provider_silent, random_token, redirect, same, with_cookie,
};
use crate::tailcfg::format_time;

/// The header a request that changes something carries the anti-forgery
/// token in.
pub(crate) const CSRF_HEADER: &str = "x-rustscale-csrf";
/// The header by which the console says that it reads something again by
/// itself, with nobody asking. It can only shorten a session.
const BACKGROUND_HEADER: &str = "x-rustscale-background";
/// Where the console lives, and where a sign-in ends.
const CONSOLE_PATH: &str = "/admin";
/// How long someone has to finish signing in at the provider.
const LOGIN_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// How long a sign-in link from the admin socket can be used.
pub(crate) const LINK_LIFETIME: Duration = Duration::from_secs(10 * 60);
/// How many sign-ins may be under way at the provider at once. Anyone
/// can start one without a credential, and the table of logins in
/// progress is shared with devices joining and SSH checks, so
/// the console keeps to a small part of it: past this, a new sign-in
/// takes the place of the oldest one still waiting.
const MAX_LOGINS: usize = 1_000;
/// How many of them for browsers at one address. Past this, a new sign-in
/// from there takes the place of the oldest one from there, and leaves
/// everyone else's alone.
const MAX_LOGINS_PER_SOURCE: usize = 100;
/// How many sign-in links may be waiting; the oldest make room.
const MAX_LINKS: usize = 1_000;
/// The link's form posts nothing.
const MAX_FORM_BYTES: usize = 1024;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(CONSOLE_PATH, get(console))
        .route("/admin/", get(console))
        .route("/admin/{*path}", get(console))
        .route("/admin/login", get(login))
        .route(
            "/admin/login/link/{token}",
            get(link_page)
                .post(link_sign_in)
                .layer(DefaultBodyLimit::max(MAX_FORM_BYTES)),
        )
        .route("/admin/logout", post(logout))
        .route("/admin/api/session", get(session))
        .route("/admin/api/devices/{id}/update", post(update_client))
        .route("/admin/api/tokens", post(create_token))
        .route("/admin/api/dns", get(dns))
}

/// A sign-in link made on the admin socket, waiting to be used.
struct Link {
    user: UserId,
    expires: Instant,
}

/// A sign-in at the provider that has not come back.
struct SignIn {
    /// Where it was started, if known.
    source: Option<Source>,
    expires: Instant,
}

/// The sign-ins to the console that are under way: logins at the
/// provider that have not come back, and links that have not been used.
#[derive(Default)]
pub(crate) struct SignIns {
    logins: Mutex<HashMap<RegistrationId, SignIn>>,
    /// By the SHA-256 of the link's token.
    links: Mutex<HashMap<[u8; 32], Link>>,
}

impl std::fmt::Debug for SignIns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIns").finish_non_exhaustive()
    }
}

impl SignIns {
    /// The name for a new sign-in at the provider, remembered as one to
    /// the console. `None` if no random name could be made.
    ///
    /// While fewer than `max` are waiting, and fewer than `per_source`
    /// of them from `source`, the name is new. Past that it is the name
    /// of the oldest one waiting, from `source` if that is where there
    /// are too many: one login is kept per name, so starting a login
    /// under it ends that sign-in too, and the console never holds more
    /// than `max` of the logins in progress.
    fn login_id(
        &self,
        source: Option<Source>,
        max: usize,
        per_source: usize,
    ) -> Option<RegistrationId> {
        let mut logins = self.logins.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        logins.retain(|_, login| login.expires > now);
        let from_there = |login: &SignIn| source.is_some() && login.source == source;
        let too_many_there = logins.values().filter(|l| from_there(l)).count() >= per_source;
        let oldest = logins
            .iter()
            .filter(|(_, login)| !too_many_there || from_there(login))
            .min_by_key(|(_, login)| login.expires)
            .map(|(id, _)| id.clone());
        let id = match oldest {
            Some(oldest) if too_many_there || logins.len() >= max => oldest,
            _ => RegistrationId::from_bytes(rustscale_secrets::random().ok()?),
        };
        let expires = now + LOGIN_LIFETIME;
        logins.insert(id.clone(), SignIn { source, expires });
        Some(id)
    }

    /// Whether the login named `id` is a sign-in to the console that is
    /// still awaited. It is so once.
    pub(crate) fn take_login(&self, id: &RegistrationId) -> bool {
        let mut logins = self.logins.lock().unwrap_or_else(|e| e.into_inner());
        logins
            .remove(id)
            .is_some_and(|login| login.expires > Instant::now())
    }

    /// Make a link token that signs `user` in, once, within
    /// [`LINK_LIFETIME`]. `None` if no random token could be made.
    pub(crate) fn add_link(&self, user: UserId) -> Option<String> {
        let token = random_token()?;
        let mut links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        links.retain(|_, link| link.expires > now);
        if links.len() >= MAX_LINKS
            && let Some(oldest) = links.iter().min_by_key(|(_, l)| l.expires).map(|(k, _)| *k)
        {
            links.remove(&oldest);
        }
        let expires = now + LINK_LIFETIME;
        links.insert(hash(&token), Link { user, expires });
        Some(token)
    }

    /// Who the link with `token` signs in, if it can still be used.
    fn link_user(&self, token: &str) -> Option<UserId> {
        let links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        let link = links.get(&hash(token))?;
        (link.expires > Instant::now()).then_some(link.user)
    }

    /// As [`Self::link_user`], and the link is spent.
    fn take_link(&self, token: &str) -> Option<UserId> {
        let mut links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        let link = links.remove(&hash(token))?;
        (link.expires > Instant::now()).then_some(link.user)
    }
}

/// The address a sign-in link's token is used at.
pub(crate) fn link_url(server_url: &str, token: &str) -> String {
    format!("{server_url}/admin/login/link/{token}")
}

fn is_https(state: &AppState) -> bool {
    state.server_url.starts_with("https://")
}

/// The session cookie's name. Over HTTPS the `__Host-` prefix has the
/// browser refuse the cookie unless this very host set it, over HTTPS,
/// for every path: a neighbouring host or a plain-HTTP page cannot plant
/// one.
fn cookie_name(state: &AppState) -> &'static str {
    match is_https(state) {
        true => "__Host-rs_session",
        false => "rs_session",
    }
}

fn session_cookie(state: &AppState, token: &str, max_age: Duration) -> String {
    let secure = if is_https(state) { "; Secure" } else { "" };
    format!(
        "{}={token}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict{secure}",
        cookie_name(state),
        max_age.as_secs()
    )
}

/// The anti-forgery token of the session with `token`. Derived, so it
/// needs no storing, and one way, so a page that leaks it leaks no
/// session.
fn csrf_of(token: &str) -> String {
    hex(&hash(&format!(
        "rustscale console anti-forgery token\0{token}"
    )))
}

fn token_hash(token: &str) -> [u8; 32] {
    hash(token)
}

/// The origin browsers know this server by, written as they write it
/// in `Origin`: `scheme://host[:port]` in lower case, without the port
/// where it is the scheme's own. `None` for a `server_url` that is not
/// an address of that kind.
fn own_origin(state: &AppState) -> Option<String> {
    let url: axum::http::Uri = state.server_url.parse().ok()?;
    let scheme = url.scheme_str()?.to_ascii_lowercase();
    // The host as the address has it, brackets of an IPv6 address
    // included.
    let host = url.host()?.to_ascii_lowercase();
    let own_port = match scheme.as_str() {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    };
    Some(match url.port_u16() {
        Some(port) if Some(port) != own_port => format!("{scheme}://{host}:{port}"),
        _ => format!("{scheme}://{host}"),
    })
}

/// Whether a request may have been started by a page of another site,
/// going by what the browser says about it. A browser that says nothing
/// is not held to it: the anti-forgery token still is required.
fn from_elsewhere(state: &AppState, headers: &HeaderMap) -> bool {
    let text = |name: &str| headers.get(name).map(|value| value.to_str().unwrap_or(""));
    // With no origin of its own to compare with, the server takes no
    // browser's word that a request is its own.
    let foreign_origin = text("origin").is_some_and(|origin| {
        own_origin(state).is_none_or(|own| !origin.eq_ignore_ascii_case(&own))
    });
    let foreign_site = text("sec-fetch-site").is_some_and(|site| site != "same-origin");
    foreign_origin || foreign_site
}

/// Why a request is not let through as a session's.
#[derive(Debug)]
pub(crate) enum NoSession {
    /// Nobody is signed in with this browser: no cookie, or a session
    /// that has ended.
    SignedOut,
    /// The session is there, but the request does not show that the
    /// console itself made it.
    Forged,
    Failed,
}

#[derive(Debug, Serialize, Deserialize)]
struct Message {
    message: String,
}

impl NoSession {
    fn answer(&self) -> (StatusCode, &'static str) {
        match self {
            NoSession::SignedOut => (StatusCode::UNAUTHORIZED, "not signed in"),
            NoSession::Forged => (
                StatusCode::FORBIDDEN,
                "the request does not come from the console",
            ),
            NoSession::Failed => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "the session could not be read",
            ),
        }
    }
}

impl From<NoSession> for ApiError {
    fn from(refused: NoSession) -> Self {
        let (status, message) = refused.answer();
        ApiError::new(status, message)
    }
}

impl IntoResponse for NoSession {
    fn into_response(self) -> Response {
        let (status, message) = self.answer();
        let body = Json(Message {
            message: message.into(),
        });
        (status, [(header::CACHE_CONTROL, "no-store")], body).into_response()
    }
}

/// A signed-in browser's request: the session and the user it acts as,
/// as they are now. Their role is in `user`; what it allows is for the
/// handler to decide.
///
/// Extracting it from a request that may change something (anything but
/// `GET`, `HEAD` and `OPTIONS`) also checks that the console made the
/// request, so no handler can forget to.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub(crate) session: WebSession,
    pub(crate) user: User,
    /// The anti-forgery token the console sends back with requests that
    /// change something.
    pub(crate) csrf: String,
}

impl Session {
    /// The session `headers` carry, for a request made with `method`.
    pub(crate) async fn of(
        state: &AppState,
        method: &Method,
        headers: &HeaderMap,
    ) -> Result<Self, NoSession> {
        let token = cookie(headers, cookie_name(state))
            .filter(|token| is_token(token))
            .ok_or(NoSession::SignedOut)?;
        let csrf = csrf_of(token);
        let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
        if !safe {
            let sent = headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok());
            if from_elsewhere(state, headers) || !sent.is_some_and(|sent| same(sent, &csrf)) {
                return Err(NoSession::Forged);
            }
        }
        // Nothing is changed by itself: a change is a person's doing.
        let by = match safe && headers.contains_key(BACKGROUND_HEADER) {
            true => SessionUse::Background,
            false => SessionUse::Person,
        };
        match state.tailnet.web_session(&token_hash(token), by).await {
            Ok(Some((session, user))) => Ok(Self {
                session,
                user,
                csrf,
            }),
            Ok(None) => Err(NoSession::SignedOut),
            Err(e) => {
                tracing::error!(error = %e, "reading a console session failed");
                Err(NoSession::Failed)
            }
        }
    }
}

impl FromRequestParts<AppState> for Session {
    type Rejection = NoSession;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, NoSession> {
        Self::of(state, &parts.method, &parts.headers).await
    }
}

fn not_for_members(account: &str) -> Response {
    let body = format!(
        "<p>You are signed in as <strong>{}</strong>, who has no administrative role in \
         this tailnet. The console is for administrators.</p>\
         <p>An administrator can give you a role by running, on the server:</p>\
         <p><code>rustscale users set-role LOGIN ROLE</code></p>",
        escape(account),
    );
    page(StatusCode::FORBIDDEN, "No access to the console", &body)
}

/// Hand this browser a session as `user`, known as `account`, and send
/// it to the console. `how` says in the log which way they signed in.
async fn open_session(
    state: &AppState,
    user: UserId,
    account: &str,
    how: &'static str,
) -> Response {
    let Some(token) = random_token() else {
        return failed();
    };
    match state
        .tailnet
        .open_web_session(user, token_hash(&token))
        .await
    {
        Ok(Some((session, user))) => {
            tracing::info!(session = session.id.0, user = user.id.0, role = %user.role, how,
                "signed in to the console");
            let lifetime = state.tailnet.config().web_session_lifetime;
            with_cookie(
                // 303 so the address that carried the provider's code or
                // the link's token is not kept, and the next request is a
                // plain GET.
                redirect(StatusCode::SEE_OTHER, CONSOLE_PATH),
                &session_cookie(state, &token, lifetime),
            )
        }
        Ok(None) => {
            tracing::info!(
                user = user.0,
                how,
                "console sign-in refused: not an administrator"
            );
            not_for_members(account)
        }
        Err(e) => {
            tracing::error!(error = %e, "opening a console session failed");
            failed()
        }
    }
}

/// The provider says who signed in for the console.
pub(crate) async fn signed_in(state: &AppState, identity: Identity) -> Response {
    let account = account_of(&identity);
    match state.tailnet.console_sign_in(identity).await {
        Ok(ConsoleSignIn::Administrator(user)) => {
            open_session(state, user.id, &account, "provider").await
        }
        Ok(ConsoleSignIn::NotAdministrator) => {
            tracing::info!("console sign-in refused: not an administrator");
            not_for_members(&account)
        }
        Err(CoreError::ProviderSilent) => provider_silent(),
        Err(e) => {
            tracing::error!(error = %e, "a console sign-in failed");
            failed()
        }
    }
}

/// What the console's page may do: load its own scripts and styles and
/// talk to this server, and nothing else. No inline script, no other
/// host, no framing.
const CONSOLE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; \
     frame-ancestors 'none'; base-uri 'none'";

fn console_file(file: rustscale_web_ui_file::File, page: bool) -> Response {
    let cache = match file.immutable {
        true => "public, max-age=31536000, immutable",
        false => "no-store",
    };
    let mut response = (
        [
            (header::CONTENT_TYPE, file.content_type),
            (header::CACHE_CONTROL, cache),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        file.bytes,
    )
        .into_response();
    if page {
        let headers = response.headers_mut();
        let fixed = header::HeaderValue::from_static;
        headers.insert(header::CONTENT_SECURITY_POLICY, fixed(CONSOLE_CSP));
        headers.insert(header::X_FRAME_OPTIONS, fixed("DENY"));
        // Not `no-referrer`: under it a browser names the origin of the
        // console's own requests as `null`, and they would be refused.
        headers.insert(header::REFERRER_POLICY, fixed("same-origin"));
    }
    response
}

/// The console's files, where this build has them.
#[cfg(feature = "web-ui")]
mod rustscale_web_ui_file {
    pub(super) use rustscale_web_ui::{File, file, index};
}

/// A build without the console's pages has no files.
#[cfg(not(feature = "web-ui"))]
mod rustscale_web_ui_file {
    #[derive(Debug, Clone, Copy)]
    pub(super) struct File {
        pub(super) bytes: &'static [u8],
        pub(super) content_type: &'static str,
        pub(super) immutable: bool,
    }

    pub(super) fn file(_: &str) -> Option<File> {
        None
    }

    pub(super) fn index() -> Option<File> {
        None
    }
}

/// `GET /admin` and everything under it that no other route takes: the
/// console's files, and its page for every address that is not a file,
/// since the console's pages are addresses its script reads.
///
/// Clients also send people here whose device waits for approval, so the
/// page says how a device is approved to whoever is not signed in.
async fn console(path: Option<Path<String>>) -> Response {
    let path = path.map(|Path(path)| path).unwrap_or_default();
    // An address of the API that does not exist is not a page.
    if path == "api" || path.starts_with("api/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !path.is_empty()
        && let Some(file) = rustscale_web_ui_file::file(&path)
    {
        return console_file(file, path.ends_with(".html"));
    }
    // A file that is gone, such as a script of an earlier version, is
    // not answered with the page: a browser would try to run it.
    if path.starts_with("assets/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    match rustscale_web_ui_file::index() {
        Some(page) => console_file(page, true),
        None => {
            let body = format!(
                "<p>This rustscale was built without the console's pages. To include them, \
                 run <code>npm ci &amp;&amp; npm run build</code> in <code>web/</code> and build \
                 rustscale again.</p>\
                 <p>Signing in works all the same: <a href=\"/admin/login\">Sign in</a></p>\
                 <h2>Device approval</h2>{HOW_TO_APPROVE_A_DEVICE}"
            );
            page(StatusCode::OK, "Admin console", &body)
        }
    }
}

/// `GET /admin/login`: sign in at the identity provider, or say how to
/// sign in without one.
async fn login(
    State(state): State<AppState>,
    Extension(CameFrom(source)): Extension<CameFrom>,
    Query(choice): Query<Choice>,
) -> Response {
    let providers = &state.tailnet.plugins().interactive;
    if providers.is_empty() {
        let body = "<p>This server has no identity provider to sign in with. An \
                    administrator can make a sign-in link, valid once and for ten minutes, by \
                    running on the server:</p>\
                    <p><code>rustscale web login --user LOGIN</code></p>";
        return page(StatusCode::OK, "Sign in to the console", body);
    }
    let provider = match chosen(providers, &choice) {
        Ok(provider) => provider,
        Err(ask) => return ask,
    };
    let Some(id) = (state.console).login_id(source, MAX_LOGINS, MAX_LOGINS_PER_SOURCE) else {
        return failed();
    };
    // Who the person is matters here, as when a device joins; a session
    // the provider already has with this browser will do.
    begin_login(&state, provider, &id, LoginPurpose::Join).await
}

fn link_gone() -> Response {
    message(
        StatusCode::NOT_FOUND,
        "Sign-in link expired",
        "This sign-in link is no longer valid: it works once, for ten minutes. Ask for a new one.",
    )
}

/// `GET /admin/login/link/{token}`: show who the link signs in.
///
/// Opening the link signs nobody in: mail scanners and link previews
/// open links too, and would spend it. The button does.
async fn link_page(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let Some(user) = Some(&token)
        .filter(|token| is_token(token))
        .and_then(|token| state.console.link_user(token))
    else {
        return link_gone();
    };
    let store = &state.tailnet.plugins().store;
    let name = match store.get_user(user).await {
        Ok(Some(user)) => match state.tailnet.login_name(&user).await {
            Ok(name) => name,
            Err(_) => return failed(),
        },
        Ok(None) => return link_gone(),
        Err(_) => return failed(),
    };
    let body = format!(
        "<p>This link signs this browser in to the console as <strong>{}</strong>. It works \
         once.</p><form method=\"post\"><button type=\"submit\">Sign in</button></form>",
        escape(&name),
    );
    page(StatusCode::OK, "Sign in to the console", &body)
}

/// `POST /admin/login/link/{token}`: spend the link.
async fn link_sign_in(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let Some(user) = Some(&token)
        .filter(|token| is_token(token))
        .and_then(|token| state.console.take_link(token))
    else {
        return link_gone();
    };
    let account = format!("user {}", user.0);
    open_session(&state, user, &account, "link").await
}

/// What the console is told about the session it runs in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub user: SessionUser,
    /// What the user's role lets them do now, so that the console offers
    /// nothing the server would refuse. The server asks again each time.
    pub may: Vec<Action>,
    /// Sent back in the `x-rustscale-csrf` header of every request that
    /// changes something.
    pub csrf: String,
    /// When the session ends if it is not ended sooner, in RFC 3339.
    pub expires: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionUser {
    pub id: u64,
    /// What the user is known by in the policy and to peers.
    pub login: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture_url: Option<String>,
    pub role: Role,
}

/// `GET /admin/api/session`: who is signed in with this browser.
async fn session(State(state): State<AppState>, session: Session) -> Response {
    let login = match state.tailnet.login_name(&session.user).await {
        Ok(login) => login,
        Err(e) => {
            tracing::error!(error = %e, "naming a signed-in user failed");
            return NoSession::Failed.into_response();
        }
    };
    let caller = Caller::User {
        id: session.user.id,
        role: session.user.role,
    };
    let info = SessionInfo {
        may: (Action::ALL.into_iter())
            .filter(|action| caller.may(*action))
            .collect(),
        user: SessionUser {
            id: session.user.id.0,
            login,
            display_name: session.user.display_name,
            email: session.user.email,
            picture_url: session.user.profile_pic_url,
            role: session.user.role,
        },
        csrf: session.csrf,
        expires: format_time(session.session.expires_at),
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(info)).into_response()
}

/// `POST /admin/api/devices/{id}/update`: ask the device's Tailscale
/// client to update itself. Answers 204 once the client has started;
/// the version the device reports later says whether it worked. This is
/// here because Tailscale's API has no such request.
async fn update_client(
    State(state): State<AppState>,
    session: Session,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let caller = Caller::User {
        id: session.user.id,
        role: session.user.role,
    };
    allow(&caller, Action::WriteDevices)?;
    let missing = || ApiError::not_found("device");
    let id = NodeId(id.parse().map_err(|_| missing())?);
    let node = state.tailnet.plugins().store.get_node(id).await?;
    let node = node.ok_or_else(missing)?;
    let outcome = state.tailnet.update_client(id).await?;
    if let Some((status, why)) = update_refusal(&node, outcome.ok_or_else(missing)?) {
        return Err(ApiError::new(status, why));
    }
    tracing::info!(node = id.0, by = ?caller.actor(), "client update started from the console");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct CreateToken {
    #[serde(default)]
    description: String,
    days: u64,
}

#[derive(Debug, Serialize)]
struct CreatedToken {
    id: String,
    /// The token itself, in this answer only.
    key: String,
    expires: String,
}

/// `POST /admin/api/tokens`: a personal access token of the API for the
/// person signed in, never for another. This is here because on
/// Tailscale too only the console makes one: a token cannot make itself
/// a successor.
async fn create_token(
    State(state): State<AppState>,
    session: Session,
    ApiJson(request): ApiJson<CreateToken>,
) -> ApiResult<Response> {
    let caller = Caller::User {
        id: session.user.id,
        role: session.user.role,
    };
    allow(&caller, Action::WriteTokens)?;
    let (key, token) = create_personal_token(
        &state.tailnet,
        caller.actor(),
        session.user.id,
        request.description,
        request.days,
        SystemTime::now(),
    )
    .await?;
    let created = CreatedToken {
        id: token.prefix,
        key,
        expires: format_time(token.expires_at),
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(created)).into_response())
}

/// What the console shows next to the DNS settings of the API.
#[derive(Debug, Serialize)]
struct DnsSurroundings {
    base_domain: String,
    /// The settings the configuration file has, which cannot be changed.
    fixed: Vec<&'static str>,
    extra_records: Vec<ExtraRecord>,
}

#[derive(Debug, Serialize)]
struct ExtraRecord {
    name: String,
    address: std::net::IpAddr,
}

/// `GET /admin/api/dns`: what there is to know about DNS besides the
/// settings themselves. This is here because Tailscale's API has no
/// place for it.
async fn dns(State(state): State<AppState>, session: Session) -> ApiResult<Response> {
    let caller = Caller::User {
        id: session.user.id,
        role: session.user.role,
    };
    allow(&caller, Action::ReadDns)?;
    let config = state.tailnet.config();
    let file = &config.dns;
    let fixed = [
        ("magic_dns", file.magic_dns.is_some()),
        ("nameservers", file.nameservers.is_some()),
        ("override_local_dns", file.override_local_dns.is_some()),
        ("split", file.split.is_some()),
        ("search_domains", file.search_domains.is_some()),
    ];
    let records = state.tailnet.extra_records().into_iter();
    let known = DnsSurroundings {
        base_domain: config.base_domain.clone(),
        fixed: (fixed.into_iter())
            .filter_map(|(name, fixed)| fixed.then_some(name))
            .collect(),
        extra_records: records
            .map(|record| ExtraRecord {
                name: record.name,
                address: record.addr,
            })
            .collect(),
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(known)).into_response())
}

/// `POST /admin/logout`: end this browser's session.
async fn logout(State(state): State<AppState>, session: Session) -> Response {
    if let Err(e) = state.tailnet.close_web_session(session.session.id).await {
        tracing::error!(error = %e, "closing a console session failed");
        return NoSession::Failed.into_response();
    }
    tracing::info!(
        session = session.session.id.0,
        user = session.user.id.0,
        "signed out of the console"
    );
    with_cookie(
        StatusCode::NO_CONTENT.into_response(),
        &session_cookie(&state, "", Duration::ZERO),
    )
}

#[cfg(test)]
mod tests;

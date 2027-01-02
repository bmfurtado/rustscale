//! The pages a user's browser visits to log a device in, or to confirm
//! an SSH connection.
//!
//! `tailscale up` prints `<server_url>/register/<id>`. With an identity
//! provider configured, that page sends the browser to the provider; the
//! provider sends it back to its callback address, `/oidc/callback` or
//! `/login/<name>/callback`; and a confirmation page asks the now
//! signed-in user whether to add the device. With several providers the
//! user first chooses one. Without a provider, the page shows the command
//! an administrator runs instead.
//!
//! The registration id in the URL is known to the device being added, so
//! it authorises nothing by itself. What ties the steps together is the
//! browser: cookies set here are required at the callback and to confirm.
//! The confirmation step exists because the person who logs in may not
//! be the person who ran `tailscale up`: an attacker can send someone a
//! login link for the attacker's own device.
//!
//! The same steps answer an SSH connection held under a `check` rule,
//! from `<server_url>/ssh/check/<id>`: sign in, then confirm the
//! connection. Here the link may come from someone using a device of the
//! person's own.

mod progress;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path, Query, RawForm, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Form, Router};
use base64::Engine;
use rustscale_core::{Approval, CoreError, PendingRegistration, PendingSshCheck, SshCheckDecision};
use rustscale_plugin_api::{
    Identity, InteractiveAuth, LoginAnswer, LoginOutcome, LoginPurpose, LoginRequest, PluginError,
    RegistrationId,
};
use rustscale_secrets::{hash, matches};
use serde::Deserialize;
use tokio::time::Instant;

use self::progress::{LOGIN_LIFETIME, Login, Refused};
use crate::AppState;

pub(crate) use self::progress::LoginsInProgress;

/// The provider set up in the `[oidc]` section. Its callback address is
/// the one Headscale uses, so that a provider set up for Headscale needs
/// no change.
pub(crate) const OIDC: &str = "oidc";
const OIDC_CALLBACK_PATH: &str = "/oidc/callback";
/// The largest answer of a provider that is read. A SAML response with
/// its certificates and many groups takes some tens of kilobytes.
const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// The field an answer is posted in when this server's own page posts it
/// again (see [`send_again`]). Encoding an encoded form once more takes
/// up to three times the room.
const AGAIN_FIELD: &str = "rs_answer";
const MAX_AGAIN_BYTES: usize = 3 * MAX_ANSWER_BYTES + 1024;
/// A signed-in user has this long to confirm the device.
const CONFIRM_LIFETIME: Duration = Duration::from_secs(10 * 60);
const MAX_CONFIRMATIONS: usize = 10_000;
/// The confirmation form posts one token.
const MAX_FORM_BYTES: usize = 4096;
/// Characters of a state or registration id used to name its cookie, so
/// several logins in one browser do not overwrite each other.
const COOKIE_SUFFIX_LEN: usize = 16;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/register/{id}", get(start))
        .route("/ssh/check/{id}", get(ssh_check))
        .route(
            "/ssh/check/{id}/confirm",
            get(ssh_check_confirm_page)
                .post(ssh_check_confirm)
                .layer(DefaultBodyLimit::max(MAX_FORM_BYTES)),
        )
        .route(
            OIDC_CALLBACK_PATH,
            get(oidc_callback)
                .post(oidc_callback)
                .layer(DefaultBodyLimit::max(MAX_AGAIN_BYTES)),
        )
        .route(
            "/login/{provider}/callback",
            get(provider_callback)
                .post(provider_callback)
                .layer(DefaultBodyLimit::max(MAX_AGAIN_BYTES)),
        )
        .route(
            "/register/{id}/confirm",
            get(confirm_page)
                .post(confirm)
                .layer(DefaultBodyLimit::max(MAX_FORM_BYTES)),
        )
}

/// The page clients name to a person whose device waits for approval, on
/// a server whose console is turned off. With the console on, the
/// console has that address and says the same there.
pub(crate) fn device_approval_routes() -> Router<AppState> {
    Router::new().route("/admin", get(device_approval_page))
}

/// Where the login provider called `name` sends browsers back to.
fn callback_path(name: &str) -> String {
    match name {
        OIDC => OIDC_CALLBACK_PATH.to_owned(),
        name => format!("/login/{name}/callback"),
    }
}

/// Whether a login provider can be called `name`, which is part of its
/// callback address.
pub(crate) fn is_provider_name(name: &str) -> bool {
    let plain = |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-');
    !name.is_empty() && name.bytes().all(plain)
}

/// Whether these login providers can be served side by side: each needs a
/// callback address, and so a name, of its own.
pub(crate) fn check_providers(
    server_url: &str,
    providers: &[Arc<dyn InteractiveAuth>],
) -> anyhow::Result<()> {
    if providers.is_empty() {
        return Ok(());
    }
    let address: Option<axum::http::Uri> = server_url.parse().ok();
    let usable = address.is_some_and(|url| {
        matches!(url.scheme_str(), Some("http" | "https")) && url.host().is_some()
    });
    anyhow::ensure!(
        usable,
        "server_url = {server_url:?} is not an http or https address, so no login provider could \
         send people back to it"
    );
    let mut names = std::collections::HashSet::new();
    for provider in providers {
        let name = provider.name();
        anyhow::ensure!(
            is_provider_name(name),
            "a login provider is called {name:?}; a name has only lower-case letters, digits \
             and `-`"
        );
        anyhow::ensure!(
            names.insert(name),
            "two login providers are called {name:?}"
        );
    }
    Ok(())
}

/// The login URL handed to a client for a pending registration.
pub(crate) fn register_url(server_url: &str, id: &RegistrationId) -> String {
    format!("{server_url}/register/{id}")
}

/// The page a person is sent to when an SSH connection of theirs needs a
/// check.
pub(crate) fn ssh_check_url(server_url: &str, id: &RegistrationId) -> String {
    format!("{server_url}/ssh/check/{id}")
}

/// The registration a client's `Followup` URL refers to, if it is one of
/// ours. Anything else is treated as no follow-up.
pub(crate) fn registration_in_url(url: &str) -> Option<RegistrationId> {
    let (_, id) = url.rsplit_once("/register/")?;
    RegistrationId::parse(id)
}

/// A user who has logged in and is looking at the confirmation page.
struct Confirmation {
    /// SHA-256 of the cookie only that user's browser holds.
    cookie_hash: [u8; 32],
    csrf: String,
    identity: Identity,
    expires: Instant,
}

/// Logins waiting for the user's confirmation, by registration.
#[derive(Default)]
pub(crate) struct Confirmations(Mutex<HashMap<RegistrationId, Confirmation>>);

impl std::fmt::Debug for Confirmations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Confirmations").finish_non_exhaustive()
    }
}

impl Confirmations {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<RegistrationId, Confirmation>> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, c| c.expires > now);
        map
    }
}

pub(crate) fn random_token() -> Option<String> {
    rustscale_secrets::random_token().ok()
}

pub(crate) fn same(a: &str, b: &str) -> bool {
    matches(a, &hash(b))
}

pub(crate) fn is_token(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn login_cookie_name(state: &str) -> String {
    format!("rs_login_{}", &state[..COOKIE_SUFFIX_LEN])
}

fn confirm_cookie_name(id: &RegistrationId) -> String {
    format!("rs_confirm_{}", &id.as_str()[..COOKIE_SUFFIX_LEN])
}

pub(crate) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
}

/// A `Set-Cookie` value. The cookie is unreadable to scripts, sent only
/// under `path`, and not sent on cross-site subrequests or form posts.
/// `Lax` rather than `Strict` because the provider's redirect back to us
/// is a cross-site navigation that must carry it.
fn set_cookie(state: &AppState, name: &str, value: &str, path: &str, max_age: Duration) -> String {
    let secure = if state.server_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{name}={value}; Path={path}; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
        max_age.as_secs()
    )
}

fn clear_cookie(state: &AppState, name: &str, path: &str) -> String {
    set_cookie(state, name, "", path, Duration::ZERO)
}

pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// What `/admin` says to the person whose device waits for approval:
/// `tailscale up` prints this server's address followed by `/admin`.
/// Says how an administrator approves the device. Shown whether or not
/// new devices wait: an administrator can take any device's approval
/// back, and its client then names this address too. It says nothing
/// about any device.
pub(crate) const HOW_TO_APPROVE_A_DEVICE: &str = "<p>A device that shows this address has \
     joined, and waits for an administrator to approve it. Until then it cannot reach other \
     devices.</p>\
     <p>An administrator approves it on the server:</p>\
     <p><code>rustscale nodes list --approved false</code><br>\
     <code>rustscale nodes approve --identifier ID</code></p>\
     <p>The device starts working as soon as it is approved. \
     Nobody has to log in on it again.</p>";

async fn device_approval_page() -> Response {
    page(StatusCode::OK, "Device approval", HOW_TO_APPROVE_A_DEVICE)
}

/// An HTML page. `body` must already be escaped. No page may be framed,
/// cached, or load anything: the confirmation page carries a token.
pub(crate) fn page(status: StatusCode, title: &str, body: &str) -> Response {
    page_running(status, title, body, "")
}

/// As [`page`], and it runs `script`, and no other script.
fn page_running(status: StatusCode, title: &str, body: &str, script: &'static str) -> Response {
    let (script, may_run) = match script {
        "" => (String::new(), String::new()),
        script => (
            format!("<script>{script}</script>"),
            format!(
                " script-src 'sha256-{}';",
                base64::engine::general_purpose::STANDARD.encode(hash(script))
            ),
        ),
    };
    let html = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title} - rustscale</title><style>\
         body{{font-family:system-ui,sans-serif;max-width:34rem;margin:4rem auto;padding:0 1rem;\
         line-height:1.5;color:#1c1c1c}}h1{{font-size:1.4rem}}\
         dl{{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1rem}}\
         dt{{color:#555}}dd{{margin:0;overflow-wrap:anywhere}}\
         code{{background:#f1f1f1;padding:.15rem .3rem;border-radius:.2rem;overflow-wrap:anywhere}}\
         button{{font:inherit;padding:.5rem 1.2rem;cursor:pointer}}\
         </style></head><body><h1>{title}</h1>{body}{script}</body></html>\n",
        title = escape(title),
    );
    let headers = [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CACHE_CONTROL, "no-store"),
        (
            header::CONTENT_SECURITY_POLICY,
            &format!(
                "default-src 'none';{may_run} style-src 'unsafe-inline'; form-action 'self'; \
                 frame-ancestors 'none'; base-uri 'none'"
            ),
        ),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ];
    (status, headers, html).into_response()
}

pub(crate) fn message(status: StatusCode, title: &str, text: &str) -> Response {
    page(status, title, &format!("<p>{}</p>", escape(text)))
}

fn expired() -> Response {
    message(
        StatusCode::NOT_FOUND,
        "Login link expired",
        "This login link is no longer valid. Run \"tailscale up\" on your device again to get a new one.",
    )
}

pub(crate) fn failed() -> Response {
    message(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Something went wrong",
        "The login could not be completed. Try again from your device.",
    )
}

/// The provider could not be asked for something the login needed.
pub(crate) fn provider_silent() -> Response {
    message(
        StatusCode::SERVICE_UNAVAILABLE,
        "Try again later",
        &CoreError::ProviderSilent.to_string(),
    )
}

/// The provider does not answer, so nobody can be sent there to log in.
fn provider_down(title: &str) -> Response {
    message(
        StatusCode::SERVICE_UNAVAILABLE,
        "Try again later",
        &format!(
            "{title} does not answer, so nobody can log in through it now. \
             Try again in a few minutes."
        ),
    )
}

pub(crate) fn with_cookie(mut response: Response, cookie: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

pub(crate) fn redirect(status: StatusCode, to: &str) -> Response {
    let no_store = (
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-store"),
    );
    match HeaderValue::from_str(to) {
        Ok(location) => (status, [(header::LOCATION, location), no_store]).into_response(),
        Err(_) => failed(),
    }
}

fn device_details(device: &PendingRegistration) -> String {
    let os = if device.os.is_empty() {
        "unknown"
    } else {
        &device.os
    };
    // Whoever approves the device gives it these, so they are shown
    // what it asks for.
    let tags = if device.request_tags.is_empty() && !device.request_tags_cut {
        String::new()
    } else {
        let tags: Vec<&str> = device.request_tags.iter().map(String::as_str).collect();
        // Asking for more than is kept is refused whoever approves.
        let cut = if device.request_tags_cut {
            " and more: too many or too long, so this device will be refused"
        } else {
            ""
        };
        format!(
            "<dt>Tags it asks for</dt><dd>{}{cut}</dd>",
            escape(&tags.join(", "))
        )
    };
    format!(
        "<dl><dt>Device</dt><dd>{}</dd><dt>Operating system</dt><dd>{}</dd>\
         <dt>Machine key</dt><dd><code>{}</code></dd>{tags}</dl>",
        escape(&device.hostname),
        escape(os),
        escape(&device.machine_key.to_string()),
    )
}

/// Which provider the person chose, where there are several.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Choice {
    provider: Option<String>,
}

/// The provider to sign in with: the only one, or the one the person
/// `chose`. Where that is still open, the page that asks them.
///
/// The page names the providers in the order they are set up in. Its
/// links lead to the address it was asked for, which starts the login.
pub(crate) fn chosen<'a>(
    providers: &'a [Arc<dyn InteractiveAuth>],
    choice: &Choice,
) -> Result<&'a Arc<dyn InteractiveAuth>, Response> {
    if let [only] = providers {
        return Ok(only);
    }
    let chosen = choice.provider.as_deref();
    if let Some(provider) = providers.iter().find(|p| Some(p.name()) == chosen) {
        return Ok(provider);
    }
    let links: String = (providers.iter())
        .map(|provider| {
            format!(
                "<p><a href=\"?provider={}\">Sign in with {}</a></p>",
                escape(provider.name()),
                escape(provider.title()),
            )
        })
        .collect();
    let body = format!("<p>Choose where you have your account:</p>{links}");
    Err(page(StatusCode::OK, "Sign in", &body))
}

/// `GET /register/{id}`: where `tailscale up` sends the user.
async fn start(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(choice): Query<Choice>,
) -> Response {
    let Some(id) = RegistrationId::parse(&id) else {
        return expired();
    };
    let Some(device) = state.tailnet.pending_registration(&id) else {
        return expired();
    };
    let providers = &state.tailnet.plugins().interactive;
    if providers.is_empty() {
        let body = format!(
            "<p>This device is waiting for an administrator to approve it:</p>{}\
             <p>An administrator can add it by running, on the server:</p>\
             <p><code>rustscale nodes register --user USERNAME --key {id}</code></p>",
            device_details(&device),
        );
        return page(StatusCode::OK, "Device registration", &body);
    }
    match chosen(providers, &choice) {
        Ok(provider) => begin_login(&state, provider, &id, LoginPurpose::Join).await,
        Err(ask) => ask,
    }
}

fn ssh_check_gone() -> Response {
    message(
        StatusCode::NOT_FOUND,
        "Link expired",
        "This link is no longer valid. Connect again to get a new one.",
    )
}

fn ssh_check_details(check: &PendingSshCheck) -> String {
    format!(
        "<dl><dt>From</dt><dd>{}</dd><dt>To</dt><dd>{}</dd><dt>Logging in as</dt><dd>{}</dd>\
         <dt>Letting it in covers</dt><dd>{}</dd></dl>",
        escape(&check.source.short_name()),
        escape(&check.destination.short_name()),
        escape(&check.local_user),
        escape(&crate::admin::approval_covers(check)),
    )
}

/// The waiting SSH check `id` names, or the page to show instead.
async fn pending_ssh_check(state: &AppState, id: &str) -> Result<PendingSshCheck, Response> {
    let Some(id) = RegistrationId::parse(id) else {
        return Err(ssh_check_gone());
    };
    match state.tailnet.pending_ssh_check(&id).await {
        Ok(Some(check)) => Ok(check),
        Ok(None) => Err(ssh_check_gone()),
        Err(e) => {
            tracing::error!(error = %e, "reading an SSH check failed");
            Err(failed())
        }
    }
}

/// `GET /ssh/check/{id}`: where a device's SSH server sends the person
/// whose connection it holds under a check rule.
///
/// A user who logs in through an identity provider is sent there to
/// sign in again: to the one that knows them, whichever others there
/// are. A user the administrator created, or one of a provider that is
/// no longer set up, has nowhere to sign in, and is shown what to ask an
/// administrator for.
async fn ssh_check(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let check = match pending_ssh_check(&state, &id).await {
        Ok(check) => check,
        Err(page) => return page,
    };
    let provider = state
        .tailnet
        .plugins()
        .interactive
        .iter()
        .find(|provider| provider.vouches_for(&check.user.provider));
    let Some(provider) = provider else {
        let body = format!(
            "<p>An SSH connection is waiting for an administrator to confirm who is behind \
             it:</p>{}<p>An administrator can let it in by running, on the server:</p>\
             <p><code>rustscale ssh-checks approve {}</code></p>",
            ssh_check_details(&check),
            check.id,
        );
        return page(StatusCode::OK, "SSH connection check", &body);
    };
    // A check asks whether the person is there now: a session the
    // provider still has with this browser does not say so.
    begin_login(&state, provider, &check.id, LoginPurpose::ProveNow).await
}

/// Send the browser to the identity provider to sign in for `id`.
pub(crate) async fn begin_login(
    state: &AppState,
    provider: &Arc<dyn InteractiveAuth>,
    id: &RegistrationId,
    purpose: LoginPurpose,
) -> Response {
    let (Some(login_state), Some(browser_secret)) = (random_token(), random_token()) else {
        return failed();
    };
    let ctx = state.tailnet.ctx();
    let path = callback_path(provider.name());
    let request = LoginRequest {
        state: login_state,
        callback_url: format!("{}{path}", state.server_url),
        purpose,
        started: ctx.now(),
    };
    let start = match provider.begin(&ctx, &request).await {
        Ok(start) => start,
        // The provider could not be asked, and nothing has begun.
        Err(PluginError::Unavailable { source, .. }) => {
            tracing::warn!(provider = provider.name(), error = %source, "a login could not start");
            return provider_down(provider.title());
        }
        Err(e) => {
            tracing::error!(provider = provider.name(), error = %e, "starting a login failed");
            return failed();
        }
    };
    let cookie = set_cookie(
        state,
        &login_cookie_name(&request.state),
        &browser_secret,
        &path,
        LOGIN_LIFETIME,
    );
    let login = Login {
        registration: id.clone(),
        provider: Arc::clone(provider),
        request,
        kept: start.kept,
    };
    if !state.logging_in.add(login, &browser_secret) {
        tracing::warn!("too many logins are in progress; refusing a new one");
        return too_many_logins();
    }
    with_cookie(redirect(StatusCode::FOUND, &start.url), &cookie)
}

fn too_many_logins() -> Response {
    message(
        StatusCode::SERVICE_UNAVAILABLE,
        "Try again later",
        "Too many logins are in progress. Try again in a few minutes.",
    )
}

/// The names and values of a query or a form, decoded.
fn parameters(encoded: &[u8]) -> Vec<(String, String)> {
    form_urlencoded::parse(encoded).into_owned().collect()
}

/// Has the browser post the provider's answer again, from a page of this
/// server.
///
/// A form that another site posts comes without this server's cookies
/// (`SameSite=Lax`), which are what tells the browser that started the
/// login from any other. Posted from here, it comes with them. The
/// alternative, a cookie that is sent whichever site posts, would be sent
/// to every form another site cares to post here.
///
/// The answer goes into one field as it came. Nothing of it is judged
/// yet, and the login stays open for it.
fn send_again(encoded: &[u8]) -> Response {
    let body = format!(
        "<form method=\"post\"><input type=\"hidden\" name=\"{AGAIN_FIELD}\" value=\"{}\">\
         <p>You are being signed in. If nothing happens, continue here:</p>\
         <button type=\"submit\">Continue</button></form>",
        escape(&String::from_utf8_lossy(encoded)),
    );
    page_running(
        StatusCode::OK,
        "Signing in",
        &body,
        "document.forms[0].submit()",
    )
}

/// The callback of the provider set up in the `[oidc]` section.
async fn oidc_callback(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    RawForm(encoded): RawForm,
) -> Response {
    callback(&state, OIDC, &method, &headers, &encoded).await
}

/// The callback of any other provider.
async fn provider_callback(
    State(state): State<AppState>,
    Path(name): Path<String>,
    method: Method,
    headers: HeaderMap,
    RawForm(encoded): RawForm,
) -> Response {
    // Each provider has one address.
    if name == OIDC {
        return StatusCode::NOT_FOUND.into_response();
    }
    callback(&state, &name, &method, &headers, &encoded).await
}

/// The answer of the identity provider called `name`: the query of a
/// `GET`, or the form of a `POST`.
async fn callback(
    state: &AppState,
    name: &str,
    method: &Method,
    headers: &HeaderMap,
    encoded: &[u8],
) -> Response {
    let providers = &state.tailnet.plugins().interactive;
    let Some(provider) = providers.iter().find(|p| p.name() == name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut answer = parameters(encoded);
    // Only this server's page sends the one field; a query has none.
    let again = match answer.as_slice() {
        [(field, value)] if method == Method::POST && field == AGAIN_FIELD => Some(value.clone()),
        _ => None,
    };
    let encoded = again.as_ref().map_or(encoded, |value| value.as_bytes());
    if encoded.len() > MAX_ANSWER_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    if again.is_some() {
        answer = parameters(encoded);
    }
    let field = provider.state_parameter();
    let mut states = answer.iter().filter(|(name, _)| name == field);
    let login_state = match (states.next(), states.next()) {
        // Also what makes slicing the state for the cookie name safe.
        (Some((_, value)), None) if is_token(value) => value.clone(),
        _ => {
            return message(
                StatusCode::BAD_REQUEST,
                "Login failed",
                "This is not a valid login response. Start again from your device.",
            );
        }
    };
    let cookie_name = login_cookie_name(&login_state);
    let browser_secret = cookie(headers, &cookie_name);
    if method == Method::POST
        && again.is_none()
        && browser_secret.is_none()
        && state.logging_in.waits(name, &login_state)
    {
        return send_again(encoded);
    }
    let spent_cookie = clear_cookie(state, &cookie_name, &callback_path(name));
    let refuse = |reason: &str| {
        with_cookie(
            message(StatusCode::FORBIDDEN, "Login failed", reason),
            &spent_cookie,
        )
    };
    let login = match state.logging_in.take(name, &login_state, browser_secret) {
        Ok(login) => login,
        Err(Refused::Unknown) => {
            return refuse("This login link is no longer valid. Start again from your device.");
        }
        Err(Refused::AnotherBrowser) => {
            return refuse(
                "This login was started in another browser. Start again from your device.",
            );
        }
    };
    let id = login.registration;
    let answer = LoginAnswer {
        login: login.request,
        kept: login.kept,
        parameters: answer,
    };
    let ctx = state.tailnet.ctx();
    let identity = match provider.finish(&ctx, answer).await {
        Ok(LoginOutcome::Authenticated(identity)) => identity,
        Ok(LoginOutcome::Denied { reason }) => {
            tracing::info!(provider = name, registration = ?id, request = %ctx.request(), %reason,
                "login refused");
            return refuse(&reason);
        }
        Err(e) => {
            tracing::error!(provider = name, error = %e, "finishing a login failed");
            return with_cookie(failed(), &spent_cookie);
        }
    };
    // One provider must not sign people in as the users of another.
    if !provider.vouches_for(&identity.profile.identity) {
        tracing::error!(provider = name, identity = %identity.profile.identity,
            "login provider named a user that is not one of its own");
        return with_cookie(failed(), &spent_cookie);
    }
    // A sign-in to the admin console ends here: there is no device or
    // connection to confirm, and the session goes to the browser that
    // started the login, which the provider has just checked.
    if state.console.take_login(&id) {
        return with_cookie(crate::web::signed_in(state, identity).await, &spent_cookie);
    }
    // The login was for a device asking to join, or for an SSH
    // connection waiting for a check.
    let confirm_path = if state.tailnet.pending_registration(&id).is_some() {
        format!("/register/{id}/confirm")
    } else {
        match pending_ssh_check(state, id.as_str()).await {
            // Someone else's sign-in is turned away here, before it is
            // kept: kept, it would take the place of the owner's own
            // and leave them unable to answer.
            Ok(check) if check.user.provider != identity.profile.identity => {
                return with_cookie(not_their_connection(&account_of(&identity)), &spent_cookie);
            }
            Ok(_) => format!("/ssh/check/{id}/confirm"),
            // Whatever the login was for has stopped waiting while
            // the person was at the provider. It may have been either,
            // so the page says what holds for both.
            Err(page) if page.status() == StatusCode::NOT_FOUND => {
                let gone = message(
                    StatusCode::NOT_FOUND,
                    "Link expired",
                    "This link is no longer valid. Start again from your device.",
                );
                return with_cookie(gone, &spent_cookie);
            }
            // The store could not be read: that is not an expired link.
            Err(page) => return with_cookie(page, &spent_cookie),
        }
    };
    let (Some(cookie_value), Some(csrf)) = (random_token(), random_token()) else {
        return with_cookie(failed(), &spent_cookie);
    };
    {
        let mut confirmations = state.logins.lock();
        // Replacing an entry for the same registration is fine: only the
        // latest login can confirm.
        if confirmations.len() >= MAX_CONFIRMATIONS && !confirmations.contains_key(&id) {
            return with_cookie(too_many_logins(), &spent_cookie);
        }
        confirmations.insert(
            id.clone(),
            Confirmation {
                cookie_hash: hash(&cookie_value),
                csrf,
                identity,
                expires: Instant::now() + CONFIRM_LIFETIME,
            },
        );
    }
    // 303 so the browser fetches the confirmation page with a fresh GET
    // and the URL carrying the authorization code is not kept around.
    let response = redirect(StatusCode::SEE_OTHER, &confirm_path);
    let response = with_cookie(response, &spent_cookie);
    with_cookie(
        response,
        &set_cookie(
            state,
            &confirm_cookie_name(&id),
            &cookie_value,
            &confirm_path,
            CONFIRM_LIFETIME,
        ),
    )
}

/// Whether this browser is the one that logged in for `id`.
fn holds_confirmation(
    confirmation: &Confirmation,
    headers: &HeaderMap,
    id: &RegistrationId,
) -> bool {
    cookie(headers, &confirm_cookie_name(id))
        .is_some_and(|value| matches(value, &confirmation.cookie_hash))
}

/// `GET /register/{id}/confirm`: show the signed-in user the device.
async fn confirm_page(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(id) = RegistrationId::parse(&id) else {
        return expired();
    };
    let Some(device) = state.tailnet.pending_registration(&id) else {
        return expired();
    };
    // The device details and the token go only to the browser that
    // logged in, not to whoever knows the registration id.
    let (csrf, account) = {
        let confirmations = state.logins.lock();
        match confirmations.get(&id) {
            Some(c) if holds_confirmation(c, &headers, &id) => {
                let profile = &c.identity.profile;
                let account = profile
                    .email
                    .clone()
                    .unwrap_or_else(|| profile.name.clone());
                (c.csrf.clone(), account)
            }
            _ => return expired(),
        }
    };
    let body = format!(
        "<p>You are signed in as <strong>{}</strong>. Add this device to your account?</p>{}\
         <p>Only continue if you started this login yourself, on a device you trust. \
         If someone sent you this link, close this page.</p>\
         <form method=\"post\"><input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <button type=\"submit\">Add device</button></form>",
        escape(&account),
        device_details(&device),
        escape(&csrf),
    );
    page(StatusCode::OK, "Add this device?", &body)
}

#[derive(Debug, Deserialize)]
struct ConfirmForm {
    #[serde(default)]
    csrf: String,
}

/// `POST /register/{id}/confirm`: the user said yes.
async fn confirm(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<ConfirmForm>,
) -> Response {
    let Some(id) = RegistrationId::parse(&id) else {
        return expired();
    };
    let confirm_path = format!("/register/{id}/confirm");
    let spent_cookie = clear_cookie(&state, &confirm_cookie_name(&id), &confirm_path);
    let identity = {
        let mut confirmations = state.logins.lock();
        let authorised = confirmations
            .get(&id)
            .is_some_and(|c| holds_confirmation(c, &headers, &id) && same(&c.csrf, &form.csrf));
        if !authorised {
            return expired();
        }
        // Taken out, so the form cannot be submitted twice.
        match confirmations.remove(&id) {
            Some(confirmation) => confirmation.identity,
            None => return expired(),
        }
    };
    let response = match state
        .tailnet
        .complete_registration(&id, Approval::Login(identity))
        .await
    {
        Ok((node, user)) => {
            tracing::info!(
                node = node.id.0,
                user = user.id.0,
                "node registered by login"
            );
            let body = format!(
                "<p><strong>{}</strong> is now connected as {}. You can close this page.</p>",
                escape(&node.hostname),
                escape(user.email.as_deref().unwrap_or(&user.name)),
            );
            page(StatusCode::OK, "Device added", &body)
        }
        Err(CoreError::NoSuchRegistration) => expired(),
        // The device asked for tags this user may not give, or the
        // machine holds nodes that leave no single one to tag. The
        // client has been told the same.
        Err(CoreError::Plugin(PluginError::Invalid(reason))) => {
            message(StatusCode::FORBIDDEN, "Device not added", &reason)
        }
        Err(e @ (CoreError::AmbiguousMachine | CoreError::MachineTaggedByAnother)) => {
            message(StatusCode::CONFLICT, "Device not added", &e.to_string())
        }
        Err(CoreError::ProviderSilent) => provider_silent(),
        Err(e) => {
            tracing::error!(error = %e, "completing a registration failed");
            failed()
        }
    };
    with_cookie(response, &spent_cookie)
}

fn not_their_connection(account: &str) -> Response {
    let body = format!(
        "<p>You are signed in as <strong>{}</strong>, but this connection comes from a device \
         that belongs to someone else. Only its owner can confirm it.</p>",
        escape(account),
    );
    page(StatusCode::FORBIDDEN, "Not your connection", &body)
}

pub(crate) fn account_of(identity: &Identity) -> String {
    let profile = &identity.profile;
    profile
        .email
        .clone()
        .unwrap_or_else(|| profile.name.clone())
}

/// `GET /ssh/check/{id}/confirm`: show the signed-in user the connection
/// that waits for them.
///
/// As with a device that asks to join, signing in is not yet a yes: the
/// link may have been sent by someone who opened the connection from a
/// device of this user's that they got hold of, hoping for exactly this
/// sign-in.
async fn ssh_check_confirm_page(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let check = match pending_ssh_check(&state, &id).await {
        Ok(check) => check,
        Err(page) => return page,
    };
    let (csrf, identity) = {
        let confirmations = state.logins.lock();
        match confirmations.get(&check.id) {
            Some(c) if holds_confirmation(c, &headers, &check.id) => {
                (c.csrf.clone(), c.identity.clone())
            }
            _ => return ssh_check_gone(),
        }
    };
    if check.user.provider != identity.profile.identity {
        return not_their_connection(&account_of(&identity));
    }
    let body = format!(
        "<p>You are signed in as <strong>{}</strong>. An SSH connection from one of your \
         devices is waiting for you to confirm that it is yours:</p>{}\
         <p>Only let it in if you opened this connection yourself, just now. If someone sent \
         you this link, refuse it.</p>\
         <form method=\"post\"><input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <button type=\"submit\" name=\"decision\" value=\"allow\">Let it in</button> \
         <button type=\"submit\" name=\"decision\" value=\"refuse\">Refuse</button></form>",
        escape(&account_of(&identity)),
        ssh_check_details(&check),
        escape(&csrf),
    );
    page(StatusCode::OK, "Is this your SSH connection?", &body)
}

#[derive(Debug, Deserialize)]
struct SshCheckForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    decision: String,
}

/// `POST /ssh/check/{id}/confirm`: the user decided.
async fn ssh_check_confirm(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<SshCheckForm>,
) -> Response {
    let Some(id) = RegistrationId::parse(&id) else {
        return ssh_check_gone();
    };
    let allow = match form.decision.as_str() {
        "allow" => true,
        "refuse" => false,
        _ => return ssh_check_gone(),
    };
    let confirm_path = format!("/ssh/check/{id}/confirm");
    let spent_cookie = clear_cookie(&state, &confirm_cookie_name(&id), &confirm_path);
    let identity = {
        let mut confirmations = state.logins.lock();
        let authorised = confirmations
            .get(&id)
            .is_some_and(|c| holds_confirmation(c, &headers, &id) && same(&c.csrf, &form.csrf));
        if !authorised {
            return ssh_check_gone();
        }
        // Taken out, so the form cannot be submitted twice.
        match confirmations.remove(&id) {
            Some(confirmation) => confirmation.identity,
            None => return ssh_check_gone(),
        }
    };
    let decided = state
        .tailnet
        .decide_ssh_check_as(&id, &identity.profile.identity, allow)
        .await;
    let response = match decided {
        Ok(SshCheckDecision::Decided) => {
            tracing::info!(check = ?id, allow, "a user decided their SSH check");
            if allow {
                message(
                    StatusCode::OK,
                    "Connection confirmed",
                    "The connection is let in. You can close this page.",
                )
            } else {
                message(
                    StatusCode::OK,
                    "Connection refused",
                    "The connection is turned away. You can close this page.",
                )
            }
        }
        Ok(SshCheckDecision::Gone) => ssh_check_gone(),
        Ok(SshCheckDecision::NotTheirs) => not_their_connection(&account_of(&identity)),
        Err(e) => {
            tracing::error!(error = %e, "deciding an SSH check failed");
            failed()
        }
    };
    with_cookie(response, &spent_cookie)
}

#[cfg(test)]
pub(crate) mod tests;

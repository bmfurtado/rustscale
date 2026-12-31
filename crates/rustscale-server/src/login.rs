//! The pages a user's browser visits to log a device in, or to confirm
//! an SSH connection.
//!
//! `tailscale up` prints `<server_url>/register/<id>`. With an identity
//! provider configured, that page sends the browser to the provider; the
//! provider sends it back to `/oidc/callback`; and a confirmation page
//! asks the now signed-in user whether to add the device. Without a
//! provider, the page shows the command an administrator runs instead.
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

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Form, Router};
use rustscale_core::{Approval, CoreError, PendingRegistration, PendingSshCheck, SshCheckDecision};
use rustscale_plugin_api::{
    Identity, InteractiveAuth, LoginCallback, LoginOutcome, LoginPurpose, PluginError,
    RegistrationId,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::time::Instant;

use crate::AppState;

/// Where the identity provider sends the browser back to.
pub(crate) const CALLBACK_PATH: &str = "/oidc/callback";
/// Cookies live as long as a pending registration can.
const COOKIE_LIFETIME: Duration = Duration::from_secs(15 * 60);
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
        .route(CALLBACK_PATH, get(callback))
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
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn hash(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

pub(crate) fn same(a: &str, b: &str) -> bool {
    bool::from(hash(a).ct_eq(&hash(b)))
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
         </style></head><body><h1>{title}</h1>{body}</body></html>\n",
        title = escape(title),
    );
    let headers = [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CACHE_CONTROL, "no-store"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; \
             frame-ancestors 'none'; base-uri 'none'",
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

/// `GET /register/{id}`: where `tailscale up` sends the user.
async fn start(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(id) = RegistrationId::parse(&id) else {
        return expired();
    };
    let Some(device) = state.tailnet.pending_registration(&id) else {
        return expired();
    };
    let Some(provider) = &state.tailnet.plugins().interactive else {
        let body = format!(
            "<p>This device is waiting for an administrator to approve it:</p>{}\
             <p>An administrator can add it by running, on the server:</p>\
             <p><code>rustscale nodes register --user USERNAME --key {id}</code></p>",
            device_details(&device),
        );
        return page(StatusCode::OK, "Device registration", &body);
    };
    begin_login(&state, provider.as_ref(), &id, LoginPurpose::Join).await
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
        escape(&check.source.given_name),
        escape(&check.destination.given_name),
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
/// A user who logs in through the identity provider is sent there to
/// sign in again. A user the administrator created has nowhere to sign
/// in, and is shown what to ask an administrator for.
async fn ssh_check(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let check = match pending_ssh_check(&state, &id).await {
        Ok(check) => check,
        Err(page) => return page,
    };
    let provider = state
        .tailnet
        .plugins()
        .interactive
        .as_ref()
        .filter(|_| check.user.signs_in());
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
    begin_login(&state, provider.as_ref(), &check.id, LoginPurpose::ProveNow).await
}

/// Send the browser to the identity provider to sign in for `id`.
pub(crate) async fn begin_login(
    state: &AppState,
    provider: &dyn InteractiveAuth,
    id: &RegistrationId,
    purpose: LoginPurpose,
) -> Response {
    match provider.begin(&state.tailnet.ctx(), id, purpose).await {
        Ok(login) if is_token(&login.state) => with_cookie(
            redirect(StatusCode::FOUND, &login.url),
            &set_cookie(
                state,
                &login_cookie_name(&login.state),
                &login.browser_secret,
                CALLBACK_PATH,
                COOKIE_LIFETIME,
            ),
        ),
        Ok(_) => {
            tracing::error!(
                provider = provider.name(),
                "login provider returned a malformed state"
            );
            failed()
        }
        Err(e) => {
            tracing::error!(provider = provider.name(), error = %e, "starting a login failed");
            failed()
        }
    }
}

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    state: String,
    code: Option<String>,
    error: Option<String>,
}

/// `GET /oidc/callback`: the identity provider's answer.
async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let Some(provider) = &state.tailnet.plugins().interactive else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // Also what makes slicing the state for the cookie name safe.
    if !is_token(&query.state) {
        return message(
            StatusCode::BAD_REQUEST,
            "Login failed",
            "This is not a valid login response. Start again from your device.",
        );
    }
    let cookie_name = login_cookie_name(&query.state);
    let spent_cookie = clear_cookie(&state, &cookie_name, CALLBACK_PATH);
    let answer = LoginCallback {
        browser_secret: cookie(&headers, &cookie_name).map(str::to_owned),
        state: query.state,
        code: query.code,
        error: query.error,
    };
    let (id, identity) = match provider.finish(&state.tailnet.ctx(), answer).await {
        Ok(LoginOutcome::Authenticated {
            registration,
            identity,
        }) => (registration, identity),
        Ok(LoginOutcome::Denied { reason }) => {
            return with_cookie(
                message(StatusCode::FORBIDDEN, "Login failed", &reason),
                &spent_cookie,
            );
        }
        Err(e) => {
            tracing::error!(provider = provider.name(), error = %e, "finishing a login failed");
            return with_cookie(failed(), &spent_cookie);
        }
    };
    // A sign-in to the admin console ends here: there is no device or
    // connection to confirm, and the session goes to the browser that
    // started the login, which the provider has just checked.
    if state.console.take_login(&id) {
        return with_cookie(crate::web::signed_in(&state, identity).await, &spent_cookie);
    }
    // The login was for a device asking to join, or for an SSH
    // connection waiting for a check.
    let confirm_path = if state.tailnet.pending_registration(&id).is_some() {
        format!("/register/{id}/confirm")
    } else {
        match pending_ssh_check(&state, id.as_str()).await {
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
            return with_cookie(
                message(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Try again later",
                    "Too many logins are in progress. Try again in a few minutes.",
                ),
                &spent_cookie,
            );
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
            &state,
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
        .is_some_and(|value| bool::from(hash(value).ct_eq(&confirmation.cookie_hash)))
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

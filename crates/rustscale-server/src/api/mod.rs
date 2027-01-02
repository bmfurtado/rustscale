//! The subset of Tailscale's API v2 that programs written for Tailscale
//! use: its Kubernetes operator, its Go client and others built on
//! them. Paths, bodies and status codes follow Tailscale's, so that such
//! a program needs only this server's URL.
//!
//! Callers are OAuth clients, created by an administrator with
//! `rustscale oauth-clients create`, and people signed in to the admin
//! console, which is a client of this API. Who may do what is decided in
//! [`auth`], in one place for every endpoint.

pub mod auth;
#[cfg(test)]
mod contract;
mod devices;
mod dns;
pub(crate) mod keys;
mod logs;
mod policy;
mod settings;
#[cfg(test)]
pub(crate) mod tests;
mod users;

use std::collections::BTreeSet;
use std::time::SystemTime;

use axum::body::Bytes;
use axum::extract::{FromRequest, Request, State};
use axum::handler::Handler;
use axum::http::header::{CACHE_CONTROL, PRAGMA};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, MethodRouter, on, post};
use axum::{Form, Json, Router};
use rustscale_core::CoreError;
use rustscale_plugin_api::PluginError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use self::auth::{Action, Caller, TOKEN_LIFETIME};
use crate::AppState;

/// Where programs get their access tokens.
pub fn token_routes() -> Router<AppState> {
    Router::new().route("/api/v2/oauth/token", post(token))
}

/// One method of one path, and what answers it.
struct Endpoint {
    /// For the tests; `handler` already answers this method only.
    #[cfg_attr(not(test), expect(dead_code))]
    method: Method,
    path: &'static str,
    handler: MethodRouter<AppState>,
}

fn endpoint<H, T>(method: Method, path: &'static str, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    let filter = MethodFilter::try_from(method.clone()).expect("a method axum routes");
    Endpoint {
        method,
        path,
        handler: on(filter, handler),
    }
}

/// Every endpoint but the token endpoint. A list, because a router cannot
/// be asked for its routes and the tests check each one's permissions.
fn endpoints() -> Vec<Endpoint> {
    vec![
        endpoint(Method::GET, "/api/v2/tailnet/{tailnet}/keys", keys::list),
        endpoint(Method::POST, "/api/v2/tailnet/{tailnet}/keys", keys::create),
        endpoint(
            Method::GET,
            "/api/v2/tailnet/{tailnet}/keys/{id}",
            keys::get,
        ),
        endpoint(
            Method::DELETE,
            "/api/v2/tailnet/{tailnet}/keys/{id}",
            keys::delete,
        ),
        endpoint(
            Method::GET,
            "/api/v2/tailnet/{tailnet}/logging/configuration",
            logs::configuration,
        ),
        endpoint(Method::GET, "/api/v2/tailnet/{tailnet}/users", users::list),
        endpoint(Method::GET, "/api/v2/users/{id}", users::get),
        endpoint(Method::POST, "/api/v2/users/{id}/role", users::set_role),
        endpoint(
            Method::GET,
            "/api/v2/tailnet/{tailnet}/devices",
            devices::list,
        ),
        endpoint(Method::GET, "/api/v2/device/{id}", devices::get),
        endpoint(Method::DELETE, "/api/v2/device/{id}", devices::delete),
        endpoint(Method::POST, "/api/v2/device/{id}/tags", devices::set_tags),
        endpoint(Method::POST, "/api/v2/device/{id}/name", devices::set_name),
        endpoint(Method::POST, "/api/v2/device/{id}/key", devices::set_key),
        endpoint(Method::POST, "/api/v2/device/{id}/expire", devices::expire),
        endpoint(Method::GET, "/api/v2/device/{id}/routes", devices::routes),
        endpoint(
            Method::POST,
            "/api/v2/device/{id}/routes",
            devices::set_routes,
        ),
        endpoint(
            Method::POST,
            "/api/v2/device/{id}/authorized",
            devices::set_authorized,
        ),
        endpoint(
            Method::GET,
            "/api/v2/tailnet/{tailnet}/settings",
            settings::get,
        ),
        endpoint(
            Method::PATCH,
            "/api/v2/tailnet/{tailnet}/settings",
            settings::update,
        ),
        endpoint(
            Method::GET,
            "/api/v2/tailnet/{tailnet}/dns/nameservers",
            dns::nameservers,
        ),
        endpoint(
            Method::POST,
            "/api/v2/tailnet/{tailnet}/dns/nameservers",
            dns::set_nameservers,
        ),
        endpoint(
            Method::GET,
            "/api/v2/tailnet/{tailnet}/dns/preferences",
            dns::preferences,
        ),
        endpoint(
            Method::POST,
            "/api/v2/tailnet/{tailnet}/dns/preferences",
            dns::set_preferences,
        ),
        endpoint(
            Method::GET,
            "/api/v2/tailnet/{tailnet}/dns/searchpaths",
            dns::search_paths,
        ),
        endpoint(
            Method::POST,
            "/api/v2/tailnet/{tailnet}/dns/searchpaths",
            dns::set_search_paths,
        ),
        endpoint(
            Method::GET,
            "/api/v2/tailnet/{tailnet}/dns/split-dns",
            dns::split_dns,
        ),
        endpoint(
            Method::PATCH,
            "/api/v2/tailnet/{tailnet}/dns/split-dns",
            dns::update_split_dns,
        ),
        endpoint(
            Method::PUT,
            "/api/v2/tailnet/{tailnet}/dns/split-dns",
            dns::set_split_dns,
        ),
        endpoint(
            Method::GET,
            "/api/v2/tailnet/{tailnet}/dns/configuration",
            dns::configuration,
        ),
        endpoint(
            Method::POST,
            "/api/v2/tailnet/{tailnet}/dns/configuration",
            dns::set_configuration,
        ),
        endpoint(
            Method::GET,
            "/api/v2/tailnet/{tailnet}/dns/zones",
            dns::zones,
        ),
        endpoint(
            Method::POST,
            "/api/v2/tailnet/{tailnet}/dns/zones",
            dns::create_zone,
        ),
        endpoint(
            Method::DELETE,
            "/api/v2/tailnet/{tailnet}/dns/zones/{name}",
            dns::delete_zone,
        ),
        endpoint(Method::POST, "/api/v2/users/{id}/delete", users::delete),
        endpoint(Method::GET, "/api/rustscale/v1/keys", keys::list_own),
        endpoint(Method::POST, "/api/rustscale/v1/keys", keys::create_own),
        endpoint(
            Method::POST,
            "/api/rustscale/v1/keys/{id}/expire",
            keys::expire,
        ),
        endpoint(Method::DELETE, "/api/rustscale/v1/keys/{id}", keys::remove),
        endpoint(Method::GET, "/api/rustscale/v1/users", users::list_own),
        endpoint(Method::POST, "/api/rustscale/v1/users", users::create),
        endpoint(
            Method::POST,
            "/api/rustscale/v1/users/{id}/name",
            users::rename,
        ),
        endpoint(Method::POST, "/api/v2/device/{id}/zone", devices::set_zone),
        endpoint(Method::GET, "/api/v2/tailnet/{tailnet}/acl", policy::get),
        endpoint(Method::POST, "/api/v2/tailnet/{tailnet}/acl", policy::set),
        endpoint(
            Method::POST,
            "/api/v2/tailnet/{tailnet}/acl/validate",
            policy::validate,
        ),
    ]
}

pub fn routes() -> Router<AppState> {
    endpoints()
        .into_iter()
        .fold(Router::new(), |router, e| router.route(e.path, e.handler))
}

/// An error as Tailscale's API reports one: a status and
/// `{"message": ...}`.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

#[derive(Serialize)]
struct ErrorBody {
    message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub(crate) fn not_found(what: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, format!("{what} not found"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            message: self.message,
        };
        (self.status, Json(body)).into_response()
    }
}

/// A request's body, read as JSON whatever content type the request
/// names: Tailscale's own examples post JSON with `curl --data-binary`,
/// which calls it a form. A body that is not the JSON asked for is
/// refused like everything else the API refuses, with a message in
/// Tailscale's error object, and with 400, its status for a bad
/// request.
pub(crate) struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|e| ApiError::new(e.status(), e.body_text()))?;
        serde_json::from_slice(&bytes)
            .map(Self)
            .map_err(|e| ApiError::bad_request(format!("invalid request body: {e}")))
    }
}

impl From<PluginError> for ApiError {
    fn from(e: PluginError) -> Self {
        let status = match e {
            PluginError::NotFound(_) => StatusCode::NOT_FOUND,
            PluginError::Conflict(_) => StatusCode::CONFLICT,
            PluginError::Invalid(_) => StatusCode::BAD_REQUEST,
            _ => {
                // What went wrong inside is for the log, not the caller.
                tracing::error!(error = %e, "API request failed");
                return Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
            }
        };
        Self::new(status, e.to_string())
    }
}

impl From<CoreError> for ApiError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::Plugin(e) => e.into(),
            CoreError::FixedInConfig(_) | CoreError::UnusableDns(_) => {
                Self::bad_request(e.to_string())
            }
            CoreError::NotAllowed
            | CoreError::OwnRole
            | CoreError::LastOwner
            | CoreError::NotAnOwner => Self::new(StatusCode::FORBIDDEN, e.to_string()),
            CoreError::TimedOut => Self::new(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
            e => {
                tracing::error!(error = %e, "API request failed");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
            }
        }
    }
}

pub(crate) type ApiResult<T> = Result<T, ApiError>;

/// Refuse a caller that may not do `action`.
pub(crate) fn allow(caller: &Caller, action: Action) -> ApiResult<()> {
    match caller.may(action) {
        true => Ok(()),
        false => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "calling actor does not have enough permissions to perform this function",
        )),
    }
}

/// This server holds one tailnet. A path names it as `-`, which is
/// Tailscale's way of saying "the caller's own", or by its base domain.
fn check_tailnet(state: &AppState, tailnet: &str) -> ApiResult<()> {
    let own = &state.tailnet.config().base_domain;
    match tailnet == "-" || tailnet.eq_ignore_ascii_case(own) {
        true => Ok(()),
        false => Err(ApiError::not_found("tailnet")),
    }
}

/// The body of a token request, as OAuth's client credentials grant
/// sends it. A client names itself here or with basic authentication.
#[derive(Deserialize)]
struct TokenRequest {
    grant_type: Option<String>,
    client_secret: Option<String>,
    /// The scopes the token is to carry, separated by spaces: all of
    /// the client's if left out.
    scope: Option<String>,
    /// Likewise the tags.
    tags: Option<String>,
}

#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    scope: String,
}

/// An error of the token endpoint, which by OAuth's rules names its
/// kind in `error`. `message` says the same for Tailscale's tools.
fn token_error(status: StatusCode, error: &str, description: &str) -> Response {
    let body = serde_json::json!({
        "error": error,
        "error_description": description,
        "message": description,
    });
    (status, Json(body)).into_response()
}

fn words(text: &str) -> BTreeSet<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

/// `POST /api/v2/oauth/token`: an OAuth client trades its secret for an
/// access token that lasts an hour. The token carries the client's
/// scopes and tags, or the narrower ones the request asks for.
///
/// The secret alone says who asks, as on Tailscale. The client id sent
/// with it is not looked at: `tailscale up` with a client's secret as
/// its auth key does not know the id and sends a made-up one.
async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(request): Form<TokenRequest>,
) -> Result<Response, ApiError> {
    if request.grant_type.as_deref() != Some("client_credentials") {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "grant_type must be client_credentials",
        ));
    }
    let secret = match auth::basic_credentials(&headers) {
        Some((_, secret)) => Some(secret),
        None => request.client_secret,
    };
    let client = match &secret {
        Some(secret) => state.tailnet.oauth_client_for_secret(secret).await?,
        None => None,
    };
    let Some(client) = client else {
        return Ok(token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "the OAuth client's secret is not valid",
        ));
    };
    let scopes = match request.scope.as_deref().map(words) {
        Some(asked) if !asked.is_empty() => {
            let held = Caller::OAuthClient {
                id: client.id,
                scopes: client.scopes.clone(),
                tags: BTreeSet::new(),
            };
            if let Some(scope) = asked.iter().find(|scope| !held.holds_scope(scope)) {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    &format!("the OAuth client does not hold the scope {scope:?}"),
                ));
            }
            asked
        }
        _ => client.scopes.clone(),
    };
    let tags = match request.tags.as_deref().map(words) {
        Some(asked) if !asked.is_empty() => {
            if let Some(tag) = asked.difference(&client.tags).next() {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!("the OAuth client does not hold the tag {tag:?}"),
                ));
            }
            asked
        }
        _ => client.tags.clone(),
    };
    let scope = scopes.iter().cloned().collect::<Vec<_>>().join(" ");
    let access_token =
        auth::issue_token(&state.tailnet, SystemTime::now(), client.id, scopes, tags).await?;
    let body = TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: TOKEN_LIFETIME.as_secs(),
        scope,
    };
    // A token is for the one who asked and for nobody's cache.
    let no_store = [(CACHE_CONTROL, "no-store"), (PRAGMA, "no-cache")];
    Ok((no_store, Json(body)).into_response())
}

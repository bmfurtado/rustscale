//! Login through an OpenID Connect provider.
//!
//! [`OidcLogin`] implements [`InteractiveAuth`] with the authorization
//! code flow. The protocol work — discovery, the code exchange, and
//! verifying the ID token's signature, issuer, audience, expiry and nonce
//! — is done by the `openidconnect` crate. This crate decides what a
//! verified login means: which claims become the user's profile and who
//! is allowed in.
//!
//! Every login uses PKCE with S256 and a `nonce` of its own. The server
//! makes the `state` and takes each answer once.
//! Providers without PKCE support ignore the extra parameter.

mod claims;
mod plugin;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreErrorResponseType,
    CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreRevocableToken, CoreRevocationErrorResponse,
    CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AuthorizationCode, Client, ClientId, ClientSecret, CsrfToken, EmptyExtraTokenFields,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, IdTokenFields, IssuerUrl, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
    StandardErrorResponse, StandardTokenResponse, UserInfoClaims, UserInfoError,
};
use rustscale_plugin_api::{
    Ctx, Identity, InteractiveAuth, LoginAnswer, LoginOutcome, LoginPurpose, LoginRequest,
    LoginStart, PluginError, PluginResult, async_trait,
};
use rustscale_types::ProviderIdentity;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tokio::time::Instant;

use crate::claims::{Claims, ExtraClaims};
pub use crate::plugin::OidcPlugin;

const PLUGIN: &str = "oidc";
/// A provider that answers slower than this is treated as down.
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// The provider's signing keys are fetched again after a verification
/// failure, in case it rotated them, but no more often than this.
const MIN_REDISCOVERY_INTERVAL: Duration = Duration::from_secs(60);
/// A provider whose discovery document could not be read yet is asked
/// for it again when somebody logs in, but no more often than this: a
/// person who tries again a moment later should not wait out
/// [`HTTP_TIMEOUT`] a second time, and one who tries a little later
/// should find a provider that has come back.
const MIN_DISCOVERY_RETRY_INTERVAL: Duration = Duration::from_secs(10);
/// Parameters of the authorization request that `extra_params` must not
/// replace: each one is part of what makes the login safe.
const RESERVED_PARAMS: &[&str] = &[
    "client_id",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
];

/// Settings for one OpenID Connect provider.
#[derive(Clone, PartialEq, Eq)]
pub struct OidcConfig {
    /// What the server calls the provider: `oidc`, or a name of its own
    /// where there are several.
    pub name: String,
    /// What people know the provider by. The issuer's host if left out.
    pub title: Option<String>,
    /// The provider's issuer URL. Discovery reads
    /// `<issuer>/.well-known/openid-configuration`.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Scopes to ask for. `openid` is always requested.
    pub scopes: Vec<String>,
    /// Extra query parameters for the provider's login page.
    pub extra_params: BTreeMap<String, String>,
    /// If not empty, only users whose email is in one of these domains.
    pub allowed_domains: Vec<String>,
    /// If not empty, only users with one of these email addresses.
    pub allowed_users: Vec<String>,
    /// If not empty, only users in at least one of these groups.
    pub allowed_groups: Vec<String>,
    /// Which groups give which role. If not empty, every login sets the
    /// user's role: the first role here, Owner first as in `Role::ALL`,
    /// that has one of the user's groups, and `member` for a user in
    /// none of them. If empty, logins leave roles alone. A login is
    /// refused while the provider cannot say which groups the user has.
    pub role_groups: BTreeMap<rustscale_types::Role, Vec<String>>,
    /// Treat an email as present only if the provider says it is
    /// verified. Turn off only for providers that do not send
    /// `email_verified`.
    pub require_verified_email: bool,
    /// Take a new sign-in, asked for so that the person shows they are
    /// there now, only from a provider that says when they signed in
    /// (`auth_time`). Turn off only for providers that do not send
    /// it: they are then taken at their word that they asked.
    pub require_auth_time: bool,
    /// Expire a node's key when the ID token it logged in with expires,
    /// instead of after the server's default.
    pub use_expiry_from_token: bool,
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConfig")
            .field("name", &self.name)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

/// Why the provider could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("invalid OIDC configuration: {0}")]
    Config(String),
    #[error("OIDC discovery at {issuer} failed: {reason}")]
    Discovery { issuer: String, reason: String },
}

type TokenResponse = StandardTokenResponse<
    IdTokenFields<
        ExtraClaims,
        EmptyExtraTokenFields,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    >,
    CoreTokenType,
>;

/// The library's client, with our extra claims, as discovery builds it.
type OidcClient = Client<
    ExtraClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    TokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

struct Provider {
    client: OidcClient,
    discovered: Instant,
}

/// What is known of the provider.
#[derive(Default)]
struct Discovery {
    /// What its discovery document last said, once it has been read.
    provider: Option<Arc<Provider>>,
    /// When reading it last failed with none read before.
    failed: Option<Instant>,
}

/// What asks a provider to have the person sign in again instead of
/// going by a session it has (OpenID Connect Core, section 3.1.2.1).
const FRESH_LOGIN: [(&str, &str); 2] = [("prompt", "login"), ("max_age", "0")];
/// How far a provider's clock may be behind this server's.
const CLOCK_LEEWAY: Duration = Duration::from_secs(60);

/// What a verified login says about the user.
struct Verified {
    claims: Claims,
    token_expiry: SystemTime,
    /// When the user signed in, if the provider says.
    signed_in: Option<SystemTime>,
    /// The userinfo endpoint was asked and gave no answer, so what is
    /// missing from `claims` may only be unknown.
    userinfo_failed: bool,
}

/// What is needed to check the provider's answer to a login, kept by the
/// server until then.
#[derive(Serialize, Deserialize)]
struct Kept {
    nonce: Nonce,
    pkce_verifier: PkceCodeVerifier,
}

/// OpenID Connect as an [`InteractiveAuth`] provider.
pub struct OidcLogin {
    config: OidcConfig,
    http: reqwest::Client,
    provider: RwLock<Discovery>,
    /// What people know the provider by.
    title: String,
}

impl fmt::Debug for OidcLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcLogin")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn backend(e: impl fmt::Display) -> PluginError {
    PluginError::Backend {
        plugin: PLUGIN,
        source: e.to_string().into(),
    }
}

fn denied(reason: &str) -> PluginResult<LoginOutcome> {
    Ok(LoginOutcome::Denied {
        reason: reason.to_owned(),
    })
}

fn redirect_url(login: &LoginRequest) -> PluginResult<RedirectUrl> {
    RedirectUrl::new(login.callback_url.clone())
        .map_err(|e| PluginError::Invalid(format!("callback address {}: {e}", login.callback_url)))
}

impl OidcConfig {
    /// Find the mistakes that can be seen without asking the provider.
    pub fn check(&self) -> Result<(), OidcError> {
        if self.client_id.is_empty() {
            return Err(OidcError::Config("client_id is empty".into()));
        }
        IssuerUrl::new(self.issuer.clone())
            .map_err(|e| OidcError::Config(format!("issuer URL: {e}")))?;
        if let Some(name) = self
            .extra_params
            .keys()
            .find(|k| RESERVED_PARAMS.contains(&k.as_str()))
        {
            return Err(OidcError::Config(format!(
                "extra_params may not set {name:?}"
            )));
        }
        Ok(())
    }
}

impl OidcLogin {
    /// Check the configuration, without asking the provider anything:
    /// its discovery document and signing keys are read when somebody
    /// first logs in, or by [`discover_now`](Self::discover_now). So a
    /// provider that is down when the server starts is there once it is
    /// back.
    pub fn new(config: OidcConfig) -> Result<Self, OidcError> {
        config.check()?;
        let http = reqwest::Client::builder()
            // The provider's endpoints come from its discovery document;
            // following redirects from them would let it point the
            // server at arbitrary internal addresses.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|e| OidcError::Config(format!("HTTP client: {e}")))?;
        let title = config.title.clone().or_else(|| {
            let issuer = IssuerUrl::new(config.issuer.clone()).ok()?;
            issuer.url().host_str().map(str::to_owned)
        });
        let title = title.unwrap_or_else(|| config.issuer.clone());
        Ok(Self {
            config,
            title,
            http,
            provider: RwLock::default(),
        })
    }

    /// Check the configuration and read the provider's discovery
    /// document and signing keys. Fails if the provider is unreachable,
    /// so a typo in the issuer is found at startup, not at first login.
    pub async fn discover(config: OidcConfig) -> Result<Self, OidcError> {
        let login = Self::new(config)?;
        login.discover_now().await?;
        Ok(login)
    }

    /// Read the provider's discovery document and signing keys now,
    /// whenever they were last asked for. If that fails, what was read
    /// before stays in use, and with nothing read before the next login
    /// asks again.
    pub async fn discover_now(&self) -> Result<(), OidcError> {
        let mut discovery = self.provider.write().await;
        self.discover_into(&mut discovery).await.map(drop)
    }

    async fn discover_into(&self, discovery: &mut Discovery) -> Result<Arc<Provider>, OidcError> {
        let fetched = fetch_provider(&self.config, &self.http).await;
        let client = fetched.inspect_err(|_| {
            if discovery.provider.is_none() {
                discovery.failed = Some(Instant::now());
            }
        })?;
        let provider = Arc::new(Provider {
            client,
            discovered: Instant::now(),
        });
        *discovery = Discovery {
            provider: Some(Arc::clone(&provider)),
            failed: None,
        };
        Ok(provider)
    }

    /// The provider as its discovery document describes it. Read now if
    /// it never was, unless that was tried a moment ago.
    async fn provider(&self) -> PluginResult<Arc<Provider>> {
        if let Some(provider) = &self.provider.read().await.provider {
            return Ok(Arc::clone(provider));
        }
        let mut discovery = self.provider.write().await;
        // Another login may have read it while this one waited.
        if let Some(provider) = &discovery.provider {
            return Ok(Arc::clone(provider));
        }
        let silent = |reason: String| PluginError::Unavailable {
            plugin: PLUGIN,
            source: reason.into(),
        };
        if discovery
            .failed
            .is_some_and(|at| at.elapsed() < MIN_DISCOVERY_RETRY_INTERVAL)
        {
            return Err(silent(format!(
                "the provider at {} did not answer a moment ago",
                self.config.issuer
            )));
        }
        match self.discover_into(&mut discovery).await {
            Ok(provider) => {
                tracing::info!(
                    provider = self.config.name,
                    issuer = self.config.issuer,
                    "the OIDC provider answers; logins through it work from now on"
                );
                Ok(provider)
            }
            Err(e) => {
                tracing::warn!(
                    provider = self.config.name,
                    error = %e,
                    "the OIDC provider still cannot be asked how to log in through it"
                );
                Err(silent(e.to_string()))
            }
        }
    }

    /// Read the discovery document again if that was not done recently.
    /// Returns the provider as it says now, if it was read.
    async fn rediscover(&self) -> Option<Arc<Provider>> {
        let mut discovery = self.provider.write().await;
        let recent =
            |provider: &Arc<Provider>| provider.discovered.elapsed() < MIN_REDISCOVERY_INTERVAL;
        if discovery.provider.as_ref().is_some_and(recent) {
            return None;
        }
        match self.discover_into(&mut discovery).await {
            Ok(provider) => Some(provider),
            Err(e) => {
                tracing::warn!(error = %e, "re-reading the OIDC discovery document failed");
                None
            }
        }
    }

    /// Exchange the code and return the verified claims of the user.
    async fn verified_claims(
        &self,
        code: String,
        kept: Kept,
        redirect: RedirectUrl,
    ) -> Result<Verified, String> {
        let provider = self.provider().await.map_err(|e| e.to_string())?;
        let tokens = provider
            .client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|e| format!("provider has no token endpoint: {e}"))?
            .set_pkce_verifier(kept.pkce_verifier)
            .set_redirect_uri(Cow::Owned(redirect))
            .request_async(&self.http)
            .await
            .map_err(|e| format!("code exchange failed: {e}"))?;
        let id_token = tokens
            .extra_fields()
            .id_token()
            .ok_or("the provider returned no ID token")?;

        let verify = |provider: &Provider| {
            let verifier = provider.client.id_token_verifier();
            id_token
                .claims(&verifier, &kept.nonce)
                .map_err(|e| format!("ID token rejected: {e}"))
        };
        let mut provider = provider;
        let mut verified = verify(&provider);
        // The provider may have rotated its signing keys since discovery:
        // fetch them again and verify once more.
        if verified.is_err()
            && let Some(again) = self.rediscover().await
        {
            provider = again;
            verified = verify(&provider);
        }
        let token_claims = verified?;
        let expiry: SystemTime = token_claims.expiration().into();
        let signed_in: Option<SystemTime> = token_claims.auth_time().map(Into::into);
        let mut claims = Claims::from_id_token(token_claims);

        // The userinfo endpoint may know more (groups, a verified email).
        // Its answer is used only if it is about the same subject, which
        // the library checks. An answer about somebody else says nothing
        // about this user, and the ID token's claims stand. No answer at
        // all leaves open what the ID token does not say.
        let mut userinfo_failed = false;
        if let Ok(request) = provider.client.user_info(
            tokens.access_token().to_owned(),
            Some(token_claims.subject().clone()),
        ) {
            let userinfo: Result<UserInfoClaims<ExtraClaims, CoreGenderClaim>, _> =
                request.request_async(&self.http).await;
            match userinfo {
                Ok(info) => claims.merge_userinfo(&info),
                Err(UserInfoError::ClaimsVerification(e)) => {
                    tracing::warn!(error = %e, "userinfo answer not used; using ID token claims only");
                }
                Err(e) => {
                    tracing::warn!(error = %describe(&e), "userinfo request failed");
                    userinfo_failed = true;
                }
            }
        }
        Ok(Verified {
            claims,
            token_expiry: expiry,
            signed_in,
            userinfo_failed,
        })
    }
}

async fn fetch_provider(
    config: &OidcConfig,
    http: &reqwest::Client,
) -> Result<OidcClient, OidcError> {
    let issuer = IssuerUrl::new(config.issuer.clone())
        .map_err(|e| OidcError::Config(format!("issuer URL: {e}")))?;
    let metadata = CoreProviderMetadata::discover_async(issuer, http)
        .await
        .map_err(|e| OidcError::Discovery {
            issuer: config.issuer.clone(),
            reason: describe(&e),
        })?;
    let secret =
        (!config.client_secret.is_empty()).then(|| ClientSecret::new(config.client_secret.clone()));
    Ok(OidcClient::from_provider_metadata(
        metadata,
        ClientId::new(config.client_id.clone()),
        secret,
    ))
}

/// `text` from outside as it can go in the log: quoted, so that a line
/// break in it does not start what looks like an entry of the server's
/// own, and cut to a length.
fn one_line(text: &str) -> String {
    const MOST: usize = 500;
    match text.char_indices().nth(MOST) {
        Some((end, _)) => format!("{:?} (cut)", &text[..end]),
        None => format!("{text:?}"),
    }
}

/// An error with its causes, which carry the useful part for HTTP errors.
fn describe(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[async_trait]
impl InteractiveAuth for OidcLogin {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn title(&self) -> &str {
        &self.title
    }

    fn vouches_for(&self, identity: &ProviderIdentity) -> bool {
        // As the ID token's issuer is compared with the configured one.
        let issuer = |url: &str| IssuerUrl::new(url.to_owned()).ok();
        issuer(&identity.issuer).is_some_and(|given| issuer(&self.config.issuer) == Some(given))
    }

    async fn begin(&self, _ctx: &Ctx, login: &LoginRequest) -> PluginResult<LoginStart> {
        let fresh = login.purpose == LoginPurpose::ProveNow;
        let provider = self.provider().await?;
        let (challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let state = CsrfToken::new(login.state.clone());
        let mut request = provider
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || state,
                Nonce::new_random,
            )
            .set_redirect_uri(Cow::Owned(redirect_url(login)?));
        for scope in self.config.scopes.iter().filter(|s| *s != "openid") {
            request = request.add_scope(Scope::new(scope.clone()));
        }
        // To show they are there now, the person signs in again: the
        // provider is told not to go by the session it has, whatever
        // the configuration says about prompts otherwise.
        let asked_fresh = |name: &str| fresh && FRESH_LOGIN.iter().any(|(n, _)| *n == name);
        for (name, value) in &self.config.extra_params {
            if !asked_fresh(name) {
                request = request.add_extra_param(name, value);
            }
        }
        if fresh {
            for (name, value) in FRESH_LOGIN {
                request = request.add_extra_param(name, value);
            }
        }
        let (url, _, nonce) = request.set_pkce_challenge(challenge).url();

        let kept = Kept {
            nonce,
            pkce_verifier,
        };
        Ok(LoginStart {
            url: url.into(),
            kept: serde_json::to_string(&kept).map_err(backend)?,
        })
    }

    async fn finish(&self, ctx: &Ctx, answer: LoginAnswer) -> PluginResult<LoginOutcome> {
        let request = ctx.request();
        if let Some(error) = answer.parameter("error") {
            tracing::info!(%request, error = %one_line(error), "the OIDC provider refused the login");
            return denied("The identity provider did not complete the login.");
        }
        let Some(code) = answer.parameter("code") else {
            return denied("The identity provider sent no authorization code.");
        };
        let kept: Kept = serde_json::from_str(&answer.kept).map_err(backend)?;
        let redirect = redirect_url(&answer.login)?;

        let Verified {
            claims,
            token_expiry,
            signed_in,
            userinfo_failed,
        } = match self.verified_claims(code.to_owned(), kept, redirect).await {
            Ok(verified) => verified,
            Err(reason) => {
                tracing::warn!(%request, reason = %one_line(&reason), "OIDC login failed");
                return denied("The login could not be verified with the identity provider.");
            }
        };
        // Asked to have the person sign in again, the provider has to
        // say when they signed in (`max_age` obliges it to, OpenID
        // Connect Core 3.1.2.1), and that has to be since the login
        // started. A provider that does not say may have gone by the
        // session it had, which is what was not to count, unless the
        // administrator said to take such a provider at its word.
        let since = answer.login.started;
        if answer.login.purpose == LoginPurpose::ProveNow
            && signed_in.map_or(self.config.require_auth_time, |at| {
                at + CLOCK_LEEWAY < since
            })
        {
            tracing::info!(
                %request,
                subject = %claims.subject,
                reported = signed_in.is_some(),
                "the OIDC provider did not show a new sign-in where one was asked for"
            );
            return denied(
                "The identity provider did not show that you signed in again. Start again from your device, or ask an administrator to approve the connection.",
            );
        }
        if userinfo_failed && let Some(missing) = claims.undecided(&self.config) {
            tracing::warn!(
                %request,
                subject = %claims.subject,
                missing,
                "OIDC login refused: the ID token does not say what the configuration decides on, \
                 and the userinfo request failed"
            );
            return denied(
                "The identity provider did not answer when asked about your account. Try again in a few minutes.",
            );
        }
        if let Err(reason) = claims.check_allowed(&self.config) {
            tracing::info!(
                %request,
                subject = %claims.subject,
                reason,
                "OIDC login not allowed"
            );
            return denied("Your account is not allowed to join this network.");
        }
        Ok(LoginOutcome::Authenticated(Identity {
            role: claims.role(&self.config),
            email_unknown: userinfo_failed && claims.usable_email(&self.config).is_none(),
            profile: claims.into_profile(&self.config),
            key_expiry: self.config.use_expiry_from_token.then_some(token_expiry),
        }))
    }
}

#[cfg(test)]
mod tests;

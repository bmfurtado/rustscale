//! Login through an OpenID Connect provider.
//!
//! [`OidcLogin`] implements [`InteractiveAuth`] with the authorization
//! code flow. The protocol work — discovery, the code exchange, and
//! verifying the ID token's signature, issuer, audience, expiry and nonce
//! — is done by the `openidconnect` crate. This crate decides what a
//! verified login means: which claims become the user's profile and who
//! is allowed in.
//!
//! Every login uses PKCE with S256 and a single-use `state` and `nonce`.
//! Providers without PKCE support ignore the extra parameter.

mod claims;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};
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
    Ctx, Identity, InteractiveAuth, LoginCallback, LoginOutcome, LoginPurpose, LoginStart,
    PluginError, PluginResult, RegistrationId, async_trait,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use tokio::time::Instant;

use crate::claims::{Claims, ExtraClaims};

const PLUGIN: &str = "oidc";
/// How long a user has to finish logging in at the provider.
const LOGIN_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// Logins in progress kept at once.
const MAX_LOGINS: usize = 10_000;
/// A provider that answers slower than this is treated as down.
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// The provider's signing keys are fetched again after a verification
/// failure, in case it rotated them, but no more often than this.
const MIN_REDISCOVERY_INTERVAL: Duration = Duration::from_secs(60);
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
    /// The provider's issuer URL. Discovery reads
    /// `<issuer>/.well-known/openid-configuration`.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Where the provider sends the browser back to; must be registered
    /// with the provider.
    pub redirect_url: String,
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
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("redirect_url", &self.redirect_url)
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

/// A login the browser has been sent to the provider for.
struct InProgress {
    registration: RegistrationId,
    nonce: Nonce,
    pkce_verifier: PkceCodeVerifier,
    /// SHA-256 of the secret only the starting browser holds.
    browser_secret_hash: [u8; 32],
    expires: Instant,
    /// For a login that is to show the person is there now: when it
    /// started. A sign-in from before then is not one.
    fresh_since: Option<SystemTime>,
}

/// OpenID Connect as an [`InteractiveAuth`] provider.
pub struct OidcLogin {
    config: OidcConfig,
    http: reqwest::Client,
    provider: RwLock<Arc<Provider>>,
    logins: Mutex<HashMap<String, InProgress>>,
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

fn random_token() -> PluginResult<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(backend)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn hash(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

impl OidcConfig {
    /// Find the mistakes that can be seen without asking the provider.
    pub fn check(&self) -> Result<(), OidcError> {
        if self.client_id.is_empty() {
            return Err(OidcError::Config("client_id is empty".into()));
        }
        IssuerUrl::new(self.issuer.clone())
            .map_err(|e| OidcError::Config(format!("issuer URL: {e}")))?;
        RedirectUrl::new(self.redirect_url.clone())
            .map_err(|e| OidcError::Config(format!("redirect URL: {e}")))?;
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
    /// Check the configuration and read the provider's discovery
    /// document and signing keys. Fails if the provider is unreachable,
    /// so a typo in the issuer is found at startup, not at first login.
    pub async fn discover(config: OidcConfig) -> Result<Self, OidcError> {
        config.check()?;
        let http = reqwest::Client::builder()
            // The provider's endpoints come from its discovery document;
            // following redirects from them would let it point the
            // server at arbitrary internal addresses.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|e| OidcError::Config(format!("HTTP client: {e}")))?;
        let client = fetch_provider(&config, &http).await?;
        Ok(Self {
            config,
            http,
            provider: RwLock::new(Arc::new(Provider {
                client,
                discovered: Instant::now(),
            })),
            logins: Mutex::new(HashMap::new()),
        })
    }

    fn logins(&self) -> std::sync::MutexGuard<'_, HashMap<String, InProgress>> {
        let mut logins = self.logins.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        logins.retain(|_, login| login.expires > now);
        logins
    }

    /// Read the discovery document again if that was not done recently.
    /// Returns whether it was.
    async fn rediscover(&self) -> bool {
        let mut provider = self.provider.write().await;
        if provider.discovered.elapsed() < MIN_REDISCOVERY_INTERVAL {
            return false;
        }
        match fetch_provider(&self.config, &self.http).await {
            Ok(client) => {
                *provider = Arc::new(Provider {
                    client,
                    discovered: Instant::now(),
                });
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "re-reading the OIDC discovery document failed");
                false
            }
        }
    }

    /// Exchange the code and return the verified claims of the user.
    async fn verified_claims(&self, code: String, login: &InProgress) -> Result<Verified, String> {
        let provider = self.provider.read().await.clone();
        let verifier = PkceCodeVerifier::new(login.pkce_verifier.secret().clone());
        let tokens = provider
            .client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|e| format!("provider has no token endpoint: {e}"))?
            .set_pkce_verifier(verifier)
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
                .claims(&verifier, &login.nonce)
                .map_err(|e| format!("ID token rejected: {e}"))
        };
        let mut provider = provider;
        let mut verified = verify(&provider);
        // The provider may have rotated its signing keys since discovery:
        // fetch them again and verify once more.
        if verified.is_err() && self.rediscover().await {
            provider = self.provider.read().await.clone();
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
    let redirect = RedirectUrl::new(config.redirect_url.clone())
        .map_err(|e| OidcError::Config(format!("redirect URL: {e}")))?;
    let secret =
        (!config.client_secret.is_empty()).then(|| ClientSecret::new(config.client_secret.clone()));
    Ok(OidcClient::from_provider_metadata(
        metadata,
        ClientId::new(config.client_id.clone()),
        secret,
    )
    .set_redirect_uri(redirect))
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
    fn name(&self) -> &'static str {
        PLUGIN
    }

    async fn begin(
        &self,
        _ctx: &Ctx,
        registration: &RegistrationId,
        purpose: LoginPurpose,
    ) -> PluginResult<LoginStart> {
        let fresh = purpose == LoginPurpose::ProveNow;
        let provider = self.provider.read().await.clone();
        let (challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let state = random_token()?;
        let browser_secret = random_token()?;
        let mut request = provider.client.authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            {
                let state = state.clone();
                move || CsrfToken::new(state)
            },
            Nonce::new_random,
        );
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

        let mut logins = self.logins();
        // One login per registration: opening the login URL again starts
        // over, so reloading it cannot use up the logins of others.
        logins.retain(|_, login| login.registration != *registration);
        if logins.len() >= MAX_LOGINS {
            return Err(PluginError::Invalid(
                "too many logins are in progress; try again later".into(),
            ));
        }
        logins.insert(
            state.clone(),
            InProgress {
                registration: registration.clone(),
                nonce,
                pkce_verifier,
                browser_secret_hash: hash(&browser_secret),
                expires: Instant::now() + LOGIN_LIFETIME,
                fresh_since: fresh.then(SystemTime::now),
            },
        );
        Ok(LoginStart {
            url: url.into(),
            state,
            browser_secret,
        })
    }

    async fn finish(&self, _ctx: &Ctx, callback: LoginCallback) -> PluginResult<LoginOutcome> {
        // Removed before anything is checked: whatever happens next, this
        // state cannot be used again.
        let Some(login) = self.logins().remove(&callback.state) else {
            return denied("This login link is no longer valid. Start again from your device.");
        };
        let from_same_browser = callback
            .browser_secret
            .as_deref()
            .is_some_and(|s| bool::from(hash(s).ct_eq(&login.browser_secret_hash)));
        if !from_same_browser {
            tracing::warn!(registration = ?login.registration, "OIDC callback from a browser that did not start the login");
            return denied(
                "This login was started in another browser. Start again from your device.",
            );
        }
        if let Some(error) = &callback.error {
            tracing::info!(registration = ?login.registration, %error, "the OIDC provider refused the login");
            return denied("The identity provider did not complete the login.");
        }
        let Some(code) = callback.code else {
            return denied("The identity provider sent no authorization code.");
        };

        let Verified {
            claims,
            token_expiry,
            signed_in,
            userinfo_failed,
        } = match self.verified_claims(code, &login).await {
            Ok(verified) => verified,
            Err(reason) => {
                tracing::warn!(registration = ?login.registration, %reason, "OIDC login failed");
                return denied("The login could not be verified with the identity provider.");
            }
        };
        // Asked to have the person sign in again, the provider has to
        // say when they signed in (`max_age` obliges it to, OpenID
        // Connect Core 3.1.2.1), and that has to be since the login
        // started. A provider that does not say may have gone by the
        // session it had, which is what was not to count, unless the
        // administrator said to take such a provider at its word.
        if let Some(since) = login.fresh_since
            && signed_in.map_or(self.config.require_auth_time, |at| {
                at + CLOCK_LEEWAY < since
            })
        {
            tracing::info!(
                registration = ?login.registration,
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
                registration = ?login.registration,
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
                registration = ?login.registration,
                subject = %claims.subject,
                reason,
                "OIDC login not allowed"
            );
            return denied("Your account is not allowed to join this network.");
        }
        Ok(LoginOutcome::Authenticated {
            registration: login.registration,
            identity: Identity {
                role: claims.role(&self.config),
                email_unknown: userinfo_failed && claims.usable_email(&self.config).is_none(),
                profile: claims.into_profile(&self.config),
                key_expiry: self.config.use_expiry_from_token.then_some(token_expiry),
            },
        })
    }
}

#[cfg(test)]
mod tests;

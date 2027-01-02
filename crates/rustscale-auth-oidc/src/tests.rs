//! The plugin against a fake provider that signs its own tokens, so
//! every way a login can be forged or refused can be produced on demand.
//! A real provider is exercised by the server's Docker tests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ed25519_dalek::{Signer, SigningKey};
use rustscale_types::{ProviderIdentity, Role, UserProfile};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;

const CLIENT_ID: &str = "rustscale";
const CLIENT_SECRET: &str = "s3cret-value";
const REDIRECT: &str = "https://ts.example.com/oidc/callback";

struct Issued {
    id_token: String,
    access_token: String,
    code_challenge: String,
}

struct IdpState {
    issuer: String,
    key: SigningKey,
    kid: String,
    codes: HashMap<String, Issued>,
    userinfo: HashMap<String, Value>,
    next: u32,
    discoveries: u32,
    /// Whether the discovery document is not to be had now.
    down: bool,
}

#[derive(Clone)]
struct Idp(Arc<Mutex<IdpState>>);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sign(key: &SigningKey, kid: &str, payload: &Value) -> String {
    let header = json!({"alg": "EdDSA", "typ": "JWT", "kid": kid});
    let signed = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(payload.to_string())
    );
    let signature = key.sign(signed.as_bytes());
    format!("{signed}.{}", B64.encode(signature.to_bytes()))
}

/// A login the browser has been sent to the provider for, as the server
/// remembers it.
struct Started {
    request: LoginRequest,
    start: LoginStart,
}

/// What the provider does differently from an honest one for one login.
#[derive(Default)]
struct Tamper {
    /// Claims that replace or extend the honest ones (`null` removes).
    claims: Value,
    /// Sign with a key the provider never published.
    foreign_key: bool,
    /// Drop the signature and claim `alg: none`.
    unsigned: bool,
    /// What the userinfo endpoint adds to the subject it always names.
    userinfo: Option<Value>,
    /// Answer the userinfo request with a server error.
    userinfo_fails: bool,
}

impl Idp {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let idp = Idp(Arc::new(Mutex::new(IdpState {
            issuer,
            key: SigningKey::from_bytes(&[7; 32]),
            kid: "key-1".into(),
            codes: HashMap::new(),
            userinfo: HashMap::new(),
            next: 0,
            discoveries: 0,
            down: false,
        })));
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .route("/userinfo", get(userinfo))
            .with_state(idp.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        idp
    }

    fn issuer(&self) -> String {
        self.0.lock().unwrap().issuer.clone()
    }

    fn config(&self) -> OidcConfig {
        OidcConfig {
            name: "oidc".into(),
            title: None,
            issuer: self.issuer(),
            client_id: CLIENT_ID.into(),
            client_secret: CLIENT_SECRET.into(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            extra_params: BTreeMap::new(),
            allowed_domains: vec![],
            allowed_users: vec![],
            allowed_groups: vec![],
            role_groups: BTreeMap::new(),
            require_verified_email: true,
            require_auth_time: true,
            use_expiry_from_token: false,
        }
    }

    fn rotate_key(&self) {
        let mut idp = self.0.lock().unwrap();
        idp.key = SigningKey::from_bytes(&[8; 32]);
        idp.kid = "key-2".into();
    }

    /// Play the provider's login page: the user signs in as `sub`, and
    /// the provider hands back an authorization code.
    fn authorize(&self, login: &Started, sub: &str, tamper: Tamper) -> String {
        let url = reqwest::Url::parse(&login.start.url).unwrap();
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(query["state"], login.request.state);
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["redirect_uri"], REDIRECT);
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["code_challenge_method"], "S256");

        let mut idp = self.0.lock().unwrap();
        let mut claims = json!({
            "iss": idp.issuer,
            "sub": sub,
            "aud": CLIENT_ID,
            "iat": now_secs(),
            "exp": now_secs() + 300,
            "nonce": query["nonce"],
            "preferred_username": sub,
            "name": format!("{sub} Example"),
            "email": format!("{sub}@example.com"),
            "email_verified": true,
        });
        if let Some(overrides) = tamper.claims.as_object() {
            for (name, value) in overrides {
                if value.is_null() {
                    claims.as_object_mut().unwrap().remove(name);
                } else {
                    claims[name] = value.clone();
                }
            }
        }
        let id_token = if tamper.unsigned {
            format!(
                "{}.{}.",
                B64.encode(json!({"alg": "none"}).to_string()),
                B64.encode(claims.to_string())
            )
        } else if tamper.foreign_key {
            sign(&SigningKey::from_bytes(&[66; 32]), &idp.kid, &claims)
        } else {
            sign(&idp.key, &idp.kid, &claims)
        };
        idp.next += 1;
        let code = format!("code-{}", idp.next);
        let access_token = format!("access-{}", idp.next);
        if !tamper.userinfo_fails {
            let info = tamper.userinfo.unwrap_or_else(|| json!({"sub": sub}));
            idp.userinfo.insert(access_token.clone(), info);
        }
        idp.codes.insert(
            code.clone(),
            Issued {
                id_token,
                access_token,
                code_challenge: query["code_challenge"].clone(),
            },
        );
        code
    }
}

async fn discovery(State(idp): State<Idp>) -> Result<Json<Value>, StatusCode> {
    let mut idp = idp.0.lock().unwrap();
    idp.discoveries += 1;
    if idp.down {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let issuer = &idp.issuer;
    Ok(Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
    })))
}

async fn jwks(State(idp): State<Idp>) -> Json<Value> {
    let idp = idp.0.lock().unwrap();
    Json(json!({"keys": [{
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "kid": idp.kid,
        "x": B64.encode(idp.key.verifying_key().to_bytes()),
    }]}))
}

/// The token endpoint, as strict as a real one: the code works once, the
/// client must authenticate, and the PKCE verifier must match.
async fn token(
    State(idp): State<Idp>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    let refuse = |error: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": error})));
    let basic =
        base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"));
    let by_header = headers
        .get("authorization")
        .is_some_and(|h| h.to_str().unwrap() == format!("Basic {basic}"));
    let by_body = form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET);
    if !by_header && !by_body {
        return refuse("invalid_client");
    }
    if form.get("redirect_uri").map(String::as_str) != Some(REDIRECT) {
        return refuse("invalid_grant");
    }
    let Some(issued) = form
        .get("code")
        .and_then(|code| idp.0.lock().unwrap().codes.remove(code))
    else {
        return refuse("invalid_grant");
    };
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if B64.encode(Sha256::digest(verifier.as_bytes())) != issued.code_challenge {
        return refuse("invalid_grant");
    }
    (
        StatusCode::OK,
        Json(json!({
            "access_token": issued.access_token,
            "token_type": "Bearer",
            "expires_in": 300,
            "id_token": issued.id_token,
        })),
    )
}

async fn userinfo(State(idp): State<Idp>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    let token = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or_default();
    match idp.0.lock().unwrap().userinfo.get(token) {
        Some(info) => (StatusCode::OK, Json(info.clone())),
        None => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({}))),
    }
}

rustscale_plugin_api::interactive_auth_tests!(Arc::new(
    OidcLogin::discover(Idp::start().await.config())
        .await
        .unwrap()
));

#[tokio::test]
async fn a_provider_is_called_by_its_name_and_vouches_for_its_own_users() {
    let idp = Idp::start().await;
    let oidc = OidcLogin::discover(idp.config()).await.unwrap();
    assert_eq!(oidc.title(), "127.0.0.1");
    let mut named = idp.config();
    named.name = "partners".into();
    named.title = Some("Partner Ltd".into());
    let named = OidcLogin::discover(named).await.unwrap();
    assert_eq!((named.name(), named.title()), ("partners", "Partner Ltd"));
    let user = |issuer: String| ProviderIdentity::new(issuer, "alice");
    assert!(oidc.vouches_for(&user(idp.issuer())));
    assert!(!oidc.vouches_for(&user(format!("{}/other", idp.issuer()))));
    assert!(!oidc.vouches_for(&user("https://evil.example".into())));
}

fn ctx() -> Ctx {
    Ctx::start(rustscale_plugin_api::RequestId(0))
}

async fn begin(oidc: &OidcLogin, purpose: LoginPurpose) -> Started {
    static LOGINS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = LOGINS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let request = LoginRequest {
        state: format!("{n:064x}"),
        callback_url: REDIRECT.into(),
        purpose,
        started: SystemTime::now(),
    };
    let start = oidc.begin(&ctx(), &request).await.unwrap();
    Started { request, start }
}

fn answer(login: &Started, parameters: &[(&str, &str)]) -> LoginAnswer {
    let state = ("state", login.request.state.as_str());
    LoginAnswer {
        login: login.request.clone(),
        kept: login.start.kept.clone(),
        parameters: (std::iter::once(&state).chain(parameters))
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    }
}

/// The provider sends the browser back with `code`.
async fn finish(oidc: &OidcLogin, login: &Started, code: &str) -> LoginOutcome {
    let answer = answer(login, &[("code", code)]);
    oidc.finish(&ctx(), answer).await.unwrap()
}

/// A whole login as `sub`, with the provider misbehaving as `tamper` says.
async fn login(oidc: &OidcLogin, idp: &Idp, sub: &str, tamper: Tamper) -> LoginOutcome {
    let start = begin(oidc, LoginPurpose::Join).await;
    let code = idp.authorize(&start, sub, tamper);
    finish(oidc, &start, &code).await
}

fn identity(outcome: LoginOutcome) -> Identity {
    match outcome {
        LoginOutcome::Authenticated(identity) => identity,
        LoginOutcome::Denied { reason } => panic!("login denied: {reason}"),
    }
}

fn assert_denied(outcome: LoginOutcome, what: &str) {
    assert!(
        matches!(outcome, LoginOutcome::Denied { .. }),
        "{what}: expected a refusal, got {outcome:?}"
    );
}

fn claims(claims: Value) -> Tamper {
    Tamper {
        claims,
        ..Tamper::default()
    }
}

#[tokio::test]
async fn login_yields_the_users_identity() {
    let idp = Idp::start().await;
    let mut config = idp.config();
    config
        .extra_params
        .insert("prompt".into(), "select_account".into());
    let oidc = OidcLogin::discover(config).await.unwrap();

    let start = begin(&oidc, LoginPurpose::Join).await;
    let url = reqwest::Url::parse(&start.start.url).unwrap();
    assert!(
        start
            .start
            .url
            .starts_with(&format!("{}/authorize?", idp.issuer()))
    );
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(query["scope"], "openid profile email");
    assert_eq!(query["prompt"], "select_account");
    assert!(query["nonce"].len() >= 16 && query["code_challenge"].len() >= 43);
    // What proves the login stays between the server and the provider.
    let kept: Kept = serde_json::from_str(&start.start.kept).unwrap();
    assert!(!start.start.url.contains(kept.pkce_verifier.secret()));
    assert!(!format!("{:?}", start.start).contains(kept.pkce_verifier.secret()));

    let code = idp.authorize(&start, "alice", Tamper::default());
    let identity = identity(finish(&oidc, &start, &code).await);
    assert_eq!(identity.key_expiry, None);
    assert_eq!(
        identity.profile,
        UserProfile {
            identity: ProviderIdentity::new(idp.issuer(), "alice"),
            name: "alice".into(),
            display_name: Some("alice Example".into()),
            email: Some("alice@example.com".into()),
            profile_pic_url: None,
        }
    );
}

#[tokio::test]
async fn a_login_to_show_the_person_is_there_now_has_them_sign_in_again() {
    let idp = Idp::start().await;
    let mut config = idp.config();
    config
        .extra_params
        .insert("prompt".into(), "select_account".into());
    let oidc = OidcLogin::discover(config).await.unwrap();
    let sign_in = async |purpose: LoginPurpose, tamper: Tamper| {
        let start = begin(&oidc, purpose).await;
        let code = idp.authorize(&start, "alice", tamper);
        (start.start.url.clone(), finish(&oidc, &start, &code).await)
    };

    // The provider is asked not to go by a session it has, whatever
    // prompt the configuration asks for otherwise.
    let signed_in = |ago: u64| claims(json!({"auth_time": now_secs() - ago}));
    let (url, outcome) = sign_in(LoginPurpose::ProveNow, signed_in(0)).await;
    let url = reqwest::Url::parse(&url).unwrap();
    let asked: Vec<(String, String)> = url
        .query_pairs()
        .into_owned()
        .filter(|(name, _)| name == "prompt" || name == "max_age")
        .collect();
    assert_eq!(
        asked,
        [
            ("prompt".to_owned(), "login".to_owned()),
            ("max_age".to_owned(), "0".to_owned())
        ]
    );
    identity(outcome);

    // A provider that answers with a sign-in from before is refused,
    // allowing for a clock a little behind.
    let (_, outcome) = sign_in(LoginPurpose::ProveNow, signed_in(3600)).await;
    assert_denied(outcome, "did not have you sign in again");
    let (_, outcome) = sign_in(LoginPurpose::ProveNow, signed_in(30)).await;
    identity(outcome);
    // One that does not say when the person signed in may have gone by
    // its session.
    let (_, outcome) = sign_in(LoginPurpose::ProveNow, Tamper::default()).await;
    assert_denied(outcome, "did not show that you signed in again");
    // A device joining is not held to any of this.
    let (url, outcome) = sign_in(LoginPurpose::Join, signed_in(3600)).await;
    assert!(url.contains("prompt=select_account") && !url.contains("max_age"));
    identity(outcome);

    // Unless the administrator said that the provider never says: then
    // it is still asked, and still held to what it does say.
    let mut config = idp.config();
    config.require_auth_time = false;
    let oidc = OidcLogin::discover(config).await.unwrap();
    let sign_in = async |tamper: Tamper| {
        let start = begin(&oidc, LoginPurpose::ProveNow).await;
        assert!(start.start.url.contains("max_age=0"));
        let code = idp.authorize(&start, "alice", tamper);
        finish(&oidc, &start, &code).await
    };
    identity(sign_in(Tamper::default()).await);
    assert_denied(sign_in(signed_in(3600)).await, "an earlier sign-in");
}

#[tokio::test]
async fn a_code_counts_only_once_and_for_the_login_it_was_issued_for() {
    let idp = Idp::start().await;
    let oidc = OidcLogin::discover(idp.config()).await.unwrap();
    let start = begin(&oidc, LoginPurpose::Join).await;
    let code = idp.authorize(&start, "alice", Tamper::default());
    identity(finish(&oidc, &start, &code).await);
    assert_denied(finish(&oidc, &start, &code).await, "spent code");

    // A code stolen from someone else's login and brought to one's own.
    let victim = begin(&oidc, LoginPurpose::Join).await;
    let own = begin(&oidc, LoginPurpose::Join).await;
    let code = idp.authorize(&victim, "alice", Tamper::default());
    assert_denied(finish(&oidc, &own, &code).await, "another login's code");

    // Of two codes neither is taken.
    let start = begin(&oidc, LoginPurpose::Join).await;
    let code = idp.authorize(&start, "alice", Tamper::default());
    let two = answer(&start, &[("code", "other"), ("code", &code)]);
    assert_denied(oidc.finish(&ctx(), two).await.unwrap(), "two codes");
}

#[tokio::test]
async fn forged_or_misdirected_id_tokens_are_refused() {
    let idp = Idp::start().await;
    let oidc = OidcLogin::discover(idp.config()).await.unwrap();
    let past = now_secs() - 3600;
    let cases = [
        (
            "replayed nonce",
            claims(json!({"nonce": "from-another-login"})),
        ),
        ("missing nonce", claims(json!({"nonce": null}))),
        (
            "token for another client",
            claims(json!({"aud": "another-app"})),
        ),
        (
            "token from another issuer",
            claims(json!({"iss": "https://evil.example"})),
        ),
        (
            "expired token",
            claims(json!({"exp": past, "iat": past - 300})),
        ),
        (
            "signed with an unpublished key",
            Tamper {
                foreign_key: true,
                ..Tamper::default()
            },
        ),
        (
            "unsigned token",
            Tamper {
                unsigned: true,
                ..Tamper::default()
            },
        ),
    ];
    for (what, tamper) in cases {
        assert_denied(login(&oidc, &idp, "alice", tamper).await, what);
    }
    // The same provider, behaving, is accepted.
    identity(login(&oidc, &idp, "alice", Tamper::default()).await);
}

#[tokio::test]
async fn provider_errors_and_missing_codes_are_refused() {
    let idp = Idp::start().await;
    let oidc = OidcLogin::discover(idp.config()).await.unwrap();

    let start = begin(&oidc, LoginPurpose::Join).await;
    let refused = answer(&start, &[("error", "access_denied")]);
    assert_denied(
        oidc.finish(&ctx(), refused).await.unwrap(),
        "provider error",
    );

    let start = begin(&oidc, LoginPurpose::Join).await;
    let empty = answer(&start, &[]);
    assert_denied(oidc.finish(&ctx(), empty).await.unwrap(), "no code");

    let start = begin(&oidc, LoginPurpose::Join).await;
    assert_denied(
        finish(&oidc, &start, "code-never-issued").await,
        "unknown code",
    );
}

#[tokio::test]
async fn userinfo_extends_the_token_only_for_the_same_subject() {
    let idp = Idp::start().await;
    let mut config = idp.config();
    config.allowed_groups = vec!["admins".into()];
    let oidc = OidcLogin::discover(config).await.unwrap();

    // Groups come from userinfo when the token has none.
    let tamper = Tamper {
        userinfo: Some(json!({
            "sub": "alice",
            "groups": ["staff", "admins"],
            "name": "Alice From Userinfo",
            "picture": "https://idp.example/alice.png",
        })),
        ..Tamper::default()
    };
    let profile = identity(login(&oidc, &idp, "alice", tamper).await).profile;
    assert_eq!(profile.display_name.as_deref(), Some("Alice From Userinfo"));
    assert_eq!(
        profile.profile_pic_url.as_deref(),
        Some("https://idp.example/alice.png")
    );

    // Userinfo about somebody else is ignored, so its groups do not count.
    let tamper = Tamper {
        userinfo: Some(json!({"sub": "root", "groups": ["admins"]})),
        ..Tamper::default()
    };
    assert_denied(
        login(&oidc, &idp, "alice", tamper).await,
        "userinfo for another subject",
    );

    // Groups in the token itself work, as a list or a single name.
    for groups in [json!(["admins"]), json!("admins")] {
        identity(login(&oidc, &idp, "alice", claims(json!({"groups": groups}))).await);
    }
    assert_denied(
        login(&oidc, &idp, "alice", claims(json!({"groups": ["staff"]}))).await,
        "wrong group",
    );
    assert_denied(
        login(&oidc, &idp, "alice", Tamper::default()).await,
        "no groups at all",
    );
}

#[tokio::test]
async fn groups_give_roles_only_where_the_administrator_said_which() {
    let idp = Idp::start().await;
    let role = async |config: OidcConfig, tamper: Tamper| {
        let oidc = OidcLogin::discover(config).await.unwrap();
        identity(login(&oidc, &idp, "alice", tamper).await).role
    };
    let groups = |groups: &[&str]| claims(json!({"groups": groups}));

    // Nothing configured: a login says nothing about the role, whatever
    // the provider calls its groups.
    assert_eq!(role(idp.config(), groups(&["admin", "owner"])).await, None);

    let mut config = idp.config();
    config.role_groups = BTreeMap::from([
        (Role::Admin, vec!["netops".into(), "sre".into()]),
        (Role::Owner, vec!["founders".into()]),
        (Role::Auditor, vec!["security".into()]),
    ]);
    let role = async |tamper: Tamper| role(config.clone(), tamper).await;
    assert_eq!(role(groups(&["staff", "sre"])).await, Some(Role::Admin));
    // In the groups of several roles: the highest.
    let several = ["security", "netops", "founders"];
    assert_eq!(role(groups(&several)).await, Some(Role::Owner));
    assert_eq!(role(groups(&["security", "sre"])).await, Some(Role::Admin));
    // In none of them, or in no group at all: a member, said outright,
    // so that leaving a group takes the role away.
    assert_eq!(role(groups(&["staff"])).await, Some(Role::Member));
    assert_eq!(role(Tamper::default()).await, Some(Role::Member));
    // Group names are compared exactly, and a role's name is no group.
    assert_eq!(
        role(groups(&["Founders", "owner"])).await,
        Some(Role::Member)
    );

    // Groups from userinfo count only when it is about the same user.
    let from_userinfo = |sub: &str| Tamper {
        userinfo: Some(json!({"sub": sub, "groups": ["founders"]})),
        ..Tamper::default()
    };
    assert_eq!(role(from_userinfo("alice")).await, Some(Role::Owner));
    assert_eq!(role(from_userinfo("root")).await, Some(Role::Member));
}

#[tokio::test]
async fn a_failed_userinfo_request_refuses_only_logins_it_was_needed_for() {
    let idp = Idp::start().await;
    let failing = |claims: Value| Tamper {
        claims,
        userinfo_fails: true,
        ..Tamper::default()
    };
    let with = |change: &dyn Fn(&mut OidcConfig)| {
        let mut config = idp.config();
        change(&mut config);
        OidcLogin::discover(config)
    };
    let refused = |outcome: LoginOutcome, what: &str| match outcome {
        LoginOutcome::Denied { reason } => {
            assert!(reason.contains("Try again"), "{what}: {reason}")
        }
        other => panic!("{what}: expected a refusal, got {other:?}"),
    };

    // Groups give roles, and only userinfo could have named them: the
    // user is not taken for someone in no group.
    let roles = with(&|config| {
        config.role_groups = BTreeMap::from([(Role::Admin, vec!["netops".into()])]);
    })
    .await
    .unwrap();
    refused(
        login(&roles, &idp, "alice", failing(json!({}))).await,
        "roles",
    );
    // The ID token names them, or says there are none: nothing is open.
    let token_groups = |groups: Value| failing(json!({"groups": groups}));
    let held = login(&roles, &idp, "alice", token_groups(json!(["netops"]))).await;
    assert_eq!(identity(held).role, Some(Role::Admin));
    let none = login(&roles, &idp, "alice", token_groups(json!([]))).await;
    assert_eq!(identity(none).role, Some(Role::Member));

    // The allow-lists refuse either way, but not as a verdict on the user.
    let groups = with(&|config| config.allowed_groups = vec!["staff".into()])
        .await
        .unwrap();
    refused(
        login(&groups, &idp, "alice", failing(json!({}))).await,
        "allowed_groups",
    );
    let domains = with(&|config| config.allowed_domains = vec!["example.com".into()])
        .await
        .unwrap();
    refused(
        login(&domains, &idp, "alice", failing(json!({"email": null}))).await,
        "allowed_domains",
    );

    // Where nothing is decided on it, the login stands, and says when the
    // address is unknown rather than absent.
    let open = with(&|_| ()).await.unwrap();
    let known = identity(login(&open, &idp, "alice", failing(json!({}))).await);
    assert_eq!(known.profile.email.as_deref(), Some("alice@example.com"));
    assert!(!known.email_unknown);
    for no_address in [json!({"email": null}), json!({"email_verified": false})] {
        let unknown = identity(login(&open, &idp, "alice", failing(no_address.clone())).await);
        assert_eq!(unknown.profile.email, None);
        assert!(unknown.email_unknown);
        let absent = identity(login(&open, &idp, "alice", claims(no_address)).await);
        assert_eq!(absent.profile.email, None);
        assert!(!absent.email_unknown);
    }
}

#[tokio::test]
async fn an_unverified_email_from_userinfo_does_not_count_as_verified() {
    let idp = Idp::start().await;
    let mut config = idp.config();
    config.allowed_domains = vec!["corp.example".into()];
    let oidc = OidcLogin::discover(config).await.unwrap();
    // The token has a verified address elsewhere; userinfo claims an
    // address in the allowed domain without verification.
    let tamper = Tamper {
        userinfo: Some(json!({"sub": "alice", "email": "alice@corp.example"})),
        ..Tamper::default()
    };
    assert_denied(
        login(&oidc, &idp, "alice", tamper).await,
        "unverified userinfo email",
    );
    let tamper = Tamper {
        userinfo: Some(
            json!({"sub": "alice", "email": "alice@corp.example", "email_verified": true}),
        ),
        ..Tamper::default()
    };
    let profile = identity(login(&oidc, &idp, "alice", tamper).await).profile;
    assert_eq!(profile.email.as_deref(), Some("alice@corp.example"));
}

#[tokio::test]
async fn allow_lists_are_enforced_end_to_end() {
    let idp = Idp::start().await;
    let mut config = idp.config();
    config.allowed_domains = vec!["Example.com".into()];
    config.allowed_users = vec!["alice@example.com".into()];
    let oidc = OidcLogin::discover(config).await.unwrap();
    identity(login(&oidc, &idp, "alice", Tamper::default()).await);
    assert_denied(
        login(&oidc, &idp, "bob", Tamper::default()).await,
        "right domain, not in allowed_users",
    );
    assert_denied(
        login(
            &oidc,
            &idp,
            "alice",
            claims(json!({"email_verified": false})),
        )
        .await,
        "unverified email",
    );
}

#[tokio::test]
async fn node_expiry_can_follow_the_token() {
    let idp = Idp::start().await;
    let mut config = idp.config();
    config.use_expiry_from_token = true;
    let oidc = OidcLogin::discover(config).await.unwrap();
    let exp = now_secs() + 1234;
    let identity = identity(login(&oidc, &idp, "alice", claims(json!({"exp": exp}))).await);
    assert_eq!(
        identity.key_expiry,
        Some(UNIX_EPOCH + Duration::from_secs(exp))
    );
}

#[tokio::test]
async fn rotated_signing_keys_are_picked_up() {
    let idp = Idp::start().await;
    let oidc = OidcLogin::discover(idp.config()).await.unwrap();
    idp.rotate_key();

    // Right after discovery the keys are not fetched again, so a flood
    // of bad tokens cannot make the server hammer the provider.
    assert_denied(
        login(&oidc, &idp, "alice", Tamper::default()).await,
        "new key, discovery too recent",
    );
    assert_eq!(idp.0.lock().unwrap().discoveries, 1);

    // Later, a token signed with the new key triggers one re-discovery.
    {
        let mut discovery = oidc.provider.write().await;
        let earlier = Instant::now() - MIN_REDISCOVERY_INTERVAL - Duration::from_secs(1);
        let provider = discovery.provider.take().unwrap();
        discovery.provider = Some(Arc::new(Provider {
            client: provider.client.clone(),
            discovered: earlier,
        }));
    }
    identity(login(&oidc, &idp, "alice", Tamper::default()).await);
    assert_eq!(idp.0.lock().unwrap().discoveries, 2);
}

#[tokio::test]
async fn a_provider_that_was_down_at_first_is_used_once_it_answers() {
    let idp = Idp::start().await;
    idp.0.lock().unwrap().down = true;
    let discoveries = || idp.0.lock().unwrap().discoveries;

    // As a server does that must not start without the provider.
    let error = OidcLogin::discover(idp.config()).await.err().unwrap();
    assert!(matches!(error, OidcError::Discovery { .. }), "{error}");
    assert_eq!(discoveries(), 1);

    // One that starts anyway has the provider, which is not asked until
    // somebody logs in and knows its own users meanwhile.
    let oidc = OidcLogin::new(idp.config()).unwrap();
    assert_eq!(discoveries(), 1);
    assert_eq!(oidc.title(), "127.0.0.1");
    assert!(oidc.vouches_for(&ProviderIdentity {
        issuer: idp.issuer(),
        subject: "alice".into(),
    }));
    let request = LoginRequest {
        state: "0".repeat(64),
        callback_url: REDIRECT.into(),
        purpose: LoginPurpose::Join,
        started: SystemTime::now(),
    };
    // A login asks it, and fails in the way that says nothing was done
    // and the provider is why.
    let error = oidc.begin(&ctx(), &request).await.err().unwrap();
    assert!(matches!(error, PluginError::Unavailable { .. }), "{error}");
    assert_eq!(discoveries(), 2);
    // Another one right away does not ask again.
    let error = oidc.begin(&ctx(), &request).await.err().unwrap();
    assert!(matches!(error, PluginError::Unavailable { .. }), "{error}");
    assert_eq!(discoveries(), 2);

    // The provider comes back. Nothing tells the server: the next login
    // that may ask finds out, and goes through.
    idp.0.lock().unwrap().down = false;
    assert!(oidc.begin(&ctx(), &request).await.is_err());
    {
        let mut discovery = oidc.provider.write().await;
        let failed = discovery.failed.as_mut().unwrap();
        *failed -= MIN_DISCOVERY_RETRY_INTERVAL;
    }
    identity(login(&oidc, &idp, "alice", Tamper::default()).await);
    assert_eq!(discoveries(), 3);
    identity(login(&oidc, &idp, "bob", Tamper::default()).await);
    assert_eq!(discoveries(), 3);
}

#[tokio::test]
async fn bad_configuration_is_refused_at_startup() {
    let idp = Idp::start().await;

    let mut config = idp.config();
    config
        .extra_params
        .insert("redirect_uri".into(), "https://evil.example".into());
    let err = OidcLogin::discover(config).await.unwrap_err();
    assert!(matches!(err, OidcError::Config(_)), "{err}");

    // A provider whose discovery document names another issuer.
    let mut config = idp.config();
    config.issuer = format!("{}/", idp.issuer().replace("127.0.0.1", "localhost"));
    assert!(matches!(
        OidcLogin::discover(config).await.unwrap_err(),
        OidcError::Discovery { .. }
    ));

    // Nothing listening.
    let mut config = idp.config();
    config.issuer = "http://127.0.0.1:9".into();
    assert!(matches!(
        OidcLogin::discover(config).await.unwrap_err(),
        OidcError::Discovery { .. }
    ));
}

#[tokio::test]
async fn the_client_secret_is_not_in_debug_output() {
    let idp = Idp::start().await;
    let oidc = OidcLogin::discover(idp.config()).await.unwrap();
    let shown = format!("{oidc:?} {:?}", idp.config());
    assert!(!shown.contains(CLIENT_SECRET), "{shown}");
    assert!(shown.contains(CLIENT_ID));
}

mod claim_rules {
    use super::super::claims::Claims;
    use super::*;

    fn base() -> Claims {
        Claims {
            issuer: "https://idp.example/".into(),
            subject: "sub-1".into(),
            username: Some("alice".into()),
            display_name: None,
            email: Some("alice@example.com".into()),
            email_verified: true,
            picture: None,
            groups: Some(vec!["staff".into()]),
        }
    }

    fn config() -> OidcConfig {
        OidcConfig {
            name: "oidc".into(),
            title: None,
            issuer: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            scopes: vec![],
            extra_params: BTreeMap::new(),
            allowed_domains: vec![],
            allowed_users: vec![],
            allowed_groups: vec![],
            role_groups: BTreeMap::new(),
            require_verified_email: true,
            require_auth_time: true,
            use_expiry_from_token: false,
        }
    }

    #[test]
    fn no_lists_allow_everyone_the_provider_authenticated() {
        let mut claims = base();
        claims.email = None;
        claims.groups = None;
        assert!(claims.check_allowed(&config()).is_ok());
    }

    #[test]
    fn every_configured_list_must_pass() {
        let allow = |domains: &[&str], users: &[&str], groups: &[&str]| {
            let mut config = config();
            config.allowed_domains = domains.iter().map(|s| s.to_string()).collect();
            config.allowed_users = users.iter().map(|s| s.to_string()).collect();
            config.allowed_groups = groups.iter().map(|s| s.to_string()).collect();
            base().check_allowed(&config).is_ok()
        };
        assert!(allow(&["example.com"], &[], &[]));
        assert!(allow(&["other.org", "EXAMPLE.COM"], &[], &[]));
        assert!(!allow(&["example.org"], &[], &[]));
        // A domain is matched whole, not as a suffix.
        assert!(!allow(&["ample.com"], &[], &[]));
        assert!(!allow(&["com"], &[], &[]));
        assert!(allow(&[], &["alice@example.com"], &[]));
        assert!(!allow(&[], &["bob@example.com"], &[]));
        assert!(allow(&[], &[], &["admins", "staff"]));
        assert!(!allow(&[], &[], &["admins"]));
        assert!(allow(&["example.com"], &["alice@example.com"], &["staff"]));
        assert!(!allow(
            &["example.com"],
            &["alice@example.com"],
            &["admins"]
        ));
        assert!(!allow(&["example.com"], &["bob@example.com"], &["staff"]));
        assert!(!allow(&["example.org"], &["alice@example.com"], &["staff"]));
    }

    #[test]
    fn email_lists_need_a_verified_email_unless_configured_otherwise() {
        let mut config = config();
        config.allowed_domains = vec!["example.com".into()];
        let mut claims = base();
        claims.email_verified = false;
        assert!(claims.check_allowed(&config).is_err());
        let mut missing = base();
        missing.email = None;
        assert!(missing.check_allowed(&config).is_err());

        config.require_verified_email = false;
        assert!(claims.check_allowed(&config).is_ok());
        assert!(missing.check_allowed(&config).is_err());
    }

    #[test]
    fn the_last_at_sign_separates_the_domain() {
        let mut config = config();
        config.allowed_domains = vec!["example.com".into()];
        let mut claims = base();
        claims.email = Some("\"mallory@example.com\"@evil.example".into());
        assert!(claims.check_allowed(&config).is_err());
    }

    #[test]
    fn profile_keeps_only_a_usable_email_and_falls_back_for_the_name() {
        let profile = base().into_profile(&config());
        // The issuer keeps its trailing slash: it is not rewritten.
        assert_eq!(
            profile.identity,
            ProviderIdentity::new("https://idp.example/", "sub-1")
        );
        assert_eq!(profile.name, "alice");
        assert_eq!(profile.email.as_deref(), Some("alice@example.com"));

        let mut unverified = base();
        unverified.email_verified = false;
        unverified.username = None;
        let profile = unverified.clone().into_profile(&config());
        assert_eq!((profile.email, profile.name.as_str()), (None, "sub-1"));

        // A username that reads as an address is not shown as the account
        // unless it is the user's usable email.
        let mut posing = base();
        posing.email_verified = false;
        posing.username = Some("ceo@corp.example".into());
        let profile = posing.clone().into_profile(&config());
        assert_eq!((profile.email, profile.name.as_str()), (None, "sub-1"));
        posing.email_verified = true;
        assert_eq!(
            posing.clone().into_profile(&config()).name,
            "alice@example.com"
        );
        posing.username = posing.email.clone();
        assert_eq!(posing.into_profile(&config()).name, "alice@example.com");

        let mut lenient = config();
        lenient.require_verified_email = false;
        let profile = unverified.into_profile(&lenient);
        assert_eq!(profile.name, "alice@example.com");
        assert_eq!(profile.email.as_deref(), Some("alice@example.com"));
    }
}

#[tokio::test]
async fn an_email_is_used_exactly_as_sent_or_not_at_all() {
    let idp = Idp::start().await;
    // Cut to the length that is stored, each of these would read as an
    // address at the allowed domain.
    let too_long = format!("{}@example.com.evil.example", "a".repeat(243));
    assert!(
        too_long
            .chars()
            .take(255)
            .collect::<String>()
            .ends_with("@example.com")
    );
    let unclean = "mallory@example.com\u{0}.evil.example";

    let mut config = idp.config();
    config.allowed_domains = vec!["example.com".into()];
    let restricted = OidcLogin::discover(config).await.unwrap();
    let open = OidcLogin::discover(idp.config()).await.unwrap();
    for email in [too_long.as_str(), unclean] {
        let tamper = || claims(json!({"email": email, "email_verified": true}));
        assert_denied(login(&restricted, &idp, "alice", tamper()).await, email);
        // Where nothing depends on the email, the user simply has none.
        let profile = identity(login(&open, &idp, "alice", tamper()).await).profile;
        assert_eq!(profile.email, None);
    }
}

#[tokio::test]
async fn claim_text_is_cleaned_before_it_is_stored() {
    let idp = Idp::start().await;
    let oidc = OidcLogin::discover(idp.config()).await.unwrap();
    let tamper = claims(json!({
        "preferred_username": format!("  al\u{0}ice\n{}", "x".repeat(400)),
        "name": "\u{1b}[31m",
    }));
    let profile = identity(login(&oidc, &idp, "alice", tamper).await).profile;
    assert!(profile.name.starts_with("alicexxx"));
    assert_eq!(profile.name.chars().count(), 253);
    assert_eq!(profile.display_name.as_deref(), Some("[31m"));
}

#[test]
fn text_from_outside_stays_on_its_line_of_the_log() {
    let forged = "access_denied\n2026-01-01T00:00:00Z  INFO \u{1b}[32mall is well\r\n";
    let logged = one_line(forged);
    assert!(!logged.contains(char::is_control), "{logged:?}");
    assert!(logged.starts_with("\"access_denied\\n2026"), "{logged:?}");

    let logged = one_line(&"é".repeat(100_000));
    assert_eq!(logged, format!("\"{}\" (cut)", "é".repeat(500)));
}

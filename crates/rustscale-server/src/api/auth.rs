//! Who is calling the API, and what they may do.
//!
//! A person calls the API with a personal access token, or from the
//! admin console with the session their browser holds (see
//! [`crate::web`]). Either does what the person's role allows at that
//! moment.
//!
//! A program calls the API as an OAuth client: it trades its client
//! secret for an access token that lasts an hour, and sends the token
//! with each request. A client secret looks like
//! `tskey-client-<client id>-<secret>` and a token like
//! `tskey-api-<prefix>-<secret>`. The id and the prefix are public
//! lookup parts; of each secret only a SHA-256 is stored, compared in
//! constant time. The secrets are 256 random bits, so a fast hash is
//! enough: there is nothing to brute-force that a slow hash would
//! protect.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use base64::Engine;
use rustscale_core::{CoreResult, Tailnet};
use rustscale_plugin_api::{NewOAuthClient, PluginError, PluginResult, Store};
use rustscale_types::{Actor, ApiToken, OAuthClient, OAuthClientId, PersonalToken, Role, UserId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::ApiError;
use crate::AppState;
use crate::web::{NoSession, Session};

/// How long an access token lasts. Tailscale's last as long, and there
/// as here the time cannot be changed.
pub const TOKEN_LIFETIME: Duration = Duration::from_secs(3600);

const CLIENT_SECRET_PREFIX: &str = "tskey-client-";
const TOKEN_PREFIX: &str = "tskey-api-";
const CLIENT_ID_LEN: usize = 16;
const TOKEN_PREFIX_LEN: usize = 16;

/// The scopes a client can hold, by Tailscale's names: each names a
/// part of the API, with `:read` for reading it only.
pub const SCOPES: [&str; 18] = [
    "all",
    "all:read",
    "api_access_tokens",
    "api_access_tokens:read",
    "auth_keys",
    "auth_keys:read",
    "devices:core",
    "devices:core:read",
    "devices:routes",
    "devices:routes:read",
    "feature_settings",
    "feature_settings:read",
    "policy_file",
    "policy_file:read",
    "dns",
    "dns:read",
    "users",
    "users:read",
];

/// What a caller asks to do. The console is told by these names what
/// the person using it may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    ReadKeys,
    WriteKeys,
    /// See the personal access tokens, without the tokens themselves.
    ReadTokens,
    /// Create and revoke personal access tokens.
    WriteTokens,
    ReadDevices,
    WriteDevices,
    ReadRoutes,
    WriteRoutes,
    ReadPolicy,
    WritePolicy,
    ReadSettings,
    WriteSettings,
    ReadDns,
    WriteDns,
    ReadUsers,
    /// Change the roles of others.
    WriteUsers,
}

impl Action {
    pub const ALL: [Action; 16] = [
        Action::ReadKeys,
        Action::WriteKeys,
        Action::ReadTokens,
        Action::WriteTokens,
        Action::ReadDevices,
        Action::WriteDevices,
        Action::ReadRoutes,
        Action::WriteRoutes,
        Action::ReadPolicy,
        Action::WritePolicy,
        Action::ReadSettings,
        Action::WriteSettings,
        Action::ReadDns,
        Action::WriteDns,
        Action::ReadUsers,
        Action::WriteUsers,
    ];

    fn is_read(self) -> bool {
        matches!(
            self,
            Action::ReadKeys
                | Action::ReadTokens
                | Action::ReadUsers
                | Action::ReadDevices
                | Action::ReadRoutes
                | Action::ReadPolicy
                | Action::ReadSettings
                | Action::ReadDns
        )
    }

    /// The scope that allows this and nothing else.
    fn scope(self) -> &'static str {
        match self {
            Action::ReadKeys => "auth_keys:read",
            Action::WriteKeys => "auth_keys",
            Action::ReadTokens => "api_access_tokens:read",
            Action::WriteTokens => "api_access_tokens",
            Action::ReadUsers => "users:read",
            Action::WriteUsers => "users",
            Action::ReadDevices => "devices:core:read",
            Action::WriteDevices => "devices:core",
            Action::ReadRoutes => "devices:routes:read",
            Action::WriteRoutes => "devices:routes",
            Action::ReadPolicy => "policy_file:read",
            Action::WritePolicy => "policy_file",
            Action::ReadSettings => "feature_settings:read",
            Action::WriteSettings => "feature_settings",
            Action::ReadDns => "dns:read",
            Action::WriteDns => "dns",
        }
    }
}

/// Whether holding `held` allows what `wanted` allows: the same scope,
/// its `:read` form, or anything under `all`.
fn covers(held: &str, wanted: &str) -> bool {
    held == wanted
        || held == "all"
        || (held == "all:read" && wanted.ends_with(":read"))
        || wanted.strip_suffix(":read") == Some(held)
}

/// Who is calling the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// A program, through an access token of an OAuth client. It may do
    /// what the token's scopes say, and give the tags the token holds.
    OAuthClient {
        id: OAuthClientId,
        scopes: BTreeSet<String>,
        tags: BTreeSet<String>,
    },
    /// A person, who may do what their role allows.
    User { id: UserId, role: Role },
}

impl Caller {
    /// Whether the caller may do `action`: by its scopes for a client,
    /// and for a person by their role, as on Tailscale. Keys and
    /// personal access tokens are managed by Owners, Admins, Network admins and IT admins, devices
    /// and the tailnet's settings by Owners, Admins and IT admins, and
    /// the policy file, the DNS settings and the routes devices serve by
    /// Owners, Admins and Network admins. Those and Billing admins and Auditors read
    /// everything. Members administer nothing.
    pub fn may(&self, action: Action) -> bool {
        match self {
            Caller::OAuthClient { scopes, .. } => {
                scopes.iter().any(|held| covers(held, action.scope()))
            }
            Caller::User { role, .. } => match (role, action) {
                (Role::Member, _) => false,
                (_, action) if action.is_read() => true,
                // The core holds whoever creates these to the same.
                (role, Action::WriteKeys) => role.creates_auth_keys(),
                (role, Action::WriteTokens) => role.has_personal_tokens(),
                (Role::Owner | Role::Admin, _) => true,
                (Role::ItAdmin, Action::WritePolicy | Action::WriteRoutes | Action::WriteDns) => {
                    false
                }
                (Role::ItAdmin, _) => true,
                (
                    Role::NetworkAdmin,
                    Action::WritePolicy | Action::WriteRoutes | Action::WriteDns,
                ) => true,
                (Role::NetworkAdmin | Role::BillingAdmin | Role::Auditor, _) => false,
            },
        }
    }

    /// Whether the caller is an OAuth client whose scopes cover `scope`,
    /// a scope by name.
    pub fn holds_scope(&self, scope: &str) -> bool {
        match self {
            Caller::OAuthClient { scopes, .. } => {
                SCOPES.contains(&scope) && scopes.iter().any(|held| covers(held, scope))
            }
            Caller::User { .. } => false,
        }
    }

    /// The caller as the one asking for something to be done.
    pub fn actor(&self) -> Actor {
        match self {
            Caller::OAuthClient { id, .. } => Actor::OAuthClient(*id),
            Caller::User { id, .. } => Actor::User(*id),
        }
    }
}

fn hash(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

fn random_hex(bytes: usize) -> PluginResult<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| PluginError::Backend {
        plugin: "api",
        source: e.to_string().into(),
    })?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// The public and the secret part of `text`, which starts with `prefix`
/// and whose public part is `public_len` characters long.
fn parts<'a>(text: &'a str, prefix: &str, public_len: usize) -> Option<(&'a str, &'a str)> {
    let (public, secret) = text.strip_prefix(prefix)?.split_once('-')?;
    (public.len() == public_len && !secret.is_empty()).then_some((public, secret))
}

/// Create an OAuth client. Returns its secret, which is shown once and
/// never stored, and the stored record.
///
/// Fails with [`PluginError::Invalid`] for a scope this server does not
/// serve, and for a client that could do nothing: one without scopes,
/// or one that may create keys and holds no tag, since every key a
/// client creates has to give tags.
pub async fn create_client(
    tailnet: &Tailnet,
    scopes: BTreeSet<String>,
    tags: BTreeSet<String>,
    description: String,
) -> CoreResult<(String, OAuthClient)> {
    if scopes.is_empty() {
        return Err(PluginError::Invalid(format!(
            "an OAuth client needs a scope: one of {}",
            SCOPES.join(", ")
        ))
        .into());
    }
    if let Some(unknown) = scopes
        .iter()
        .find(|scope| !SCOPES.contains(&scope.as_str()))
    {
        return Err(PluginError::Invalid(format!(
            "unknown scope {unknown:?}: expected one of {}",
            SCOPES.join(", ")
        ))
        .into());
    }
    let creates_keys = scopes.iter().any(|held| covers(held, "auth_keys"));
    if creates_keys && tags.is_empty() {
        return Err(PluginError::Invalid(
            "an OAuth client that may create keys needs a tag: every key it creates gives tags, \
             and only those the client holds or that these own"
                .into(),
        )
        .into());
    }
    let client_id = random_hex(CLIENT_ID_LEN / 2)?;
    let secret = random_hex(32)?;
    let client = tailnet
        .create_oauth_client(NewOAuthClient {
            client_id: client_id.clone(),
            secret_hash: hash(&secret),
            scopes,
            tags,
            description,
            created_at: SystemTime::now(),
        })
        .await?;
    Ok((
        format!("{CLIENT_SECRET_PREFIX}{client_id}-{secret}"),
        client,
    ))
}

/// The client `secret` is the secret of, if it is one.
pub async fn client_for_secret(
    store: &dyn Store,
    secret: &str,
) -> PluginResult<Option<OAuthClient>> {
    let Some((client_id, secret)) = parts(secret, CLIENT_SECRET_PREFIX, CLIENT_ID_LEN) else {
        return Ok(None);
    };
    let client = store.oauth_client_by_client_id(client_id).await?;
    Ok(client.filter(|client| bool::from(hash(secret).ct_eq(&client.secret_hash))))
}

/// An access token for `client` that carries `scopes` and `tags`, good
/// for [`TOKEN_LIFETIME`] from `now`. Returns the token, which is
/// handed out once and never stored. Tokens that have expired are
/// cleared away on the way.
pub async fn issue_token(
    tailnet: &Tailnet,
    now: SystemTime,
    client: OAuthClientId,
    scopes: BTreeSet<String>,
    tags: BTreeSet<String>,
) -> CoreResult<String> {
    let prefix = random_hex(TOKEN_PREFIX_LEN / 2)?;
    let secret = random_hex(32)?;
    tailnet
        .create_api_token(ApiToken {
            prefix: prefix.clone(),
            secret_hash: hash(&secret),
            client,
            scopes,
            tags,
            created_at: now,
            expires_at: now + TOKEN_LIFETIME,
        })
        .await?;
    Ok(format!("{TOKEN_PREFIX}{prefix}-{secret}"))
}

/// How long a personal access token can last, in days, as on Tailscale.
pub const PERSONAL_TOKEN_DAYS: std::ops::RangeInclusive<u64> = 1..=90;
/// Tailscale's limit on the description of a key of any kind.
pub const MAX_DESCRIPTION: usize = 50;

/// Create a personal access token for `user`, on behalf of `by`, that
/// lasts `days` days from `now`. Returns the token, which is shown once
/// and never stored, and the stored record.
///
/// Fails like [`Tailnet::create_personal_token`], and with
/// [`PluginError::Invalid`] for a time or a description too long.
pub async fn create_personal_token(
    tailnet: &Tailnet,
    by: Actor,
    user: UserId,
    description: String,
    days: u64,
    now: SystemTime,
) -> CoreResult<(String, PersonalToken)> {
    if !PERSONAL_TOKEN_DAYS.contains(&days) {
        return Err(PluginError::Invalid(format!(
            "an API access token lasts {} to {} days",
            PERSONAL_TOKEN_DAYS.start(),
            PERSONAL_TOKEN_DAYS.end()
        ))
        .into());
    }
    if description.chars().count() > MAX_DESCRIPTION {
        return Err(PluginError::Invalid(format!(
            "the description must be at most {MAX_DESCRIPTION} characters"
        ))
        .into());
    }
    let prefix = random_hex(TOKEN_PREFIX_LEN / 2)?;
    let secret = random_hex(32)?;
    let token = PersonalToken {
        prefix: prefix.clone(),
        secret_hash: hash(&secret),
        user,
        description,
        created_at: now,
        expires_at: now + Duration::from_secs(days * 24 * 3600),
    };
    tailnet.create_personal_token(by, token.clone()).await?;
    Ok((format!("{TOKEN_PREFIX}{prefix}-{secret}"), token))
}

/// The person a personal access token speaks for at `now`, with the role
/// they have now.
async fn person_for_token(
    store: &dyn Store,
    now: SystemTime,
    prefix: &str,
    secret: &str,
) -> PluginResult<Option<Caller>> {
    let Some(stored) = store.personal_token_by_prefix(prefix).await? else {
        return Ok(None);
    };
    if !bool::from(hash(secret).ct_eq(&stored.secret_hash)) || stored.expires_at <= now {
        return Ok(None);
    }
    // A store deletes a user's tokens with the user; one asked in
    // between finds no user here. It deletes them too when the user gets
    // a role that has none; that one be left over opens nothing.
    let user = store.get_user(stored.user).await?;
    let user = user.filter(|user| user.role.has_personal_tokens());
    Ok(user.map(|user| Caller::User {
        id: user.id,
        role: user.role,
    }))
}

/// Who `token` speaks for at `now`: an OAuth client or, for a personal
/// token, its user. Nobody if it is not a token, has expired, or its
/// client or user is gone.
pub async fn caller_for_token(
    store: &dyn Store,
    now: SystemTime,
    token: &str,
) -> PluginResult<Option<Caller>> {
    let Some((prefix, secret)) = parts(token, TOKEN_PREFIX, TOKEN_PREFIX_LEN) else {
        return Ok(None);
    };
    let Some(stored) = store.api_token_by_prefix(prefix).await? else {
        return person_for_token(store, now, prefix, secret).await;
    };
    if !bool::from(hash(secret).ct_eq(&stored.secret_hash)) || stored.expires_at <= now {
        return Ok(None);
    }
    // Deleting a client deletes its tokens; this covers a store that
    // was asked for the token while the client was going.
    if store.get_oauth_client(stored.client).await?.is_none() {
        return Ok(None);
    }
    Ok(Some(Caller::OAuthClient {
        id: stored.client,
        scopes: stored.scopes,
        tags: stored.tags,
    }))
}

/// The user name and password of an `Authorization: Basic` header.
pub(super) fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, password) = text.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

/// The access token a request carries: as a bearer token, or as the
/// user name of basic authentication with an empty password, which is
/// how Tailscale's own tools send an API key.
fn presented_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(rest.trim().to_owned());
    }
    basic_credentials(headers).map(|(user, _)| user)
}

/// Every handler of the API takes the caller from here: a request with
/// neither a valid access token nor a console session gets no further.
///
/// A request that presents an access token stands or falls by it. Any
/// other is the console's if its browser is signed in there, by the
/// rules of [`Session`]: one that changes something must also show that
/// the console made it. An `Authorization` header that holds something
/// else does not stand in the way, since a reverse proxy that asks for a
/// password of its own passes it on.
impl FromRequestParts<AppState> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let nobody = || match state.api_enabled {
            true => ApiError::new(StatusCode::UNAUTHORIZED, "API token invalid"),
            // Turned off, the API is there for the console alone.
            false => ApiError::new(StatusCode::NOT_FOUND, "the API is turned off"),
        };
        let token = presented_token(&parts.headers).filter(|token| token.starts_with(TOKEN_PREFIX));
        if let Some(token) = token {
            if !state.api_enabled {
                return Err(nobody());
            }
            let store = &state.tailnet.plugins().store;
            let caller = caller_for_token(&**store, SystemTime::now(), &token).await?;
            return caller.ok_or_else(nobody);
        }
        if !state.web {
            return Err(nobody());
        }
        match Session::of(state, &parts.method, &parts.headers).await {
            Ok(session) => Ok(Caller::User {
                id: session.user.id,
                role: session.user.role,
            }),
            Err(NoSession::SignedOut) => Err(nobody()),
            Err(refused) => Err(refused.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustscale_core::CoreError;
    use rustscale_plugin_api::StoreOps as _;
    use rustscale_store_memory::MemoryStore;

    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    fn client(scopes: &[&str]) -> Caller {
        Caller::OAuthClient {
            id: OAuthClientId(1),
            scopes: set(scopes),
            tags: BTreeSet::new(),
        }
    }

    const ACTIONS: [Action; 16] = Action::ALL;

    fn allowed(caller: &Caller) -> Vec<Action> {
        ACTIONS.into_iter().filter(|a| caller.may(*a)).collect()
    }

    #[test]
    fn a_client_may_do_what_its_scopes_say_and_no_more() {
        use Action::*;
        assert_eq!(allowed(&client(&[])), []);
        assert_eq!(allowed(&client(&["all"])), ACTIONS);
        assert_eq!(
            allowed(&client(&["all:read"])),
            [
                ReadKeys,
                ReadTokens,
                ReadDevices,
                ReadRoutes,
                ReadPolicy,
                ReadSettings,
                ReadDns,
                ReadUsers
            ]
        );
        assert_eq!(
            allowed(&client(&["devices:routes"])),
            [ReadRoutes, WriteRoutes]
        );
        assert_eq!(allowed(&client(&["devices:routes:read"])), [ReadRoutes]);
        assert_eq!(
            allowed(&client(&["api_access_tokens"])),
            [ReadTokens, WriteTokens]
        );
        assert_eq!(allowed(&client(&["api_access_tokens:read"])), [ReadTokens]);
        assert_eq!(
            allowed(&client(&["feature_settings"])),
            [ReadSettings, WriteSettings]
        );
        assert_eq!(allowed(&client(&["feature_settings:read"])), [ReadSettings]);
        assert_eq!(allowed(&client(&["dns"])), [ReadDns, WriteDns]);
        assert_eq!(allowed(&client(&["dns:read"])), [ReadDns]);
        assert_eq!(allowed(&client(&["users"])), [ReadUsers, WriteUsers]);
        assert_eq!(allowed(&client(&["users:read"])), [ReadUsers]);
        assert_eq!(
            allowed(&client(&["policy_file"])),
            [ReadPolicy, WritePolicy]
        );
        assert_eq!(allowed(&client(&["policy_file:read"])), [ReadPolicy]);
        assert_eq!(allowed(&client(&["auth_keys"])), [ReadKeys, WriteKeys]);
        assert_eq!(allowed(&client(&["auth_keys:read"])), [ReadKeys]);
        assert_eq!(
            allowed(&client(&["devices:core"])),
            [ReadDevices, WriteDevices]
        );
        assert_eq!(allowed(&client(&["devices:core:read"])), [ReadDevices]);
        assert_eq!(
            allowed(&client(&["auth_keys", "devices:core:read"])),
            [ReadKeys, WriteKeys, ReadDevices]
        );
        // A scope this server does not know allows nothing.
        assert_eq!(allowed(&client(&["logs", "auth_keys:write", "ALL"])), []);
    }

    #[test]
    fn a_person_may_do_what_their_role_allows() {
        use Action::*;
        let may = |role| {
            allowed(&Caller::User {
                id: UserId(1),
                role,
            })
        };
        assert_eq!(may(Role::Owner), ACTIONS);
        assert_eq!(may(Role::Admin), ACTIONS);
        assert_eq!(
            may(Role::ItAdmin),
            [
                ReadKeys,
                WriteKeys,
                ReadTokens,
                WriteTokens,
                ReadDevices,
                WriteDevices,
                ReadRoutes,
                ReadPolicy,
                ReadSettings,
                WriteSettings,
                ReadDns,
                ReadUsers,
                WriteUsers
            ]
        );
        assert_eq!(
            may(Role::NetworkAdmin),
            [
                ReadKeys,
                WriteKeys,
                ReadTokens,
                WriteTokens,
                ReadDevices,
                ReadRoutes,
                WriteRoutes,
                ReadPolicy,
                WritePolicy,
                ReadSettings,
                ReadDns,
                WriteDns,
                ReadUsers
            ]
        );
        assert_eq!(
            may(Role::BillingAdmin),
            [
                ReadKeys,
                ReadTokens,
                ReadDevices,
                ReadRoutes,
                ReadPolicy,
                ReadSettings,
                ReadDns,
                ReadUsers
            ]
        );
        assert_eq!(
            may(Role::Auditor),
            [
                ReadKeys,
                ReadTokens,
                ReadDevices,
                ReadRoutes,
                ReadPolicy,
                ReadSettings,
                ReadDns,
                ReadUsers
            ]
        );
        assert_eq!(may(Role::Member), []);
    }

    #[tokio::test]
    async fn clients_that_could_do_nothing_are_not_created() {
        let store = Arc::new(MemoryStore::new());
        let net = Tailnet::new(rustscale_core::Plugins::with_store(store.clone()));
        let create = async |scopes: &[&str], tags: &[&str]| {
            create_client(&net, set(scopes), set(tags), String::new()).await
        };
        for (scopes, tags) in [
            (&[][..], &["tag:ci"][..]),
            (&["logs"], &["tag:ci"]),
            (&["auth_keys", "nonsense"], &["tag:ci"]),
            (&["auth_keys"], &[]),
            (&["all"], &[]),
        ] {
            let refused = create(scopes, tags).await;
            assert!(
                matches!(refused, Err(CoreError::Plugin(PluginError::Invalid(_)))),
                "{scopes:?} {tags:?}: {refused:?}"
            );
        }
        assert_eq!(store.list_oauth_clients().await.unwrap(), []);
        // Reading keys, or managing devices, takes no tag.
        create(&["auth_keys:read", "devices:core"], &[])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn only_the_secret_it_was_given_names_a_client() {
        let store = Arc::new(MemoryStore::new());
        let net = Tailnet::new(rustscale_core::Plugins::with_store(store.clone()));
        let (secret, made) = create_client(&net, set(&["all"]), set(&["tag:a"]), "ci".into())
            .await
            .unwrap();
        let (other_secret, other) =
            create_client(&net, set(&["all:read"]), set(&[]), String::new())
                .await
                .unwrap();
        assert!(secret.starts_with(&format!("tskey-client-{}-", made.client_id)));
        // Neither the secret nor its hash's preimage is kept.
        assert_ne!(made.secret_hash, [0; 32]);
        let found = async |text: &str| client_for_secret(&*store, text).await.unwrap();
        assert_eq!(found(&secret).await, Some(made.clone()));
        assert_eq!(found(&other_secret).await, Some(other.clone()));

        let secret_part = secret.rsplit('-').next().unwrap();
        let others_part = other_secret.rsplit('-').next().unwrap();
        for wrong in [
            String::new(),
            made.client_id.clone(),
            secret_part.to_owned(),
            format!("tskey-client-{}-", made.client_id),
            format!("tskey-client-{}-{others_part}", made.client_id),
            format!("tskey-client-{}-{secret_part}", other.client_id),
            format!("tskey-client-{}-{secret_part}0", made.client_id),
            format!("tskey-api-{}-{secret_part}", made.client_id),
            format!("tskey-client-{secret_part}"),
            secret.to_uppercase(),
        ] {
            assert_eq!(found(&wrong).await, None, "{wrong}");
        }
    }

    #[tokio::test]
    async fn a_token_speaks_for_its_client_for_an_hour() {
        let store = Arc::new(MemoryStore::new());
        let net = Tailnet::new(rustscale_core::Plugins::with_store(store.clone()));
        let (_, made) = create_client(&net, set(&["all"]), set(&["tag:a", "tag:b"]), "".into())
            .await
            .unwrap();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let token = issue_token(&net, now, made.id, set(&["auth_keys"]), set(&["tag:a"]))
            .await
            .unwrap();
        assert!(token.starts_with("tskey-api-"));
        let caller = async |at, text: &str| caller_for_token(&*store, at, text).await.unwrap();
        // It carries what it was issued with, not all its client holds.
        let expected = Caller::OAuthClient {
            id: made.id,
            scopes: set(&["auth_keys"]),
            tags: set(&["tag:a"]),
        };
        assert_eq!(caller(now, &token).await, Some(expected.clone()));
        let last = now + TOKEN_LIFETIME - Duration::from_secs(1);
        assert_eq!(caller(last, &token).await, Some(expected));
        assert_eq!(caller(now + TOKEN_LIFETIME, &token).await, None);

        let (prefix, secret) = parts(&token, TOKEN_PREFIX, TOKEN_PREFIX_LEN).unwrap();
        for wrong in [
            String::new(),
            prefix.to_owned(),
            secret.to_owned(),
            format!("tskey-api-{prefix}-"),
            format!("tskey-api-{prefix}-{secret}0"),
            format!("tskey-api-{prefix}-{}", "0".repeat(64)),
            format!("tskey-client-{prefix}-{secret}"),
        ] {
            assert_eq!(caller(now, &wrong).await, None, "{wrong}");
        }
        // The stored record holds no secret.
        let stored = store.api_token_by_prefix(prefix).await.unwrap().unwrap();
        assert_ne!(stored.secret_hash, [0; 32]);
        assert!(!format!("{stored:?}").contains(secret));

        // Issuing clears away tokens that have expired.
        let later = now + TOKEN_LIFETIME;
        let second = issue_token(&net, later, made.id, set(&["all"]), set(&[]))
            .await
            .unwrap();
        assert_eq!(store.api_token_by_prefix(prefix).await.unwrap(), None);
        assert!(caller(later, &second).await.is_some());

        // A token ends with its client.
        assert!(store.delete_oauth_client(made.id).await.unwrap());
        assert_eq!(caller(later, &second).await, None);
    }
}

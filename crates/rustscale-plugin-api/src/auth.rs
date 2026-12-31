use std::collections::BTreeSet;
use std::fmt;
use std::time::SystemTime;

use rustscale_types::{Actor, MachineKey, NodeKey, Role, UserId, UserProfile};

use crate::{Ctx, PluginResult, StateCtx, async_trait};

/// What a client presents when it registers or re-registers.
#[derive(Debug, Clone)]
pub struct RegistrationRequest {
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub hostname: String,
    /// Pre-auth key from `tailscale up --authkey`, if any.
    pub auth_key: Option<String>,
}

/// What a successful authentication grants the registering node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The user the node belongs to. For a tagged node this is the user
    /// behind the credential, if there is one, kept for audit; policy
    /// treats the node as owned by its tags. The core refuses a grant
    /// with neither a user nor tags.
    pub user: Option<UserId>,
    /// ACL tags the node receives, e.g. from a tagged pre-auth key.
    pub tags: BTreeSet<String>,
    /// On whose authority the node gets `tags`, such as the creator of
    /// the pre-auth key. The core refuses the registration unless the
    /// policy lets them hand out every one of the tags.
    pub tags_by: Actor,
    /// Remove the node once it disconnects.
    pub ephemeral: bool,
    /// The device is approved by this grant, as by a pre-approved key:
    /// it does not wait for an administrator where new devices
    /// otherwise do, and a device that was waiting no longer does.
    pub approves_device: bool,
}

impl Grant {
    pub fn user(user: UserId) -> Self {
        Self {
            user: Some(user),
            tags: BTreeSet::new(),
            tags_by: Actor::User(user),
            ephemeral: false,
            approves_device: false,
        }
    }
}

/// A provider's answer to a registration request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    /// This provider does not handle this kind of request; ask the next one.
    NotHandled,
    /// Registration accepted.
    Authorized(Grant),
    /// The user must complete an interactive login at this URL.
    Interactive { url: String },
    /// This provider handles the request and rejects it.
    Denied { reason: String },
}

/// An authentication method: pre-auth keys, OIDC, OAuth clients, ...
///
/// The core asks providers in configured order and stops at the first
/// answer other than [`AuthDecision::NotHandled`].
#[async_trait]
pub trait AuthProvider: Send + Sync + std::fmt::Debug {
    /// Short identifier used in config and logs, e.g. `"preauth"`, `"oidc"`.
    fn name(&self) -> &'static str;

    /// Decide on `request`, reading and writing tailnet state only
    /// through `ctx`.
    ///
    /// The core calls this inside the registration's transaction: what
    /// is written here, such as marking a key used, is kept only if the
    /// node ends up registered. Every other operation on the store waits
    /// meanwhile, so this must not wait on another service; a method
    /// that needs one answers [`AuthDecision::Interactive`] or is an
    /// [`InteractiveAuth`].
    async fn authenticate(
        &self,
        ctx: &StateCtx<'_>,
        request: &RegistrationRequest,
    ) -> PluginResult<AuthDecision>;
}

/// Names a registration that waits for someone to log in or approve it.
///
/// It appears in the login URL the client shows, so the registering
/// device knows it. Knowing it lets someone start a login for that
/// device, never finish one: that takes the browser that logged in.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RegistrationId(String);

impl RegistrationId {
    const HEX_LEN: usize = 64;

    /// An id from 32 random bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// Parse the text form: exactly 64 lowercase hex digits.
    pub fn parse(text: &str) -> Option<Self> {
        let valid = text.len() == Self::HEX_LEN
            && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        valid.then(|| Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RegistrationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Shows only a prefix, so logs can tell registrations apart without
/// holding usable login links.
impl fmt::Debug for RegistrationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RegistrationId({}..)", &self.0[..8])
    }
}

/// Who a completed interactive login says the user is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub profile: UserProfile,
    /// When the node's key should expire, if the provider decides that
    /// (e.g. the lifetime of its token). `None` uses the server default.
    pub key_expiry: Option<SystemTime>,
    /// The role this login gives the user, where the provider decides
    /// roles. `None` leaves the user's role as it is: `member` for a
    /// user seen for the first time.
    pub role: Option<Role>,
    /// `profile` has no email because the provider could not be asked,
    /// not because the user has none. The core refuses such a login of
    /// a user it knows an email of, rather than forget the email.
    pub email_unknown: bool,
}

/// Where to send the user's browser to log in.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginStart {
    /// The provider's login page, with everything the provider needs.
    pub url: String,
    /// The `state` value the provider will send back with its answer.
    pub state: String,
    /// A secret the front end must hand to this browser only (a cookie)
    /// and give back in [`LoginCallback::browser_secret`]. It ties the
    /// provider's answer to the browser that started the login.
    pub browser_secret: String,
}

impl fmt::Debug for LoginStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginStart").finish_non_exhaustive()
    }
}

/// The provider's answer, as the browser delivered it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LoginCallback {
    pub state: String,
    pub code: Option<String>,
    /// The provider's `error` parameter, if it refused.
    pub error: Option<String>,
    /// What the browser holds from [`LoginStart::browser_secret`].
    pub browser_secret: Option<String>,
}

impl fmt::Debug for LoginCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginCallback")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// What a login is for, which says how fresh it has to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginPurpose {
    /// A device joins, or a person signs in to the admin console. Who
    /// the person is matters; a session the provider already has with
    /// their browser will do.
    Join,
    /// The person shows that they are there now, as an SSH `check` rule
    /// asks. The provider is to have them sign in again, and a login
    /// from before this one started is not what was asked for: a
    /// provider that says when the person signed in is held to it.
    ProveNow,
}

/// How an interactive login ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginOutcome {
    /// The user proved who they are and may join.
    Authenticated {
        registration: RegistrationId,
        identity: Identity,
    },
    /// The login failed or this user is not allowed. `reason` is shown
    /// to the user.
    Denied { reason: String },
}

/// A login that happens in the user's browser at an external identity
/// provider: OIDC, and whatever else redirects there and back.
///
/// The core owns the registrations waiting for a login and the front end
/// owns the HTTP routes, so an implementation only talks to its provider:
/// it never sees the client's request and cannot admit a node by itself.
/// Because it calls another service it gets no access to tailnet state:
/// nothing may wait on a provider while a transaction is open.
#[async_trait]
pub trait InteractiveAuth: Send + Sync + fmt::Debug {
    /// Short identifier used in config and logs, e.g. `"oidc"`.
    fn name(&self) -> &'static str;

    /// Start a login for `registration`, which is for `purpose`.
    ///
    /// There is one login per registration: starting again for the same
    /// one ends the login started before, whose callback is then
    /// `Denied`. Callers rely on it to bound how many logins they keep
    /// in progress.
    async fn begin(
        &self,
        ctx: &Ctx,
        registration: &RegistrationId,
        purpose: LoginPurpose,
    ) -> PluginResult<LoginStart>;

    /// Finish the login the callback belongs to. Each login can be
    /// finished once; a replayed or unknown `state` is `Denied`.
    async fn finish(&self, ctx: &Ctx, callback: LoginCallback) -> PluginResult<LoginOutcome>;
}

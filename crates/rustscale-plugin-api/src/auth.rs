use std::collections::BTreeSet;
use std::fmt;
use std::time::SystemTime;

use rustscale_types::{Actor, MachineKey, NodeKey, ProviderIdentity, Role, UserId, UserProfile};

use crate::{Ctx, PluginResult, StateCtx, async_trait};

/// What a client presents when it registers or re-registers.
#[derive(Clone)]
pub struct RegistrationRequest {
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub hostname: String,
    /// Pre-auth key from `tailscale up --authkey`, if any. Its `Debug`
    /// form says only whether there is one.
    pub auth_key: Option<String>,
}

impl fmt::Debug for RegistrationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationRequest")
            .field("machine_key", &self.machine_key)
            .field("node_key", &self.node_key)
            .field("hostname", &self.hostname)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "(hidden)"))
            .finish()
    }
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
    /// The DNS zone the node is placed in. Without one a new node is in
    /// none, and a node the machine already has stays where it is.
    pub zone: Option<String>,
    /// On whose authority the node gets `tags` and `zone`, such as the
    /// creator of the pre-auth key. The core refuses the registration
    /// unless the policy lets them hand out every one of the tags and
    /// their role lets them place devices.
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
            zone: None,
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
        Self(rustscale_types::hex(&bytes))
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

/// A login the server is about to send a browser to a provider for.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginRequest {
    /// Names the login: 64 lower-case hexadecimal digits the server made
    /// at random. The provider has to send it back with its answer, in
    /// the parameter [`InteractiveAuth::state_parameter`] names.
    pub state: String,
    /// Where the provider has to send the browser back to, with a query
    /// or by posting a form. It is the same address for every login
    /// with this provider, so it can be registered there.
    pub callback_url: String,
    pub purpose: LoginPurpose,
    /// When the login started.
    pub started: SystemTime,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("callback_url", &self.callback_url)
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

/// Where to send the user's browser to log in.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginStart {
    /// The provider's login page, with everything the provider needs.
    pub url: String,
    /// Whatever the plugin needs to check the answer, in a form of its
    /// own: a nonce, the id of a request. The server keeps it in memory,
    /// shows it to nobody and hands it back in [`LoginAnswer::kept`].
    pub kept: String,
}

impl fmt::Debug for LoginStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginStart").finish_non_exhaustive()
    }
}

/// The provider's answer to a login, as the browser delivered it.
///
/// The server has checked that the login was started here, by this
/// browser, not too long ago, and that this is its first answer. What
/// the parameters say is unchecked: anyone can have a browser send them.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginAnswer {
    /// The login this answers, as [`InteractiveAuth::begin`] got it.
    pub login: LoginRequest,
    /// The plugin's own [`LoginStart::kept`].
    pub kept: String,
    /// The names and values of the query or the form, decoded, in the
    /// order they came in.
    pub parameters: Vec<(String, String)>,
}

impl LoginAnswer {
    /// The value of the parameter `name`, if there is exactly one. Of
    /// two it cannot be said which one the provider meant.
    pub fn parameter(&self, name: &str) -> Option<&str> {
        let mut values = self.parameters.iter().filter(|(key, _)| key == name);
        match (values.next(), values.next()) {
            (Some((_, value)), None) => Some(value),
            _ => None,
        }
    }
}

/// Shows neither names nor values: they hold what logs a person in.
impl fmt::Debug for LoginAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginAnswer")
            .field("login", &self.login)
            .finish_non_exhaustive()
    }
}

/// How an interactive login ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginOutcome {
    /// The user proved who they are.
    Authenticated(Identity),
    /// The login failed or this user is not allowed. `reason` is shown
    /// to the user.
    Denied { reason: String },
}

/// A login that happens in the user's browser at an external identity
/// provider: OpenID Connect, SAML, and whatever else redirects there and
/// back.
///
/// An implementation only talks to its provider. The server owns the
/// pages and cookies and keeps the logins in progress: it makes each
/// login's `state`, ties the login to the browser that started it, takes
/// one answer to it, and forgets it after a while. The core owns what the
/// login is for. So an implementation needs no table of its own, never
/// learns which device or connection waits, and cannot admit a node by
/// itself. Because it calls another service it gets no access to tailnet
/// state: nothing may wait on a provider while a transaction is open.
///
/// `rustscale_plugin_api::interactive_auth_tests!` checks what can be checked of
/// this without knowing the provider. See
/// `docs/decisions/0033-login-providers.md`.
#[async_trait]
pub trait InteractiveAuth: Send + Sync + fmt::Debug {
    /// Short identifier used in config, logs and the callback address,
    /// e.g. `"oidc"`: lower-case letters, digits and `-`, and different
    /// for each provider of a server.
    fn name(&self) -> &str;

    /// What people know the provider by, for the page that has them
    /// choose between several: "Sign in with ...".
    fn title(&self) -> &str {
        self.name()
    }

    /// The parameter of the answer that carries [`LoginRequest::state`]:
    /// `state` in OAuth and OpenID Connect, `RelayState` in SAML.
    fn state_parameter(&self) -> &'static str {
        "state"
    }

    /// Whether `identity` is one this provider gives out, going by its
    /// issuer. The server takes no other from it, so that one provider
    /// cannot sign people in as the users of another, and sends a user
    /// who has to sign in again to the provider that says yes. No two
    /// providers of a server may both say yes to an identity.
    fn vouches_for(&self, identity: &ProviderIdentity) -> bool;

    /// Say where to send the browser for `login`.
    ///
    /// [`PluginError::Unchanged`](crate::PluginError::Unchanged) here
    /// means one thing: the provider cannot be asked now, and may be
    /// later. The person is then shown a page that says the provider
    /// does not answer and to try again in a few minutes, and the
    /// device goes on waiting. Any other error is shown as a failure of
    /// the server, so a provider that refuses this login for good
    /// returns one of those.
    async fn begin(&self, ctx: &Ctx, login: &LoginRequest) -> PluginResult<LoginStart>;

    /// Judge the provider's answer. An answer that proves nothing, down
    /// to one with no parameters, is `Denied`; an error is for when the
    /// answer could not be judged.
    async fn finish(&self, ctx: &Ctx, answer: LoginAnswer) -> PluginResult<LoginOutcome>;
}

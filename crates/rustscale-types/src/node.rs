//! Users, nodes and pre-auth keys: the records of a tailnet.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::SystemTime;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::{DiscoKey, MachineKey, NodeKey};

/// Stable numeric id of a user, assigned by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UserId(pub u64);

/// Stable numeric id of a node, assigned by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeId(pub u64);

/// Stable numeric id of a pre-auth key, assigned by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AuthKeyId(pub u64);

/// Stable numeric id of an OAuth client, assigned by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OAuthClientId(pub u64);

/// A person (or service identity) that owns nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    /// The user's name at their provider, e.g. `alice`. Unique among
    /// local users; users from an identity provider may share a name and
    /// are told apart by `provider`. What others know the user by is
    /// [`login_name`](Self::login_name).
    pub name: String,
    /// The provider the user comes from and who they are there: an
    /// identity provider they log in at, or [`ProviderIdentity::LOCAL`]
    /// for a user an administrator created. This, never the name or
    /// email, decides which user a login belongs to.
    pub provider: ProviderIdentity,
    pub display_name: Option<String>,
    /// Email as last reported by the provider, kept only if verified
    /// (or if the provider is configured not to require that).
    pub email: Option<String>,
    pub profile_pic_url: Option<String>,
    /// What the user may administer, and which role autogroup of the
    /// policy they are in. Set by an administrator, or at each login
    /// from the identity provider's groups where the administrator
    /// configured which groups give which role.
    #[serde(default)]
    pub role: Role,
    /// When the user was created, by an administrator or by their first
    /// login. Not known of a user from before this was kept.
    #[serde(default)]
    pub created_at: Option<SystemTime>,
    /// When the user was last here, as last written down: the later of
    /// when a device of theirs was last connected and when they last
    /// signed in or used the admin console. `None` if never.
    #[serde(default)]
    pub last_seen: Option<SystemTime>,
}

/// A user's role, with Tailscale's names and meanings.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Owner,
    Admin,
    NetworkAdmin,
    ItAdmin,
    BillingAdmin,
    Auditor,
    #[default]
    Member,
}

impl Role {
    pub const ALL: [Role; 7] = [
        Role::Owner,
        Role::Admin,
        Role::NetworkAdmin,
        Role::ItAdmin,
        Role::BillingAdmin,
        Role::Auditor,
        Role::Member,
    ];

    /// The role as the Tailscale API and the policy's autogroups spell
    /// it: `autogroup:<this>`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Admin => "admin",
            Role::NetworkAdmin => "network-admin",
            Role::ItAdmin => "it-admin",
            Role::BillingAdmin => "billing-admin",
            Role::Auditor => "auditor",
            Role::Member => "member",
        }
    }

    /// Whether holders may open the admin console. Every role may but
    /// `member`, as on Tailscale: what each may do there is decided
    /// action by action.
    pub const fn opens_console(self) -> bool {
        !matches!(self, Role::Member)
    }

    /// Whether a user with this role can be given personal access tokens
    /// of the API, as on Tailscale. Those they have outlast the role, and
    /// open what the role of the moment allows.
    pub fn has_personal_tokens(self) -> bool {
        matches!(
            self,
            Role::Owner | Role::Admin | Role::NetworkAdmin | Role::ItAdmin
        )
    }

    /// Whether holders may create auth keys, as on Tailscale.
    pub const fn creates_auth_keys(self) -> bool {
        matches!(
            self,
            Role::Owner | Role::Admin | Role::NetworkAdmin | Role::ItAdmin
        )
    }

    /// Whether holders may define DNS zones and place devices in them:
    /// those who may change the DNS settings.
    pub const fn places_devices(self) -> bool {
        matches!(self, Role::Owner | Role::Admin | Role::NetworkAdmin)
    }

    /// Whether holders may apply any tag the policy defines, without
    /// being one of its owners.
    pub const fn applies_any_tag(self) -> bool {
        matches!(self, Role::Owner | Role::Admin | Role::NetworkAdmin)
    }
}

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
    /// Place devices in DNS zones, now or when they join with a key. Not
    /// a part of `WriteDns`: the policy can give a zone access.
    PlaceDevices,
    ReadUsers,
    /// Change the roles of others.
    WriteUsers,
    /// Read the audit log: who changed what.
    ReadAuditLog,
}

impl Action {
    pub const ALL: [Action; 18] = [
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
        Action::PlaceDevices,
        Action::ReadUsers,
        Action::WriteUsers,
        Action::ReadAuditLog,
    ];

    /// Whether this only reads.
    pub const fn is_read(self) -> bool {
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
                | Action::ReadAuditLog
        )
    }
}

impl Role {
    /// Whether holders may do `action`, as on Tailscale. Keys and
    /// personal access tokens are managed by Owners, Admins, Network
    /// admins and IT admins, devices, users and the tailnet's settings
    /// by Owners, Admins and IT admins, and the policy file, the DNS
    /// settings, DNS zones and the routes devices serve by Owners,
    /// Admins and Network admins. Those and Billing admins and Auditors
    /// read everything. Members administer nothing.
    ///
    /// This is the one table of who may do what: the API asks it when a
    /// request comes in, the core when it stores the change, and a map
    /// says by it who is an administrator.
    pub fn may(self, action: Action) -> bool {
        match (self, action) {
            (Role::Member, _) => false,
            (_, action) if action.is_read() => true,
            (role, Action::WriteKeys) => role.creates_auth_keys(),
            (role, Action::WriteTokens) => role.has_personal_tokens(),
            (role, Action::PlaceDevices) => role.places_devices(),
            (Role::Owner | Role::Admin, _) => true,
            (Role::ItAdmin, Action::WritePolicy | Action::WriteRoutes | Action::WriteDns) => false,
            (Role::ItAdmin, _) => true,
            (Role::NetworkAdmin, Action::WritePolicy | Action::WriteRoutes | Action::WriteDns) => {
                true
            }
            (Role::NetworkAdmin | Role::BillingAdmin | Role::Auditor, _) => false,
        }
    }

    /// Whether holders change anything in the tailnet: its policy and
    /// network settings, or its users and devices. Billing admins and
    /// Auditors only read, and Members administer nothing.
    pub fn administers(self) -> bool {
        Action::ALL
            .into_iter()
            .any(|action| !action.is_read() && self.may(action))
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A role name that is none of [`Role::ALL`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "unknown role {0:?}: expected owner, admin, network-admin, it-admin, billing-admin, auditor or member"
)]
pub struct UnknownRole(pub String);

impl std::str::FromStr for Role {
    type Err = UnknownRole;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Role::ALL
            .into_iter()
            .find(|role| role.as_str() == s)
            .ok_or_else(|| UnknownRole(s.to_owned()))
    }
}

/// Who is asking for something to be done: the administrator of the
/// server, who reaches it through the admin socket and may do anything
/// an Owner may, a user, judged by their role and by the policy, or an
/// OAuth client of the API, judged by the scopes and tags it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Actor {
    Admin,
    User(UserId),
    OAuthClient(OAuthClientId),
}

impl User {
    /// A locally created user with only a name.
    pub fn local(id: UserId, name: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            provider: ProviderIdentity::local(id),
            display_name: None,
            email: None,
            profile_pic_url: None,
            role: Role::Member,
            created_at: None,
            last_seen: None,
        }
    }

    /// Whether the user can prove who they are by signing in. A local
    /// user has nowhere to: an administrator speaks for them.
    pub fn signs_in(&self) -> bool {
        !self.provider.is_local()
    }

    /// The email that says who the user is: one their provider gave. An
    /// address an administrator noted on a local user is for people to
    /// read, and names nobody. Neither does one in `@local` from an
    /// identity provider: it would read as a local user's login name.
    pub fn vouched_email(&self) -> Option<&str> {
        let email = self.email.as_deref()?;
        let claims_local = email
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(ProviderIdentity::LOCAL));
        (!self.provider.is_local() && !claims_local).then_some(email)
    }

    /// Whether `name` is this user, a local one: their name with or
    /// without the `@local` of their login name.
    pub fn is_local_user_named(&self, name: &str) -> bool {
        self.provider.is_local()
            && (self.name == name || without_local(name) == Some(self.name.as_str()))
    }

    /// Whether an administrator sets the user's name, email and picture.
    /// Otherwise the provider does, again at every login.
    pub fn described_by_administrator(&self) -> bool {
        self.provider.is_local()
    }

    /// The account this user is known by among `everyone`, the users of
    /// the tailnet: to peers (`tailscale whois`, `Tailscale-User-Login`)
    /// and in listings, which decide things on it, so no two users share
    /// one.
    ///
    /// A local user is known as `<name>@local`. A user from an identity
    /// provider is known by the email the provider gave, unless that is a
    /// local user's name, which a policy may give without the `@local`,
    /// or another user's email too; then, and without
    /// an email, by their identity at the provider written out. Never by
    /// [`name`](Self::name), which they chose at the provider.
    pub fn login_name(&self, everyone: &[User]) -> Cow<'_, str> {
        if self.provider.is_local() {
            return Cow::Owned(format!("{}@{}", self.name, ProviderIdentity::LOCAL));
        }
        let taken = |email: &str| {
            everyone.iter().any(|other| {
                other.id != self.id
                    && match other.provider.is_local() {
                        true => other.name == email,
                        false => other.vouched_email() == Some(email),
                    }
            })
        };
        match self.vouched_email() {
            Some(email) if !taken(email) => Cow::Borrowed(email),
            _ => Cow::Owned(self.provider.to_string()),
        }
    }
}

/// `name` as a local user's login name: what comes before its `@local`,
/// if that is how it ends. Not for an identity at a provider, whose
/// subject may end in anything.
pub fn without_local(name: &str) -> Option<&str> {
    if ProviderIdentity::is_written_out(name) {
        return None;
    }
    name.strip_suffix(ProviderIdentity::LOCAL)?
        .strip_suffix('@')
}

/// Who a user is at their provider: the provider (for OIDC, the issuer
/// URL) and the provider's own id for the user (the `sub` claim). For a
/// user an administrator created these are [`ProviderIdentity::LOCAL`]
/// and the user's number, which is never given to another user.
/// The two are kept apart and compared as a pair, exactly as the provider
/// sent them: joined into one string, two different pairs could read the
/// same.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProviderIdentity {
    pub issuer: String,
    pub subject: String,
}

impl ProviderIdentity {
    /// The issuer of the users an administrator created. No identity
    /// provider can have it: theirs are URLs.
    pub const LOCAL: &str = "local";

    /// Whether `name` reads as an identity written out, `issuer#subject`,
    /// as one at an identity provider is, whose issuer is a URL. No local
    /// user is known by such a name.
    pub fn is_written_out(name: &str) -> bool {
        (name.split_once('#')).is_some_and(|(issuer, _)| issuer.contains("://"))
    }

    /// The identity of the local user with this number.
    pub fn local(id: UserId) -> Self {
        Self::new(Self::LOCAL, id.0.to_string())
    }

    pub fn is_local(&self) -> bool {
        self.issuer == Self::LOCAL
    }

    pub fn new(issuer: impl Into<String>, subject: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            subject: subject.into(),
        }
    }
}

/// One line for people to read, `<issuer>#<subject>`, and still distinct
/// for distinct identities: a `#` in the subject is written `%23` (and
/// `%` as `%25`), so the last `#` always separates the two.
impl fmt::Display for ProviderIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let subject = self.subject.replace('%', "%25").replace('#', "%23");
        write!(f, "{}#{subject}", self.issuer)
    }
}

/// What an identity provider says about a user at login. Stored on the
/// user and refreshed every time they log in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfile {
    /// See [`User::provider`].
    pub identity: ProviderIdentity,
    pub name: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub profile_pic_url: Option<String>,
}

/// A device registered on the tailnet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    /// The user the node belongs to. A node without tags always has
    /// one. A tagged node is owned by its tags and has a user only if
    /// one was behind its credential (someone's login, or a pre-auth
    /// key made for a user) and that user still exists.
    pub user: Option<UserId>,
    /// The name the device reports for itself, reduced to a DNS label.
    /// Several nodes may share one.
    pub hostname: String,
    /// The DNS label this node is known by: its name in MagicDNS is
    /// `<given_name>.<base domain>`, or `<given_name>.<zone>.<base
    /// domain>` in a zone. Unique among the nodes of one zone, and among
    /// those in none. Follows `hostname`, with a numeric suffix when
    /// another node has the name, unless `name_chosen` is set.
    pub given_name: String,
    /// The DNS zone an administrator placed the node in: one of
    /// `TailnetSettings::zones`. A node in none is named directly under
    /// the base domain.
    #[serde(default)]
    pub zone: Option<String>,
    /// Whether an administrator chose `given_name`. A chosen name stays
    /// when the device reports another hostname.
    #[serde(default)]
    pub name_chosen: bool,
    /// Whether an administrator gave the node its tags after it logged
    /// in as its user, rather than a login bringing them. Such a node
    /// still holds that user's login, which logging out ends.
    #[serde(default)]
    pub tags_given: bool,
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub disco_key: Option<DiscoKey>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// ACL tags such as `tag:server`. A tagged node is owned by its tags,
    /// not by `user`, for policy purposes.
    pub tags: BTreeSet<String>,
    /// Addresses where the client may be reachable, as it reported them.
    pub endpoints: Vec<SocketAddr>,
    /// The client's `Hostinfo`, kept as it came and passed to peers;
    /// see [`check_hostinfo`](crate::check_hostinfo).
    pub hostinfo: Option<serde_json::Value>,
    /// Deleted when it goes offline, instead of being kept.
    pub ephemeral: bool,
    pub created_at: SystemTime,
    /// When the node key expires; `None` means it never does.
    pub key_expiry: Option<SystemTime>,
    /// When the key was to expire before an administrator switched its
    /// expiry off: the time it gets back when expiry is switched on
    /// again. `None` while the key expires, and for a key that never
    /// was to.
    #[serde(default)]
    pub paused_key_expiry: Option<SystemTime>,
    /// Routes this node has been approved to serve, by an administrator
    /// or by the policy's `autoApprovers`, whether or not it advertises
    /// them now. Sorted, without duplicates. An approval only has an
    /// effect while the node advertises the route; see [`Node::routes`].
    #[serde(default)]
    pub approved_routes: Vec<IpNet>,
    /// The capability version of the node's client, as it gave it in its
    /// last map request: which protocol features the client has. `None`
    /// until the node has asked for a map.
    #[serde(default)]
    pub cap_version: Option<u32>,
    /// Whether the device is part of the tailnet. One that is not waits
    /// for an administrator to approve it: it stays registered and
    /// connected to the server, and is told about nobody and nobody
    /// about it. The decision is about the device, so every node of one
    /// machine has the same.
    #[serde(default = "approved_by_default")]
    pub approved: bool,
    /// When the node was last connected, as last written down: when its
    /// last map stream ended, or now and then while it is connected.
    /// `None` if it never was. Writing it down does not move the
    /// tailnet's generation, so a node read earlier may hold an older
    /// time.
    #[serde(default)]
    pub last_seen: Option<SystemTime>,
}

/// A node written down before devices could wait for approval was part
/// of the tailnet.
fn approved_by_default() -> bool {
    true
}

/// Whether `route` is one of the two routes that make a node an exit
/// node: `0.0.0.0/0` and `::/0`.
pub fn is_exit_route(route: &IpNet) -> bool {
    route.prefix_len() == 0
}

impl Node {
    /// The user whose device this is. A tagged node is nobody's, whoever
    /// was behind its credential.
    pub fn person(&self) -> Option<UserId> {
        self.user.filter(|_| self.tags.is_empty())
    }

    /// The node's name under the base domain: `nas`, or `nas.lisbon` in
    /// the zone `lisbon`. No two nodes share one.
    pub fn short_name(&self) -> String {
        match &self.zone {
            Some(zone) => format!("{}.{zone}", self.given_name),
            None => self.given_name.clone(),
        }
    }

    /// The routes the device offers to serve, as it last reported them
    /// in `Hostinfo.RoutableIPs`: subnets behind it, and the two exit
    /// routes if it offers to be an exit node. Sorted, without
    /// duplicates. Offering a route gives nobody access to it.
    pub fn advertised_routes(&self) -> Vec<IpNet> {
        let mut routes: Vec<IpNet> = self
            .hostinfo
            .as_ref()
            .and_then(|hostinfo| hostinfo.get("RoutableIPs"))
            .and_then(|routes| routes.as_array())
            .into_iter()
            .flatten()
            .filter_map(|route| route.as_str()?.parse::<IpNet>().ok())
            .map(|route| route.trunc())
            .collect();
        routes.sort();
        routes.dedup();
        routes
    }

    /// The routes the node may serve: those it advertises that are also
    /// approved. Sorted, without duplicates.
    pub fn routes(&self) -> Vec<IpNet> {
        let mut routes = self.advertised_routes();
        routes.retain(|route| self.approved_routes.contains(route));
        routes
    }

    /// Whether the node may serve as an exit node: it advertises an exit
    /// route that is approved.
    pub fn is_exit_node(&self) -> bool {
        self.routes().iter().any(is_exit_route)
    }
}

/// A pre-auth key as stored. The secret part is only ever kept hashed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthKey {
    pub id: AuthKeyId,
    /// Public, unique lookup part of the key (not secret).
    pub prefix: String,
    /// SHA-256 of the secret part.
    pub secret_hash: [u8; 32],
    /// The user the key's nodes belong to. A key that gives tags may
    /// have none: its nodes then belong to their tags alone.
    pub user: Option<UserId>,
    /// Who created the key. Its tags are theirs to hand out or not,
    /// when it is created and each time it is used.
    pub created_by: Actor,
    pub reusable: bool,
    pub ephemeral: bool,
    /// When a single-use key joined its device, after which it joins no
    /// other. A reusable key is never marked.
    pub used_at: Option<SystemTime>,
    /// When someone revoked the key. It joins no more devices since.
    pub revoked_at: Option<SystemTime>,
    pub tags: BTreeSet<String>,
    pub created_at: SystemTime,
    pub expires_at: Option<SystemTime>,
    /// Whether a device that joins with the key is approved by it: it
    /// does not wait for an administrator where new devices otherwise
    /// do.
    #[serde(default)]
    pub preapproved: bool,
    /// What its creator wrote about the key, for people to read.
    #[serde(default)]
    pub description: String,
    /// The DNS zone a device that joins with the key is placed in. A key
    /// without one leaves a device that is in a zone where it is. Like
    /// its tags it is its creator's to give or not, each time the key is
    /// used.
    #[serde(default)]
    pub zone: Option<String>,
}

impl AuthKey {
    /// Since when the key joins no more devices: it expired, was revoked,
    /// or was for one device and has joined it. May lie ahead.
    pub fn dead_since(&self) -> Option<SystemTime> {
        let ended = self.ended_at().into_iter();
        ended.chain(self.expires_at).min()
    }

    /// When the key was ended before its time: by someone who revoked it
    /// or, if it was for one device, by joining that.
    pub fn ended_at(&self) -> Option<SystemTime> {
        let spent = self.used_at.filter(|_| !self.reusable);
        spent.into_iter().chain(self.revoked_at).min()
    }
}

/// A credential of the API that stands for a program, not a person: it
/// trades its secret for short-lived access tokens. It belongs to no
/// user, and neither do the pre-auth keys it creates or the nodes they
/// join. The secret part is only ever kept hashed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClient {
    pub id: OAuthClientId,
    /// The client id, as the program presents it: public, unique, and
    /// the lookup part of the secret.
    pub client_id: String,
    /// SHA-256 of the secret part.
    pub secret_hash: [u8; 32],
    /// What the client may ask of the API, by Tailscale's scope names.
    pub scopes: BTreeSet<String>,
    /// The tags the client holds. It may hand out these and the tags
    /// the policy lets one of them own.
    pub tags: BTreeSet<String>,
    pub description: String,
    pub created_at: SystemTime,
}

/// An access token of the API as stored: what an OAuth client was given
/// in exchange for its secret. The secret part is only ever kept hashed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiToken {
    /// Public, unique lookup part of the token (not secret).
    pub prefix: String,
    /// SHA-256 of the secret part.
    pub secret_hash: [u8; 32],
    pub client: OAuthClientId,
    /// The scopes the token carries: the client's, or fewer.
    pub scopes: BTreeSet<String>,
    /// The tags the token carries: the client's, or fewer.
    pub tags: BTreeSet<String>,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
}

/// A personal access token of the API: whoever presents it calls the
/// API as its user, and may do what the user's role allows at that
/// moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalToken {
    /// Public, unique lookup part of the token (not secret), by which
    /// it is also named.
    pub prefix: String,
    /// SHA-256 of the secret part.
    pub secret_hash: [u8; 32],
    pub user: UserId,
    /// What it is for, as whoever created it put it.
    pub description: String,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn roles_are_spelled_as_the_tailscale_api_spells_them() {
        for role in Role::ALL {
            assert_eq!(role.as_str().parse::<Role>().unwrap(), role);
            assert_eq!(serde_json::to_string(&role).unwrap(), format!("\"{role}\""));
        }
        assert_eq!("network-admin".parse::<Role>().unwrap(), Role::NetworkAdmin);
        assert!("Owner".parse::<Role>().is_err());
        assert!("root".parse::<Role>().is_err());
        assert_eq!(Role::default(), Role::Member);
    }

    #[test]
    fn written_out_identities_stay_distinct() {
        let label =
            |issuer: &str, subject: &str| ProviderIdentity::new(issuer, subject).to_string();
        assert_eq!(
            label("https://idp.example", "sub-1"),
            "https://idp.example#sub-1"
        );
        // Pairs that would collide if simply joined.
        assert_ne!(
            label("https://idp.example", "a#b"),
            label("https://idp.example#a", "b")
        );
        assert_ne!(
            label("https://idp.example", "a%23b"),
            label("https://idp.example", "a#b")
        );
        assert_ne!(
            label("https://idp.example/a", "b/c"),
            label("https://idp.example/a/b", "c")
        );
    }

    #[test]
    fn the_login_name_is_the_email_else_the_identity_else_the_local_name() {
        let mut user = User::local(UserId(1), "alice");
        assert_eq!(user.login_name(&[]), "alice@local");
        user.provider = ProviderIdentity::new("https://idp.example", "sub-1");
        assert_eq!(user.login_name(&[]), "https://idp.example#sub-1");
        user.email = Some("alice@example.com".into());
        assert_eq!(user.login_name(&[]), "alice@example.com");
        assert_eq!(user.login_name(&[user.clone()]), "alice@example.com");
    }

    #[test]
    fn what_a_provider_does_for_a_user_an_administrator_does_for_a_local_one() {
        let mut user = User::local(UserId(7), "alice");
        user.email = Some("alice@example.com".into());
        assert_eq!(user.provider, ProviderIdentity::new("local", "7"));
        assert!(!user.signs_in());
        assert!(user.described_by_administrator());
        assert_eq!(user.vouched_email(), None);

        user.provider = ProviderIdentity::new("https://idp.example", "7");
        assert!(user.signs_in());
        assert!(!user.described_by_administrator());
        assert_eq!(user.vouched_email(), Some("alice@example.com"));
    }

    #[test]
    fn an_address_that_reads_as_a_local_login_name_names_nobody() {
        let alice = User::local(UserId(1), "alice");
        assert!(alice.is_local_user_named("alice"));
        assert!(alice.is_local_user_named("alice@local"));
        for name in [
            "",
            "@local",
            "alice@",
            "alice@LOCAL",
            "alice@local@local",
            "bob",
        ] {
            assert!(!alice.is_local_user_named(name), "{name}");
        }
        // Another subject at a provider is another user.
        assert_eq!(without_local("https://idp.example#alice@local"), None);
        for address in ["alice@local", "alice@LOCAL"] {
            let posing = User {
                provider: ProviderIdentity::new("https://idp.example", "sub-1"),
                email: Some(address.into()),
                ..User::local(UserId(2), "alice")
            };
            assert_eq!(posing.vouched_email(), None);
            assert!(!posing.is_local_user_named("alice"));
            assert_eq!(
                posing.login_name(&[alice.clone(), posing.clone()]),
                "https://idp.example#sub-1"
            );
        }
        // A domain that only ends in the word is any other domain.
        let bob = User {
            provider: ProviderIdentity::new("https://idp.example", "sub-2"),
            email: Some("bob@corp.local".into()),
            ..User::local(UserId(3), "bob")
        };
        assert_eq!(bob.login_name(&[alice, bob.clone()]), "bob@corp.local");
    }

    #[test]
    fn no_two_users_share_a_login_name() {
        let provider = |id, sub: &str, email: &str| User {
            provider: ProviderIdentity::new("https://idp.example", sub),
            email: Some(email.into()),
            ..User::local(UserId(id), "chosen")
        };
        let everyone = [
            // A local user named like an address.
            User::local(UserId(1), "alice@example.com"),
            provider(2, "sub-2", "alice@example.com"),
            // Two logins with one address, as a provider that does not
            // verify addresses allows.
            provider(3, "sub-3", "bob@example.com"),
            provider(4, "sub-4", "bob@example.com"),
            provider(5, "sub-5", "carol@example.com"),
        ];
        let names: Vec<_> = everyone.iter().map(|u| u.login_name(&everyone)).collect();
        assert_eq!(
            names,
            [
                "alice@example.com@local",
                "https://idp.example#sub-2",
                "https://idp.example#sub-3",
                "https://idp.example#sub-4",
                "carol@example.com",
            ]
        );
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime};

use rustscale_types::{
    Actor, ApiToken, AuthKey, AuthKeyId, DiscoKey, MachineKey, Node, NodeId, NodeKey, OAuthClient,
    OAuthClientId, PersonalToken, ProviderIdentity, Role, TailnetSettings, User, UserId,
    UserProfile,
};

use crate::{PluginResult, async_trait};

/// Fields needed to create a node; the store assigns the id.
#[derive(Debug, Clone)]
pub struct NewNode {
    /// See [`Node::user`].
    pub user: Option<UserId>,
    pub hostname: String,
    pub given_name: String,
    /// See [`Node::zone`].
    pub zone: Option<String>,
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub disco_key: Option<DiscoKey>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub tags: BTreeSet<String>,
    pub endpoints: Vec<SocketAddr>,
    pub hostinfo: Option<serde_json::Value>,
    pub ephemeral: bool,
    pub created_at: SystemTime,
    pub key_expiry: Option<SystemTime>,
    pub approved_routes: Vec<rustscale_types::IpNet>,
    /// See [`Node::approved`].
    pub approved: bool,
}

impl NewNode {
    /// The node as it is stored under `id`. What a new node starts with
    /// beyond these fields is decided here, for every store.
    pub fn into_node(self, id: NodeId) -> Node {
        Node {
            id,
            user: self.user,
            hostname: self.hostname,
            given_name: self.given_name,
            zone: self.zone,
            name_chosen: false,
            tags_given: false,
            machine_key: self.machine_key,
            node_key: self.node_key,
            disco_key: self.disco_key,
            ipv4: self.ipv4,
            ipv6: self.ipv6,
            tags: self.tags,
            endpoints: self.endpoints,
            hostinfo: self.hostinfo,
            ephemeral: self.ephemeral,
            created_at: self.created_at,
            key_expiry: self.key_expiry,
            paused_key_expiry: None,
            approved_routes: self.approved_routes,
            cap_version: None,
            approved: self.approved,
            last_seen: None,
        }
    }
}

/// Fields needed to create a pre-auth key; the store assigns the id.
#[derive(Debug, Clone)]
pub struct NewAuthKey {
    pub prefix: String,
    pub secret_hash: [u8; 32],
    /// See [`AuthKey::user`].
    pub user: Option<UserId>,
    pub created_by: Actor,
    pub reusable: bool,
    pub ephemeral: bool,
    pub tags: BTreeSet<String>,
    pub created_at: SystemTime,
    pub expires_at: Option<SystemTime>,
    /// See [`AuthKey::preapproved`].
    pub preapproved: bool,
    /// See [`AuthKey::description`].
    pub description: String,
    /// See [`AuthKey::zone`].
    pub zone: Option<String>,
}

impl NewAuthKey {
    /// The key as it is stored under `id`: not used yet.
    pub fn into_auth_key(self, id: AuthKeyId) -> AuthKey {
        AuthKey {
            id,
            prefix: self.prefix,
            secret_hash: self.secret_hash,
            user: self.user,
            created_by: self.created_by,
            reusable: self.reusable,
            ephemeral: self.ephemeral,
            used_at: None,
            revoked_at: None,
            tags: self.tags,
            created_at: self.created_at,
            expires_at: self.expires_at,
            preapproved: self.preapproved,
            description: self.description,
            zone: self.zone,
        }
    }
}

/// Fields needed to create an OAuth client; the store assigns the id.
#[derive(Debug, Clone)]
pub struct NewOAuthClient {
    pub client_id: String,
    pub secret_hash: [u8; 32],
    pub scopes: BTreeSet<String>,
    pub tags: BTreeSet<String>,
    pub description: String,
    pub created_at: SystemTime,
}

impl NewOAuthClient {
    /// The client as it is stored under `id`.
    pub fn into_oauth_client(self, id: OAuthClientId) -> OAuthClient {
        OAuthClient {
            id,
            client_id: self.client_id,
            secret_hash: self.secret_hash,
            scopes: self.scopes,
            tags: self.tags,
            description: self.description,
            created_at: self.created_at,
        }
    }
}

/// What an administrator says about a local user besides the name.
/// Users from an identity provider get all of this from the provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalProfile {
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub profile_pic_url: Option<String>,
}

/// One entry of the audit log: a change someone asked for and that was
/// made. Entries are only ever added, and dropped once they are old.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Given by the store, rising with each record.
    pub id: u64,
    pub at: SystemTime,
    /// Who asked for the change.
    pub actor: Actor,
    /// What the actor was called then: a user's login name, an OAuth
    /// client's id. Empty where there is nothing to say. Kept because the user
    /// or client may be renamed or gone when the record is read.
    pub actor_name: String,
    /// What was done, as a fixed name such as `node.rename`.
    pub action: String,
    /// What it was done to, as its kind and id: `node:7`, `tailnet`.
    pub target: String,
    /// What else tells the change apart, by name.
    pub details: BTreeMap<String, String>,
}

/// An [`AuditRecord`] the store has not numbered yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAuditRecord {
    pub at: SystemTime,
    pub actor: Actor,
    pub actor_name: String,
    pub action: String,
    pub target: String,
    pub details: BTreeMap<String, String>,
}

impl NewAuditRecord {
    /// The record as the store keeps it under `id`.
    pub fn into_record(self, id: u64) -> AuditRecord {
        AuditRecord {
            id,
            at: self.at,
            actor: self.actor,
            actor_name: self.actor_name,
            action: self.action,
            target: self.target,
            details: self.details,
        }
    }
}

/// That the person behind a node proved who they are, for an SSH `check`
/// rule: the last time they did so for connections from `source` to
/// `destination`. It is kept so that a restart does not make everyone
/// prove themselves again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCheckProof {
    pub source: NodeId,
    pub destination: NodeId,
    /// What the source node was then. Whoever reads the proof compares
    /// these with the node as it is: a node that has logged in again or
    /// changed hands is not the one the proof was given for.
    pub user: UserId,
    pub node_key: NodeKey,
    pub key_expiry: Option<SystemTime>,
    pub at: SystemTime,
    /// How long from then the proof counts for connections between
    /// these two nodes: what whoever gave it was told it would.
    pub period: Duration,
    /// When the person last proved themselves for this pair under a rule
    /// that lets the proof count for other devices too.
    pub for_every_device: Option<SystemTime>,
}

/// Names a console session where sessions are listed and revoked. It is
/// not a secret: holding it opens nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WebSessionId(pub u64);

/// Fields needed to create a console session; the store assigns the id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewWebSession {
    pub user: UserId,
    /// SHA-256 of the token the person's browser holds. The token itself
    /// is never stored, so reading the store opens no session.
    pub token_hash: [u8; 32],
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
}

impl NewWebSession {
    /// The session as it is stored under `id`: last seen when it was
    /// created.
    pub fn into_web_session(self, id: WebSessionId) -> WebSession {
        WebSession {
            id,
            user: self.user,
            token_hash: self.token_hash,
            created_at: self.created_at,
            expires_at: self.expires_at,
            last_seen: self.created_at,
        }
    }
}

/// That a person signed in to the admin console in a browser, and until
/// when that browser acts as them. What they may do is not kept here: it
/// is their role at the moment of each request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSession {
    pub id: WebSessionId,
    pub user: UserId,
    pub token_hash: [u8; 32],
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
    /// When the session was last used, as last noted by
    /// [`StoreOps::touch_web_session`]; when it was created, until then.
    pub last_seen: SystemTime,
}

/// What can be done with the stored state of a tailnet, both on a
/// [`Store`] and in one of its [`Transaction`]s. Whoever may be given
/// either, such as an authentication plugin, takes this, so it can
/// neither begin a transaction nor end the one it was given. See
/// `docs/decisions/0029-store-traits.md`.
///
/// On a [`Store`] each method takes effect on its own; in a transaction,
/// with the rest of the transaction.
#[async_trait]
pub trait StoreOps: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;

    /// Create a local user, whose identity is
    /// [`ProviderIdentity::local`] of the id they are given. Fails with [`crate::PluginError::Conflict`]
    /// if another local user has the name. The store notes the time on
    /// every user it creates ([`User::created_at`]).
    async fn create_user(&self, name: &str) -> PluginResult<User>;
    async fn get_user(&self, id: UserId) -> PluginResult<Option<User>>;
    /// The user with exactly this issuer and this subject.
    async fn user_by_provider_identity(
        &self,
        identity: &ProviderIdentity,
    ) -> PluginResult<Option<User>>;
    /// Atomically find the user with `profile.identity`, creating it
    /// if this is its first login, and store the profile on it. Two
    /// concurrent first logins of one identity get the same user. Never
    /// matches an existing user by name or email. Fails with
    /// [`crate::PluginError::Invalid`] for a local identity: nobody logs
    /// in as a local user.
    async fn upsert_provider_user(&self, profile: UserProfile) -> PluginResult<User>;
    async fn list_users(&self) -> PluginResult<Vec<User>>;
    /// Give a user a role. A new user is a [`Role::Member`], and a login
    /// never changes the role. Fails with
    /// [`crate::PluginError::NotFound`] if there is no such user.
    ///
    /// A role that does not open the admin console
    /// ([`Role::opens_console`]) ends the user's console sessions with
    /// the same change, so that a role given back later does not bring an
    /// old browser back. The user's personal access tokens stay, whatever
    /// the role: what they open is asked at each use.
    async fn set_user_role(&self, id: UserId, role: Role) -> PluginResult<()>;
    /// Give a local user another name. Fails with
    /// [`crate::PluginError::NotFound`] if there is no such user, with
    /// [`crate::PluginError::Conflict`] if another local user has the
    /// name, and with [`crate::PluginError::Invalid`] for a user from an
    /// identity provider, whose name is the provider's to say.
    async fn rename_user(&self, id: UserId, name: &str) -> PluginResult<User>;
    /// Replace a local user's display name, email and picture with
    /// `profile`, absent fields included. Fails like
    /// [`StoreOps::rename_user`] for a missing user and for one from an
    /// identity provider.
    async fn set_user_profile(&self, id: UserId, profile: LocalProfile) -> PluginResult<User>;
    /// Returns whether a user was deleted. Fails with
    /// [`crate::PluginError::Conflict`] while a node or a pre-auth key
    /// belongs to the user, or a pre-auth key was created by them. The
    /// user's console sessions go with them.
    async fn delete_user(&self, id: UserId) -> PluginResult<bool>;

    /// Fails with [`crate::PluginError::Conflict`] if another node of the
    /// same zone (or, for a node in none, another in none) has the given
    /// name, if any other has one of the addresses, with
    /// [`crate::PluginError::NotFound`] if its user does not exist, and
    /// with [`crate::PluginError::Invalid`] for a node with neither a
    /// user nor tags. The node stored is [`NewNode::into_node`]. A
    /// machine may hold several
    /// nodes, one for each user who logged in on it, so its key is not
    /// unique among nodes; which of them a registration is for is the
    /// core's to decide.
    async fn create_node(&self, node: NewNode) -> PluginResult<Node>;
    /// Replace the node with this id. Fails with
    /// [`crate::PluginError::NotFound`] if there is no such node, and for
    /// the rest like [`StoreOps::create_node`]: a user who does not exist
    /// is not found here either.
    async fn update_node(&self, node: Node) -> PluginResult<()>;
    async fn get_node(&self, id: NodeId) -> PluginResult<Option<Node>>;
    /// Every node of the machine with this key, oldest first.
    async fn nodes_by_machine_key(&self, key: &MachineKey) -> PluginResult<Vec<Node>>;
    async fn node_by_node_key(&self, key: &NodeKey) -> PluginResult<Option<Node>>;
    async fn list_nodes(&self) -> PluginResult<Vec<Node>>;
    /// Returns whether a node was deleted.
    async fn delete_node(&self, id: NodeId) -> PluginResult<bool>;

    /// Write down, all together, that these nodes were connected and
    /// these users were here at `at` ([`Node::last_seen`] and
    /// [`User::last_seen`]). One last seen later keeps its time, so calls
    /// may arrive in any order, and one that does not exist is passed
    /// over.
    async fn mark_seen(
        &self,
        nodes: &[NodeId],
        users: &[UserId],
        at: SystemTime,
    ) -> PluginResult<()>;

    /// Fails with [`crate::PluginError::Conflict`] if the prefix is
    /// taken, with [`crate::PluginError::Invalid`] for a key with
    /// neither a user nor tags, and with
    /// [`crate::PluginError::NotFound`] if its user or its creator does
    /// not exist.
    async fn create_auth_key(&self, key: NewAuthKey) -> PluginResult<AuthKey>;
    async fn auth_key_by_prefix(&self, prefix: &str) -> PluginResult<Option<AuthKey>>;
    async fn get_auth_key(&self, id: AuthKeyId) -> PluginResult<Option<AuthKey>>;
    async fn list_auth_keys(&self) -> PluginResult<Vec<AuthKey>>;
    /// Atomically mark a key used at `at`. Returns `false`, and leaves
    /// the time as it is, if it was already used, so a single-use key can
    /// be spent only once even under concurrency.
    async fn mark_auth_key_used(&self, id: AuthKeyId, at: SystemTime) -> PluginResult<bool>;
    /// Replace when a key stops being accepted. Returns whether there is
    /// such a key.
    async fn set_auth_key_expiry(
        &self,
        id: AuthKeyId,
        expires_at: SystemTime,
    ) -> PluginResult<bool>;
    /// Returns whether a key was deleted. Nodes registered with it stay.
    async fn delete_auth_key(&self, id: AuthKeyId) -> PluginResult<bool>;
    /// Mark a key revoked at `at`. One that was revoked before keeps its
    /// time. Returns whether there is such a key.
    async fn revoke_auth_key(&self, id: AuthKeyId, at: SystemTime) -> PluginResult<bool>;
    /// Delete the keys that stopped working at or before `at`
    /// ([`AuthKey::dead_since`]), and say how many went. Nodes registered
    /// with them stay.
    async fn delete_auth_keys_dead_by(&self, at: SystemTime) -> PluginResult<u64>;

    /// Fails with [`crate::PluginError::Conflict`] if the client id is
    /// taken.
    async fn create_oauth_client(&self, client: NewOAuthClient) -> PluginResult<OAuthClient>;
    async fn get_oauth_client(&self, id: OAuthClientId) -> PluginResult<Option<OAuthClient>>;
    /// The client that presents itself as `client_id`.
    async fn oauth_client_by_client_id(&self, client_id: &str)
    -> PluginResult<Option<OAuthClient>>;
    async fn list_oauth_clients(&self) -> PluginResult<Vec<OAuthClient>>;
    /// Returns whether a client was deleted. Its access tokens and the
    /// pre-auth keys it created go with it, so that nothing it issued
    /// outlives it. Nodes those keys registered stay.
    async fn delete_oauth_client(&self, id: OAuthClientId) -> PluginResult<bool>;

    /// Keep an access token. Fails with
    /// [`crate::PluginError::NotFound`] if its client does not exist and
    /// with [`crate::PluginError::Conflict`] if the prefix is taken.
    async fn create_api_token(&self, token: ApiToken) -> PluginResult<()>;
    async fn api_token_by_prefix(&self, prefix: &str) -> PluginResult<Option<ApiToken>>;
    /// Delete the access tokens that expired at or before `at`, and say
    /// how many went.
    async fn delete_api_tokens_expired_by(&self, at: SystemTime) -> PluginResult<u64>;

    /// Keep a user's personal access token, until it is deleted or its
    /// user is. Fails with [`crate::PluginError::NotFound`] if the user
    /// does not exist and with [`crate::PluginError::Conflict`] if the
    /// prefix is taken.
    async fn create_personal_token(&self, token: PersonalToken) -> PluginResult<()>;
    async fn personal_token_by_prefix(&self, prefix: &str) -> PluginResult<Option<PersonalToken>>;
    /// Every personal access token, also the expired ones, the oldest
    /// first.
    async fn list_personal_tokens(&self) -> PluginResult<Vec<PersonalToken>>;
    /// Returns whether a token was deleted.
    async fn delete_personal_token(&self, prefix: &str) -> PluginResult<bool>;
    /// Delete the personal access tokens that expired at or before `at`,
    /// and say how many went.
    async fn delete_personal_tokens_expired_by(&self, at: SystemTime) -> PluginResult<u64>;

    /// The tailnet policy file as it was submitted, if one has been set.
    /// The store keeps the text verbatim, comments included, and does not
    /// interpret it.
    async fn policy(&self) -> PluginResult<Option<String>>;
    /// Replaces the policy file; `None` goes back to having no policy.
    async fn set_policy(&self, text: Option<&str>) -> PluginResult<()>;
    /// How many times [`StoreOps::set_policy`] has taken effect: 0 until the
    /// first, and one more with each, removals included. It names the
    /// policy something was judged by, and tells a writer whether the
    /// policy changed since they read it.
    async fn policy_version(&self) -> PluginResult<u64>;

    /// The settings an administrator has chosen for the tailnet; the
    /// defaults until some are set.
    async fn tailnet_settings(&self) -> PluginResult<TailnetSettings>;
    /// Replaces the tailnet's settings.
    async fn set_tailnet_settings(&self, settings: &TailnetSettings) -> PluginResult<()>;

    /// Keep `proof`, in place of the one for the same source and
    /// destination if there is one. Fails with
    /// [`crate::PluginError::NotFound`] if either node does not exist.
    /// Deleting a node deletes the proofs from it and to it.
    async fn put_ssh_check_proof(&self, proof: SshCheckProof) -> PluginResult<()>;
    /// The proofs given from `source`, ordered by destination.
    async fn ssh_check_proofs(&self, source: NodeId) -> PluginResult<Vec<SshCheckProof>>;
    /// Delete the proofs given before `at`, and say how many went.
    async fn delete_ssh_check_proofs_before(&self, at: SystemTime) -> PluginResult<u64>;

    /// Add an entry to the audit log. The actor need not exist: the
    /// record outlives whoever it names.
    async fn add_audit_record(&self, record: NewAuditRecord) -> PluginResult<AuditRecord>;
    /// The audit records made from `from` up to and including `to`,
    /// oldest first.
    async fn audit_records(
        &self,
        from: SystemTime,
        to: SystemTime,
    ) -> PluginResult<Vec<AuditRecord>>;
    /// Delete the audit records made before `at`, and say how many went.
    async fn delete_audit_records_before(&self, at: SystemTime) -> PluginResult<u64>;

    /// Keep a new console session. Fails with
    /// [`crate::PluginError::NotFound`] if there is no such user, and
    /// with [`crate::PluginError::Conflict`] if a session has the token.
    async fn create_web_session(&self, session: NewWebSession) -> PluginResult<WebSession>;
    /// The session whose token hashes to `token_hash`, expired or not.
    async fn web_session_by_token_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> PluginResult<Option<WebSession>>;
    /// Every session, oldest first.
    async fn list_web_sessions(&self) -> PluginResult<Vec<WebSession>>;
    /// Note that a session was used at `at`. Returns whether there is
    /// such a session.
    async fn touch_web_session(&self, id: WebSessionId, at: SystemTime) -> PluginResult<bool>;
    /// Returns whether a session was deleted.
    async fn delete_web_session(&self, id: WebSessionId) -> PluginResult<bool>;
    /// Delete the sessions that expire at `at` or earlier, and say how
    /// many went.
    async fn delete_web_sessions_expiring_by(&self, at: SystemTime) -> PluginResult<u64>;

    /// The tailnet generation: a counter that only goes up, 0 in a new
    /// store. Whoever makes a change that clients can see bumps it as
    /// part of that change, so everything built from the state of one
    /// generation is the same.
    async fn generation(&self) -> PluginResult<u64>;
    /// Move to the next generation and return it. Inside a transaction
    /// the new generation takes effect with the transaction's other
    /// changes, or not at all.
    async fn bump_generation(&self) -> PluginResult<u64>;
}

/// Hands the macro named `$each` every method of [`StoreOps`] but `name`,
/// as `method(argument: Type, ...) -> Returned;` where the method returns
/// a `PluginResult<Returned>`. For a type that wraps a store or a
/// transaction, to time its calls or to watch them: it writes what one
/// method looks like once, and gets a new method of the trait by adding
/// nothing.
///
/// ```ignore
/// macro_rules! passed_on {
///     ($( $name:ident ( $( $arg:ident : $ty:ty ),* ) -> $ret:ty; )*) => {
///         #[async_trait]
///         impl StoreOps for Wrapper {
///             fn name(&self) -> &'static str {
///                 self.inner.name()
///             }
///             $(
///                 async fn $name(&self, $( $arg: $ty ),*) -> PluginResult<$ret> {
///                     self.inner.$name($( $arg ),*).await
///                 }
///             )*
///         }
///     };
/// }
/// rustscale_plugin_api::store_ops!(passed_on);
/// ```
#[macro_export]
macro_rules! store_ops {
    ($each:ident) => {
        $each! {
            create_user(name: &str) -> $crate::types::User;
            get_user(id: $crate::types::UserId) -> Option<$crate::types::User>;
            user_by_provider_identity(identity: &$crate::types::ProviderIdentity) -> Option<$crate::types::User>;
            upsert_provider_user(profile: $crate::types::UserProfile) -> $crate::types::User;
            list_users() -> Vec<$crate::types::User>;
            set_user_role(id: $crate::types::UserId, role: $crate::types::Role) -> ();
            set_user_profile(id: $crate::types::UserId, profile: $crate::LocalProfile) -> $crate::types::User;
            rename_user(id: $crate::types::UserId, name: &str) -> $crate::types::User;
            delete_user(id: $crate::types::UserId) -> bool;
            create_node(node: $crate::NewNode) -> $crate::types::Node;
            update_node(node: $crate::types::Node) -> ();
            get_node(id: $crate::types::NodeId) -> Option<$crate::types::Node>;
            nodes_by_machine_key(key: &$crate::types::MachineKey) -> Vec<$crate::types::Node>;
            node_by_node_key(key: &$crate::types::NodeKey) -> Option<$crate::types::Node>;
            list_nodes() -> Vec<$crate::types::Node>;
            delete_node(id: $crate::types::NodeId) -> bool;
            mark_seen(nodes: &[$crate::types::NodeId], users: &[$crate::types::UserId], at: ::std::time::SystemTime) -> ();
            create_auth_key(key: $crate::NewAuthKey) -> $crate::types::AuthKey;
            auth_key_by_prefix(prefix: &str) -> Option<$crate::types::AuthKey>;
            get_auth_key(id: $crate::types::AuthKeyId) -> Option<$crate::types::AuthKey>;
            list_auth_keys() -> Vec<$crate::types::AuthKey>;
            mark_auth_key_used(id: $crate::types::AuthKeyId, at: ::std::time::SystemTime) -> bool;
            set_auth_key_expiry(id: $crate::types::AuthKeyId, expires_at: ::std::time::SystemTime) -> bool;
            delete_auth_key(id: $crate::types::AuthKeyId) -> bool;
            revoke_auth_key(id: $crate::types::AuthKeyId, at: ::std::time::SystemTime) -> bool;
            delete_auth_keys_dead_by(at: ::std::time::SystemTime) -> u64;
            create_oauth_client(client: $crate::NewOAuthClient) -> $crate::types::OAuthClient;
            get_oauth_client(id: $crate::types::OAuthClientId) -> Option<$crate::types::OAuthClient>;
            oauth_client_by_client_id(client_id: &str) -> Option<$crate::types::OAuthClient>;
            list_oauth_clients() -> Vec<$crate::types::OAuthClient>;
            delete_oauth_client(id: $crate::types::OAuthClientId) -> bool;
            create_api_token(token: $crate::types::ApiToken) -> ();
            api_token_by_prefix(prefix: &str) -> Option<$crate::types::ApiToken>;
            delete_api_tokens_expired_by(at: ::std::time::SystemTime) -> u64;
            create_personal_token(token: $crate::types::PersonalToken) -> ();
            personal_token_by_prefix(prefix: &str) -> Option<$crate::types::PersonalToken>;
            list_personal_tokens() -> Vec<$crate::types::PersonalToken>;
            delete_personal_token(prefix: &str) -> bool;
            delete_personal_tokens_expired_by(at: ::std::time::SystemTime) -> u64;
            put_ssh_check_proof(proof: $crate::SshCheckProof) -> ();
            ssh_check_proofs(source: $crate::types::NodeId) -> Vec<$crate::SshCheckProof>;
            delete_ssh_check_proofs_before(at: ::std::time::SystemTime) -> u64;
            add_audit_record(record: $crate::NewAuditRecord) -> $crate::AuditRecord;
            audit_records(from: ::std::time::SystemTime, to: ::std::time::SystemTime) -> Vec<$crate::AuditRecord>;
            delete_audit_records_before(at: ::std::time::SystemTime) -> u64;
            create_web_session(session: $crate::NewWebSession) -> $crate::WebSession;
            web_session_by_token_hash(token_hash: &[u8; 32]) -> Option<$crate::WebSession>;
            list_web_sessions() -> Vec<$crate::WebSession>;
            touch_web_session(id: $crate::WebSessionId, at: ::std::time::SystemTime) -> bool;
            delete_web_session(id: $crate::WebSessionId) -> bool;
            delete_web_sessions_expiring_by(at: ::std::time::SystemTime) -> u64;
            policy() -> Option<String>;
            set_policy(text: Option<&str>) -> ();
            policy_version() -> u64;
            tailnet_settings() -> $crate::types::TailnetSettings;
            set_tailnet_settings(settings: &$crate::types::TailnetSettings) -> ();
            generation() -> u64;
            bump_generation() -> u64;
        }
    };
}

/// Persistent tailnet state. Implementations: in-memory (tests) and SQLite.
/// The core is the only caller; front ends go through the core, which
/// hands the store to nothing but tests.
///
/// Each method takes effect on its own. To make several take effect
/// together or not at all, run them on a [`Transaction`] from
/// [`Store::begin`].
#[async_trait]
pub trait Store: StoreOps {
    /// Start a transaction: a view of the store whose changes take effect
    /// together when it is committed, and not at all when it is dropped.
    ///
    /// Until then the changes are visible only through the transaction.
    /// Transactions run one at a time: `begin` waits for an open one to
    /// end, and so does any write on the store. A read on the store never
    /// waits for a transaction: it is answered from what was committed
    /// last. So whoever holds a transaction makes every call of that
    /// operation through it: a write made beside it would wait for it,
    /// and a read would not see what it has done. Keep one open only for
    /// store calls, never across a call to another service.
    async fn begin(&self) -> PluginResult<Box<dyn Transaction>>;
}

/// An open transaction: every operation of a [`Store`], applied together
/// by [`Transaction::commit`]. Dropping it without committing undoes all
/// of it. A call that fails leaves the transaction usable. Transactions
/// do not nest.
#[async_trait]
pub trait Transaction: StoreOps {
    /// Make the transaction's changes take effect. If this fails, none of
    /// them did.
    async fn commit(self: Box<Self>) -> PluginResult<()>;
}

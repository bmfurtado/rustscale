//! Pre-auth keys (`tailscale up --authkey`).
//!
//! A key looks like `rskey-auth-<prefix>-<secret>`. The prefix is a public
//! lookup id; only a SHA-256 of the secret is stored, and it is compared in
//! constant time. The secret is 256 random bits, so a fast hash is enough:
//! there is nothing to brute-force that a slow hash would protect.

use std::collections::BTreeSet;
use std::time::SystemTime;

use rustscale_plugin_api::{
    AuthDecision, AuthProvider, Grant, NewAuthKey, PluginError, PluginResult, RegistrationRequest,
    StateCtx, async_trait,
};
use rustscale_secrets::Credential;
use rustscale_types::{Actor, UserId};

const KEY_PREFIX: &str = "rskey-auth-";
const ID_BYTES: usize = 6;

/// Options for a new key.
#[derive(Debug, Clone, Default)]
pub struct KeyOptions {
    pub reusable: bool,
    pub ephemeral: bool,
    pub tags: BTreeSet<String>,
    pub expires_at: Option<SystemTime>,
    /// A device that joins with the key is approved by it; see
    /// [`rustscale_types::AuthKey::preapproved`].
    pub preapproved: bool,
}

/// Make a key for `user` on behalf of `created_by`, whose right to the
/// key's tags is asked again each time the key is used. A key that
/// gives tags needs no user: its nodes belong to their tags alone.
/// `description` is what the creator wrote about the key, and
/// `created_at` what `opts.expires_at` was reckoned from.
///
/// Returns the full key text, which is shown once and never stored, and
/// the record for the core to store: until it does, the key is not one.
pub fn make_key(
    user: Option<UserId>,
    created_by: Actor,
    opts: KeyOptions,
    description: String,
    created_at: SystemTime,
) -> PluginResult<(String, NewAuthKey)> {
    let made = Credential::make::<ID_BYTES>(KEY_PREFIX).map_err(|e| PluginError::Backend {
        plugin: "preauth",
        source: e.into(),
    })?;
    let record = NewAuthKey {
        prefix: made.id,
        secret_hash: made.secret_hash,
        user,
        created_by,
        reusable: opts.reusable,
        ephemeral: opts.ephemeral,
        tags: opts.tags,
        created_at,
        expires_at: opts.expires_at,
        preapproved: opts.preapproved,
        description,
    };
    Ok((made.text, record))
}

/// The pre-auth key [`AuthProvider`]. It keeps no state of its own: keys
/// live in the store its context hands it.
#[derive(Debug, Clone, Default)]
pub struct PreAuthKeys;

impl PreAuthKeys {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl AuthProvider for PreAuthKeys {
    fn name(&self) -> &'static str {
        "preauth"
    }

    async fn authenticate(
        &self,
        ctx: &StateCtx<'_>,
        request: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        let parts = |text| rustscale_secrets::parts::<ID_BYTES>(text, KEY_PREFIX);
        let Some((prefix, secret)) = request.auth_key.as_deref().and_then(parts) else {
            return Ok(AuthDecision::NotHandled);
        };
        let deny = |reason: &str| {
            Ok(AuthDecision::Denied {
                reason: reason.to_owned(),
            })
        };

        let store = ctx.store();
        let Some(key) = store.auth_key_by_prefix(prefix).await? else {
            return deny("invalid auth key");
        };
        if !rustscale_secrets::matches(secret, &key.secret_hash) {
            return deny("invalid auth key");
        }
        if key.revoked_at.is_some() {
            return deny("auth key revoked");
        }
        if key.expires_at.is_some_and(|t| t <= ctx.base().now()) {
            return deny("auth key expired");
        }
        // The tags are the creator's to hand out, or not, under the
        // policy of today: they may have lost a tag or their role since.
        // Asked before the key is spent: a single-use key whose tags the
        // policy refuses stays usable once the policy accepts them again.
        match ctx.check_tags(key.created_by, &key.tags).await {
            Ok(()) => {}
            Err(PluginError::Invalid(reason)) => return deny(&reason),
            Err(e) => return Err(e),
        }
        if !key.reusable {
            match store.mark_auth_key_used(key.id, ctx.base().now()).await {
                Ok(true) => {}
                Ok(false) => return deny("auth key already used"),
                Err(PluginError::NotFound(_)) => return deny("invalid auth key"),
                Err(e) => return Err(e),
            }
        }
        Ok(AuthDecision::Authorized(Grant {
            user: key.user,
            tags: key.tags,
            tags_by: key.created_by,
            ephemeral: key.ephemeral,
            approves_device: key.preapproved,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rustscale_plugin_api::testing::auth_provider::CredentialIssuer;
    use rustscale_plugin_api::{
        Ctx, PolicyEngine, RequestId, Store, StoreOps, TagGiver, TailnetView,
    };
    use rustscale_store_memory::MemoryStore;
    use rustscale_types::{AuthKey, MachineKey, NodeKey};

    use super::*;

    /// Make a key and store it as the core does.
    async fn create_key(
        store: &dyn StoreOps,
        user: Option<UserId>,
        created_by: Actor,
        opts: KeyOptions,
    ) -> PluginResult<(String, AuthKey)> {
        let (text, key) = make_key(user, created_by, opts, String::new(), SystemTime::now())?;
        Ok((text, store.create_auth_key(key).await?))
    }

    fn request(key: Option<&str>) -> RegistrationRequest {
        RegistrationRequest {
            machine_key: MachineKey::from_bytes([1; 32]),
            node_key: NodeKey::from_bytes([2; 32]),
            hostname: "laptop".into(),
            auth_key: key.map(str::to_owned),
        }
    }

    /// Asks the provider the way the core does: with a context that
    /// carries the store and, if there is one, the policy engine.
    struct Asker {
        store: Arc<dyn StoreOps>,
        policy: Option<Arc<dyn PolicyEngine>>,
        now: SystemTime,
    }

    impl Asker {
        async fn authenticate(&self, request: &RegistrationRequest) -> PluginResult<AuthDecision> {
            let base = Ctx::start(RequestId(0)).at(self.now);
            let ctx = StateCtx::new(&base, &*self.store, self.policy.as_deref());
            PreAuthKeys::new().authenticate(&ctx, request).await
        }
    }

    async fn setup() -> (Arc<dyn StoreOps>, Asker, UserId) {
        let store: Arc<dyn StoreOps> = Arc::new(MemoryStore::new());
        let user = store.create_user("alice").await.unwrap().id;
        let auth = Asker {
            store: store.clone(),
            policy: None,
            now: SystemTime::now(),
        };
        (store, auth, user)
    }

    /// The provider beside a store it can issue keys in.
    #[derive(Debug)]
    struct Issuer {
        provider: PreAuthKeys,
        store: MemoryStore,
    }

    #[async_trait]
    impl CredentialIssuer for Issuer {
        fn provider(&self) -> &dyn AuthProvider {
            &self.provider
        }

        fn store(&self) -> &dyn Store {
            &self.store
        }

        async fn issue(&self, user: UserId) -> String {
            let options = KeyOptions::default();
            create_key(&self.store, Some(user), Actor::Admin, options)
                .await
                .unwrap()
                .0
        }
    }

    rustscale_plugin_api::auth_provider_tests!(Arc::new(Issuer {
        provider: PreAuthKeys::new(),
        store: MemoryStore::new(),
    }));

    #[tokio::test]
    async fn single_use_key_works_once() {
        let (store, auth, user) = setup().await;
        let (text, record) = create_key(&*store, Some(user), Actor::Admin, KeyOptions::default())
            .await
            .unwrap();
        assert!(text.starts_with("rskey-auth-"));
        assert_ne!(record.secret_hash, [0; 32]);
        assert_eq!(
            auth.authenticate(&request(Some(&text))).await.unwrap(),
            AuthDecision::Authorized(Grant {
                tags_by: Actor::Admin,
                ..Grant::user(user)
            })
        );
        assert_eq!(
            auth.authenticate(&request(Some(&text))).await.unwrap(),
            AuthDecision::Denied {
                reason: "auth key already used".into()
            }
        );
    }

    #[tokio::test]
    async fn reusable_tagged_ephemeral_key_carries_its_grant() {
        let (store, auth, user) = setup().await;
        let opts = KeyOptions {
            reusable: true,
            ephemeral: true,
            tags: BTreeSet::from(["tag:ci".to_string()]),
            expires_at: None,
            preapproved: false,
        };
        let (text, _) = create_key(&*store, Some(user), Actor::Admin, opts)
            .await
            .unwrap();
        for _ in 0..2 {
            let AuthDecision::Authorized(grant) =
                auth.authenticate(&request(Some(&text))).await.unwrap()
            else {
                panic!("expected authorization");
            };
            assert!(grant.ephemeral && grant.tags.contains("tag:ci"));
        }
    }

    /// Refuses every tag while `closed` is set, and remembers who it
    /// was last asked about.
    #[derive(Debug, Default)]
    struct TagGate {
        closed: std::sync::atomic::AtomicBool,
        asked: std::sync::Mutex<Option<(String, usize)>>,
    }

    impl PolicyEngine for TagGate {
        fn name(&self) -> &'static str {
            "test-gate"
        }
        fn check(&self, _: &Ctx, _: Option<TailnetView<'_>>, _: &str) -> PluginResult<()> {
            Ok(())
        }
        fn set_policy(&self, _: &Ctx, _: Option<&str>) -> PluginResult<()> {
            Ok(())
        }
        fn check_tags(
            &self,
            _: &Ctx,
            users: &[rustscale_types::User],
            by: TagGiver<'_>,
            tags: &BTreeSet<String>,
        ) -> PluginResult<()> {
            *self.asked.lock().unwrap() = Some((format!("{by:?}"), users.len()));
            match tags.first() {
                Some(tag) if self.closed.load(std::sync::atomic::Ordering::SeqCst) => {
                    Err(PluginError::Invalid(format!("{tag} is not defined")))
                }
                _ => Ok(()),
            }
        }
        fn evaluate(
            &self,
            _: &Ctx,
            view: rustscale_plugin_api::TailnetView<'_>,
        ) -> PluginResult<Arc<dyn rustscale_plugin_api::TailnetPolicy>> {
            Ok(Arc::new(rustscale_plugin_api::AllowAll::new(view)))
        }
    }

    #[tokio::test]
    async fn a_key_whose_tags_the_policy_refuses_is_denied_without_being_spent() {
        use std::sync::atomic::Ordering;

        let (store, mut auth, user) = setup().await;
        let gate = Arc::new(TagGate::default());
        auth.policy = Some(gate.clone());
        let opts = KeyOptions {
            tags: BTreeSet::from(["tag:ci".to_string()]),
            ..KeyOptions::default()
        };
        let (tagged, record) = create_key(&*store, Some(user), Actor::Admin, opts)
            .await
            .unwrap();
        let (plain, _) = create_key(&*store, Some(user), Actor::Admin, KeyOptions::default())
            .await
            .unwrap();

        gate.closed.store(true, Ordering::SeqCst);
        assert_eq!(
            auth.authenticate(&request(Some(&tagged))).await.unwrap(),
            AuthDecision::Denied {
                reason: "tag:ci is not defined".into()
            }
        );
        let stored = store.auth_key_by_prefix(&record.prefix).await.unwrap();
        assert!(
            stored.unwrap().used_at.is_none(),
            "the refused attempt spent the key"
        );
        // A wrong secret learns nothing about the key's tags.
        let mut forged = tagged.clone();
        forged.pop();
        forged.push(if tagged.ends_with('0') { '1' } else { '0' });
        assert_eq!(
            auth.authenticate(&request(Some(&forged))).await.unwrap(),
            AuthDecision::Denied {
                reason: "invalid auth key".into()
            }
        );
        // Keys without tags are not affected.
        assert!(matches!(
            auth.authenticate(&request(Some(&plain))).await.unwrap(),
            AuthDecision::Authorized(_)
        ));

        // Once the policy accepts the tag again the key works, once.
        gate.closed.store(false, Ordering::SeqCst);
        assert!(matches!(
            auth.authenticate(&request(Some(&tagged))).await.unwrap(),
            AuthDecision::Authorized(_)
        ));
        assert_eq!(
            auth.authenticate(&request(Some(&tagged))).await.unwrap(),
            AuthDecision::Denied {
                reason: "auth key already used".into()
            }
        );
    }

    #[tokio::test]
    async fn the_policy_is_asked_about_the_keys_creator_not_its_user() {
        let (store, mut auth, alice) = setup().await;
        let bob = store.create_user("bob").await.unwrap().id;
        let gate = Arc::new(TagGate::default());
        auth.policy = Some(gate.clone());
        let tagged = || KeyOptions {
            tags: BTreeSet::from(["tag:ci".to_string()]),
            ..KeyOptions::default()
        };

        let (by_bob, record) = create_key(&*store, Some(alice), Actor::User(bob), tagged())
            .await
            .unwrap();
        assert_eq!(
            (record.user, record.created_by),
            (Some(alice), Actor::User(bob))
        );
        let AuthDecision::Authorized(grant) =
            auth.authenticate(&request(Some(&by_bob))).await.unwrap()
        else {
            panic!("expected authorization");
        };
        // The node is alice's; the tags come on bob's authority, and the
        // policy was shown both users to judge that by.
        assert_eq!((grant.user, grant.tags_by), (Some(alice), Actor::User(bob)));
        let asked = |by: TagGiver<'_>| Some((format!("{by:?}"), 2));
        assert_eq!(*gate.asked.lock().unwrap(), asked(TagGiver::User(bob)));

        let (by_admin, _) = create_key(&*store, Some(alice), Actor::Admin, tagged())
            .await
            .unwrap();
        auth.authenticate(&request(Some(&by_admin))).await.unwrap();
        assert_eq!(*gate.asked.lock().unwrap(), asked(TagGiver::Admin));
    }

    #[tokio::test]
    async fn wrong_secret_and_expired_keys_are_denied() {
        let (store, auth, user) = setup().await;
        let (text, _) = create_key(&*store, Some(user), Actor::Admin, KeyOptions::default())
            .await
            .unwrap();
        let mut forged = text.clone();
        forged.pop();
        forged.push(if text.ends_with('0') { '1' } else { '0' });
        assert!(matches!(
            auth.authenticate(&request(Some(&forged))).await.unwrap(),
            AuthDecision::Denied { .. }
        ));

        let opts = KeyOptions {
            reusable: true,
            ..Default::default()
        };
        let (revoked, key) = create_key(&*store, Some(user), Actor::Admin, opts)
            .await
            .unwrap();
        let now = SystemTime::now();
        assert!(store.revoke_auth_key(key.id, now).await.unwrap());
        assert_eq!(
            auth.authenticate(&request(Some(&revoked))).await.unwrap(),
            AuthDecision::Denied {
                reason: "auth key revoked".into()
            }
        );

        let past = SystemTime::now() - Duration::from_secs(1);
        let opts = KeyOptions {
            expires_at: Some(past),
            ..Default::default()
        };
        let (expired, _) = create_key(&*store, Some(user), Actor::Admin, opts)
            .await
            .unwrap();
        assert_eq!(
            auth.authenticate(&request(Some(&expired))).await.unwrap(),
            AuthDecision::Denied {
                reason: "auth key expired".into()
            }
        );
    }

    #[tokio::test]
    async fn expiry_is_judged_at_the_time_of_the_operation() {
        let (store, mut auth, user) = setup().await;
        let opts = KeyOptions {
            reusable: true,
            expires_at: Some(SystemTime::now() + Duration::from_secs(3600)),
            ..Default::default()
        };
        let (text, _) = create_key(&*store, Some(user), Actor::Admin, opts)
            .await
            .unwrap();
        assert!(matches!(
            auth.authenticate(&request(Some(&text))).await.unwrap(),
            AuthDecision::Authorized(_)
        ));
        // The same key, asked about by an operation two hours later.
        auth.now += Duration::from_secs(7200);
        assert_eq!(
            auth.authenticate(&request(Some(&text))).await.unwrap(),
            AuthDecision::Denied {
                reason: "auth key expired".into()
            }
        );
    }

    #[tokio::test]
    async fn foreign_or_missing_keys_are_not_handled() {
        let (_, auth, _) = setup().await;
        for key in [
            None,
            Some("hskey-auth-abc-def"),
            Some("rskey-auth-short-x"),
            Some("tskey-123"),
        ] {
            assert_eq!(
                auth.authenticate(&request(key)).await.unwrap(),
                AuthDecision::NotHandled,
                "{key:?}"
            );
        }
        assert_eq!(
            auth.authenticate(&request(Some("rskey-auth-000000000000-abcd")))
                .await
                .unwrap(),
            AuthDecision::Denied {
                reason: "invalid auth key".into()
            }
        );
    }
}

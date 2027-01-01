//! What lets someone in: pre-auth keys, OAuth clients of the API and the
//! access tokens of both programs and people.
//!
//! Whoever makes a credential, such as the pre-auth provider or the API,
//! makes its secret and hands the core only the lookup part and the
//! hash; the core never sees a secret. The core decides whether the
//! credential may exist, in the transaction that stores it, and logs who
//! created and who removed it.

use std::collections::BTreeSet;
use std::time::Duration;

use rustscale_plugin_api::{
    NewAuthKey, NewOAuthClient, PluginError, StateCtx, StoreOps, TagGiver, tags_not_permitted,
};
use rustscale_types::{
    Actor, ApiToken, AuthKey, AuthKeyId, OAuthClient, OAuthClientId, PersonalToken, Role,
};

use crate::nodes::check_tag_names;
use crate::zones::check_placing;
use crate::{CoreError, CoreResult, Ctx, Tailnet, within};

/// How long a pre-auth key that was spent, revoked or expired, and a personal
/// access token that expired, can still be seen. Creating another clears
/// away those dead for longer, so they do not pile up.
const DEAD_KEPT: Duration = Duration::from_secs(30 * 24 * 3600);

/// Fails unless `by` may do now what takes a role that `suffices`. The
/// front end asked when the request came in; this asks in the
/// transaction, so that nobody uses a role that was just taken away.
///
/// An OAuth client is held to its scopes by the front end, which knows
/// them; here it only has to exist still.
pub(crate) async fn still_may(
    store: &dyn StoreOps,
    by: Actor,
    suffices: fn(Role) -> bool,
) -> CoreResult<()> {
    let may = match by {
        Actor::Admin => true,
        Actor::User(id) => store
            .get_user(id)
            .await?
            .is_some_and(|user| suffices(user.role)),
        Actor::OAuthClient(id) => store.get_oauth_client(id).await?.is_some(),
    };
    may.then_some(()).ok_or(CoreError::NotAllowed)
}

impl Tailnet {
    /// Create a pre-auth key on behalf of `by`, who may differ from its
    /// creator: an administrator at the socket makes keys in a user's
    /// name.
    ///
    /// Its creator is asked for the tags it gives, as each time the key
    /// is used, so a key that could never register a node is refused:
    /// with [`PluginError::Invalid`], as is one with a tag that does not
    /// look like one, and so is the DNS zone it places devices in. `held` are the tags `by` may give or that own what
    /// it may give, where that is less than the creator could: an OAuth
    /// client's token can carry fewer than the client holds.
    pub async fn create_auth_key(
        &self,
        by: Actor,
        held: Option<&BTreeSet<String>>,
        key: NewAuthKey,
    ) -> CoreResult<AuthKey> {
        check_tag_names(&key.tags)?;
        let ctx = self.ctx();
        let (tx, key) = within(&ctx, async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Role::creates_auth_keys).await?;
            self.follow_stored_policy(&ctx, &*tx).await?;
            if let Some(held) = held {
                self.tags_held(&ctx, &*tx, held, &key.tags).await?;
            }
            StateCtx::new(&ctx, &*tx, self.plugins.policy.as_deref())
                .check_tags(key.created_by, &key.tags)
                .await?;
            check_placing(&*tx, key.created_by, key.zone.as_deref()).await?;
            if let Some(cut_off) = key.created_at.checked_sub(DEAD_KEPT) {
                tx.delete_auth_keys_dead_by(cut_off).await?;
            }
            let key = tx.create_auth_key(key).await?;
            Ok((tx, key))
        })
        .await?;
        self.save_unseen(tx, async move {
            tracing::info!(
                key = key.id.0,
                ?by,
                created_by = ?key.created_by,
                user = ?key.user,
                tags = ?key.tags,
                zone = ?key.zone,
                "pre-auth key created"
            );
            key
        })
        .await
    }

    /// Stop a pre-auth key from registering nodes, from now on. The key
    /// stays, and so do the nodes it registered. A key that expired
    /// earlier keeps that time. Returns whether there is such a key.
    pub async fn expire_auth_key(&self, by: Actor, id: AuthKeyId) -> CoreResult<bool> {
        let ctx = self.ctx();
        let expired = within(&ctx, async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Role::creates_auth_keys).await?;
            let Some(key) = tx.get_auth_key(id).await? else {
                return Ok(None);
            };
            if key.expires_at.is_some_and(|at| at <= ctx.now()) {
                return Ok(Some(None));
            }
            tx.set_auth_key_expiry(id, ctx.now()).await?;
            Ok(Some(Some(tx)))
        })
        .await?;
        let Some(expired) = expired else {
            return Ok(false);
        };
        if let Some(tx) = expired {
            self.save_unseen(tx, async move {
                tracing::info!(key = id.0, ?by, "pre-auth key expired");
            })
            .await?;
        }
        Ok(true)
    }

    /// End a pre-auth key for good. The nodes it registered stay, and so
    /// does the key, for people to see, until those dead for long are
    /// cleared away. Returns whether there is such a key.
    pub async fn revoke_auth_key(&self, by: Actor, id: AuthKeyId) -> CoreResult<bool> {
        let ctx = self.ctx();
        let revoked = within(&ctx, async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Role::creates_auth_keys).await?;
            Ok(tx.revoke_auth_key(id, ctx.now()).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = revoked else {
            return Ok(false);
        };
        self.save_unseen(tx, async move {
            tracing::info!(key = id.0, ?by, "pre-auth key revoked");
            true
        })
        .await
    }

    /// Remove a pre-auth key at once, so that nothing is left to see of
    /// it. The nodes it registered stay. Returns whether the key existed.
    pub async fn delete_auth_key(&self, by: Actor, id: AuthKeyId) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Role::creates_auth_keys).await?;
            Ok(tx.delete_auth_key(id).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = deleted else {
            return Ok(false);
        };
        self.save_unseen(tx, async move {
            tracing::info!(key = id.0, ?by, "pre-auth key deleted");
            true
        })
        .await
    }

    /// Create an OAuth client of the API. What its scopes mean, and so
    /// whether it could do anything, is for the API to say.
    pub async fn create_oauth_client(&self, client: NewOAuthClient) -> CoreResult<OAuthClient> {
        check_tag_names(&client.tags)?;
        let (tx, client) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            let client = tx.create_oauth_client(client).await?;
            Ok((tx, client))
        })
        .await?;
        self.save_unseen(tx, async move {
            tracing::info!(
                client = %client.client_id,
                scopes = ?client.scopes,
                tags = ?client.tags,
                "OAuth client created"
            );
            client
        })
        .await
    }

    /// Remove an OAuth client of the API, with its access tokens and
    /// the pre-auth keys it created. The nodes those keys registered
    /// stay. Returns whether the client existed.
    pub async fn delete_oauth_client(&self, id: OAuthClientId) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            Ok(tx.delete_oauth_client(id).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = deleted else {
            return Ok(false);
        };
        self.save_unseen(tx, async move {
            tracing::info!(
                client = id.0,
                "OAuth client deleted with its tokens and keys"
            );
            true
        })
        .await
    }

    /// Keep an access token an OAuth client was issued, and clear away
    /// those that had expired when it was made. Fails with
    /// [`PluginError::NotFound`] if the client is gone.
    pub async fn create_api_token(&self, token: ApiToken) -> CoreResult<()> {
        let client = token.client;
        let tx = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            tx.delete_api_tokens_expired_by(token.created_at).await?;
            tx.create_api_token(token).await?;
            Ok(tx)
        })
        .await?;
        self.save_unseen(tx, async move {
            tracing::info!(client = client.0, "API access token issued");
        })
        .await
    }

    /// Create a personal access token of the API on behalf of `by`. As
    /// on Tailscale it takes a role that has them
    /// ([`Role::has_personal_tokens`]): fails with
    /// [`PluginError::Invalid`] if its user holds another.
    ///
    /// The role is read in the transaction that stores the token, so none
    /// is stored once a demotion went through. Those from before stay,
    /// and open what the user's role of the moment allows.
    pub async fn create_personal_token(&self, by: Actor, token: PersonalToken) -> CoreResult<()> {
        let (prefix, id) = (token.prefix.clone(), token.user);
        let tx = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Role::has_personal_tokens).await?;
            let user = tx.get_user(id).await?;
            let role = user
                .ok_or_else(|| PluginError::NotFound(format!("user {}", id.0)))?
                .role;
            if !role.has_personal_tokens() {
                return Err(PluginError::Invalid(format!(
                    "a user with the role {role} cannot have an API access token: it takes the \
                     role owner, admin, network-admin or it-admin"
                ))
                .into());
            }
            if let Some(cut_off) = token.created_at.checked_sub(DEAD_KEPT) {
                tx.delete_personal_tokens_expired_by(cut_off).await?;
            }
            tx.create_personal_token(token).await?;
            Ok(tx)
        })
        .await?;
        self.save_unseen(tx, async move {
            tracing::info!(token = %prefix, user = id.0, ?by, "personal access token created");
        })
        .await
    }

    /// Revoke the personal access token with this lookup part. Returns
    /// whether there was one.
    pub async fn delete_personal_token(&self, by: Actor, prefix: &str) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Role::has_personal_tokens).await?;
            Ok(tx.delete_personal_token(prefix).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = deleted else {
            return Ok(false);
        };
        let prefix = prefix.to_owned();
        self.save_unseen(tx, async move {
            tracing::info!(token = %prefix, ?by, "personal access token revoked");
            true
        })
        .await
    }

    /// Whether the policy in force lets someone who holds the tags
    /// `held`, and is nobody else, give a node `tags`; see
    /// [`TagGiver::Holding`]. Without a policy engine they give what
    /// they hold.
    pub async fn check_tags_held(
        &self,
        held: &BTreeSet<String>,
        tags: &BTreeSet<String>,
    ) -> CoreResult<()> {
        self.tags_held(&self.ctx(), self.store(), held, tags).await
    }

    /// [`Self::check_tags_held`] in the caller's transaction, `store`.
    async fn tags_held(
        &self,
        ctx: &Ctx,
        store: &dyn StoreOps,
        held: &BTreeSet<String>,
        tags: &BTreeSet<String>,
    ) -> CoreResult<()> {
        let Some(engine) = &self.plugins.policy else {
            return match tags.is_subset(held) {
                true => Ok(()),
                false => Err(tags_not_permitted(tags.difference(held)).into()),
            };
        };
        let users = store.list_users().await?;
        Ok(engine.check_tags(ctx, &users, TagGiver::Holding(held), tags)?)
    }
}

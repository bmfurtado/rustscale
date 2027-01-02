//! What lets someone in: pre-auth keys, OAuth clients of the API and the
//! access tokens of both programs and people.
//!
//! Whoever makes a credential, such as the pre-auth provider or the API,
//! makes its secret and hands the core only the lookup part and the
//! hash; the core never keeps a secret. The core decides whether the
//! credential may exist, in the transaction that stores it, and logs who
//! created and who removed it. It also says whose a secret of the API
//! is that someone presents, from the stored hash.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use rustscale_plugin_api::{
    NewAuthKey, NewOAuthClient, PluginError, StateCtx, StoreOps, TagGiver, tags_not_permitted,
};
use rustscale_secrets::{matches, parts};
use rustscale_types::{
    Action, Actor, ApiToken, AuthKey, AuthKeyId, OAuthClient, OAuthClientId, PersonalToken, User,
};

use crate::audit::{Target, audit};
use crate::nodes::check_tag_names;
use crate::zones::check_placing;
use crate::{CoreError, CoreResult, Ctx, Tailnet, within};

/// How long a pre-auth key that was spent, revoked or expired, and a personal
/// access token that expired, can still be seen. Creating another clears
/// away those dead for longer, so they do not pile up.
const DEAD_KEPT: Duration = Duration::from_secs(30 * 24 * 3600);

/// What the secret of an OAuth client starts with, before the client's
/// id and the secret itself.
pub const CLIENT_SECRET_PREFIX: &str = "tskey-client-";
/// What an access token of the API starts with, a client's or a
/// person's, before its public part and the secret itself.
pub const API_TOKEN_PREFIX: &str = "tskey-api-";
/// How long the public part of either is.
pub const CREDENTIAL_ID_BYTES: usize = 8;

/// Who an access token of the API speaks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenHolder {
    /// An OAuth client, with the scopes and tags this token carries.
    OAuthClient {
        id: OAuthClientId,
        scopes: BTreeSet<String>,
        tags: BTreeSet<String>,
    },
    /// The person whose personal token it is, with the role they have
    /// now.
    User(User),
}

/// Fails unless `by` may do `action` now. The front end asked when the
/// request came in; this asks in the transaction, so that nobody uses a
/// role that was just taken away, and no front end can leave the
/// question out.
///
/// An OAuth client is held to its scopes by the front end, which knows
/// them; here it only has to exist still.
pub(crate) async fn still_may(store: &dyn StoreOps, by: Actor, action: Action) -> CoreResult<()> {
    let may = match by {
        Actor::Admin => true,
        Actor::User(id) => store
            .get_user(id)
            .await?
            .is_some_and(|user| user.role.may(action)),
        Actor::OAuthClient(id) => store.get_oauth_client(id).await?.is_some(),
    };
    may.then_some(()).ok_or(CoreError::NotAllowed)
}

impl Tailnet {
    /// The OAuth client `secret` is the secret of, if it is one.
    pub async fn oauth_client_for_secret(&self, secret: &str) -> CoreResult<Option<OAuthClient>> {
        let Some((client_id, secret)) = parts::<CREDENTIAL_ID_BYTES>(secret, CLIENT_SECRET_PREFIX)
        else {
            return Ok(None);
        };
        let client = self.store().oauth_client_by_client_id(client_id).await?;
        Ok(client.filter(|client| matches(secret, &client.secret_hash)))
    }

    /// Who `token` speaks for at `now`: an OAuth client or, for a
    /// personal token, its user. Nobody if it is not a token, has
    /// expired, or its client or user is gone.
    pub async fn token_holder(
        &self,
        now: SystemTime,
        token: &str,
    ) -> CoreResult<Option<TokenHolder>> {
        let Some((prefix, secret)) = parts::<CREDENTIAL_ID_BYTES>(token, API_TOKEN_PREFIX) else {
            return Ok(None);
        };
        let store = self.store();
        let Some(stored) = store.api_token_by_prefix(prefix).await? else {
            return self.person_for_token(now, prefix, secret).await;
        };
        if !matches(secret, &stored.secret_hash) || stored.expires_at <= now {
            return Ok(None);
        }
        // Deleting a client deletes its tokens; this covers a store that
        // was asked for the token while the client was going.
        if store.get_oauth_client(stored.client).await?.is_none() {
            return Ok(None);
        }
        Ok(Some(TokenHolder::OAuthClient {
            id: stored.client,
            scopes: stored.scopes,
            tags: stored.tags,
        }))
    }

    /// The person a personal access token speaks for at `now`.
    async fn person_for_token(
        &self,
        now: SystemTime,
        prefix: &str,
        secret: &str,
    ) -> CoreResult<Option<TokenHolder>> {
        let store = self.store();
        let Some(stored) = store.personal_token_by_prefix(prefix).await? else {
            return Ok(None);
        };
        if !matches(secret, &stored.secret_hash) || stored.expires_at <= now {
            return Ok(None);
        }
        // A store deletes a user's tokens with the user; one asked in
        // between finds no user here. The user's role may be one that
        // could not be given a token now. It still says what the token
        // may do.
        let user = store.get_user(stored.user).await?;
        Ok(user.map(TokenHolder::User))
    }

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
            still_may(&*tx, by, Action::WriteKeys).await?;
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
        let entry = audit!(
            by,
            "auth-key.create",
            Target::AuthKey(key.id),
            created_by = ?key.created_by,
            user = ?key.user,
            tags = ?key.tags,
            zone = ?key.zone,
            "pre-auth key created"
        );
        entry.store(&*tx).await?;
        self.save_unseen(tx, async move {
            entry.log();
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
            still_may(&*tx, by, Action::WriteKeys).await?;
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
            let entry = audit!(
                by,
                "auth-key.expire",
                Target::AuthKey(id),
                "pre-auth key expired"
            );
            entry.store(&*tx).await?;
            self.save_unseen(tx, async move {
                entry.log();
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
            still_may(&*tx, by, Action::WriteKeys).await?;
            Ok(tx.revoke_auth_key(id, ctx.now()).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = revoked else {
            return Ok(false);
        };
        let entry = audit!(
            by,
            "auth-key.revoke",
            Target::AuthKey(id),
            "pre-auth key revoked"
        );
        entry.store(&*tx).await?;
        self.save_unseen(tx, async move {
            entry.log();
            true
        })
        .await
    }

    /// Remove a pre-auth key at once, so that nothing is left to see of
    /// it. The nodes it registered stay. Returns whether the key existed.
    pub async fn delete_auth_key(&self, by: Actor, id: AuthKeyId) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteKeys).await?;
            Ok(tx.delete_auth_key(id).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = deleted else {
            return Ok(false);
        };
        let entry = audit!(
            by,
            "auth-key.delete",
            Target::AuthKey(id),
            "pre-auth key deleted"
        );
        entry.store(&*tx).await?;
        self.save_unseen(tx, async move {
            entry.log();
            true
        })
        .await
    }

    /// Create an OAuth client of the API. What its scopes mean, and so
    /// whether it could do anything, is for the API to say.
    pub async fn create_oauth_client(
        &self,
        by: Actor,
        client: NewOAuthClient,
    ) -> CoreResult<OAuthClient> {
        check_tag_names(&client.tags)?;
        let (tx, client) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteKeys).await?;
            let client = tx.create_oauth_client(client).await?;
            Ok((tx, client))
        })
        .await?;
        let entry = audit!(
            by,
            "oauth-client.create",
            Target::OAuthClient(&client.client_id),
            scopes = ?client.scopes,
            tags = ?client.tags,
            "OAuth client created"
        );
        entry.store(&*tx).await?;
        self.save_unseen(tx, async move {
            entry.log();
            client
        })
        .await
    }

    /// Remove an OAuth client of the API, with its access tokens and
    /// the pre-auth keys it created. The nodes those keys registered
    /// stay. Returns whether the client existed.
    pub async fn delete_oauth_client(&self, by: Actor, id: OAuthClientId) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteKeys).await?;
            let Some(client) = tx.get_oauth_client(id).await? else {
                return Ok(None);
            };
            Ok((tx.delete_oauth_client(id).await?).then_some((tx, client)))
        })
        .await?;
        let Some((tx, client)) = deleted else {
            return Ok(false);
        };
        let entry = audit!(
            by,
            "oauth-client.delete",
            Target::OAuthClient(&client.client_id),
            "OAuth client deleted with its tokens and keys"
        );
        entry.store(&*tx).await?;
        self.save_unseen(tx, async move {
            entry.log();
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
            still_may(&*tx, by, Action::WriteTokens).await?;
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
        let entry = audit!(
            by,
            "api-token.create",
            Target::Token(&prefix),
            user = id.0,
            "personal access token created"
        );
        entry.store(&*tx).await?;
        self.save_unseen(tx, async move {
            entry.log();
        })
        .await
    }

    /// Revoke the personal access token with this lookup part. Returns
    /// whether there was one.
    pub async fn delete_personal_token(&self, by: Actor, prefix: &str) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteTokens).await?;
            Ok(tx.delete_personal_token(prefix).await?.then_some(tx))
        })
        .await?;
        let Some(tx) = deleted else {
            return Ok(false);
        };
        let prefix = prefix.to_owned();
        let entry = audit!(
            by,
            "api-token.delete",
            Target::Token(&prefix),
            "personal access token revoked"
        );
        entry.store(&*tx).await?;
        self.save_unseen(tx, async move {
            entry.log();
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

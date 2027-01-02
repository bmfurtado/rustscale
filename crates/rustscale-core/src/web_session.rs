//! Who is signed in to the admin console.
//!
//! A session says that a browser acts as a user until some moment. It
//! says nothing about what the user may do: that is their role, read
//! again each time the session is used, so that a demotion or a removed
//! user ends what the browser can do at once.
//!
//! The front end makes the token a browser holds and hands the core its
//! hash; the core never sees a token.

use std::time::{Duration, SystemTime};

use rustscale_plugin_api::{Identity, NewWebSession, PluginError, WebSession, WebSessionId};
use rustscale_types::{Action, Actor, User, UserId};

use crate::audit::{Target, audit};
use crate::credentials::still_may;
use crate::users::keeps_email;
use crate::{CoreResult, Tailnet, within};

/// How often, at most, the use of a session is written down. An idle
/// timeout is exact to within this.
const TOUCH_INTERVAL: Duration = Duration::from_secs(60);

/// Who a request made with a console session is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionUse {
    /// The person did something. The session is used, and its idle
    /// timeout starts over.
    Person,
    /// The console refreshed what it shows by itself. An open page that
    /// nobody is at must not keep its session from going idle.
    Background,
}

/// What a login at the identity provider comes to at the console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleSignIn {
    /// The person holds a role that opens the console.
    Administrator(User),
    /// The person is a member, or nobody the tailnet knows: the console
    /// is not for them.
    NotAdministrator,
}

impl Tailnet {
    /// Take a login at the identity provider as a sign-in to the admin
    /// console.
    ///
    /// The user's name, e-mail and picture are refreshed and the
    /// provider's word on their role stored, as when they log in on a
    /// device: a role taken away at the provider is taken away here
    /// too, by the very sign-in it refuses. Someone the tailnet has
    /// never seen becomes a user only if the provider gives them a role
    /// that opens the console; anyone else who can log in at the
    /// provider leaves no trace.
    pub async fn console_sign_in(&self, identity: Identity) -> CoreResult<ConsoleSignIn> {
        let ctx = self.ctx();
        let (tx, before, user) = within(&ctx, async {
            let tx = self.store().begin().await?;
            let before = tx
                .user_by_provider_identity(&identity.profile.identity)
                .await?;
            keeps_email(before.as_ref(), &identity)?;
            let role = identity
                .role
                .or(before.as_ref().map(|user| user.role))
                .unwrap_or_default();
            if before.is_none() && !role.opens_console() {
                return Ok((tx, None, None));
            }
            let mut user = tx.upsert_provider_user(identity.profile).await?;
            tx.mark_seen(&[], &[user.id], ctx.now()).await?;
            if user.role != role {
                tx.set_user_role(user.id, role).await?;
                tracing::info!(user = user.id.0, from = %user.role, to = %role,
                    "role changed at console sign-in");
                user.role = role;
            }
            Ok((tx, before, Some(user)))
        })
        .await?;
        let Some(user) = user else {
            return Ok(ConsoleSignIn::NotAdministrator);
        };
        if before.as_ref() == Some(&user) {
            self.save_unseen(tx, async {}).await?;
        } else {
            // A name or a role is something nodes are told.
            let role_changed = before.map(|before| before.role) != Some(user.role);
            let tailnet = self.clone();
            self.save(tx, async move {
                if role_changed {
                    tailnet.approve_under_new_role().await;
                }
            })
            .await?;
        }
        Ok(match user.role.opens_console() {
            true => ConsoleSignIn::Administrator(user),
            false => ConsoleSignIn::NotAdministrator,
        })
    }

    /// Open a console session for `user`, for the browser that holds the
    /// token `token_hash` is the SHA-256 of. `None` if there is no such
    /// user or their role does not open the console.
    ///
    /// Sessions that have ended, by running out or by going unused, are
    /// cleared away here, so the store does not collect them.
    pub async fn open_web_session(
        &self,
        user: UserId,
        token_hash: [u8; 32],
    ) -> CoreResult<Option<(WebSession, User)>> {
        let ctx = self.ctx();
        let config = self.config();
        let expires_at = ctx
            .now()
            .checked_add(config.web_session_lifetime)
            .ok_or_else(|| {
                PluginError::Invalid("the console session lifetime is too long".into())
            })?;
        let opened = within(&ctx, async {
            let tx = self.store().begin().await?;
            let Some(user) = tx.get_user(user).await?.filter(may_open) else {
                return Ok(None);
            };
            tx.delete_web_sessions_expiring_by(ctx.now()).await?;
            if config.web_session_idle_timeout.is_some() {
                for session in tx.list_web_sessions().await? {
                    if self.has_ended(&session, ctx.now()) {
                        tx.delete_web_session(session.id).await?;
                    }
                }
            }
            let session = tx
                .create_web_session(NewWebSession {
                    user: user.id,
                    token_hash,
                    created_at: ctx.now(),
                    expires_at,
                })
                .await?;
            tx.mark_seen(&[], &[user.id], ctx.now()).await?;
            Ok(Some((tx, session, user)))
        })
        .await?;
        let Some((tx, session, user)) = opened else {
            return Ok(None);
        };
        self.save_unseen(tx, async move {
            tracing::info!(
                session = session.id.0,
                user = user.id.0,
                "console session opened"
            );
            Some((session, user))
        })
        .await
    }

    /// The session of the browser that holds the token `token_hash` is
    /// the SHA-256 of, and the user it acts as, as they are now. Whether
    /// that counts as use of the session is for `by` to say.
    ///
    /// `None` when there is none, and when it has ended: by running out,
    /// by going unused for longer than the idle timeout, or because its
    /// user is gone or no longer holds a role that opens the console.
    /// A session found ended is deleted, so regaining a role does not
    /// bring an old browser back.
    pub async fn web_session(
        &self,
        token_hash: &[u8; 32],
        by: SessionUse,
    ) -> CoreResult<Option<(WebSession, User)>> {
        let ctx = self.ctx();
        let now = ctx.now();
        within(&ctx, async {
            let store = self.store();
            let Some(mut session) = store.web_session_by_token_hash(token_hash).await? else {
                return Ok(None);
            };
            let user = store.get_user(session.user).await?.filter(may_open);
            let Some(user) = user.filter(|_| !self.has_ended(&session, now)) else {
                store.delete_web_session(session.id).await?;
                tracing::info!(session = session.id.0, "console session ended");
                return Ok(None);
            };
            if by == SessionUse::Person && unused_for(&session, now) >= TOUCH_INTERVAL {
                store.touch_web_session(session.id, now).await?;
                store.mark_seen(&[], &[user.id], now).await?;
                session.last_seen = now;
            }
            Ok(Some((session, user)))
        })
        .await
    }

    /// The console sessions that can still be used, each with its user,
    /// oldest first. One that has ended is left out even while the store
    /// still holds it, so the list is who has access now.
    pub async fn web_sessions(&self) -> CoreResult<Vec<(WebSession, User)>> {
        let ctx = self.ctx();
        within(&ctx, async {
            let tx = self.store().begin().await?;
            let mut sessions = Vec::new();
            for session in tx.list_web_sessions().await? {
                if self.has_ended(&session, ctx.now()) {
                    continue;
                }
                if let Some(user) = tx.get_user(session.user).await?.filter(may_open) {
                    sessions.push((session, user));
                }
            }
            Ok(sessions)
        })
        .await
    }

    /// End a console session. Returns whether there was one. Anyone
    /// ends their own, as signing out does; another person's takes the
    /// right to manage users.
    pub async fn close_web_session(&self, by: Actor, id: WebSessionId) -> CoreResult<bool> {
        let ctx = self.ctx();
        let closing = within(&ctx, async {
            let tx = self.store().begin().await?;
            let sessions = tx.list_web_sessions().await?;
            let Some(session) = sessions.into_iter().find(|session| session.id == id) else {
                return Ok(None);
            };
            if by != Actor::User(session.user) {
                still_may(&*tx, by, Action::WriteUsers).await?;
            }
            Ok(tx
                .delete_web_session(id)
                .await?
                .then_some((tx, session.user)))
        })
        .await?;
        let Some((tx, user)) = closing else {
            return Ok(false);
        };
        let entry = audit!(
            by,
            "web-session.delete",
            Target::WebSession(id),
            user = user.0,
            "console session closed"
        );
        entry.store(&*tx).await?;
        self.save_unseen(tx, async move {
            entry.log();
            true
        })
        .await
    }

    /// Whether a session's time is over at `now`: it ran out, or went
    /// unused for as long as the idle timeout.
    fn has_ended(&self, session: &WebSession, now: SystemTime) -> bool {
        let idle_timeout = self.config().web_session_idle_timeout;
        session.expires_at <= now
            || idle_timeout.is_some_and(|timeout| unused_for(session, now) >= timeout)
    }
}

fn unused_for(session: &WebSession, now: SystemTime) -> Duration {
    now.duration_since(session.last_seen).unwrap_or_default()
}

fn may_open(user: &User) -> bool {
    user.role.opens_console()
}

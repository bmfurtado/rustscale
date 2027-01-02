//! The people nodes belong to: local users, their names and roles.

use rustscale_plugin_api::{Identity, LocalProfile, PluginError, StoreOps, Transaction};
use rustscale_types::{Action, Actor, Node, Role, User, UserId};

use crate::audit::{Target, audit};
use crate::credentials::still_may;
use crate::{CoreError, CoreResult, Tailnet, within};

impl Tailnet {
    /// Create a local user, described by `profile`. The name is letters,
    /// digits, `-`, `_` and `.`; users from before that keep theirs. A new user can change
    /// what others are known by (see [`User::login_name`]), so nodes are
    /// told.
    pub async fn create_user(
        &self,
        by: Actor,
        name: &str,
        profile: LocalProfile,
    ) -> CoreResult<User> {
        let (tx, user) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteUsers).await?;
            check_new_local_name(&*tx, name, None).await?;
            let mut user = tx.create_user(name).await?;
            if profile != LocalProfile::default() {
                user = tx.set_user_profile(user.id, profile).await?;
            }
            Ok((tx, user))
        })
        .await?;
        let entry =
            audit!(by, "user.create", Target::User(user.id), name = %user.name, "user created");
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            user
        })
        .await
    }

    /// Give a user a role. Roles decide who is in the policy's role
    /// autogroups, so nodes are told, and routes the policy approves for
    /// the holders of a role are approved for the user's nodes. As with
    /// any approval by the policy, losing the role withdraws none.
    ///
    /// `by` has to have the right to change roles. As on Tailscale nobody changes their own, and
    /// only an Owner makes an Owner or changes an Owner's role; an
    /// administrator at the socket may do both.
    pub async fn set_user_role(&self, by: Actor, user: UserId, role: Role) -> CoreResult<()> {
        if by == Actor::User(user) {
            return Err(CoreError::OwnRole);
        }
        let tx = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteUsers).await?;
            // Who is an Owner is asked in the transaction that changes
            // it, so that nobody becomes or stops being one in between.
            let is_owner = async |id| -> CoreResult<bool> {
                let user = tx.get_user(id).await?;
                Ok(user.is_some_and(|user| user.role == Role::Owner))
            };
            let by_owner = match by {
                Actor::Admin => true,
                Actor::User(id) => is_owner(id).await?,
                Actor::OAuthClient(_) => false,
            };
            if !by_owner && (role == Role::Owner || is_owner(user).await?) {
                return Err(CoreError::NotAnOwner);
            }
            let held = tx.get_user(user).await?.map(|user| user.role);
            if held == Some(role) {
                return Ok(None);
            }
            tx.set_user_role(user, role).await?;
            // The user is there: giving the role would have failed.
            Ok(held.map(|held| (tx, held)))
        })
        .await?;
        let Some((tx, held)) = tx else {
            return Ok(());
        };
        let tailnet = self.clone();
        let entry = audit!(
            by,
            "user.role.set",
            Target::User(user),
            old = held,
            new = role,
            "user role changed"
        );
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            tailnet.approve_under_new_role().await
        })
        .await
    }

    /// Give a local user another name. Nodes are told: the name is what
    /// peers know the user's nodes by.
    ///
    /// A policy that names the user by the old name no longer matches
    /// them, as on Headscale: it is the administrator's to update.
    pub async fn rename_user(&self, by: Actor, id: UserId, name: &str) -> CoreResult<User> {
        let (tx, user) = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteUsers).await?;
            spares_an_owner(&*tx, by, id).await?;
            check_new_local_name(&*tx, name, Some(id)).await?;
            let user = tx.rename_user(id, name).await?;
            Ok((tx, user))
        })
        .await?;
        let entry = audit!(by, "user.rename", Target::User(id), name = %user.name, "user renamed");
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            user
        })
        .await
    }

    /// Remove a user, their devices, their pre-auth keys and the keys they
    /// created for others, which carried their right to tags. Returns
    /// whether the user existed. A tagged node they registered is not
    /// theirs: it stays and belongs to its tags alone from then on.
    ///
    /// Anyone who may remove users may remove themselves, except the
    /// last Owner. The administrator at the socket removes anyone.
    pub async fn delete_user(&self, by: Actor, id: UserId) -> CoreResult<bool> {
        let deleted = within(&self.ctx(), async {
            let tx = self.store().begin().await?;
            still_may(&*tx, by, Action::WriteUsers).await?;
            let Some(user) = tx.get_user(id).await? else {
                return Ok(None);
            };
            spares_an_owner(&*tx, by, id).await?;
            // Someone may remove themselves, but not the last Owner: with
            // them would go the only one who can make another. Asked in
            // the transaction, so that two Owners cannot both leave.
            if by == Actor::User(id) && user.role == Role::Owner {
                let users = tx.list_users().await?;
                let others = users.iter().filter(|u| u.id != id);
                if !others.into_iter().any(|u| u.role == Role::Owner) {
                    return Err(CoreError::LastOwner);
                }
            }
            let (mut deleted, mut kept) = (Vec::new(), 0);
            for mut node in tx.list_nodes().await? {
                if node.user != Some(id) {
                    continue;
                }
                if node.tags.is_empty() {
                    tx.delete_node(node.id).await?;
                    deleted.push(node.id.0);
                } else {
                    node.user = None;
                    tx.update_node(node).await?;
                    kept += 1;
                }
            }
            let mut keys = 0;
            for key in tx.list_auth_keys().await? {
                if key.user == Some(id) || key.created_by == Actor::User(id) {
                    tx.delete_auth_key(key.id).await?;
                    keys += 1;
                }
            }
            tx.delete_user(id).await?;
            Ok(Some((tx, keys, deleted, kept)))
        })
        .await?;
        let Some((tx, keys, nodes, kept)) = deleted else {
            return Ok(false);
        };
        // Other users can be known by another name once this one is gone
        // (see [`User::login_name`]), so nodes are told.
        let entry = audit!(
            by,
            "user.delete",
            Target::User(id),
            ?nodes,
            keys,
            tagged_nodes_kept = kept,
            "user deleted with their nodes and pre-auth keys"
        );
        entry.store(&*tx).await?;
        self.save(tx, async move {
            entry.log();
            true
        })
        .await
    }

    /// What `user` is known by to peers and in listings; see
    /// [`User::login_name`].
    pub async fn login_name(&self, user: &User) -> CoreResult<String> {
        let everyone = self.store().list_users().await?;
        Ok(user.login_name(&everyone).into_owned())
    }
}

/// Refuse a login that would clear the email of `before`, the user as
/// stored, only because the provider could not be asked for it. Policy
/// rules that name the email would stop matching.
pub(crate) fn keeps_email(before: Option<&User>, identity: &Identity) -> CoreResult<()> {
    let stored = before.is_some_and(|user| user.email.is_some());
    match identity.email_unknown && identity.profile.email.is_none() && stored {
        true => Err(CoreError::ProviderSilent),
        false => Ok(()),
    }
}

/// Refuse what `by` would do to the user `target` if that user is an
/// Owner and `by` is not one: as with roles, an Owner is renamed and
/// removed only by an Owner, or by the administrator at the socket.
async fn spares_an_owner(store: &dyn StoreOps, by: Actor, target: UserId) -> CoreResult<()> {
    let is_owner = async |id| -> CoreResult<bool> {
        let user = store.get_user(id).await?;
        Ok(user.is_some_and(|user| user.role == Role::Owner))
    };
    let by_owner = match by {
        Actor::Admin => true,
        Actor::User(id) => is_owner(id).await?,
        Actor::OAuthClient(_) => false,
    };
    if !by_owner && is_owner(target).await? {
        return Err(CoreError::NotAnOwner);
    }
    Ok(())
}

/// The user `node` belongs to; `None` for a tagged node that belongs
/// to its tags alone.
pub(crate) async fn user_of(store: &dyn StoreOps, node: &Node) -> CoreResult<Option<User>> {
    let Some(id) = node.user else {
        return Ok(None);
    };
    match store.get_user(id).await? {
        Some(user) => Ok(Some(user)),
        None => Err(PluginError::NotFound(format!("user {}", id.0)).into()),
    }
}

/// Whether a local user may take `name`, and be known as `<name>@local`:
/// the one called `renamed`, or a new one.
///
/// An `@` would let the name read as an address or as another user's
/// login name. Users from before names were limited may have one; a name
/// is refused while such a user is called what its holder would be known
/// by, because a policy could then not tell the two apart.
///
/// A letter may be of any script, since only administrators give these
/// names. Letters are what Unicode calls alphabetic: that takes in some
/// combining marks, such as vowel signs, and not others, such as accents.
async fn check_new_local_name(
    tx: &dyn Transaction,
    name: &str,
    renamed: Option<UserId>,
) -> CoreResult<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        let hint = match name.contains('@') {
            true => "; an email address goes in `users create --email`",
            false => "",
        };
        return Err(PluginError::Invalid(format!(
            "user name {name:?} may only have letters, digits, \"-\", \"_\" and \".\"{hint}"
        ))
        .into());
    }
    let login = User::local(UserId(0), name).login_name(&[]).into_owned();
    let users = tx.list_users().await?;
    let taken = users
        .iter()
        .any(|user| Some(user.id) != renamed && user.provider.is_local() && user.name == login);
    if taken {
        return Err(PluginError::Conflict(format!(
            "{name:?} would be known as {login:?}, which is another user's name; \
             rename that one with `users rename`"
        ))
        .into());
    }
    Ok(())
}

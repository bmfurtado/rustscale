//! The record of who changed what.
//!
//! Every operation that changes the tailnet on someone's behalf ends in
//! one [`audit!`] line of one shape: who asked (`by`), what was done
//! (`action`, a fixed name such as `node.delete`), and what it was done
//! to (`target`), with what else tells the change apart. The lines go to
//! the log under the target `rustscale::audit`, so that they can be
//! collected apart from the rest.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, SystemTime};

use crate::{CoreResult, Tailnet};
use rustscale_plugin_api::{NewAuditRecord, StoreOps, WebSessionId};
use rustscale_types::{Actor, AuthKeyId, NodeId, UserId};

/// Who asked for a change, as an audit line names them.
pub(crate) struct Who(pub(crate) Actor);

impl fmt::Display for Who {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Actor::Admin => f.write_str("admin"),
            Actor::User(id) => write!(f, "user:{}", id.0),
            Actor::OAuthClient(id) => write!(f, "oauth-client:{}", id.0),
        }
    }
}

/// What a change was made to.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Target<'a> {
    /// The tailnet as a whole: its policy and its settings.
    Tailnet,
    Node(NodeId),
    User(UserId),
    AuthKey(AuthKeyId),
    /// An OAuth client, by the id it shows, which is what names it
    /// as an actor too.
    OAuthClient(&'a str),
    /// A personal access token, by its public part.
    Token(&'a str),
    Zone(&'a str),
    /// A console session.
    WebSession(WebSessionId),
}

impl fmt::Display for Target<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Tailnet => f.write_str("tailnet"),
            Target::Node(id) => write!(f, "node:{}", id.0),
            Target::User(id) => write!(f, "user:{}", id.0),
            Target::AuthKey(id) => write!(f, "auth-key:{}", id.0),
            Target::OAuthClient(client_id) => write!(f, "oauth-client:{client_id}"),
            Target::Token(prefix) => write!(f, "api-token:{prefix}"),
            Target::Zone(name) => write!(f, "zone:{name}"),
            Target::WebSession(id) => write!(f, "web-session:{}", id.0),
        }
    }
}

/// How long an audit record is kept, as Tailscale keeps its
/// configuration audit log.
pub const AUDIT_LOG_KEPT: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// The longest detail, in bytes, that the line in the log tells.
const LONGEST_LOGGED: usize = 200;

/// The record of one change, made by [`audit!`] before the change is
/// saved. It is stored with the change, in its transaction, and
/// written to the log once that is committed.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub(crate) by: Actor,
    pub(crate) action: &'static str,
    pub(crate) target: String,
    pub(crate) details: BTreeMap<String, String>,
    pub(crate) message: &'static str,
}

impl Entry {
    /// Add the record to `store`, the transaction of the change it is
    /// of, and clear out the records that are too old to keep.
    pub(crate) async fn store(&self, store: &dyn StoreOps) -> CoreResult<()> {
        let now = SystemTime::now();
        // What the actor is called now: they may be renamed or gone
        // when the record is read.
        let actor_name = match self.by {
            Actor::Admin => String::new(),
            Actor::User(id) => {
                let everyone = store.list_users().await?;
                let user = everyone.iter().find(|user| user.id == id);
                user.map_or(String::new(), |user| {
                    user.login_name(&everyone).into_owned()
                })
            }
            Actor::OAuthClient(id) => {
                let client = store.get_oauth_client(id).await?;
                client.map_or(String::new(), |client| client.client_id)
            }
        };
        let record = NewAuditRecord {
            at: now,
            actor: self.by,
            actor_name,
            action: self.action.to_owned(),
            target: self.target.clone(),
            details: self.details.clone(),
        };
        store.add_audit_record(record).await?;
        if let Some(cut_off) = now.checked_sub(AUDIT_LOG_KEPT) {
            store.delete_audit_records_before(cut_off).await?;
        }
        Ok(())
    }

    /// Write the line of the change to the log. A detail that is too
    /// long for a line or would break it, such as a policy file, is
    /// left to the stored record.
    pub(crate) fn log(&self) {
        let details: Vec<String> = (self.details.iter())
            .filter(|(_, value)| value.len() <= LONGEST_LOGGED && !value.contains('\n'))
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        tracing::info!(
            target: "rustscale::audit",
            by = %Who(self.by),
            action = self.action,
            target = %self.target,
            details = %details.join(" "),
            "{}",
            self.message
        );
    }
}

impl Tailnet {
    /// Keep and log the record of something that was done without
    /// storing anything else, such as a request sent to a device. It
    /// is done by now, so a record that cannot be stored is logged and
    /// the caller is not failed.
    pub(crate) async fn record(&self, entry: Entry) {
        if let Err(e) = entry.store(self.store()).await {
            tracing::error!(error = %e, action = entry.action, "an audit record was not stored");
        }
        entry.log();
    }
}

/// Make the [`Entry`] of a change: `audit!(by, "node.delete",
/// Target::Node(id), "node deleted")`, with any further fields before
/// the message as in `tracing::info!`.
macro_rules! audit {
    ($by:expr, $action:literal, $target:expr, $($rest:tt)+) => {{
        #[allow(unused_mut)]
        let mut entry = $crate::audit::Entry {
            by: $by,
            action: $action,
            target: $target.to_string(),
            details: ::std::collections::BTreeMap::new(),
            message: "",
        };
        $crate::audit::details!(entry; $($rest)+);
        entry
    }};
}
pub(crate) use audit;

/// The fields and the message of an [`audit!`].
macro_rules! details {
    ($entry:ident; $message:literal) => {
        $entry.message = $message;
    };
    ($entry:ident; $name:ident = % $value:expr, $($rest:tt)+) => {
        $entry.details.insert(stringify!($name).to_owned(), format!("{}", $value));
        $crate::audit::details!($entry; $($rest)+);
    };
    ($entry:ident; $name:ident = ? $value:expr, $($rest:tt)+) => {
        $entry.details.insert(stringify!($name).to_owned(), format!("{:?}", $value));
        $crate::audit::details!($entry; $($rest)+);
    };
    ($entry:ident; $name:ident = $value:expr, $($rest:tt)+) => {
        $entry.details.insert(stringify!($name).to_owned(), format!("{}", $value));
        $crate::audit::details!($entry; $($rest)+);
    };
    ($entry:ident; % $name:ident, $($rest:tt)+) => {
        $entry.details.insert(stringify!($name).to_owned(), format!("{}", $name));
        $crate::audit::details!($entry; $($rest)+);
    };
    ($entry:ident; ? $name:ident, $($rest:tt)+) => {
        $entry.details.insert(stringify!($name).to_owned(), format!("{:?}", $name));
        $crate::audit::details!($entry; $($rest)+);
    };
    ($entry:ident; $name:ident, $($rest:tt)+) => {
        $entry.details.insert(stringify!($name).to_owned(), format!("{}", $name));
        $crate::audit::details!($entry; $($rest)+);
    };
}
pub(crate) use details;

#[cfg(test)]
mod tests {
    use super::*;
    use rustscale_types::OAuthClientId;

    #[test]
    fn actors_and_targets_are_named_by_kind_and_id() {
        assert_eq!(Who(Actor::Admin).to_string(), "admin");
        assert_eq!(Who(Actor::User(UserId(3))).to_string(), "user:3");
        let client = OAuthClientId(2);
        assert_eq!(
            Who(Actor::OAuthClient(client)).to_string(),
            "oauth-client:2"
        );
        assert_eq!(Target::Tailnet.to_string(), "tailnet");
        assert_eq!(Target::Node(NodeId(5)).to_string(), "node:5");
        assert_eq!(Target::Zone("lab").to_string(), "zone:lab");
        assert_eq!(Target::Token("abc").to_string(), "api-token:abc");
    }
}

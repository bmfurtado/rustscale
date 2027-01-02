//! The record of who changed what.
//!
//! Every operation that changes the tailnet on someone's behalf ends in
//! one [`audit!`] line of one shape: who asked (`by`), what was done
//! (`action`, a fixed name such as `node.delete`), and what it was done
//! to (`target`), with what else tells the change apart. The lines go to
//! the log under the target `rustscale::audit`, so that they can be
//! collected apart from the rest.

use std::fmt;

use rustscale_plugin_api::WebSessionId;
use rustscale_types::{Actor, AuthKeyId, NodeId, OAuthClientId, UserId};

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
    OAuthClient(OAuthClientId),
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
            Target::OAuthClient(id) => write!(f, "oauth-client:{}", id.0),
            Target::Token(prefix) => write!(f, "api-token:{prefix}"),
            Target::Zone(name) => write!(f, "zone:{name}"),
            Target::WebSession(id) => write!(f, "web-session:{}", id.0),
        }
    }
}

/// Write the audit line of a change: `audit!(by, "node.delete",
/// Target::Node(id), "node deleted")`, with any further fields before
/// the message as in `tracing::info!`.
macro_rules! audit {
    ($by:expr, $action:literal, $target:expr, $($rest:tt)+) => {
        tracing::info!(
            target: "rustscale::audit",
            by = %$crate::audit::Who($by),
            action = $action,
            target = %$target,
            $($rest)+
        )
    };
}
pub(crate) use audit;

#[cfg(test)]
mod tests {
    use super::*;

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

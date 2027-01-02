//! The audit log through the API:
//! `/api/v2/tailnet/{tailnet}/logging/configuration`, in the shape of
//! Tailscale's configuration audit log.
//!
//! The core records each change under a name of its own
//! (`node.rename`). Here it is told in Tailscale's words: the kind of
//! thing changed, what was done to it and, where Tailscale has one, the
//! property. The core's own name and what else it recorded are given as
//! `actionDetails`, so that nothing recorded is lost where Tailscale's
//! words are coarser.

use std::time::SystemTime;

use axum::Json;
use axum::extract::{Path, RawQuery, State};
use rustscale_plugin_api::AuditRecord;
use rustscale_types::Actor;
use serde::Serialize;
use serde_json::Value;

use super::auth::{Action, Caller};
use super::{ApiError, ApiResult, allow, check_tailnet};
use crate::AppState;
use crate::tailcfg::{format_time, parse_time};

/// What Tailscale calls a change: the type of its target, the action,
/// and the property of the target that changed, if it names one.
type Event = (&'static str, &'static str, Option<&'static str>);

/// The change a record is of, in Tailscale's words. A change it has no
/// closer words for is an update of its target.
fn event(record: &AuditRecord) -> Event {
    let kind = match record.target.split(':').next() {
        Some("node") => "NODE",
        Some("user") => "USER",
        Some("auth-key" | "oauth-client" | "api-token") => "API_KEY",
        Some("web-session") => "ADMIN_CONSOLE",
        _ => "TAILNET",
    };
    let is = |name: &str, value: &str| record.details.get(name).is_some_and(|v| v == value);
    let (action, property) = match record.action.as_str() {
        "node.key-expiry.set" if is("expiry", "None") => ("DISABLE", Some("KEY_EXPIRY")),
        "node.key-expiry.set" => ("UPDATE", Some("KEY_EXPIRY_TIME")),
        "node.key-expiry.resume" => ("ENABLE", Some("KEY_EXPIRY")),
        "node.approval.set" if is("approved", "true") => ("APPROVE", None),
        "node.approval.set" => ("REVOKE", None),
        "node.delete" | "user.delete" => ("DELETE", None),
        "node.rename" => ("UPDATE", Some("MACHINE_NAME")),
        "node.tags.set" => ("UPDATE", Some("ACL_TAGS")),
        "node.routes.set" => ("UPDATE", Some("ALLOWED_IPS")),
        "user.create" | "auth-key.create" | "oauth-client.create" | "api-token.create" => {
            ("CREATE", None)
        }
        "user.role.set" => ("UPDATE", Some("USER_ROLE")),
        "auth-key.expire" => ("EXPIRED", None),
        // Tailscale has no event for a key deleted: deleting one is
        // how it is revoked there.
        "auth-key.revoke" | "auth-key.delete" | "oauth-client.delete" | "api-token.delete" => {
            ("REVOKE", None)
        }
        "web-session.delete" => ("LOGOUT", None),
        "policy.set" | "policy.delete" => ("UPDATE", Some("ACL")),
        "dns.set" | "zone.create" | "zone.delete" => ("UPDATE", Some("DNS_CONFIG")),
        "tailnet.device-approval.set" if is("waits", "true") => {
            ("ENABLE", Some("MACHINE_APPROVAL_NEEDED"))
        }
        "tailnet.device-approval.set" => ("DISABLE", Some("MACHINE_APPROVAL_NEEDED")),
        // What Tailscale has no event for, because it has no such
        // thing or does not record it: an update of the target, which
        // no event name of Tailscale's selects. `NODE.APPROVE` is a
        // device let in, so an SSH check allowed is not told as one.
        "user.rename"
        | "node.zone.set"
        | "node.client.update"
        | "ssh-check.decide"
        | "tailnet.addresses.backfill" => ("UPDATE", None),
        _ => ("UPDATE", None),
    };
    (kind, action, property)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LogActor {
    id: String,
    #[serde(rename = "type")]
    kind: &'static str,
    login_name: String,
    display_name: String,
}

#[derive(Debug, Serialize)]
struct LogTarget {
    id: String,
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    property: Option<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Log {
    event_time: String,
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "eventGroupID")]
    event_group_id: String,
    origin: &'static str,
    actor: LogActor,
    target: LogTarget,
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    old: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new: Option<Value>,
    action_details: String,
    /// The target as the core names it, by kind and id.
    #[serde(skip)]
    named: String,
}

impl Log {
    fn of(record: &AuditRecord) -> Self {
        let (kind, action, property) = event(record);
        // Who asked is known, and not which way the request came. A
        // person's is told as the console's and a client's as the
        // API's, which is how each mostly comes; the administrator at
        // the server's own socket is the control server.
        let (actor, origin) = match record.actor {
            Actor::Admin => (("admin".to_owned(), "USER", "admin"), "CONTROL"),
            Actor::User(id) => ((id.0.to_string(), "USER", ""), "ADMIN_CONSOLE"),
            // By the id the client shows, which no user has; the
            // number the store gave it could be a user's too.
            Actor::OAuthClient(id) => {
                let shown = match record.actor_name.is_empty() {
                    true => format!("oauth-client:{}", id.0),
                    false => record.actor_name.clone(),
                };
                ((shown, "OAUTH_CLIENT", ""), "CONFIG_API")
            }
        };
        let name = match record.actor_name.is_empty() {
            true => actor.2.to_owned(),
            false => record.actor_name.clone(),
        };
        // The id after the kind, or the tailnet's name for itself.
        let target = record.target.split_once(':').map_or("-", |(_, id)| id);
        // What else was recorded, but for the values given as `old` and
        // `new`.
        let details = (record.details.iter())
            .filter(|(name, _)| !matches!(name.as_str(), "old" | "new"))
            .fold(record.action.clone(), |told, (name, value)| {
                format!("{told} {name}={value}")
            });
        let text = |name: &str| record.details.get(name).cloned().map(Value::String);
        Log {
            event_time: format_time(record.at),
            kind: "CONFIG",
            event_group_id: record.id.to_string(),
            origin,
            actor: LogActor {
                id: actor.0,
                kind: actor.1,
                login_name: name.clone(),
                display_name: name,
            },
            target: LogTarget {
                id: target.to_owned(),
                kind,
                property,
            },
            action,
            old: text("old"),
            new: text("new"),
            action_details: details,
            named: record.target.clone(),
        }
    }

    /// The event as the `event` filter names it: `NODE.UPDATE.ACL_TAGS`.
    fn event_name(&self) -> String {
        match self.target.property {
            Some(property) => format!("{}.{}.{property}", self.target.kind, self.action),
            None => format!("{}.{}", self.target.kind, self.action),
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Logs {
    version: &'static str,
    tailnet: String,
    logs: Vec<Log>,
}

/// What a request asks for: a time window and, optionally, who, what
/// and which events. Each filter may be given more than once and lets
/// through what matches any of its values.
#[derive(Debug, Default)]
struct Asked {
    start: Option<String>,
    end: Option<String>,
    actors: Vec<String>,
    targets: Vec<String>,
    events: Vec<String>,
}

impl Asked {
    fn read(query: Option<&str>) -> Self {
        let mut asked = Self::default();
        let pairs = form_urlencoded::parse(query.unwrap_or_default().as_bytes());
        for (name, value) in pairs.into_owned() {
            match name.as_str() {
                "start" => asked.start = Some(value),
                "end" => asked.end = Some(value),
                "actor" => asked.actors.push(value),
                "target" => asked.targets.push(value),
                "event" => asked.events.push(value),
                _ => {}
            }
        }
        asked
    }

    fn time(name: &str, given: Option<&str>) -> ApiResult<SystemTime> {
        let Some(given) = given else {
            return Err(ApiError::bad_request(format!("{name} is required")));
        };
        parse_time(given).ok_or_else(|| {
            ApiError::bad_request(format!("{name} {given:?} is not a time in RFC 3339 format"))
        })
    }

    fn lets_through(&self, log: &Log) -> bool {
        let any = |filters: &[String], matches: &dyn Fn(&str) -> bool| {
            filters.is_empty() || filters.iter().any(|filter| matches(filter))
        };
        // An actor by id, or with `~` by a part of their name.
        let actor = |filter: &str| match filter.strip_prefix('~') {
            Some(part) => (log.actor.login_name.to_lowercase()).contains(&part.to_lowercase()),
            None => log.actor.id == filter,
        };
        // A target by any part of its id, as on Tailscale, whose ids
        // are unlike each other. Ours are numbers that a device and a
        // user can share, so one is also asked for by kind and id, as
        // the core names it: `node:7`.
        let target = |filter: &str| log.target.id.contains(filter) || log.named == filter;
        let event = log.event_name();
        any(&self.actors, &actor)
            && any(&self.targets, &target)
            && any(&self.events, &|filter| filter == event)
    }
}

/// `GET /api/v2/tailnet/{tailnet}/logging/configuration`
pub(super) async fn configuration(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    RawQuery(query): RawQuery,
) -> ApiResult<Json<Logs>> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::ReadAuditLog)?;
    Ok(Json(read(&state, query.as_deref()).await?))
}

/// The audit log that a query string asks for. The server's own socket
/// serves it too, for `rustscale audit`.
pub(crate) async fn read(state: &AppState, query: Option<&str>) -> ApiResult<Logs> {
    let asked = Asked::read(query);
    let start = Asked::time("start", asked.start.as_deref())?;
    let end = Asked::time("end", asked.end.as_deref())?;
    let records = state.tailnet.audit_log(start, end).await?;
    let logs = (records.iter().map(Log::of))
        .filter(|log| asked.lets_through(log))
        .collect();
    Ok(Logs {
        version: "1.1",
        tailnet: state.tailnet.config().base_domain.clone(),
        logs,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    /// The events of ours that Tailscale has no name for.
    pub(in crate::api) const OWN_EVENTS: [&str; 3] =
        ["NODE.UPDATE", "TAILNET.UPDATE", "USER.UPDATE"];

    /// Every action the core records, read from its sources: the name
    /// that follows who asked in each `audit!`.
    fn actions() -> BTreeSet<String> {
        let sources = concat!(env!("CARGO_MANIFEST_DIR"), "/../rustscale-core/src");
        let mut actions = BTreeSet::new();
        for file in std::fs::read_dir(sources).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_none_or(|e| e != "rs") || path.ends_with("audit.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for after in text.split("audit!(").skip(1) {
                let name = after.split('"').nth(1).unwrap();
                actions.insert(name.to_owned());
            }
        }
        assert!(actions.len() >= 30, "{actions:?}");
        actions
    }

    /// Every event an action of the core can be told as, with the
    /// details that decide it given each way.
    pub(in crate::api) fn events() -> BTreeSet<String> {
        let mut events = BTreeSet::new();
        for action in actions() {
            for flag in ["true", "false", "None"] {
                let details = ["expiry", "approved", "waits", "allow"]
                    .map(|name| (name.to_owned(), flag.to_owned()));
                for target in [
                    "node:1",
                    "user:1",
                    "auth-key:1",
                    "oauth-client:k1",
                    "api-token:t1",
                    "web-session:1",
                    "zone:lab",
                    "tailnet",
                ] {
                    // An action is recorded of its own kind of target.
                    let kind = target.split(':').next().unwrap();
                    let own = match action.split('.').next().unwrap() {
                        "policy" | "dns" => "tailnet",
                        "ssh-check" => "node",
                        kind => kind,
                    };
                    if kind != own {
                        continue;
                    }
                    let record = AuditRecord {
                        id: 1,
                        at: SystemTime::UNIX_EPOCH,
                        actor: Actor::Admin,
                        actor_name: String::new(),
                        action: action.clone(),
                        target: target.to_owned(),
                        details: BTreeMap::from(details.clone()),
                    };
                    events.insert(Log::of(&record).event_name());
                }
            }
        }
        events
    }

    /// A new action of the core is given its event here by name, and
    /// not by falling through to an update of its target.
    #[test]
    fn every_action_of_the_core_is_given_an_event_by_name() {
        let mapping = include_str!("logs.rs");
        let mapping = mapping.split("#[cfg(test)]").next().unwrap();
        for action in actions() {
            assert!(mapping.contains(&format!("\"{action}\"")), "{action}");
        }
        // Each has an event, and those without a name of Tailscale's
        // are among them.
        let events = events();
        for own in OWN_EVENTS {
            assert!(events.contains(own), "{own}: {events:?}");
        }
        assert!(events.contains("API_KEY.REVOKE"));
        assert!(!events.contains("API_KEY.DELETE"), "{events:?}");
    }
}

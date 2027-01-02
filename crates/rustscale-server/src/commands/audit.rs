//! The audit log: who changed what, and when.

use std::time::{Duration, SystemTime};

use anyhow::Context;
use clap::Args;
use serde_json::Value;

use super::{Output, print_table, query_value};
use crate::admin;
use crate::config::parse_duration_secs;
use crate::tailcfg::format_time;

#[derive(Debug, Args)]
pub(crate) struct AuditArgs {
    /// How far back to look, e.g. 30m, 12h or 7d. The log is kept for
    /// 90 days.
    #[arg(long, default_value = "24h")]
    since: String,
    /// Only changes by this actor: a user's id, an OAuth client's id or
    /// `admin`, or `~` and a part of a login name. May be repeated.
    #[arg(long)]
    actor: Vec<String>,
    /// Only changes to what has this in its id, or to the one thing
    /// of this kind and id, e.g. `node:7`, `user:3`, `zone:lab`. May
    /// be repeated.
    #[arg(long)]
    target: Vec<String>,
    /// Only these events, as Tailscale's audit log names them, e.g.
    /// `NODE.UPDATE.ACL_TAGS`. May be repeated.
    #[arg(long)]
    event: Vec<String>,
}

pub(crate) async fn run(
    client: &admin::Client,
    output: Output,
    args: AuditArgs,
) -> anyhow::Result<()> {
    let since = parse_duration_secs(&args.since).with_context(|| {
        format!(
            "invalid --since {:?}: expected e.g. 30m, 12h or 7d",
            args.since
        )
    })?;
    let now = SystemTime::now();
    let start = now
        .checked_sub(Duration::from_secs(since))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut path = format!(
        "/api/v2/tailnet/-/logging/configuration?start={}&end={}",
        query_value(&format_time(start)),
        query_value(&format_time(now))
    );
    let filters = [
        ("actor", &args.actor),
        ("target", &args.target),
        ("event", &args.event),
    ];
    for (name, values) in filters {
        for value in values {
            path.push_str(&format!("&{name}={}", query_value(value)));
        }
    }
    let log: Value = client.get(&path).await?;
    output.show(log, |log| {
        let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
        let logs = log["logs"].as_array().cloned().unwrap_or_default();
        let rows: Vec<_> = logs
            .iter()
            .map(|log| {
                let target = &log["target"];
                let event = [&target["type"], &log["action"], &target["property"]]
                    .map(text)
                    .into_iter()
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join(".");
                vec![
                    text(&log["eventTime"]),
                    text(&log["actor"]["loginName"]),
                    event,
                    text(&target["id"]),
                    text(&log["actionDetails"]),
                ]
            })
            .collect();
        print_table(&["TIME", "ACTOR", "EVENT", "TARGET", "DETAILS"], &rows);
    })
}

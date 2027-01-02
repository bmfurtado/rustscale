//! The commands that administer a running server over its admin socket.

use std::path::{Path, PathBuf};

use crate::admin;
use crate::config::{Config, DEFAULT_ADMIN_SOCKET};
use clap::ValueEnum;

pub(crate) mod api_tokens;
pub(crate) mod audit;
pub(crate) mod nodes;
pub(crate) mod oauth_clients;
pub(crate) mod policy;
pub(crate) mod preauthkeys;
pub(crate) mod settings;
pub(crate) mod ssh_checks;
pub(crate) mod users;
pub(crate) mod web;
pub(crate) mod zones;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Output {
    Table,
    Json,
}

impl Output {
    /// Show what a command got: as JSON, or the way `people` prints it.
    pub(crate) fn show<T: serde::Serialize>(
        self,
        value: T,
        people: impl FnOnce(T),
    ) -> anyhow::Result<()> {
        match self {
            Output::Json => println!("{}", serde_json::to_string_pretty(&value)?),
            Output::Table => people(value),
        }
        Ok(())
    }

    /// Tell people that a command which has nothing to show is done.
    /// Programs asking for JSON see it by the exit status.
    fn say(self, done: impl std::fmt::Display) {
        if self == Output::Table {
            println!("{done}");
        }
    }
}

/// The admin socket to use: `--socket`, else the config file's, else the default.
pub(crate) fn client(config: &Path, socket: Option<PathBuf>) -> anyhow::Result<admin::Client> {
    let socket = match socket {
        Some(s) => s,
        None if config.exists() => Config::load(config)?.admin_socket,
        None => PathBuf::from(DEFAULT_ADMIN_SOCKET),
    };
    Ok(admin::Client::new(socket))
}

/// Print rows as columns padded to the widest cell.
fn print_table(header: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = header.iter().map(|h| h.len()).collect();
    for row in rows {
        debug_assert_eq!(
            row.len(),
            header.len(),
            "a row of {header:?} has other columns"
        );
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.len());
        }
    }
    let line = |cells: Vec<&str>| {
        let padded: Vec<String> = cells
            .iter()
            .zip(&widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        println!("{}", padded.join("  ").trim_end());
    };
    line(header.to_vec());
    for row in rows {
        line(row.iter().map(String::as_str).collect());
    }
}

/// `text` as the value of a URL query parameter.
fn query_value(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn yes_no(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}

/// The owner column of a table: the user, or for what belongs to no
/// user the account clients see tagged devices under.
fn owner(user: Option<String>) -> String {
    user.unwrap_or_else(|| "tagged-devices".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_values_are_escaped() {
        assert_eq!(query_value("alice"), "alice");
        assert_eq!(
            query_value("https://idp.example#a b&c=d@é"),
            "https%3A%2F%2Fidp.example%23a%20b%26c%3Dd%40%C3%A9"
        );
    }
}

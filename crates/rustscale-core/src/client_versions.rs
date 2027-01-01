//! Whether a newer Tailscale client exists than the one a node runs.
//!
//! The server is told which clients are newest; where that comes from
//! is not the core's concern.

use std::cmp::Ordering;

use rustscale_types::Node;

use crate::{Tailnet, client_version};

/// The newest stable Tailscale client of each kind of package, as
/// Tailscale's package server lists them. An empty version is one the
/// list did not name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewestClients {
    /// Linux, other than the two below.
    pub tarballs: String,
    /// Windows.
    pub msis: String,
    /// macOS.
    pub mac_zips: String,
    /// Synology.
    pub spks: String,
    /// Gokrazy.
    pub gafs: String,
}

impl NewestClients {
    /// The newest client for the kind of device `node` says it is, if
    /// the list has one. It has none for phones, which their app stores
    /// update.
    fn for_device(&self, node: &Node) -> Option<&str> {
        let hostinfo = node.hostinfo.as_ref()?;
        let said = |field: &str| hostinfo.get(field).and_then(serde_json::Value::as_str);
        let newest = match (said("OS")?, said("Distro").unwrap_or_default()) {
            ("linux", "synology") => &self.spks,
            ("linux", "gokrazy") => &self.gafs,
            ("linux", _) => &self.tarballs,
            ("windows", _) => &self.msis,
            ("macOS", _) => &self.mac_zips,
            _ => return None,
        };
        (!newest.is_empty()).then_some(newest)
    }

    /// Whether a newer client exists than the one `node` reports. False
    /// whenever that is not known: the node reports no version, or the
    /// list has no client for its kind of device.
    pub fn newer_than(&self, node: &Node) -> bool {
        let Some(running) = client_version(node) else {
            return false;
        };
        // Without the build a client adds after a hyphen.
        let running = running.split('-').next().unwrap_or_default();
        let newest = self.for_device(node);
        newest.is_some_and(|newest| compare(newest, running) == Ordering::Greater)
    }
}

/// Compare two versions as Tailscale's clients do: runs of digits as
/// numbers, everything between them as text, and a version that ends
/// first is the older.
fn compare(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a, b);
    loop {
        if a.is_empty() || b.is_empty() {
            return a.len().cmp(&b.len());
        }
        let digits = a.starts_with(|c: char| c.is_ascii_digit());
        let run = |text: &str| {
            let end = text.find(|c: char| c.is_ascii_digit() != digits);
            end.unwrap_or(text.len())
        };
        let (a_run, a_rest) = a.split_at(run(a));
        let (b_run, b_rest) = b.split_at(run(b));
        let order = if digits && !b_run.is_empty() {
            let number = |run: &str| run.trim_start_matches('0').to_owned();
            let (x, y) = (number(a_run), number(b_run));
            // Longer is larger once leading zeros are gone, whatever
            // the number of digits.
            x.len().cmp(&y.len()).then_with(|| x.cmp(&y))
        } else {
            a_run.cmp(b_run)
        };
        if order != Ordering::Equal {
            return order;
        }
        (a, b) = (a_rest, b_rest);
    }
}

impl Tailnet {
    /// Tell the tailnet which Tailscale clients are the newest, for
    /// [`update_available`](Self::update_available). Kept in memory.
    pub fn set_newest_clients(&self, newest: NewestClients) {
        let slot = self.inner.newest_clients.write();
        *slot.unwrap_or_else(|e| e.into_inner()) = Some(newest);
    }

    /// Whether a newer Tailscale client exists than the one `node`
    /// reports. False whenever that is not known: the tailnet was not
    /// told which clients are newest, the node reports no version, or
    /// nobody lists a client for its kind of device, as for phones.
    pub fn update_available(&self, node: &Node) -> bool {
        let newest = self.inner.newest_clients.read();
        let newest = newest.unwrap_or_else(|e| e.into_inner());
        newest
            .as_ref()
            .is_some_and(|newest| newest.newer_than(node))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_their_numbers() {
        for (a, b, order) in [
            ("1.90.4", "1.90.4", Ordering::Equal),
            ("1.90.10", "1.90.9", Ordering::Greater),
            ("1.100.0", "1.90.9", Ordering::Greater),
            ("1.90", "1.90.1", Ordering::Less),
            ("2.0.0", "1.999.999", Ordering::Greater),
            ("1.090.4", "1.90.4", Ordering::Equal),
            ("1.90.4", "1.90.4-pre", Ordering::Less),
            ("1.90.99999999999999999999999", "1.90.4", Ordering::Greater),
            ("", "1.90.4", Ordering::Less),
            ("1.90.4", "1.90.x", Ordering::Less),
        ] {
            assert_eq!(compare(a, b), order, "{a} against {b}");
            assert_eq!(compare(b, a), order.reverse(), "{b} against {a}");
        }
    }
}

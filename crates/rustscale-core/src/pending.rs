//! Registrations waiting for a login or an administrator's approval.
//!
//! They live in memory only: after a restart the client asks again and
//! gets a new login URL. Anyone who can reach the server can create one,
//! so each is small and their number and lifetime are bounded.

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use rustscale_plugin_api::{PluginResult, RegistrationId};
use rustscale_types::{MachineKey, NodeKey};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::{RegisterInput, RegisterOutcome, Source};

/// How long a login may take, as in Headscale.
pub(crate) const LIFETIME: Duration = Duration::from_secs(15 * 60);
/// Registrations kept at once. Each is under a kilobyte.
const MAX_PENDING: usize = 10_000;
/// Registrations kept at once for clients at one address. A machine key
/// holds one, but keys are free to generate: without this, one address
/// could take every slot.
pub(crate) const MAX_PENDING_PER_SOURCE: usize = 200;
const MAX_HOSTNAME_CHARS: usize = 255;
const MAX_OS_CHARS: usize = 64;
/// Tags kept of those a client asks for, and how much of each. Policies
/// define a handful of short ones.
const MAX_TAGS: usize = 32;
const MAX_TAG_CHARS: usize = 128;

/// The tags a client asks to be given (`tailscale up --advertise-tags`),
/// from the `RequestTags` of its `Hostinfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RequestedTags {
    pub(crate) tags: BTreeSet<String>,
    /// The request was not kept whole: it named more tags than are kept,
    /// a longer one, or something that is not a tag's name. Such a
    /// request is refused, never granted in part.
    pub(crate) cut: bool,
}

pub(crate) fn requested_tags(hostinfo: Option<&serde_json::Value>) -> RequestedTags {
    let mut requested = RequestedTags::default();
    let asked = match hostinfo.and_then(|h| h.get("RequestTags")) {
        None | Some(serde_json::Value::Null) => return requested,
        Some(serde_json::Value::Array(asked)) => asked,
        Some(_) => {
            requested.cut = true;
            return requested;
        }
    };
    for tag in asked {
        let Some(tag) = tag.as_str() else {
            requested.cut = true;
            continue;
        };
        let kept: String = tag.chars().take(MAX_TAG_CHARS).collect();
        if kept.len() < tag.len() {
            requested.cut = true;
        }
        if requested.tags.len() < MAX_TAGS || requested.tags.contains(&kept) {
            requested.tags.insert(kept);
        } else {
            requested.cut = true;
        }
    }
    requested
}

/// A device asking to join, as shown to whoever approves it. The text
/// fields come from the client unverified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRegistration {
    pub machine_key: MachineKey,
    pub node_key: NodeKey,
    pub hostname: String,
    /// Operating system the client reports, e.g. `linux`. May be empty.
    pub os: String,
    /// Tags the client asks for. Whoever approves the device gives it
    /// these, and only if they are theirs to give.
    pub request_tags: BTreeSet<String>,
    /// The client asked for more than `request_tags` holds: too many
    /// tags, or names too long to keep. Approving such a device is
    /// refused, so that nobody confirms tags other than those asked for.
    pub request_tags_cut: bool,
}

#[derive(Debug)]
struct Entry {
    /// Where the request that took this slot came from, if known.
    source: Option<Source>,
    registration: PendingRegistration,
    expires: Instant,
    done: watch::Sender<Option<RegisterOutcome>>,
}

/// A client's place in the queue for one registration.
#[derive(Debug)]
pub(crate) struct Wait {
    pub done: watch::Receiver<Option<RegisterOutcome>>,
    pub deadline: Instant,
}

#[derive(Debug, Default)]
pub(crate) struct Pending {
    entries: Mutex<HashMap<RegistrationId, Entry>>,
}

impl Pending {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<RegistrationId, Entry>> {
        // Every change is a single insert or remove; a poisoned lock
        // still guards a consistent map.
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        entries.retain(|_, e| e.expires > now);
        entries
    }

    /// Remember a registration. A machine that already has one waiting
    /// gets that one back, with what it now reports: one machine key holds
    /// one slot however often it asks, and a login URL it was given
    /// earlier keeps working. Unless it now asks for other tags: those
    /// replace the earlier registration with a new one, so that nobody
    /// confirms tags other than the ones they were shown. `None` when too
    /// many machines are waiting, in all or at `source`, the address the
    /// request came from.
    pub fn insert(
        &self,
        input: &RegisterInput,
        source: Option<Source>,
    ) -> PluginResult<Option<RegistrationId>> {
        let os = input
            .hostinfo
            .as_ref()
            .and_then(|h| h.get("OS"))
            .and_then(|os| os.as_str())
            .unwrap_or_default();
        let requested = requested_tags(input.hostinfo.as_ref());
        let registration = PendingRegistration {
            machine_key: input.machine_key,
            node_key: input.node_key,
            hostname: input.hostname.chars().take(MAX_HOSTNAME_CHARS).collect(),
            os: os.chars().take(MAX_OS_CHARS).collect(),
            request_tags: requested.tags,
            request_tags_cut: requested.cut,
        };
        let id = RegistrationId::from_bytes(crate::random()?);

        let mut source = source;
        let mut entries = self.lock();
        let mut replaces = false;
        if let Some((held, entry)) = entries
            .iter_mut()
            .find(|(_, e)| e.registration.machine_key == input.machine_key)
        {
            let same_tags = entry.registration.request_tags == registration.request_tags
                && entry.registration.request_tags_cut == registration.request_tags_cut;
            if same_tags {
                entry.registration = registration;
                return Ok(Some(held.clone()));
            }
            // Someone may be looking at the tags the earlier request
            // asked for, about to confirm them. Other tags are another
            // registration with another login URL: the earlier one is
            // gone, so confirming it gives nothing.
            // It keeps the slot, which stays counted where it was taken.
            source = entry.source;
            replaces = true;
            let held = held.clone();
            entries.remove(&held);
        }
        let at_source = || entries.values().filter(|e| e.source == source).count();
        if !replaces
            && (entries.len() >= MAX_PENDING
                || (source.is_some() && at_source() >= MAX_PENDING_PER_SOURCE))
        {
            return Ok(None);
        }
        entries.insert(
            id.clone(),
            Entry {
                source,
                registration,
                expires: Instant::now() + LIFETIME,
                done: watch::channel(None).0,
            },
        );
        Ok(Some(id))
    }

    pub fn get(&self, id: &RegistrationId) -> Option<PendingRegistration> {
        self.lock().get(id).map(|e| e.registration.clone())
    }

    /// Wait on a registration. Only the machine that created it may: the
    /// id is shown on screens and in URLs, the machine key is proven by
    /// the Noise session. The machine may have rotated its node key
    /// since; the newest one is what gets registered.
    pub fn wait(
        &self,
        id: &RegistrationId,
        machine_key: &MachineKey,
        node_key: NodeKey,
    ) -> Option<Wait> {
        let mut entries = self.lock();
        let entry = entries.get_mut(id)?;
        if &entry.registration.machine_key != machine_key {
            return None;
        }
        entry.registration.node_key = node_key;
        Some(Wait {
            done: entry.done.subscribe(),
            deadline: entry.expires,
        })
    }

    /// Forget what a machine is waiting for, because it has been admitted
    /// some other way. Whoever still waits is treated as asking anew.
    pub fn remove_machine(&self, machine_key: &MachineKey) {
        self.lock()
            .retain(|_, e| &e.registration.machine_key != machine_key);
    }

    /// Remove a registration so it can be completed exactly once.
    pub fn take(
        &self,
        id: &RegistrationId,
    ) -> Option<(PendingRegistration, watch::Sender<Option<RegisterOutcome>>)> {
        self.lock().remove(id).map(|e| (e.registration, e.done))
    }
}

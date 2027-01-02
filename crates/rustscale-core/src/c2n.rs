//! Requests the control server asks a node's client to run ("c2n").
//!
//! A client serves a small HTTP API to its control server. A request to
//! it travels as a [`Ping`] on the node's map stream; the client runs
//! it and posts the HTTP response it made, as written on the wire, to
//! the URL the ping names, over its Noise connection. The server knows
//! by that connection which machine answers, and takes an answer only
//! from the machine of the node it asked.
//!
//! Asking a node to update its Tailscale client is the one request made
//! so far.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use rustscale_types::{Action, Actor, MachineKey, Node, NodeId};
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use crate::audit::{Target, audit};
use crate::credentials::still_may;
use crate::{CoreResult, Ping, Tailnet};

/// How long a node has to answer. A client answers a request to update
/// once the update has started, not when it is done, so an answer takes
/// as long as the round trip.
pub(crate) const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest answer taken. The answers asked for are small JSON
/// documents.
pub const MAX_ANSWER_BYTES: usize = 64 * 1024;
/// How long a started update counts as running while the node still
/// reports the version it started from. An update that fails says
/// nothing, so this is where it ends.
pub const UPDATE_WINDOW: Duration = Duration::from_secs(10 * 60);
/// The most text of a client's that is shown to an administrator.
const MAX_CLIENT_TEXT_BYTES: usize = 256;

/// What became of a request for a node to update its Tailscale client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientUpdate {
    /// The client started updating itself. Whether the update succeeds
    /// shows in the version the node reports later.
    Started,
    /// The node has no map stream open, which alone carries the request.
    NotConnected,
    /// The device does not let its control server update it. Its owner
    /// allows it with `tailscale set --auto-update`.
    NotAllowed,
    /// The client answered that it did not start, with its reason, made
    /// safe to show; see [`clean_client_text`].
    Refused(String),
    /// The client answered something other than an answer to the
    /// request, such as an error status.
    BadAnswer,
    /// The node did not answer in time.
    NoAnswer,
}

/// The HTTP response a client made for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Answer {
    status: u16,
    body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoAnswer {
    NotConnected,
    TimedOut,
    Unreadable,
}

/// The requests waiting for their answers, and the updates under way.
#[derive(Debug, Default)]
pub(crate) struct Requests {
    /// By the id in the URL the answer is posted to.
    waiting: Mutex<HashMap<String, Waiting>>,
    /// The request to update each node that is waiting for its answer.
    /// A second request for the node shares that answer, so that asking
    /// again and again sends a node one request at a time.
    asking: Mutex<HashMap<NodeId, watch::Receiver<Option<ClientUpdate>>>>,
    /// Updates that started, with the version each node ran then.
    started: Mutex<HashMap<NodeId, (String, Instant)>>,
}

#[derive(Debug)]
struct Waiting {
    node: NodeId,
    answer: oneshot::Sender<Vec<u8>>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Removes a waiting request when the wait for it ends, however it ends.
struct Forget<'a> {
    requests: &'a Requests,
    id: &'a str,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        locked(&self.requests.waiting).remove(self.id);
    }
}

/// The longest client version taken for one.
const MAX_VERSION_BYTES: usize = 64;

/// The version of the Tailscale client a node last reported, as the
/// client writes it, such as `1.90.4-t0a1b2c3d4`.
///
/// The device chooses this text, and it is shown to administrators and
/// logged. So it is a version only if it is made of what versions are
/// made of: ASCII letters, digits, `.`, `-` and `+`, and not many of
/// them. Anything else is no version at all.
pub fn client_version(node: &Node) -> Option<&str> {
    reported_version(node.hostinfo.as_ref()?)
}

fn reported_version(hostinfo: &serde_json::Value) -> Option<&str> {
    let version = hostinfo.get("IPNVersion")?.as_str()?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+');
    let fits = !version.is_empty() && version.len() <= MAX_VERSION_BYTES;
    (fits && version.bytes().all(plain)).then_some(version)
}

/// Whether the device said it lets its control server update it.
fn allows_update(node: &Node) -> bool {
    let allows = node.hostinfo.as_ref().and_then(|h| h.get("AllowsUpdate"));
    allows.and_then(serde_json::Value::as_bool) == Some(true)
}

/// `server_url` as a device names this server in its own requests over
/// Noise: with `https` for `http`, and no trailing slash.
///
/// A device dials Noise only for an `https` URL, and keeps those
/// connections by the host and port they are for. A URL it is given to
/// call is written the same way, so that the call travels on the
/// connection the device already has.
pub fn as_devices_name_it(server_url: &str) -> String {
    let base = match server_url.strip_prefix("http:") {
        Some(rest) => format!("https:{rest}"),
        None => server_url.to_owned(),
    };
    base.trim_end_matches('/').to_owned()
}

/// The URL a client posts the answer to request `id` to.
fn answer_url(server_url: &str, id: &str) -> String {
    format!("{}{ANSWER_PATH}?id={id}", as_devices_name_it(server_url))
}

/// The path of [`Tailnet::answer_c2n`] on the Noise router.
pub const ANSWER_PATH: &str = "/machine/c2n-response";

fn new_id() -> CoreResult<String> {
    Ok(rustscale_types::hex(&crate::random::<16>()?))
}

impl Tailnet {
    /// Ask `node`'s client to update itself to the newest Tailscale
    /// client, as `tailscale update` does on the device. Returns once
    /// the client says whether it started, or `None` if there is no
    /// such node.
    ///
    /// Only a device that allows it is asked, and only while its map
    /// stream is open. A node is asked once at a time: a call made while
    /// another waits for the node's answer is given that same answer.
    /// The request goes on if the caller stops waiting.
    pub async fn update_client(&self, by: Actor, node: NodeId) -> CoreResult<Option<ClientUpdate>> {
        still_may(self.store(), by, Action::WriteDevices).await?;
        let Some(stored) = self.store().get_node(node).await? else {
            return Ok(None);
        };
        if !self.is_online(node) {
            return Ok(Some(ClientUpdate::NotConnected));
        }
        if !allows_update(&stored) {
            return Ok(Some(ClientUpdate::NotAllowed));
        }
        let id = new_id()?;
        let mut outcome = {
            let mut asking = locked(&self.inner.c2n.asking);
            match asking.get(&node) {
                Some(outcome) => outcome.clone(),
                None => {
                    let (tx, rx) = watch::channel(None);
                    asking.insert(node, rx.clone());
                    let tailnet = self.clone();
                    let version = client_version(&stored).unwrap_or_default().to_owned();
                    tokio::spawn(async move {
                        let outcome = tailnet.ask_to_update(node, id, version).await;
                        locked(&tailnet.inner.c2n.asking).remove(&node);
                        tx.send_replace(Some(outcome));
                    });
                    rx
                }
            }
        };
        // The task that asks always sends an outcome before it ends.
        let outcome = match outcome.wait_for(Option::is_some).await {
            Ok(outcome) => outcome.clone().unwrap_or(ClientUpdate::NoAnswer),
            Err(_) => ClientUpdate::NoAnswer,
        };
        // Everyone who asked and was answered that it started, and
        // nobody whose request came to nothing.
        if outcome == ClientUpdate::Started {
            let entry = audit!(
                by,
                "node.client.update",
                Target::Node(node),
                "client update started"
            );
            self.record(entry).await;
        }
        Ok(Some(outcome))
    }

    async fn ask_to_update(&self, node: NodeId, id: String, version: String) -> ClientUpdate {
        let answer = match self.c2n(node, id, "POST", "/update").await {
            Ok(answer) => answer,
            Err(NoAnswer::NotConnected) => return ClientUpdate::NotConnected,
            Err(NoAnswer::TimedOut) => return ClientUpdate::NoAnswer,
            Err(NoAnswer::Unreadable) => return ClientUpdate::BadAnswer,
        };
        if answer.status != 200 {
            tracing::info!(
                node = node.0,
                status = answer.status,
                "a node answered a request to update its client with an error"
            );
            return ClientUpdate::BadAnswer;
        }
        // `tailcfg.C2NUpdateResponse`.
        let Ok(said) = serde_json::from_slice::<serde_json::Value>(&answer.body) else {
            return ClientUpdate::BadAnswer;
        };
        if said.get("Started").and_then(serde_json::Value::as_bool) != Some(true) {
            let why = said.get("Err").and_then(serde_json::Value::as_str);
            let why = clean_client_text(why.unwrap_or_default());
            tracing::info!(node = node.0, reason = %why, "a node refused to update its client");
            return ClientUpdate::Refused(why);
        }
        tracing::info!(node = node.0, from = %version, "a node started updating its client");
        locked(&self.inner.c2n.started).insert(node, (version, Instant::now()));
        self.notify_changed();
        ClientUpdate::Started
    }

    /// Whether an update `node`'s client started is still under way: it
    /// started within [`UPDATE_WINDOW`] and the node still reports the
    /// version it ran then. Kept in memory, so after a restart of the
    /// server no update is under way.
    pub fn client_updating(&self, node: &Node) -> bool {
        let mut started = locked(&self.inner.c2n.started);
        let Some((from, at)) = started.get(&node.id) else {
            return false;
        };
        let updating =
            at.elapsed() < UPDATE_WINDOW && from == client_version(node).unwrap_or_default();
        if !updating {
            started.remove(&node.id);
        }
        updating
    }

    /// Send `node`'s client a request without a body and wait for the
    /// response it makes. The answer is posted under `id`, which has to
    /// be one nobody can guess; see [`new_id`].
    async fn c2n(
        &self,
        node: NodeId,
        id: String,
        method: &str,
        path: &str,
    ) -> Result<Answer, NoAnswer> {
        let (tx, rx) = oneshot::channel();
        let requests = &self.inner.c2n;
        locked(&requests.waiting).insert(id.clone(), Waiting { node, answer: tx });
        let _forget = Forget { requests, id: &id };
        let ping = Ping {
            url: answer_url(&self.inner.config.server_url, &id),
            url_is_noise: true,
            types: "c2n".to_owned(),
            payload: format!(
                "{method} {path} HTTP/1.1\r\nHost: control\r\nContent-Length: 0\r\n\r\n"
            )
            .into_bytes(),
            log: true,
        };
        if !self.send_ping(node, ping) {
            return Err(NoAnswer::NotConnected);
        }
        match tokio::time::timeout(ANSWER_TIMEOUT, rx).await {
            Ok(Ok(raw)) => parse_response(&raw).ok_or(NoAnswer::Unreadable),
            Ok(Err(_)) | Err(_) => Err(NoAnswer::TimedOut),
        }
    }

    /// Take the answer a client posted for request `id`: the HTTP
    /// response it made, as written on the wire. Returns whether it was
    /// taken. It is not when no request waits under `id`, or when the
    /// machine that posted it is not the machine of the node asked; the
    /// request then goes on waiting for that node.
    pub async fn answer_c2n(
        &self,
        machine_key: &MachineKey,
        id: &str,
        response: Vec<u8>,
    ) -> CoreResult<bool> {
        let asked = locked(&self.inner.c2n.waiting).get(id).map(|w| w.node);
        let Some(asked) = asked else {
            return Ok(false);
        };
        let from_asked = self.store().get_node(asked).await?;
        if !from_asked.is_some_and(|node| &node.machine_key == machine_key) {
            tracing::warn!(
                node = asked.0,
                "an answer to a request to a node came from another machine"
            );
            return Ok(false);
        }
        let Some(waiting) = locked(&self.inner.c2n.waiting).remove(id) else {
            return Ok(false);
        };
        // Whoever asked may have stopped waiting; the answer is then
        // dropped.
        let _ = waiting.answer.send(response);
        Ok(true)
    }
}

/// Text a client sent, fit to show an administrator and to log: without
/// control characters and characters that reorder or hide text, which
/// could rewrite a terminal line, and no longer than
/// [`MAX_CLIENT_TEXT_BYTES`]. Whoever owns a device decides what its
/// client sends.
pub fn clean_client_text(text: &str) -> String {
    let unsafe_char = |c: char| {
        c.is_control()
            || matches!(c,
                '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
    };
    let mut out = String::new();
    for c in text.chars() {
        let c = if unsafe_char(c) { '\u{fffd}' } else { c };
        if out.len() + c.len_utf8() > MAX_CLIENT_TEXT_BYTES {
            out.push('…');
            break;
        }
        out.push(c);
    }
    out
}

/// Read an HTTP/1 response as written on the wire. The body is as long
/// as `Content-Length` says, or chunked, or else everything that
/// follows the headers.
fn parse_response(raw: &[u8]) -> Option<Answer> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(head) = response.parse(raw).ok()? else {
        return None;
    };
    let status = response.code?;
    let header = |name: &str| {
        let found = response
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name));
        found.and_then(|h| std::str::from_utf8(h.value).ok())
    };
    let rest = &raw[head..];
    let chunked = header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    let body = if chunked {
        unchunk(rest)?
    } else if let Some(length) = header("content-length") {
        rest.get(..length.trim().parse::<usize>().ok()?)?.to_vec()
    } else {
        rest.to_vec()
    };
    Some(Answer { status, body })
}

/// The body of a chunked HTTP/1 message.
fn unchunk(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&rest[..line_end]).ok()?;
        // A chunk's size may be followed by extensions.
        let size = line.split(';').next()?.trim();
        let size = usize::from_str_radix(size, 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(body);
        }
        body.extend_from_slice(rest.get(..size)?);
        rest = rest.get(size..)?.strip_prefix(b"\r\n")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_is_read_with_a_length_chunked_or_to_its_end() {
        let with_length = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let answer = parse_response(with_length).unwrap();
        assert_eq!((answer.status, answer.body.as_slice()), (200, &b"{}"[..]));

        // Go writes a response of unknown length this way.
        let to_end = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"Started\":true}\n";
        let answer = parse_response(to_end).unwrap();
        assert_eq!(answer.body, b"{\"Started\":true}\n");

        let chunked =
            b"HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n";
        let answer = parse_response(chunked).unwrap();
        assert_eq!(
            (answer.status, answer.body.as_slice()),
            (400, &b"abcde"[..])
        );

        for broken in [
            &b""[..],
            b"HTTP/1.1 200 OK\r\n",
            b"not http at all\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort",
            b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        ] {
            assert_eq!(parse_response(broken), None, "{broken:?}");
        }
    }

    #[test]
    fn client_text_cannot_rewrite_a_terminal_or_run_on() {
        assert_eq!(clean_client_text("not supported"), "not supported");
        assert_eq!(
            clean_client_text("gone\x1b[2K\rall \u{202e}good\n"),
            "gone\u{fffd}[2K\u{fffd}all \u{fffd}good\u{fffd}",
        );
        let long = clean_client_text(&"é".repeat(1000));
        assert_eq!(long, format!("{}…", "é".repeat(MAX_CLIENT_TEXT_BYTES / 2)));
    }

    #[test]
    fn a_client_version_is_only_what_a_version_is_made_of() {
        let reporting = |version: serde_json::Value| {
            let hostinfo = serde_json::json!({"IPNVersion": version});
            reported_version(&hostinfo).map(str::to_owned)
        };
        for version in ["1.90.4-t0a1b2c3d4", "1.91.12-pre+dev", "1.90"] {
            assert_eq!(reporting(version.into()).as_deref(), Some(version));
        }
        // Text that would rewrite an administrator's terminal line, or
        // run on, is not shown in part: it is no version.
        for version in [
            "1.90.4\u{1b}[2K\r",
            "1.90.4\u{1b}]52;c;aGk=\u{7}",
            "1.90.4 (fake)  yes  tag:prod",
            "1.90.4\n2  admin",
            "1.90\u{202e}4",
            "",
        ] {
            assert_eq!(reporting(version.into()), None, "{version:?}");
        }
        assert_eq!(reporting("1".repeat(MAX_VERSION_BYTES + 1).into()), None);
        assert_eq!(reporting(serde_json::json!(190)), None);
    }

    #[test]
    fn the_answer_url_names_the_server_as_a_client_does() {
        assert_eq!(
            answer_url("http://control.example:8080/", "ab"),
            "https://control.example:8080/machine/c2n-response?id=ab",
        );
        assert_eq!(
            answer_url("https://control.example", "ab"),
            "https://control.example/machine/c2n-response?id=ab",
        );
    }
}

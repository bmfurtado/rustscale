//! Record layer: framing and encryption after the handshake.

use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

const MSG_TYPE_ERROR: u8 = 3;
const MSG_TYPE_RECORD: u8 = 4;
const HEADER_LEN: usize = 3;
const TAG_LEN: usize = 16;
/// Largest frame, header included.
const MAX_MESSAGE: usize = 4096;
/// Largest plaintext carried in one record.
pub const MAX_PLAINTEXT: usize = MAX_MESSAGE - HEADER_LEN - TAG_LEN;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("unexpected frame type {0}")]
    FrameType(u8),
    #[error("frame of {0} bytes exceeds the maximum")]
    TooBig(usize),
    #[error("record failed authentication")]
    Decrypt,
    #[error("nonce space exhausted")]
    NonceExhausted,
    #[error("the peer stopped taking data")]
    Stalled,
}

/// One direction's cipher and message counter.
pub struct CipherState {
    aead: ChaCha20Poly1305,
    counter: u64,
}

impl std::fmt::Debug for CipherState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherState")
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl CipherState {
    pub(crate) fn new(key: [u8; 32]) -> Self {
        Self {
            aead: ChaCha20Poly1305::new_from_slice(&key).expect("32-byte key"),
            counter: 0,
        }
    }

    /// Tailscale encodes the counter big-endian in the last 8 nonce bytes.
    fn next_nonce(&mut self) -> Result<Nonce, TransportError> {
        if self.counter == u64::MAX {
            return Err(TransportError::NonceExhausted);
        }
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter += 1;
        Ok(Nonce::from(n))
    }

    /// Encrypt `plaintext` (at most [`MAX_PLAINTEXT`] bytes) into one frame.
    pub fn seal_record(&mut self, plaintext: &[u8]) -> Vec<u8> {
        assert!(plaintext.len() <= MAX_PLAINTEXT, "record too large");
        let nonce = self.next_nonce().expect("nonce space exhausted");
        let ct = self
            .aead
            .encrypt(&nonce, plaintext)
            .expect("encryption cannot fail");
        let mut frame = Vec::with_capacity(HEADER_LEN + ct.len());
        frame.push(MSG_TYPE_RECORD);
        frame.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        frame.extend_from_slice(&ct);
        frame
    }

    /// Decrypt one whole frame (header included).
    pub fn open_record(&mut self, frame: &[u8]) -> Result<Vec<u8>, TransportError> {
        if frame.len() < HEADER_LEN + TAG_LEN {
            return Err(TransportError::Decrypt);
        }
        if frame[0] != MSG_TYPE_RECORD {
            return Err(TransportError::FrameType(frame[0]));
        }
        let nonce = self.next_nonce()?;
        self.aead
            .decrypt(&nonce, &frame[HEADER_LEN..])
            .map_err(|_| TransportError::Decrypt)
    }
}

/// An unauthenticated error frame, sent instead of a handshake response.
pub fn error_frame(message: &str) -> Vec<u8> {
    let msg = &message.as_bytes()[..message.len().min(u16::MAX as usize)];
    let mut out = Vec::with_capacity(HEADER_LEN + msg.len());
    out.push(MSG_TYPE_ERROR);
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg);
    out
}

async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
) -> Result<bool, TransportError> {
    let mut header = [0u8; HEADER_LEN];
    match r.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    if header[0] != MSG_TYPE_RECORD {
        return Err(TransportError::FrameType(header[0]));
    }
    let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
    if HEADER_LEN + len > MAX_MESSAGE {
        return Err(TransportError::TooBig(HEADER_LEN + len));
    }
    buf.clear();
    buf.extend_from_slice(&header);
    buf.resize(HEADER_LEN + len, 0);
    r.read_exact(&mut buf[HEADER_LEN..]).await?;
    Ok(true)
}

/// How long the peer may take to accept one record. A peer that is only
/// slow takes some data in that time; one that stopped reading, or is
/// gone, takes none.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the peer has to close its side once this side is done. What it
/// sends meanwhile is discarded: closing a socket with unread data on it
/// resets the connection, and a peer that sees the reset may throw away the
/// last records it was sent.
const LINGER: Duration = Duration::from_secs(1);

/// Run the record layer over `io` and return the plaintext side as an
/// in-memory stream. Bytes written to the returned stream are encrypted to
/// the peer; bytes the peer sends can be read from it.
///
/// Both directions run in one task and end together, which closes `io`:
/// when the returned stream is dropped, a record fails to decrypt, or the
/// peer closes or takes no data for [`WRITE_TIMEOUT`]. After the peer
/// closed its side, what was already written may still go out. After the
/// stream was dropped, the peer has [`LINGER`] to take the end of it.
pub fn spawn_transport<S>(io: S, mut tx: CipherState, rx: CipherState) -> DuplexStream
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (plain_app, plain_net) = tokio::io::duplex(64 * 1024);
    let (mut net_r, mut net_w) = tokio::io::split(io);
    let (mut plain_r, plain_w) = tokio::io::split(plain_net);

    // Whether everything was sent, the end of the stream included.
    let writing = async move {
        let mut buf = vec![0u8; MAX_PLAINTEXT];
        let result: Result<(), TransportError> = async {
            loop {
                let n = plain_r.read(&mut buf).await?;
                if n == 0 {
                    return Ok(());
                }
                let record = tx.seal_record(&buf[..n]);
                let sending = async {
                    net_w.write_all(&record).await?;
                    net_w.flush().await
                };
                tokio::time::timeout(WRITE_TIMEOUT, sending)
                    .await
                    .map_err(|_| TransportError::Stalled)??;
            }
        }
        .await;
        match result {
            Ok(()) => matches!(
                tokio::time::timeout(WRITE_TIMEOUT, net_w.shutdown()).await,
                Ok(Ok(()))
            ),
            Err(e) => {
                tracing::debug!(error = %e, "noise write side closed");
                false
            }
        }
    };

    tokio::spawn(async move {
        let sent_all = {
            let reading = async {
                // Taken along, so that the stream ends when this does.
                let (mut plain_w, mut rx) = (plain_w, rx);
                let mut frame = Vec::with_capacity(MAX_MESSAGE);
                let result: Result<(), TransportError> = async {
                    while read_frame(&mut net_r, &mut frame).await? {
                        let plaintext = rx.open_record(&frame)?;
                        plain_w.write_all(&plaintext).await?;
                    }
                    Ok(())
                }
                .await;
                if let Err(e) = result {
                    tracing::debug!(error = %e, "noise read side closed");
                }
                let _ = plain_w.shutdown().await;
            };
            tokio::pin!(reading, writing);
            tokio::select! {
                sent_all = &mut writing => sent_all,
                () = &mut reading => tokio::time::timeout(WRITE_TIMEOUT, &mut writing)
                    .await
                    .unwrap_or(false),
            }
        };
        if sent_all {
            let mut discard = tokio::io::sink();
            let rest = tokio::io::copy(&mut net_r, &mut discard);
            let _ = tokio::time::timeout(LINGER, rest).await;
        }
    });

    plain_app
}

#[cfg(test)]
mod tests {
    use x25519_dalek::StaticSecret;

    use super::*;
    use crate::{ControlKey, accept, client_initiate};

    fn pair() -> ((CipherState, CipherState), (CipherState, CipherState)) {
        let control = ControlKey::generate().unwrap();
        let (init, client) =
            client_initiate(&StaticSecret::from([3u8; 32]), &control.public(), 130);
        let accepted = accept(&control, &init).unwrap();
        let client = client.finish(&accepted.response).unwrap();
        ((accepted.tx, accepted.rx), client)
    }

    #[test]
    fn nonce_is_big_endian_counter() {
        let mut cs = CipherState::new([0; 32]);
        cs.counter = 0x0102;
        let n = cs.next_nonce().unwrap();
        assert_eq!(n.as_slice(), &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]);
        cs.counter = u64::MAX;
        assert!(matches!(
            cs.next_nonce(),
            Err(TransportError::NonceExhausted)
        ));
    }

    #[test]
    fn replayed_or_reordered_records_fail() {
        let ((_, mut srx), (mut ctx, _)) = pair();
        let first = ctx.seal_record(b"one");
        let second = ctx.seal_record(b"two");
        assert!(matches!(
            srx.open_record(&second),
            Err(TransportError::Decrypt)
        ));
        // The failed attempt consumed nonce 0, so even the right record now fails:
        // a peer that sees a bad record must drop the connection.
        assert!(srx.open_record(&first).is_err());
    }

    #[tokio::test]
    async fn transport_carries_large_writes_both_ways() {
        let ((stx, srx), (mut ctx, mut crx)) = pair();
        let (server_io, mut client_io) = tokio::io::duplex(1 << 20);
        let mut app = spawn_transport(server_io, stx, srx);

        // Client -> server: 10 KB split into max-size records.
        let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        for chunk in data.chunks(MAX_PLAINTEXT) {
            client_io.write_all(&ctx.seal_record(chunk)).await.unwrap();
        }
        let mut got = vec![0u8; data.len()];
        app.read_exact(&mut got).await.unwrap();
        assert_eq!(got, data);

        // Server -> client.
        app.write_all(&data).await.unwrap();
        let mut received = Vec::new();
        let mut frame = Vec::new();
        while received.len() < data.len() {
            assert!(read_frame(&mut client_io, &mut frame).await.unwrap());
            assert!(frame.len() <= MAX_MESSAGE);
            received.extend(crx.open_record(&frame).unwrap());
        }
        assert_eq!(received, data);
    }

    /// Whether the transport has let go of its end of `io`: reading what
    /// is left there comes to an end.
    async fn is_closed(mut io: DuplexStream) -> bool {
        let mut rest = Vec::new();
        let reading = io.read_to_end(&mut rest);
        tokio::time::timeout(Duration::from_secs(1), reading)
            .await
            .is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_stops_reading_is_disconnected() {
        let ((stx, srx), _) = pair();
        // Room for less than one record.
        let (server_io, client_io) = tokio::io::duplex(1024);
        let mut app = spawn_transport(server_io, stx, srx);
        app.write_all(&[0; 10_000]).await.unwrap();
        // The peer keeps its side open and sends nothing: the half that
        // waits for it ends with the half that could not write.
        let mut end = [0u8; 1];
        let ended = tokio::time::timeout(2 * WRITE_TIMEOUT, app.read(&mut end)).await;
        assert_eq!(ended.expect("still open").unwrap(), 0);
        assert!(is_closed(client_io).await);
    }

    #[tokio::test(start_paused = true)]
    async fn the_connection_closes_with_the_session_on_it() {
        let ((stx, srx), _) = pair();
        let (server_io, client_io) = tokio::io::duplex(1 << 20);
        drop(spawn_transport(server_io, stx, srx));
        assert!(is_closed(client_io).await);
    }

    /// A socket closed with unread data on it is reset, and the peer may
    /// then lose the last records.
    #[tokio::test(start_paused = true)]
    async fn what_the_peer_still_sends_is_taken_for_a_moment_after_the_end() {
        let ((stx, srx), (mut ctx, mut crx)) = pair();
        let (server_io, mut client_io) = tokio::io::duplex(1 << 20);
        let mut app = spawn_transport(server_io, stx, srx);
        app.write_all(b"goodbye").await.unwrap();
        drop(app);
        let mut frame = Vec::new();
        assert!(read_frame(&mut client_io, &mut frame).await.unwrap());
        assert_eq!(crx.open_record(&frame).unwrap(), b"goodbye");
        assert!(!read_frame(&mut client_io, &mut frame).await.unwrap());
        for _ in 0..3 {
            let crossed = ctx.seal_record(b"crossed");
            client_io.write_all(&crossed).await.expect("reset");
            tokio::time::sleep(LINGER / 10).await;
        }
        tokio::time::sleep(LINGER).await;
        let late = ctx.seal_record(b"late");
        assert!(client_io.write_all(&late).await.is_err(), "still open");
    }

    #[tokio::test]
    async fn what_was_written_reaches_a_peer_that_closed_its_side() {
        let ((stx, srx), (_, mut crx)) = pair();
        let (server_io, mut client_io) = tokio::io::duplex(1 << 20);
        let mut app = spawn_transport(server_io, stx, srx);
        client_io.shutdown().await.unwrap();
        let mut end = [0u8; 1];
        assert_eq!(app.read(&mut end).await.unwrap(), 0);
        app.write_all(b"goodbye").await.unwrap();
        drop(app);
        let mut frame = Vec::new();
        assert!(read_frame(&mut client_io, &mut frame).await.unwrap());
        assert_eq!(crx.open_record(&frame).unwrap(), b"goodbye");
        assert!(is_closed(client_io).await);
    }

    #[test]
    fn error_frame_layout() {
        assert_eq!(error_frame("no"), vec![3, 0, 2, b'n', b'o']);
    }
}

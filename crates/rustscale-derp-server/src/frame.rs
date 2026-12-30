//! DERP frames: a one-byte type, a four-byte big-endian length, and that
//! many bytes of body.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Sent in the server's first frame, in front of its key.
pub const MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";
pub const KEY_LEN: usize = 32;
pub const HEADER_LEN: usize = 5;

/// Server to client: 8-byte magic and the server's public key.
pub const SERVER_KEY: u8 = 0x01;
/// Client to server: its public key, then a box sealed to the server
/// holding JSON about the client.
pub const CLIENT_INFO: u8 = 0x02;
/// Server to client: a box sealed to the client holding JSON.
pub const SERVER_INFO: u8 = 0x03;
/// Client to server: destination key, then the packet.
pub const SEND_PACKET: u8 = 0x04;
/// Server to client: source key, then the packet.
pub const RECV_PACKET: u8 = 0x05;
/// Server to client, no body.
pub const KEEP_ALIVE: u8 = 0x06;
/// Client to server: one byte, whether this relay is its home.
pub const NOTE_PREFERRED: u8 = 0x07;
/// Server to client: a key that cannot be reached, and one byte of why.
pub const PEER_GONE: u8 = 0x08;
/// Between the relays of a region: a packet with both keys.
pub const FORWARD_PACKET: u8 = 0x0a;
/// A relay of a region asks to be told who connects.
pub const WATCH_CONNS: u8 = 0x10;
/// A relay of a region asks for a client to be dropped.
pub const CLOSE_PEER: u8 = 0x11;
/// Eight bytes to be sent back in a [`PONG`].
pub const PING: u8 = 0x12;
pub const PONG: u8 = 0x13;

pub async fn read_header<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<(u8, usize)> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    // A length that does not fit is over every limit the callers have.
    Ok((header[0], usize::try_from(len).unwrap_or(usize::MAX)))
}

/// Read and drop `len` bytes of a frame nobody needs.
pub async fn skip<R: AsyncRead + Unpin>(reader: &mut R, len: usize) -> std::io::Result<()> {
    let mut left = len;
    let mut buf = [0u8; 1024];
    while left > 0 {
        let step = left.min(buf.len());
        reader.read_exact(&mut buf[..step]).await?;
        left -= step;
    }
    Ok(())
}

pub async fn write_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    len: usize,
) -> std::io::Result<()> {
    let len = u32::try_from(len)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too long"))?;
    let mut header = [kind, 0, 0, 0, 0];
    header[1..].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header).await
}

/// Write a whole frame. Does not flush.
pub async fn write<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    body: &[u8],
) -> std::io::Result<()> {
    write_header(writer, kind, body.len()).await?;
    writer.write_all(body).await
}

//! The STUN server next to the relay: it tells a client which address
//! and port its packets arrive from, which is how clients find a direct
//! path through their NAT.
//!
//! Only binding requests from Tailscale clients are answered, as on
//! Tailscale's own relays: they carry the software name `tailnode` and
//! end in a fingerprint. That keeps the port from being useful as a
//! reflector for anything else.
//!
//! Ported from Tailscale's `net/stun` package
//! (BSD-3-Clause, Copyright (c) Tailscale Inc & AUTHORS).

use std::net::{IpAddr, SocketAddr};

use std::time::Duration;

use tokio::net::UdpSocket;

const HEADER_LEN: usize = 20;
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const BINDING_REQUEST: [u8; 2] = [0x00, 0x01];
const BINDING_SUCCESS: [u8; 2] = [0x01, 0x01];
const ATTR_SOFTWARE: u16 = 0x8022;
const ATTR_FINGERPRINT: u16 = 0x8028;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const SOFTWARE: &[u8] = b"tailnode";
/// The fingerprint attribute: 2-byte type, 2-byte length, 4-byte CRC.
const FINGERPRINT_LEN: usize = 8;

/// The id a client gives a request and finds again in the answer.
pub type TxId = [u8; 12];

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StunError {
    #[error("not a STUN packet")]
    NotStun,
    #[error("not a binding request")]
    NotBindingRequest,
    #[error("malformed attributes")]
    MalformedAttrs,
    #[error("request came from non-Tailscale software")]
    WrongSoftware,
    #[error("request did not end in a fingerprint")]
    NoFingerprint,
    #[error("request had a wrong fingerprint")]
    WrongFingerprint,
}

fn fingerprint(bytes: &[u8]) -> u32 {
    crc32fast::hash(bytes) ^ 0x5354_554e
}

/// Check that `packet` is a binding request from a Tailscale client and
/// return its transaction id.
pub fn parse_binding_request(packet: &[u8]) -> Result<TxId, StunError> {
    if packet.len() < HEADER_LEN || packet[4..8] != MAGIC_COOKIE {
        return Err(StunError::NotStun);
    }
    if packet[..2] != BINDING_REQUEST {
        return Err(StunError::NotBindingRequest);
    }
    let mut tx_id = TxId::default();
    tx_id.copy_from_slice(&packet[8..HEADER_LEN]);

    let mut software_ok = false;
    let mut last_attr = 0;
    let mut got_fingerprint = None;
    let mut attrs = &packet[HEADER_LEN..];
    while !attrs.is_empty() {
        let Some((header, rest)) = attrs.split_first_chunk::<4>() else {
            return Err(StunError::MalformedAttrs);
        };
        let attr_type = u16::from_be_bytes([header[0], header[1]]);
        let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        // Values are padded to a multiple of four bytes.
        let padded = (len + 3) & !3;
        if padded > rest.len() {
            return Err(StunError::MalformedAttrs);
        }
        let value = &rest[..len];
        last_attr = attr_type;
        if attr_type == ATTR_SOFTWARE && value == SOFTWARE {
            software_ok = true;
        }
        if attr_type == ATTR_FINGERPRINT {
            got_fingerprint = <[u8; 4]>::try_from(value).ok().map(u32::from_be_bytes);
        }
        attrs = &rest[padded..];
    }
    if !software_ok {
        return Err(StunError::WrongSoftware);
    }
    if last_attr != ATTR_FINGERPRINT {
        return Err(StunError::NoFingerprint);
    }
    if got_fingerprint != Some(fingerprint(&packet[..packet.len() - FINGERPRINT_LEN])) {
        return Err(StunError::WrongFingerprint);
    }
    Ok(tx_id)
}

/// The answer to a binding request: `from` is the address the request
/// came from, as an XOR-MAPPED-ADDRESS attribute.
pub fn binding_response(tx_id: &TxId, from: SocketAddr) -> Vec<u8> {
    // A dual-stack socket reports IPv4 senders as IPv4-mapped IPv6.
    let ip = from.ip().to_canonical();
    let (family, addr): (u8, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, v6.octets().to_vec()),
    };
    let attr_len = 4 + addr.len();
    let mut out = Vec::with_capacity(HEADER_LEN + 4 + attr_len);
    out.extend_from_slice(&BINDING_SUCCESS);
    out.extend_from_slice(&u16::try_from(4 + attr_len).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE);
    out.extend_from_slice(tx_id);

    out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&u16::try_from(attr_len).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&[0, family]);
    out.extend_from_slice(&(from.port() ^ 0x2112).to_be_bytes());
    // The address is XORed with the cookie and then the transaction id.
    let mask = MAGIC_COOKIE.iter().chain(tx_id.iter());
    out.extend(addr.iter().zip(mask).map(|(byte, mask)| byte ^ mask));
    out
}

/// How long the server waits after an error on its socket, as Tailscale's
/// does.
const ERROR_PAUSE: Duration = Duration::from_secs(1);

/// Answer binding requests on `socket` for as long as the process runs.
/// Anything else that arrives is dropped without an answer.
pub async fn serve(socket: &UdpSocket) {
    // Requests are 40 bytes; nothing longer is one.
    let mut buf = [0u8; 256];
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(received) => received,
            // A sender's ICMP error surfaces here on some systems; it says
            // nothing about the socket.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            // It may pass, as a shortage of memory does, and nodes are told
            // of this server either way.
            Err(e) => {
                tracing::warn!(error = %e, "receiving STUN requests");
                tokio::time::sleep(ERROR_PAUSE).await;
                continue;
            }
        };
        let Ok(tx_id) = parse_binding_request(&buf[..len]) else {
            continue;
        };
        if let Err(e) = socket.send_to(&binding_response(&tx_id, from), from).await {
            tracing::debug!(error = %e, %from, "sending STUN response");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A binding request as a Tailscale client builds it.
    pub(crate) fn request(tx_id: &TxId) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&BINDING_REQUEST);
        b.extend_from_slice(&((4 + SOFTWARE.len() + FINGERPRINT_LEN) as u16).to_be_bytes());
        b.extend_from_slice(&MAGIC_COOKIE);
        b.extend_from_slice(tx_id);
        b.extend_from_slice(&ATTR_SOFTWARE.to_be_bytes());
        b.extend_from_slice(&(SOFTWARE.len() as u16).to_be_bytes());
        b.extend_from_slice(SOFTWARE);
        let fp = fingerprint(&b);
        b.extend_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
        b.extend_from_slice(&4u16.to_be_bytes());
        b.extend_from_slice(&fp.to_be_bytes());
        b
    }

    /// Read the address back out of a response, as a client does.
    fn mapped_address(response: &[u8], tx_id: &TxId) -> SocketAddr {
        assert_eq!(response[..2], BINDING_SUCCESS);
        assert_eq!(response[4..8], MAGIC_COOKIE);
        assert_eq!(&response[8..20], tx_id);
        let attrs = &response[HEADER_LEN..];
        assert_eq!(
            usize::from(u16::from_be_bytes([response[2], response[3]])),
            attrs.len()
        );
        assert_eq!(attrs[..2], ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        let value = &attrs[4..];
        assert_eq!(
            usize::from(u16::from_be_bytes([attrs[2], attrs[3]])),
            value.len()
        );
        let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
        let mask: Vec<u8> = MAGIC_COOKIE.iter().chain(tx_id).copied().collect();
        let addr: Vec<u8> = value[4..].iter().zip(&mask).map(|(b, m)| b ^ m).collect();
        let ip = match value[1] {
            1 => IpAddr::from(<[u8; 4]>::try_from(addr).unwrap()),
            2 => IpAddr::from(<[u8; 16]>::try_from(addr).unwrap()),
            family => panic!("family {family}"),
        };
        SocketAddr::new(ip, port)
    }

    const FINGERPRINT_OF_REQUEST: [u8; 4] = [0xb3, 0x2c, 0x37, 0x0f];

    #[test]
    fn a_tailscale_clients_request_is_recognised() {
        let tx_id: TxId = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = request(&tx_id);
        assert_eq!(req.len(), 40);
        assert_eq!(parse_binding_request(&req), Ok(tx_id));
        // The fingerprint is the CRC-32 of what precedes it, XORed with
        // "STUN": the value here was worked out with another CRC-32
        // implementation (Python's zlib).
        assert_eq!(req[36..], FINGERPRINT_OF_REQUEST);
    }

    #[test]
    fn other_packets_get_no_answer() {
        let tx_id: TxId = [7; 12];
        let good = request(&tx_id);

        assert_eq!(parse_binding_request(b"hello"), Err(StunError::NotStun));
        assert_eq!(
            parse_binding_request(&[0u8; 40]),
            Err(StunError::NotStun),
            "no magic cookie"
        );
        let mut response_type = good.clone();
        response_type[..2].copy_from_slice(&BINDING_SUCCESS);
        assert_eq!(
            parse_binding_request(&response_type),
            Err(StunError::NotBindingRequest)
        );
        // A plain binding request without attributes, as any STUN client
        // sends.
        assert_eq!(
            parse_binding_request(&good[..HEADER_LEN]),
            Err(StunError::WrongSoftware)
        );
        let mut other_software = good.clone();
        other_software[24] ^= 1;
        assert_eq!(
            parse_binding_request(&other_software),
            Err(StunError::WrongSoftware)
        );
        assert_eq!(
            parse_binding_request(&good[..32]),
            Err(StunError::NoFingerprint)
        );
        let mut wrong_fingerprint = good.clone();
        wrong_fingerprint[39] ^= 1;
        assert_eq!(
            parse_binding_request(&wrong_fingerprint),
            Err(StunError::WrongFingerprint)
        );
        // An attribute that claims more bytes than the packet has.
        let mut long_attr = good.clone();
        long_attr[23] = 200;
        assert_eq!(
            parse_binding_request(&long_attr),
            Err(StunError::MalformedAttrs)
        );
        assert_eq!(
            parse_binding_request(&good[..HEADER_LEN + 2]),
            Err(StunError::MalformedAttrs)
        );
    }

    #[test]
    fn the_answer_holds_the_senders_address() {
        let tx_id: TxId = [9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 11, 12];
        for from in ["203.0.113.7:41641", "[2001:db8::7]:41641"] {
            let from: SocketAddr = from.parse().unwrap();
            let response = binding_response(&tx_id, from);
            assert_eq!(mapped_address(&response, &tx_id), from);
        }
        // An IPv4 sender seen through a dual-stack socket is told its
        // IPv4 address.
        let mapped: SocketAddr = "[::ffff:203.0.113.7]:41641".parse().unwrap();
        assert_eq!(
            mapped_address(&binding_response(&tx_id, mapped), &tx_id),
            "203.0.113.7:41641".parse().unwrap()
        );
    }

    #[tokio::test]
    async fn the_server_goes_on_after_an_error_on_its_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = client.local_addr().unwrap();
        // A connected socket is told that nobody listens at the other end,
        // and the next receive on it fails.
        socket.connect(address).await.unwrap();
        drop(client);
        socket.send(b"anyone there?").await.unwrap();
        let error = socket.peek(&mut [0u8; 1]).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        socket.send(b"anyone there?").await.unwrap();
        tokio::spawn(async move { serve(&socket).await });
        tokio::time::sleep(Duration::from_millis(100)).await;

        let client = UdpSocket::bind(address).await.unwrap();
        let tx_id: TxId = [4; 12];
        client.send_to(&request(&tx_id), server).await.unwrap();
        let mut buf = [0u8; 256];
        let answer = tokio::time::timeout(Duration::from_secs(10), client.recv_from(&mut buf));
        let (len, _) = answer.await.expect("no answer").unwrap();
        assert_eq!(mapped_address(&buf[..len], &tx_id), address);
    }

    #[tokio::test]
    async fn the_server_answers_requests_and_ignores_the_rest() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        tokio::spawn(async move { serve(&socket).await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"not stun", server).await.unwrap();
        let tx_id: TxId = [3; 12];
        client.send_to(&request(&tx_id), server).await.unwrap();

        // The only answer is the one to the request.
        let mut buf = [0u8; 256];
        let (len, from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, server);
        assert_eq!(
            mapped_address(&buf[..len], &tx_id),
            client.local_addr().unwrap()
        );
    }
}

//! Publishes TXT records with RFC 2136 dynamic updates, signed with a
//! shared key (TSIG, RFC 8945). BIND, Knot, PowerDNS and others accept
//! them.
//!
//! Every change is one signed UPDATE over TCP to the zone's primary
//! nameserver, and the answer counts only if it is signed with the same
//! key.

mod plugin;

pub use plugin::Rfc2136Plugin;

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use hickory_net::client::{Client, ClientHandle};
use hickory_net::runtime::{RuntimeProvider, TokioRuntimeProvider};
use hickory_net::tcp::TcpClientStream;
use hickory_net::xfer::{BufDnsStreamHandle, DnsMultiplexer};
use hickory_proto::op::{DnsResponse, ResponseCode};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
use hickory_proto::rr::{Name, RData, Record, RecordSet, RecordType, TSigner};
use rustscale_plugin_api::{Ctx, DnsProvider, PluginError, PluginResult, TxtRecord, async_trait};

const PLUGIN: &str = "rfc2136";

type Connection = TcpClientStream<<TokioRuntimeProvider as RuntimeProvider>::Tcp>;

/// How far the server's clock and this one may be apart for a signature
/// to count, in seconds. RFC 8945 recommends this value.
const FUDGE_SECONDS: u16 = 300;

/// How long one exchange with the nameserver may take when the caller
/// sets no deadline.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long one address of the nameserver may take to accept a connection
/// when there is another one to try.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The algorithms a key can sign with. The shorter and older ones TSIG
/// knows (MD5, SHA-1, truncated signatures) are left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl FromStr for KeyAlgorithm {
    type Err = Rfc2136Error;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name.trim_end_matches('.').to_ascii_lowercase().as_str() {
            "hmac-sha256" => Ok(Self::HmacSha256),
            "hmac-sha384" => Ok(Self::HmacSha384),
            "hmac-sha512" => Ok(Self::HmacSha512),
            _ => Err(Rfc2136Error::Algorithm(name.to_owned())),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Rfc2136Error {
    #[error(
        "{0:?} is not a key algorithm this server signs with: use hmac-sha256, hmac-sha384 \
         or hmac-sha512"
    )]
    Algorithm(String),
    #[error("{0:?} is not a domain name")]
    Name(String),
    #[error("the key is empty")]
    EmptyKey,
    #[error("the key cannot be used: {0}")]
    Key(String),
    #[error("the value is too long for a TXT record")]
    Value,
    #[error("{name} is not inside the zone {zone}")]
    OutsideZone { name: String, zone: String },
    #[error("no address found for the nameserver {0}")]
    NoAddress(String),
    #[error("the nameserver could not be reached: {0}")]
    Unreachable(String),
    #[error("the nameserver did not answer in time")]
    TimedOut,
    #[error("talking to the nameserver failed: {0}")]
    Exchange(String),
    #[error("the nameserver refused the update: {0}")]
    Refused(ResponseCode),
}

impl Rfc2136Error {
    /// Whether it is certain that the update changed nothing in the zone.
    fn changed_nothing(&self) -> bool {
        match self {
            // Sent, and then no answer, or none that can be trusted.
            Self::TimedOut | Self::Exchange(_) => false,
            // Also what a nameserver says that passed the update on to
            // another one and heard nothing back.
            Self::Refused(code) => *code != ResponseCode::ServFail,
            Self::Algorithm(_)
            | Self::Name(_)
            | Self::EmptyKey
            | Self::Key(_)
            | Self::Value
            | Self::OutsideZone { .. }
            | Self::NoAddress(_)
            | Self::Unreachable(_) => true,
        }
    }
}

/// A nameserver that takes signed dynamic updates.
#[derive(Clone)]
pub struct Rfc2136 {
    /// `host:port` of the zone's primary nameserver.
    server: String,
    signer: TSigner,
}

impl fmt::Debug for Rfc2136 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the key.
        f.debug_struct("Rfc2136")
            .field("server", &self.server)
            .field("key_name", &self.signer.signer_name().to_string())
            .finish_non_exhaustive()
    }
}

impl Rfc2136 {
    /// `server` is the nameserver's host name or address, with a port
    /// unless it is 53. `key_name` and `key` are the TSIG key as the
    /// nameserver knows it, the key in bytes (not base64).
    pub fn new(
        server: &str,
        key_name: &str,
        algorithm: KeyAlgorithm,
        key: Vec<u8>,
    ) -> Result<Self, Rfc2136Error> {
        if key.is_empty() {
            return Err(Rfc2136Error::EmptyKey);
        }
        let algorithm = match algorithm {
            KeyAlgorithm::HmacSha256 => TsigAlgorithm::HmacSha256,
            KeyAlgorithm::HmacSha384 => TsigAlgorithm::HmacSha384,
            KeyAlgorithm::HmacSha512 => TsigAlgorithm::HmacSha512,
        };
        let signer = TSigner::new(key, algorithm, name(key_name)?, FUDGE_SECONDS)
            .map_err(|e| Rfc2136Error::Key(e.to_string()))?;
        Ok(Self {
            server: with_port(server),
            signer,
        })
    }

    async fn addresses(&self) -> Result<Vec<SocketAddr>, Rfc2136Error> {
        let found: Vec<SocketAddr> = tokio::net::lookup_host(&self.server)
            .await
            .map_err(|e| Rfc2136Error::Unreachable(e.to_string()))?
            .collect();
        match found.is_empty() {
            true => Err(Rfc2136Error::NoAddress(self.server.clone())),
            false => Ok(found),
        }
    }

    /// Send one update for `record`: add its value, or remove it.
    async fn update(&self, ctx: &Ctx, record: &TxtRecord, add: bool) -> Result<(), Rfc2136Error> {
        let zone = name(&record.zone)?;
        let owner = name(&record.name)?;
        if !zone.zone_of(&owner) {
            return Err(Rfc2136Error::OutsideZone {
                name: record.name.clone(),
                zone: record.zone.clone(),
            });
        }
        let ttl = u32::try_from(record.ttl.as_secs()).unwrap_or(u32::MAX);
        let mut rrset = RecordSet::with_ttl(owner.clone(), RecordType::TXT, ttl);
        let txt = TXT::try_new([record.value.clone().into_bytes()].into_iter())
            .map_err(|_| Rfc2136Error::Value)?;
        let txt = RData::TXT(txt);
        rrset.insert(Record::from_rdata(owner, ttl, txt), 0);

        let timeout = ctx
            .deadline()
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(DEFAULT_TIMEOUT);
        let deadline = Instant::now() + timeout;
        // Set once the nameserver may have received the update.
        let sent = AtomicBool::new(false);
        let exchange = async {
            let addresses = self.addresses().await?;
            let failed = |e: hickory_net::NetError| Rfc2136Error::Exchange(e.to_string());
            // Only connecting is tried at every address. The update goes to
            // the first that answers, and to no other if that fails: it may
            // have been applied.
            let (stream, sender) = connect(&addresses, CONNECT_TIMEOUT, deadline).await?;
            let signed = DnsMultiplexer::new(stream, sender)
                .with_timeout(timeout)
                .with_signer(self.signer.clone());
            let (mut client, background) = Client::<TokioRuntimeProvider>::from_sender(signed);
            let background = tokio::spawn(background);
            sent.store(true, Ordering::Relaxed);
            let answer: Result<DnsResponse, _> = if add {
                // Beside whatever the name holds; it need not exist yet.
                client.append(rrset, zone, false).await
            } else {
                client.delete_by_rdata(rrset, zone).await
            };
            background.abort();
            let answer = answer.map_err(failed)?;
            match answer.metadata.response_code {
                ResponseCode::NoError => Ok(()),
                refused => Err(Rfc2136Error::Refused(refused)),
            }
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .unwrap_or_else(|_| {
                Err(match sent.load(Ordering::Relaxed) {
                    true => Rfc2136Error::TimedOut,
                    false => Rfc2136Error::Unreachable("timed out".into()),
                })
            })
    }
}

/// Connect to the first of `addresses` that accepts, before `deadline`.
/// Each but the last may take no more than `each`, and leaves those after
/// it an equal share of the time.
async fn connect(
    addresses: &[SocketAddr],
    each: Duration,
    deadline: Instant,
) -> Result<(Connection, BufDnsStreamHandle), Rfc2136Error> {
    let mut failures = Vec::new();
    for (n, &address) in addresses.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        let limit = match u32::try_from(addresses.len() - n) {
            Ok(1) => left,
            Ok(to_try) => each.min(left / to_try),
            Err(_) => each,
        };
        let (connecting, sender) =
            TcpClientStream::new(address, None, Some(limit), TokioRuntimeProvider::new());
        match connecting.await {
            Ok(stream) => return Ok((stream, sender)),
            Err(e) => failures.push(format!("{address}: {e}")),
        }
    }
    Err(Rfc2136Error::Unreachable(failures.join(", ")))
}

/// `server` with the DNS port, unless it names one.
fn with_port(server: &str) -> String {
    let has_port = match server.rsplit_once(':') {
        // A bare IPv6 address has colons and no port.
        Some((host, port)) => {
            port.parse::<u16>().is_ok() && (!host.contains(':') || host.ends_with(']'))
        }
        None => false,
    };
    if has_port {
        server.to_owned()
    } else if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:53")
    } else {
        format!("{server}:53")
    }
}

fn name(text: &str) -> Result<Name, Rfc2136Error> {
    let mut name = Name::from_ascii(text).map_err(|_| Rfc2136Error::Name(text.to_owned()))?;
    name.set_fqdn(true);
    Ok(name)
}

fn backend(source: Rfc2136Error) -> PluginError {
    let (plugin, unchanged) = (PLUGIN, source.changed_nothing());
    let source = Box::new(source);
    match unchanged {
        true => PluginError::Unchanged { plugin, source },
        false => PluginError::Backend { plugin, source },
    }
}

#[async_trait]
impl DnsProvider for Rfc2136 {
    fn name(&self) -> &'static str {
        PLUGIN
    }

    async fn add_txt(&self, ctx: &Ctx, record: &TxtRecord) -> PluginResult<()> {
        self.update(ctx, record, true).await.map_err(backend)
    }

    async fn remove_txt(&self, ctx: &Ctx, record: &TxtRecord) -> PluginResult<()> {
        self.update(ctx, record, false).await.map_err(backend)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_gets_the_dns_port_unless_it_names_one() {
        assert_eq!(with_port("ns1.example.com"), "ns1.example.com:53");
        assert_eq!(with_port("ns1.example.com:5353"), "ns1.example.com:5353");
        assert_eq!(with_port("192.0.2.1"), "192.0.2.1:53");
        assert_eq!(with_port("192.0.2.1:54"), "192.0.2.1:54");
        assert_eq!(with_port("2001:db8::1"), "[2001:db8::1]:53");
        assert_eq!(with_port("[2001:db8::1]"), "[2001:db8::1]:53");
        assert_eq!(with_port("[2001:db8::1]:54"), "[2001:db8::1]:54");
    }

    #[test]
    fn only_full_length_sha2_signatures_are_offered() {
        assert_eq!(
            "hmac-sha256".parse::<KeyAlgorithm>().ok(),
            Some(KeyAlgorithm::HmacSha256)
        );
        assert_eq!(
            "HMAC-SHA512.".parse::<KeyAlgorithm>().ok(),
            Some(KeyAlgorithm::HmacSha512)
        );
        for refused in ["hmac-md5", "hmac-sha1", "hmac-sha256-128", ""] {
            assert!(refused.parse::<KeyAlgorithm>().is_err(), "{refused}");
        }
    }

    #[test]
    fn the_key_never_shows_in_debug_output() {
        let key = b"a-very-secret-key".to_vec();
        let provider = Rfc2136::new(
            "ns1.example.com",
            "rustscale",
            KeyAlgorithm::HmacSha256,
            key,
        )
        .expect("valid");
        let shown = format!("{provider:?}");
        assert!(shown.contains("ns1.example.com:53"), "{shown}");
        assert!(
            !shown.contains("secret") && !shown.contains("97, 45"),
            "{shown}"
        );
    }

    #[test]
    fn an_empty_key_is_refused() {
        let made = Rfc2136::new(
            "ns1.example.com",
            "rustscale",
            KeyAlgorithm::HmacSha256,
            vec![],
        );
        assert!(matches!(made, Err(Rfc2136Error::EmptyKey)));
    }

    #[tokio::test]
    async fn an_update_counts_as_not_made_only_when_that_is_certain() {
        use tokio::io::AsyncReadExt;

        let add_through = async |server: String, limit: Duration| {
            let key = b"key".to_vec();
            let provider =
                Rfc2136::new(&server, "rustscale", KeyAlgorithm::HmacSha256, key).expect("valid");
            let record = TxtRecord {
                zone: "example.com".into(),
                name: "_acme-challenge.laptop.example.com".into(),
                value: "value".into(),
                ttl: Duration::from_secs(60),
            };
            let ctx = Ctx::start(rustscale_plugin_api::RequestId(1)).until(Instant::now() + limit);
            provider.add_txt(&ctx, &record).await.expect_err("fails")
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();

        // The nameserver takes the update and hangs up without a word.
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut update = [0u8; 512];
            assert!(stream.read(&mut update).await.unwrap() > 0);
            drop(stream);
            listener
        });
        let error = add_through(address.clone(), Duration::from_secs(10)).await;
        assert!(matches!(error, PluginError::Backend { .. }), "{error}");
        // It takes the connection and never answers.
        let listener = server.await.unwrap();
        let error = add_through(address.clone(), Duration::from_millis(300)).await;
        assert!(matches!(error, PluginError::Backend { .. }), "{error}");
        // Nobody is there to take it.
        drop(listener);
        let error = add_through(address, Duration::from_secs(10)).await;
        assert!(matches!(error, PluginError::Unchanged { .. }), "{error}");

        assert!(Rfc2136Error::Refused(ResponseCode::Refused).changed_nothing());
        assert!(!Rfc2136Error::Refused(ResponseCode::ServFail).changed_nothing());
    }

    #[tokio::test]
    async fn every_address_of_the_nameserver_is_tried_until_one_accepts() {
        use tokio::net::{TcpListener, TcpSocket, TcpStream};

        let in_ten_seconds = || Instant::now() + Duration::from_secs(10);
        let each = Duration::from_millis(200);
        let any = || "127.0.0.1:0".parse::<SocketAddr>().unwrap();
        let listener = TcpListener::bind(any()).await.unwrap();
        let works = listener.local_addr().unwrap();
        let refuses = {
            let closed = TcpListener::bind(any()).await.unwrap();
            closed.local_addr().unwrap()
        };
        // Its queue of connections is full, so it answers no more of them.
        let full = TcpSocket::new_v4().unwrap();
        full.bind(any()).unwrap();
        let full = full.listen(1).unwrap();
        let silent = full.local_addr().unwrap();
        let mut queued = Vec::new();
        while let Ok(stream) = tokio::time::timeout(each, TcpStream::connect(silent)).await {
            queued.push(stream.unwrap());
        }

        let reached = connect(&[refuses, silent, works], each, in_ten_seconds()).await;
        assert!(reached.is_ok(), "{:?}", reached.err());
        let (_, client) = listener.accept().await.unwrap();
        assert!(client.ip().is_loopback());
        // A short time is shared out, so that the last is still tried.
        let soon = Instant::now() + Duration::from_millis(1500);
        let reached = connect(&[silent, silent, works], CONNECT_TIMEOUT, soon).await;
        assert!(reached.is_ok(), "{:?}", reached.err());
        // The next address is left alone once one has accepted.
        let second = TcpListener::bind(any()).await.unwrap();
        let addresses = [works, second.local_addr().unwrap()];
        assert!(connect(&addresses, each, in_ten_seconds()).await.is_ok());
        assert!(
            tokio::time::timeout(each, second.accept()).await.is_err(),
            "both were connected to"
        );

        let error = connect(&[silent, refuses], each, in_ten_seconds())
            .await
            .err();
        let error = error.expect("nobody answers").to_string();
        for address in [silent, refuses] {
            assert!(error.contains(&address.to_string()), "{error}");
        }
    }

    #[tokio::test]
    async fn a_record_outside_the_zone_is_never_sent() {
        let provider = Rfc2136::new(
            "127.0.0.1:1",
            "rustscale",
            KeyAlgorithm::HmacSha256,
            b"key".to_vec(),
        )
        .expect("valid");
        let record = TxtRecord {
            zone: "example.com".into(),
            name: "_acme-challenge.laptop.example.org".into(),
            value: "value".into(),
            ttl: Duration::from_secs(60),
        };
        let ctx = Ctx::start(rustscale_plugin_api::RequestId(1));
        let error = provider.add_txt(&ctx, &record).await.expect_err("refused");
        assert!(error.to_string().contains("not inside the zone"), "{error}");
    }
}

//! Waits until a TXT record shows on every authoritative nameserver of
//! its zone.
//!
//! A node asks its certificate authority to look for the record as soon
//! as the control server says it is published, and the authority may
//! ask any of the zone's nameservers. Saying so before all of them serve
//! it costs the node a failed attempt.

mod plugin;

pub use plugin::Propagation;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use hickory_net::client::{Client, ClientHandle};
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::tcp::TcpClientStream;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use rustscale_plugin_api::{
    Ctx, DnsPropagation, PluginError, PluginResult, PublicRecord, async_trait,
};

const PLUGIN: &str = "dns-propagation";

/// How long the nameservers are left alone between two rounds of
/// questions, and how long one question may take.
const INTERVAL: Duration = Duration::from_secs(2);

/// Far more than handing a challenge to another zone takes.
const MAX_CNAME_HOPS: usize = 8;

/// How long the wait lasts when the caller sets no deadline.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
pub enum PropagationError {
    #[error("{0:?} is not a domain name")]
    Name(String),
    #[error("{0:?} is not a resolver: give an IP address, with a port unless it is 53")]
    Resolver(String),
    #[error("no resolver is set and /etc/resolv.conf names none")]
    NoResolvers,
    #[error("reading /etc/resolv.conf: {0}")]
    ResolvConf(std::io::Error),
    #[error("no resolver answered for {name}: {last}")]
    Lookup { name: String, last: String },
    #[error("the CNAME chain from {0} does not end")]
    CnameChain(String),
    #[error("no nameservers found for {0}")]
    NoNameservers(String),
    #[error("no address found for the nameserver {0}")]
    NoAddress(String),
    #[error("the record at {name} is not visible yet on {missing}")]
    NotVisible { name: String, missing: String },
}

/// Asks the zone's own nameservers, which it finds through `resolvers`.
#[derive(Debug, Clone)]
pub struct AuthoritativeCheck {
    resolvers: Vec<SocketAddr>,
    /// The port the zone's nameservers are asked on.
    port: u16,
    interval: Duration,
}

impl AuthoritativeCheck {
    /// Find nameservers through `resolvers`: IP addresses, each with a
    /// port unless it is 53.
    pub fn new(resolvers: &[String]) -> Result<Self, PropagationError> {
        let resolvers = resolvers
            .iter()
            .map(|text| parse_resolver(text))
            .collect::<Result<Vec<_>, _>>()?;
        if resolvers.is_empty() {
            return Err(PropagationError::NoResolvers);
        }
        Ok(Self {
            resolvers,
            port: 53,
            interval: INTERVAL,
        })
    }

    /// Find nameservers through the resolvers this machine uses.
    pub fn with_system_resolvers() -> Result<Self, PropagationError> {
        let text =
            std::fs::read_to_string("/etc/resolv.conf").map_err(PropagationError::ResolvConf)?;
        Self::new(&resolv_conf_nameservers(&text))
    }

    /// Ask the zone's nameservers on `port` instead of 53. For tests.
    pub fn nameserver_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Ask one of the resolvers, moving on to the next when one fails.
    async fn resolve(&self, name: &Name, kind: RecordType) -> Result<Answer, PropagationError> {
        let mut last = String::new();
        for resolver in &self.resolvers {
            match ask(*resolver, name, kind, self.interval * 2).await {
                Ok(answer) => return Ok(answer),
                Err(e) => last = format!("{resolver}: {e}"),
            }
        }
        Err(PropagationError::Lookup {
            name: name.to_string(),
            last,
        })
    }

    /// The name the certificate authority ends up asking: `name`, or
    /// the end of the CNAME chain that starts there, as when a challenge
    /// is handed to another zone.
    async fn target(&self, name: Name) -> Result<Name, PropagationError> {
        let start = name.to_string();
        let mut seen = vec![name.clone()];
        let mut name = name;
        loop {
            let answer = self.resolve(&name, RecordType::CNAME).await?;
            let next = answer.records.iter().find_map(|record| match &record.data {
                RData::CNAME(target) if record.name == name => Some(target.0.clone()),
                _ => None,
            });
            let Some(next) = next else {
                return Ok(name);
            };
            if seen.contains(&next) || seen.len() > MAX_CNAME_HOPS {
                return Err(PropagationError::CnameChain(start));
            }
            seen.push(next.clone());
            name = next;
        }
    }

    /// The nameservers of the zone that holds `name`: those of the
    /// closest name at or above it that has any.
    async fn nameservers(&self, name: &Name) -> Result<Vec<Name>, PropagationError> {
        let mut at = name.clone();
        loop {
            let answer = self.resolve(&at, RecordType::NS).await?;
            let found: Vec<Name> = answer
                .records
                .iter()
                .filter_map(|record| match &record.data {
                    RData::NS(ns) if record.name == at => Some(ns.0.clone()),
                    _ => None,
                })
                .collect();
            if !found.is_empty() {
                return Ok(found);
            }
            if at.is_root() {
                return Err(PropagationError::NoNameservers(name.to_string()));
            }
            at = at.base_name();
        }
    }

    async fn addresses(&self, host: &Name) -> Result<Vec<IpAddr>, PropagationError> {
        let mut found = Vec::new();
        for kind in [RecordType::A, RecordType::AAAA] {
            // A host may have addresses of one family only.
            let Ok(answer) = self.resolve(host, kind).await else {
                continue;
            };
            found.extend(
                answer
                    .records
                    .iter()
                    .filter_map(|record| match &record.data {
                        RData::A(a) => Some(IpAddr::V4(a.0)),
                        RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
                        _ => None,
                    }),
            );
        }
        if found.is_empty() {
            return Err(PropagationError::NoAddress(host.to_string()));
        }
        Ok(found)
    }

    /// What the zone's own nameservers serve at `name`, from the first
    /// of them that answers every question.
    async fn held(&self, name: &str) -> Result<Vec<PublicRecord>, PropagationError> {
        let name = parse_name(name)?;
        let mut last = String::new();
        for host in self.nameservers(&name).await? {
            // The next nameserver may answer where this one cannot be
            // found.
            let addresses = match self.addresses(&host).await {
                Ok(addresses) => addresses,
                Err(e) => {
                    last = e.to_string();
                    continue;
                }
            };
            for address in addresses {
                let server = SocketAddr::new(address, self.port);
                match self.held_on(server, &name).await {
                    Ok(records) => return Ok(records),
                    Err(e) => last = format!("{server}: {e}"),
                }
            }
        }
        Err(PropagationError::Lookup {
            name: name.to_string(),
            last,
        })
    }

    async fn held_on(&self, server: SocketAddr, name: &Name) -> Result<Vec<PublicRecord>, String> {
        let mut held = Vec::new();
        let mut exists = false;
        for kind in HELD_TYPES {
            let answer = ask(server, name, kind, self.interval * 2).await?;
            exists |= answer.exists;
            for record in public_records(&answer.records, name) {
                if !held.contains(&record) {
                    held.push(record);
                }
            }
        }
        // A name that holds none of these and still exists has other
        // records, or names below it.
        if held.is_empty() && exists {
            held.push(PublicRecord::Exists);
        }
        Ok(held)
    }

    async fn wait(
        &self,
        name: &str,
        value: &str,
        deadline: Instant,
    ) -> Result<(), PropagationError> {
        let name = self.target(parse_name(name)?).await?;
        let mut pending: BTreeMap<Name, Vec<IpAddr>> = BTreeMap::new();
        let mut unreachable = None;
        for host in self.nameservers(&name).await? {
            // A nameserver nobody can find an address for cannot be
            // asked by a certificate authority either, so the others
            // are enough.
            match self.addresses(&host).await {
                Ok(addresses) => {
                    pending.insert(host, addresses);
                }
                Err(e) => {
                    tracing::warn!(nameserver = %host, error = %e, "leaving out a nameserver");
                    unreachable = Some(e);
                }
            }
        }
        if let (true, Some(e)) = (pending.is_empty(), unreachable) {
            return Err(e);
        }
        loop {
            // Every address is asked at once, so one that stays silent
            // holds a round up by one question at most.
            let mut questions = Vec::new();
            for (host, addresses) in &pending {
                for address in addresses {
                    let server = SocketAddr::new(*address, self.port);
                    let name = &name;
                    questions.push(async move {
                        let answer = ask(server, name, RecordType::TXT, self.interval).await;
                        let has = answer.is_ok_and(|answer| has_txt(&answer.records, name, value));
                        (host.clone(), has)
                    });
                }
            }
            // A nameserver counts once any of its addresses has the
            // value: this machine may have no route to one family.
            let seen: Vec<Name> = join_all(questions)
                .await
                .into_iter()
                .filter_map(|(host, has)| has.then_some(host))
                .collect();
            for host in seen {
                tracing::debug!(name = %name, nameserver = %host, "record visible");
                pending.remove(&host);
            }
            if pending.is_empty() {
                return Ok(());
            }
            if Instant::now() + self.interval >= deadline {
                let missing: Vec<String> = pending.keys().map(Name::to_string).collect();
                return Err(PropagationError::NotVisible {
                    name: name.to_string(),
                    missing: missing.join(", "),
                });
            }
            tokio::time::sleep(self.interval).await;
        }
    }
}

struct Answer {
    records: Vec<Record>,
    /// Whether anything exists at the name or below it: false only when
    /// the server said the name does not exist.
    exists: bool,
}

/// Ask `server` one question over TCP. An answer that says the name
/// does not exist is an answer, with no records.
async fn ask(
    server: SocketAddr,
    name: &Name,
    kind: RecordType,
    timeout: Duration,
) -> Result<Answer, String> {
    let exchange = async {
        let (connecting, sender) =
            TcpClientStream::new(server, None, Some(timeout), TokioRuntimeProvider::new());
        let stream = connecting.await.map_err(|e| e.to_string())?;
        let (mut client, background) =
            Client::<TokioRuntimeProvider>::with_timeout(stream, sender, timeout);
        let background = tokio::spawn(background);
        let answer = client.query(name.clone(), DNSClass::IN, kind).await;
        background.abort();
        let answer = answer.map_err(|e| e.to_string())?;
        match answer.metadata.response_code {
            code @ (ResponseCode::NoError | ResponseCode::NXDomain) => Ok(Answer {
                records: answer.answers.clone(),
                exists: code == ResponseCode::NoError,
            }),
            other => Err(other.to_string()),
        }
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .unwrap_or_else(|_| Err("no answer in time".into()))
}

/// The questions that tell whether a name is a host, an alias or a
/// mail domain already.
const HELD_TYPES: [RecordType; 4] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::MX,
];

/// The records of an answer that are at `name` itself. An alias is
/// answered with the records of its target too, which are not.
fn public_records(records: &[Record], name: &Name) -> Vec<PublicRecord> {
    records
        .iter()
        .filter(|record| record.name == *name)
        .map(|record| match &record.data {
            RData::A(a) => PublicRecord::Address(IpAddr::V4(a.0)),
            RData::AAAA(aaaa) => PublicRecord::Address(IpAddr::V6(aaaa.0)),
            other => PublicRecord::Other(other.record_type().to_string()),
        })
        .collect()
}

/// Whether `records` hold a TXT record at `name` whose text is `value`.
fn has_txt(records: &[Record], name: &Name, value: &str) -> bool {
    records.iter().any(|record| match &record.data {
        RData::TXT(txt) if record.name == *name => {
            // A long text is split into strings that read as one.
            txt.txt_data.concat() == value.as_bytes()
        }
        _ => false,
    })
}

fn parse_name(text: &str) -> Result<Name, PropagationError> {
    let mut name = Name::from_ascii(text).map_err(|_| PropagationError::Name(text.to_owned()))?;
    name.set_fqdn(true);
    Ok(name)
}

fn parse_resolver(text: &str) -> Result<SocketAddr, PropagationError> {
    if let Ok(address) = text.parse::<IpAddr>() {
        return Ok(SocketAddr::new(address, 53));
    }
    text.parse::<SocketAddr>()
        .map_err(|_| PropagationError::Resolver(text.to_owned()))
}

/// The addresses after `nameserver` in a resolv.conf.
fn resolv_conf_nameservers(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver")).then(|| words.next())?
        })
        // An address may name the interface it is on, which only
        // matters for link-local ones this cannot reach anyway.
        .filter(|address| !address.contains('%'))
        .map(str::to_owned)
        .collect()
}

#[async_trait]
impl DnsPropagation for AuthoritativeCheck {
    async fn wait_for_txt(&self, ctx: &Ctx, name: &str, value: &str) -> PluginResult<()> {
        let deadline = ctx
            .deadline()
            .unwrap_or_else(|| Instant::now() + DEFAULT_TIMEOUT);
        self.wait(name, value, deadline)
            .await
            .map_err(|source| PluginError::Backend {
                plugin: PLUGIN,
                source: Box::new(source),
            })
    }

    async fn records_at(&self, _: &Ctx, name: &str) -> PluginResult<Vec<PublicRecord>> {
        self.held(name)
            .await
            .map_err(|source| PluginError::Backend {
                plugin: PLUGIN,
                source: Box::new(source),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolvers_are_ip_addresses_with_an_optional_port() {
        let parsed = |text: &str| parse_resolver(text).map(|a| a.to_string()).ok();
        assert_eq!(parsed("9.9.9.9").as_deref(), Some("9.9.9.9:53"));
        assert_eq!(parsed("9.9.9.9:5353").as_deref(), Some("9.9.9.9:5353"));
        assert_eq!(parsed("2620:fe::fe").as_deref(), Some("[2620:fe::fe]:53"));
        assert_eq!(
            parsed("[2620:fe::fe]:54").as_deref(),
            Some("[2620:fe::fe]:54")
        );
        assert_eq!(parsed("dns.example.com"), None);
        assert!(matches!(
            AuthoritativeCheck::new(&[]),
            Err(PropagationError::NoResolvers)
        ));
    }

    #[test]
    fn the_systems_resolvers_are_read_from_resolv_conf() {
        let text = "# made by hand\nsearch example.com\nnameserver 192.0.2.1\n\
                    nameserver  2001:db8::1 \nnameserver fe80::1%eth0\noptions edns0\n";
        assert_eq!(resolv_conf_nameservers(text), ["192.0.2.1", "2001:db8::1"]);
    }

    #[test]
    fn a_value_is_found_only_at_its_own_name_and_whole() {
        let name = parse_name("_acme-challenge.laptop.example.com").expect("valid");
        let other = parse_name("_acme-challenge.phone.example.com").expect("valid");
        let txt = |name: &Name, parts: &[&str]| {
            let data = hickory_proto::rr::rdata::TXT::try_new(
                parts.iter().map(|part| part.as_bytes().to_vec()),
            )
            .expect("valid");
            Record::from_rdata(name.clone(), 60, RData::TXT(data))
        };
        assert!(has_txt(&[txt(&name, &["abc"])], &name, "abc"));
        assert!(has_txt(
            &[txt(&name, &["old"]), txt(&name, &["abc"])],
            &name,
            "abc"
        ));
        assert!(has_txt(&[txt(&name, &["ab", "c"])], &name, "abc"));
        assert!(!has_txt(&[txt(&name, &["abcd"])], &name, "abc"));
        assert!(!has_txt(&[txt(&other, &["abc"])], &name, "abc"));
        assert!(!has_txt(&[], &name, "abc"));
    }

    #[test]
    fn a_names_own_records_are_told_from_those_of_an_alias_target() {
        use hickory_proto::rr::rdata::{A, CNAME};
        let name = parse_name("www.example.com").expect("valid");
        let target = parse_name("host.example.net").expect("valid");
        let address =
            |name: &Name| Record::from_rdata(name.clone(), 60, RData::A(A::new(192, 0, 2, 80)));
        assert_eq!(
            public_records(&[address(&name)], &name),
            [PublicRecord::Address("192.0.2.80".parse().expect("valid"))]
        );
        // What an alias's answer holds: the alias, then its target's
        // address.
        let alias = Record::from_rdata(name.clone(), 60, RData::CNAME(CNAME(target.clone())));
        assert_eq!(
            public_records(&[alias, address(&target)], &name),
            [PublicRecord::Other("CNAME".into())]
        );
        assert!(public_records(&[], &name).is_empty());
    }
}

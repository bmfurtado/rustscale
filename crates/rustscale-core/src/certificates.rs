//! Certificates for nodes: which name a node may get one for, and the
//! DNS records that prove it holds that name.
//!
//! A node gets its certificate from a certificate authority itself
//! (`tailscale cert`). To prove it holds its name it has to show a value
//! the authority picked in a TXT record at `_acme-challenge.<name>`, and
//! it asks the control server to publish that record. See
//! `docs/decisions/0018-node-certificates.md`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustscale_plugin_api::{Ctx, DnsProvider, PluginError, PublicRecord, TxtRecord};
use rustscale_types::{MachineKey, Node, NodeId, NodeKey};
use tokio::time::Instant;

use crate::{CoreConfig, CoreError, CoreResult, DnsRecord, Tailnet, dns};

/// What goes in front of a certificate's name to make the name of the
/// record that proves it.
pub const ACME_CHALLENGE_PREFIX: &str = "_acme-challenge.";

/// The longest a domain name can be written, without the trailing dot.
const MAX_NAME: usize = 253;

/// How long resolvers may keep a published record.
const CHALLENGE_TTL: Duration = Duration::from_secs(60);

/// How long a value stays published after it was last asked for. It
/// outlasts both checks of a wildcard certificate and the authority's
/// retries. A node that tries again sends the same value, which starts
/// the time over.
const CHALLENGE_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// How many values a node can have published at once: a wildcard
/// certificate needs two, and it may be asked for while a plain one is.
/// The limit is per node and not per name, because a node gets a new
/// name by changing its hostname.
const MAX_CHALLENGES_PER_NODE: usize = 4;

/// How long the DNS provider gets for one change.
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a change that is under way at shutdown still gets. Those that
/// take back the published records wait for it, and the server has only a
/// few seconds for all of them.
const PROVIDER_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// How long after a node is answered the authority may still take to
/// look the record up for the first time.
const AUTHORITY_LOOKUP_DELAY: Duration = Duration::from_secs(5);

/// How certificates for nodes are set up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateSettings {
    /// The public DNS zone the records go into: the base domain, or a
    /// zone that contains it. Lower case, without a trailing dot.
    pub zone: String,
    /// How long a node is kept waiting for a record to show up on the
    /// zone's nameservers. Zero answers as soon as the provider has
    /// taken the record.
    pub propagation_timeout: Duration,
}

/// Why a node's record was not published.
#[derive(Debug, thiserror::Error)]
pub enum ChallengeError {
    #[error("HTTPS certificates are not enabled on this server")]
    NotEnabled,
    #[error("node not found")]
    NoSuchNode,
    #[error("node key has expired")]
    Expired,
    #[error("node has no certificate name")]
    NoCertificateName,
    #[error("only TXT records are supported")]
    NotTxt,
    #[error("name is not the ACME challenge of this node's certificate")]
    WrongName,
    #[error("value is not an ACME DNS-01 challenge")]
    BadValue,
    #[error("this node's name is already in use in the public DNS")]
    NameInUse,
    /// What the name holds could not be found out, so it is not given.
    #[error("could not check this node's name in the public DNS, try again")]
    NameUnchecked(#[source] PluginError),
    #[error("too many pending certificate challenges, try again later")]
    TooMany,
    #[error("the server is shutting down, try again later")]
    ShuttingDown,
    /// The provider's own words are for the log, not for the node.
    #[error("the DNS provider could not create the record")]
    Provider(#[source] PluginError),
    #[error("the DNS record is not visible on all nameservers yet, try again")]
    NotPropagated(#[source] PluginError),
    #[error(transparent)]
    Core(#[from] CoreError),
}

/// The name `node` may get a certificate for: its own full name, exactly
/// as its client knows it. `None` when certificates are off or the node
/// is not to have one.
pub(crate) fn cert_domain(
    node: &Node,
    config: &CoreConfig,
    magic_dns: bool,
    has_provider: bool,
    extra_records: &[DnsRecord],
) -> Option<String> {
    // A device that waits for an administrator's approval is not part of
    // the tailnet yet, and picked its own name.
    if !has_provider || !magic_dns || !node.approved {
        return None;
    }
    config.certificates.as_ref()?;
    let domain = dns::fqdn(node, &config.base_domain);
    // DNS does not tell upper case from lower, so two names that differ
    // by case alone would share one record.
    if domain != domain.to_lowercase() || ACME_CHALLENGE_PREFIX.len() + domain.len() > MAX_NAME {
        return None;
    }
    // A device picks its hostname, so it must not get a certificate for
    // a name the administrator gave to a service. A wildcard certificate
    // is proven by the same record as the plain one, so the names below
    // the node's count too.
    let below = format!(".{domain}");
    let taken = extra_records
        .iter()
        .any(|record| record.name == domain || record.name.ends_with(&below));
    (!taken).then_some(domain)
}

/// Whether `value` looks like what ACME puts in the record: the SHA-256
/// of the key authorization in unpadded URL-safe base64 (RFC 8555,
/// section 8.4).
fn is_challenge_value(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

type Key = (String, String);

#[derive(Debug)]
struct Published {
    /// The node the value counts against.
    owner: NodeId,
    record: TxtRecord,
    /// Moved on by every use. The task that removes the value sleeps
    /// until then and looks again.
    expires: Instant,
    /// When a node was, or will be, answered for this value.
    shown_at: Option<Instant>,
}

/// A value the provider failed to publish without saying that it changed
/// nothing. It was taken back at once, but an update that is only late can
/// still arrive after that, so it is taken back again later.
#[derive(Debug)]
struct Uncertain {
    /// The node the value counts against.
    owner: NodeId,
    record: TxtRecord,
    until: Instant,
}

#[derive(Debug, Default)]
struct State {
    values: HashMap<Key, Published>,
    uncertain: HashMap<Key, Uncertain>,
    /// How many requests of each node are waiting for a record to be
    /// published and to show up, so that repeated requests cannot pile
    /// up provider calls and DNS lookups.
    waiting: HashMap<NodeId, usize>,
    /// Names at which a value of this server's may still be in the zone:
    /// the provider failed to remove it. Such a value makes its node's
    /// name exist, which must not be taken for someone else's doing.
    left: HashSet<String>,
    /// Records that a change given up at shutdown may have left in the
    /// zone, for [`Tailnet::close_challenges`] to remove.
    given_up: Vec<TxtRecord>,
    /// Set at shutdown. Clients' connections outlive the listener, so
    /// requests still come in.
    closed: bool,
}

/// The records published for nodes. Nothing is stored: after a crash a
/// few random TXT values stay in the zone, which prove nothing once the
/// authority has used them.
#[derive(Debug, Default)]
pub(crate) struct Challenges {
    state: Mutex<State>,
    /// Held across every call to the provider. Providers that change a
    /// name by reading it and writing it back lose a value when two
    /// changes overlap, and the changes can come from different nodes,
    /// when one takes a name another just gave up. Certificates are
    /// rare, so one lock for every name is enough.
    provider: tokio::sync::Mutex<()>,
    /// When shutdown began.
    closing: tokio::sync::watch::Sender<Option<Instant>>,
}

impl Challenges {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Comes back [`PROVIDER_SHUTDOWN_GRACE`] after shutdown began.
    async fn out_of_time(&self) {
        let began = match self.closing.subscribe().wait_for(Option::is_some).await {
            Ok(began) => *began,
            Err(_) => None,
        };
        match began {
            Some(began) => tokio::time::sleep_until(began + PROVIDER_SHUTDOWN_GRACE).await,
            None => std::future::pending().await,
        }
    }
}

/// Counts a request as waiting for as long as it lives, from before
/// the provider is called, also when the client hangs up and the
/// request is dropped halfway.
struct Waiting<'a> {
    challenges: &'a Challenges,
    owner: NodeId,
}

impl<'a> Waiting<'a> {
    /// Take one of `owner`'s places, if it has one left.
    fn new(challenges: &'a Challenges, owner: NodeId) -> Result<Self, ChallengeError> {
        let mut state = challenges.state();
        if state.closed {
            return Err(ChallengeError::ShuttingDown);
        }
        let count = state.waiting.entry(owner).or_default();
        if *count >= MAX_CHALLENGES_PER_NODE {
            return Err(ChallengeError::TooMany);
        }
        *count += 1;
        Ok(Self { challenges, owner })
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let mut state = self.challenges.state();
        if let Some(count) = state.waiting.get_mut(&self.owner) {
            *count -= 1;
            if *count == 0 {
                state.waiting.remove(&self.owner);
            }
        }
    }
}

impl Tailnet {
    /// What it takes for nodes to get certificates, if the server has it.
    /// It takes MagicDNS too, which [`cert_domain`] looks at.
    fn certificates(&self) -> Option<(&CertificateSettings, &Arc<dyn DnsProvider>)> {
        let settings = self.inner.config.certificates.as_ref()?;
        let provider = self.plugins.dns.as_ref()?;
        self.can_publish().then_some((settings, provider))
    }

    /// Whether the plugins certificates need are there: one that writes
    /// records, and one that looks at the public DNS, without which a
    /// node's name cannot be told from a name in use.
    pub(crate) fn can_publish(&self) -> bool {
        self.plugins.dns.is_some() && self.plugins.dns_propagation.is_some()
    }

    /// The name `node` may get a certificate for, if any.
    pub async fn cert_domain(&self, node: &Node) -> CoreResult<Option<String>> {
        Ok(cert_domain(
            node,
            &self.inner.config,
            self.snapshot().await?.dns.magic_dns,
            self.can_publish(),
            &self.extra_records(),
        ))
    }

    /// A context for one call to the DNS provider or one wait for the
    /// zone's nameservers, which take longer than an operation on the
    /// store may.
    fn dns_ctx(&self, timeout: Duration) -> Ctx {
        let ctx = Ctx::start(self.ctx().request());
        match Instant::now().into_std().checked_add(timeout) {
            Some(deadline) => ctx.until(deadline),
            None => ctx,
        }
    }

    /// Publish the record a node asks for, and return once the world can
    /// see it. The node is the one `node_key` names on the machine that
    /// authenticated the session, and the only record it may ask for is
    /// the TXT record that proves its own certificate name.
    ///
    /// A node's client passes on any name and value a local program
    /// gives it, so these checks are what keeps a node from writing
    /// records of its choosing into the administrator's zone.
    pub async fn publish_challenge(
        &self,
        machine_key: &MachineKey,
        node_key: &NodeKey,
        name: &str,
        record_type: &str,
        value: &str,
    ) -> Result<(), ChallengeError> {
        let Some((settings, _)) = self.certificates() else {
            return Err(ChallengeError::NotEnabled);
        };
        if !self.dns_settings().await?.magic_dns {
            return Err(ChallengeError::NotEnabled);
        }
        let node = self
            .node_for_session(machine_key, node_key)
            .await?
            .ok_or(ChallengeError::NoSuchNode)?;
        if crate::key_expired(&node, self.ctx().now()) {
            return Err(ChallengeError::Expired);
        }
        let domain = self
            .cert_domain(&node)
            .await?
            .ok_or(ChallengeError::NoCertificateName)?;
        if record_type != "TXT" {
            return Err(ChallengeError::NotTxt);
        }
        // The client builds the name from the one it was told, so it
        // matches to the letter. Comparing loosely would let letters
        // that merely look alike through.
        let expected = format!("{ACME_CHALLENGE_PREFIX}{domain}");
        if name != expected {
            return Err(ChallengeError::WrongName);
        }
        if !is_challenge_value(value) {
            return Err(ChallengeError::BadValue);
        }

        let key: Key = (expected, value.to_owned());
        // A value outlives the wait for it, or it would be removed while
        // a node still waits on it.
        let lifetime = CHALLENGE_LIFETIME + settings.propagation_timeout;
        // The change at the provider runs to its end even if the client
        // hangs up, or a record could be created that nothing knows of
        // and nothing removes.
        //
        // The request takes its place among the node's waiting ones
        // before that, and gives it back wherever it ends, also when
        // the client hangs up while the provider is still at work.
        let challenges = &self.inner.challenges;
        let _waiting = Waiting::new(challenges, node.id)?;
        // A value of this server's own below the name makes the name
        // exist, which then says nothing about anyone else.
        let ours = {
            let state = challenges.state();
            let mut known = state.values.keys().chain(state.uncertain.keys());
            state.left.contains(&key.0) || known.any(|k| k.0 == key.0)
        };
        self.refuse_name_in_use(&domain, ours).await?;
        let adding = tokio::spawn({
            let tailnet = self.clone();
            let key = key.clone();
            let owner = node.id;
            async move { tailnet.add_challenge(owner, key, lifetime).await }
        });
        match adding.await {
            Ok(added) => added?,
            Err(_) => return Err(ChallengeError::ShuttingDown),
        }
        if !settings.propagation_timeout.is_zero()
            && let Some(propagation) = &self.plugins.dns_propagation
        {
            let ctx = self.dns_ctx(settings.propagation_timeout);
            let wait = propagation.wait_for_txt(&ctx, &key.0, &key.1);
            match tokio::time::timeout(settings.propagation_timeout, wait).await {
                Ok(Ok(())) => {}
                // The value stays until its time is up. Removing it at
                // once would let a client that gives up and asks again
                // in a loop make the server call the provider without
                // end.
                Ok(Err(e)) => return Err(ChallengeError::NotPropagated(e)),
                Err(_) => {
                    return Err(ChallengeError::NotPropagated(PluginError::Invalid(
                        "timed out".into(),
                    )));
                }
            }
        }
        tokio::time::sleep_until(self.show_challenge(&key)).await;

        // From here the authority has the value's whole lifetime to
        // check it.
        if let Some(published) = challenges.state().values.get_mut(&key) {
            published.expires = Instant::now() + lifetime;
        }
        tracing::debug!(node = node.id.0, name = %key.0, "certificate challenge published");
        Ok(())
    }

    /// Refuse `domain` when the public DNS already holds something at
    /// it, or exists there because of names below it. Below it too,
    /// because the record that proves a name also proves the wildcard
    /// for every name under it.
    ///
    /// A node picks its hostname. Where the base domain is shared with
    /// other hosts, a node named `www` would otherwise get a certificate
    /// the whole world trusts for the web server of that name.
    ///
    /// Any record at the name refuses, also an address of the tailnet's
    /// own that an administrator put there: a name that holds records
    /// hides from this question whether there are names below it.
    ///
    /// `ours` says that this server has a challenge published below the
    /// name, so that the name's mere existence is its own doing.
    async fn refuse_name_in_use(&self, domain: &str, ours: bool) -> Result<(), ChallengeError> {
        let Some(public) = &self.plugins.dns_propagation else {
            return Err(ChallengeError::NotEnabled);
        };
        let ctx = self.dns_ctx(PROVIDER_TIMEOUT);
        let records = tokio::time::timeout(PROVIDER_TIMEOUT, public.records_at(&ctx, domain))
            .await
            .unwrap_or_else(|_| Err(PluginError::Invalid("timed out".into())))
            .map_err(ChallengeError::NameUnchecked)?;
        let foreign = records.iter().find(|record| match record {
            PublicRecord::Address(_) | PublicRecord::Other(_) => true,
            PublicRecord::Exists => !ours,
        });
        if let Some(record) = foreign {
            tracing::warn!(
                name = domain,
                ?record,
                "refusing a certificate challenge: the name is in use in the public DNS"
            );
            return Err(ChallengeError::NameInUse);
        }
        Ok(())
    }

    /// Publish `key` for `owner` unless it already is.
    async fn add_challenge(
        &self,
        owner: NodeId,
        key: Key,
        lifetime: Duration,
    ) -> Result<(), ChallengeError> {
        let Some((settings, provider)) = self.certificates() else {
            return Err(ChallengeError::NotEnabled);
        };
        let challenges = &self.inner.challenges;
        let _changing = challenges.provider.lock().await;
        {
            let mut state = challenges.state();
            if state.closed {
                return Err(ChallengeError::ShuttingDown);
            }
            // A node that sends a value another node published, for a
            // name it has taken over, keeps that value alive, so the
            // value moves to its count.
            let published = state.values.iter().map(|(key, v)| (key, v.owner));
            let uncertain = state.uncertain.iter().map(|(key, v)| (key, v.owner));
            let held: Vec<&Key> = published
                .chain(uncertain)
                .filter_map(|(key, of)| (of == owner).then_some(key))
                .collect();
            let own = held.contains(&&key);
            let held = held.len();
            if !own && held >= MAX_CHALLENGES_PER_NODE {
                return Err(ChallengeError::TooMany);
            }
            if let Some(published) = state.values.get_mut(&key) {
                published.owner = owner;
                published.expires = Instant::now() + lifetime;
                return Ok(());
            }
        }

        let record = TxtRecord {
            zone: settings.zone.clone(),
            name: key.0.clone(),
            value: key.1.clone(),
            ttl: CHALLENGE_TTL,
        };
        let ctx = self.dns_ctx(PROVIDER_TIMEOUT);
        let added = tokio::select! {
            added = tokio::time::timeout(PROVIDER_TIMEOUT, provider.add_txt(&ctx, &record)) => {
                added.unwrap_or_else(|_| Err(PluginError::Invalid("timed out".into())))
            }
            () = challenges.out_of_time() => {
                Err(PluginError::Invalid("given up for the shutdown".into()))
            }
        };
        if let Err(e) = added {
            tracing::warn!(name = %record.name, error = %e, "publishing a certificate challenge");
            if !matches!(e, PluginError::Unchanged { .. }) {
                // The record may be there all the same.
                let uncertain = Uncertain {
                    owner,
                    record: record.clone(),
                    until: Instant::now() + CHALLENGE_LIFETIME,
                };
                let before = challenges.state().uncertain.insert(key.clone(), uncertain);
                if before.is_none() {
                    tokio::spawn(self.clone().remove_uncertain_again(key));
                }
                self.remove_unless_closing(&record).await;
            }
            return Err(ChallengeError::Provider(e));
        }

        let mut state = challenges.state();
        state.uncertain.remove(&key);
        state.values.insert(
            key.clone(),
            Published {
                owner,
                record,
                expires: Instant::now() + lifetime,
                shown_at: None,
            },
        );
        drop(state);
        tokio::spawn(self.clone().remove_challenge_when_unused(key));
        Ok(())
    }

    /// When a node may be answered for `key`, which is then taken as the
    /// moment it was.
    ///
    /// The node asks the authority to look right away, and the
    /// authority's resolvers keep what they find at a name for the
    /// record's lifetime. A resolver that looked the name up for an
    /// earlier value, such as the first of a wildcard certificate's two,
    /// would not see a new one, so a new value is held back until what
    /// the earlier one left in resolvers has run out. The hold counts
    /// from every other value at the name, so sending a value again
    /// cannot cut its own hold short.
    fn show_challenge(&self, key: &Key) -> Instant {
        let mut state = self.inner.challenges.state();
        let mut at = Instant::now();
        for (other, published) in &state.values {
            let Some(shown_at) = published.shown_at else {
                continue;
            };
            let forgotten = shown_at + CHALLENGE_TTL + AUTHORITY_LOOKUP_DELAY;
            if other.0 == key.0 && other != key && forgotten > at {
                at = forgotten;
            }
        }
        if let Some(published) = state.values.get_mut(key) {
            published.shown_at = Some(at);
        }
        at
    }

    /// Remove `key` once nobody has asked for it for its lifetime.
    async fn remove_challenge_when_unused(self, key: Key) {
        loop {
            let expires = match self.inner.challenges.state().values.get(&key) {
                Some(published) => published.expires,
                None => return,
            };
            tokio::time::sleep_until(expires).await;
            let _changing = self.inner.challenges.provider.lock().await;
            let due = {
                let mut state = self.inner.challenges.state();
                match state.values.get(&key) {
                    None => return,
                    Some(published) if published.expires > Instant::now() => None,
                    Some(_) => state.values.remove(&key),
                }
            };
            if let Some(published) = due {
                self.remove_unless_closing(&published.record).await;
                return;
            }
        }
    }

    /// Remove `key` again, long after the provider failed to publish it,
    /// and forget it.
    async fn remove_uncertain_again(self, key: Key) {
        let challenges = &self.inner.challenges;
        loop {
            let until = match challenges.state().uncertain.get(&key) {
                Some(uncertain) => uncertain.until,
                None => return,
            };
            tokio::time::sleep_until(until).await;
            let _changing = challenges.provider.lock().await;
            let record = match challenges.state().uncertain.get(&key) {
                None => return,
                Some(uncertain) if uncertain.until > Instant::now() => continue,
                Some(uncertain) => uncertain.record.clone(),
            };
            self.remove_unless_closing(&record).await;
            // Not before, or a request that comes in while the record is
            // still there would find the name in use.
            challenges.state().uncertain.remove(&key);
            return;
        }
    }

    /// [`remove_record`](Self::remove_record), left to
    /// [`close_challenges`](Self::close_challenges) if shutdown comes in
    /// between. The caller holds the provider lock.
    async fn remove_unless_closing(&self, record: &TxtRecord) {
        let challenges = &self.inner.challenges;
        tokio::select! {
            // First, so that no removal is begun when the time is up.
            biased;
            () = challenges.out_of_time() => {
                challenges.state().given_up.push(record.clone());
            }
            () = self.remove_record(record) => {}
        }
    }

    /// Take one value out of the zone. Only ever a value this server
    /// put there: removing by name alone would take the administrator's
    /// own records with it.
    async fn remove_record(&self, record: &TxtRecord) {
        let Some(provider) = &self.plugins.dns else {
            return;
        };
        let ctx = self.dns_ctx(PROVIDER_TIMEOUT);
        let removed = tokio::time::timeout(PROVIDER_TIMEOUT, provider.remove_txt(&ctx, record));
        let removed = removed
            .await
            .unwrap_or_else(|_| Err(PluginError::Invalid("timed out".into())));
        if let Err(e) = removed {
            tracing::warn!(name = %record.name, error = %e,
                "a certificate challenge could not be removed and may stay in the DNS zone; \
                 it is of no use to anyone and can be deleted there");
            let mut state = self.inner.challenges.state();
            state.left.insert(record.name.clone());
        }
    }

    /// Remove every published record and refuse new ones. For shutdown.
    pub async fn close_challenges(&self) {
        // Before waiting for the provider, so that the requests that wait
        // for it too give up instead of publishing more.
        self.inner.challenges.state().closed = true;
        self.inner
            .challenges
            .closing
            .send_replace(Some(Instant::now()));
        let _changing = self.inner.challenges.provider.lock().await;
        let records: Vec<TxtRecord> = {
            let mut state = self.inner.challenges.state();
            let state = &mut *state;
            let published = state.values.drain().map(|(_, published)| published.record);
            let mut records: Vec<TxtRecord> = published.chain(state.given_up.drain(..)).collect();
            // Last, because these were taken back once already.
            for (_, uncertain) in state.uncertain.drain() {
                if !records.contains(&uncertain.record) {
                    records.push(uncertain.record);
                }
            }
            records
        };
        for record in records {
            self.remove_record(&record).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::SystemTime;

    use rustscale_plugin_api::{
        AuthDecision, AuthProvider, DnsPropagation, Grant, PluginResult, RegistrationRequest,
        StateCtx, StoreOps, async_trait,
    };
    use rustscale_store_memory::MemoryStore;
    use rustscale_types::Actor;

    use super::*;
    use crate::{Plugins, RegisterInput, RegisterOutcome};

    #[derive(Debug)]
    struct AnyKey(Grant);

    #[async_trait]
    impl AuthProvider for AnyKey {
        fn name(&self) -> &'static str {
            "test-key"
        }

        async fn authenticate(
            &self,
            _: &StateCtx<'_>,
            _: &RegistrationRequest,
        ) -> PluginResult<AuthDecision> {
            Ok(AuthDecision::Authorized(self.0.clone()))
        }
    }

    /// A zone kept in memory, with a record of every change asked of it.
    #[derive(Debug, Default)]
    struct Zone {
        records: Mutex<Vec<TxtRecord>>,
        changes: Mutex<Vec<String>>,
        failing: AtomicBool,
        /// Adds records and then fails, as when the answer is lost.
        losing_answers: AtomicBool,
        /// Refuses to remove records.
        keeping: AtomicBool,
        /// Never answers when asked to remove a record.
        hanging: AtomicBool,
        /// Takes ten seconds over every record it adds.
        slow: AtomicBool,
    }

    impl Zone {
        fn values_at(&self, name: &str) -> Vec<String> {
            let records = self.records.lock().unwrap();
            let mut values: Vec<String> = records
                .iter()
                .filter(|record| record.name == name)
                .map(|record| record.value.clone())
                .collect();
            values.sort();
            values
        }

        fn changes(&self) -> Vec<String> {
            self.changes.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl DnsProvider for Zone {
        fn name(&self) -> &'static str {
            "test-zone"
        }

        async fn add_txt(&self, _: &Ctx, record: &TxtRecord) -> PluginResult<()> {
            if self.slow.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            if self.failing.load(Ordering::Relaxed) {
                return Err(PluginError::Unchanged {
                    plugin: "test-zone",
                    source: "account 1234 is locked".into(),
                });
            }
            self.changes
                .lock()
                .unwrap()
                .push(format!("add {}", &record.value[..1]));
            self.records.lock().unwrap().push(record.clone());
            if self.losing_answers.load(Ordering::Relaxed) {
                return Err(PluginError::Invalid("the answer was lost".into()));
            }
            Ok(())
        }

        async fn remove_txt(&self, _: &Ctx, record: &TxtRecord) -> PluginResult<()> {
            if self.hanging.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            if self.keeping.load(Ordering::Relaxed) {
                return Err(PluginError::Invalid("ns1.example.com is down".into()));
            }
            self.changes
                .lock()
                .unwrap()
                .push(format!("remove {}", &record.value[..1]));
            self.records.lock().unwrap().retain(|held| held != record);
            Ok(())
        }
    }

    /// Nameservers that show a record after a delay, or never.
    #[derive(Debug)]
    struct Slow(Option<Duration>);

    /// The public DNS as the zone's nameservers show it: a name exists
    /// once a challenge is published below it.
    #[derive(Debug)]
    struct Mirror(Arc<Zone>, Mutex<Vec<PublicRecord>>);

    #[async_trait]
    impl DnsPropagation for Mirror {
        async fn wait_for_txt(&self, _: &Ctx, _: &str, _: &str) -> PluginResult<()> {
            Ok(())
        }

        async fn records_at(&self, _: &Ctx, name: &str) -> PluginResult<Vec<PublicRecord>> {
            let below = format!("{ACME_CHALLENGE_PREFIX}{name}");
            let held = self.1.lock().unwrap().clone();
            if !held.is_empty() {
                return Ok(held);
            }
            let exists = !self.0.values_at(&below).is_empty();
            Ok(exists.then_some(PublicRecord::Exists).into_iter().collect())
        }
    }

    /// A public DNS that holds records at every name asked about, or
    /// cannot be asked.
    #[derive(Debug)]
    struct Holding(Option<Vec<PublicRecord>>);

    #[async_trait]
    impl DnsPropagation for Holding {
        async fn wait_for_txt(&self, _: &Ctx, _: &str, _: &str) -> PluginResult<()> {
            Ok(())
        }

        async fn records_at(&self, _: &Ctx, _: &str) -> PluginResult<Vec<PublicRecord>> {
            self.0
                .clone()
                .ok_or_else(|| PluginError::Invalid("ns1.example.com does not answer".into()))
        }
    }

    #[async_trait]
    impl DnsPropagation for Slow {
        async fn wait_for_txt(&self, _: &Ctx, _: &str, _: &str) -> PluginResult<()> {
            match self.0 {
                Some(delay) => tokio::time::sleep(delay).await,
                None => std::future::pending().await,
            }
            Ok(())
        }

        async fn records_at(&self, _: &Ctx, _: &str) -> PluginResult<Vec<PublicRecord>> {
            Ok(Vec::new())
        }
    }

    const ZONE: &str = "example.com";
    const BASE: &str = "ts.example.com";

    struct Setup {
        net: Tailnet,
        zone: Arc<Zone>,
    }

    fn config() -> CoreConfig {
        CoreConfig {
            base_domain: BASE.into(),
            certificates: Some(CertificateSettings {
                zone: ZONE.into(),
                propagation_timeout: Duration::from_secs(120),
            }),
            ..CoreConfig::default()
        }
    }

    async fn setup_with(
        config: CoreConfig,
        propagation: Option<impl DnsPropagation + 'static>,
    ) -> Setup {
        let store = Arc::new(MemoryStore::new());
        let user = store.create_user("alice").await.unwrap().id;
        let zone = Arc::new(Zone::default());
        let mut plugins = Plugins::with_store(store);
        plugins.auth = vec![Arc::new(AnyKey(Grant::user(user)))];
        plugins.dns = Some(zone.clone());
        plugins.dns_propagation = propagation.map(|p| Arc::new(p) as Arc<dyn DnsPropagation>);
        Setup {
            net: Tailnet::with_config(plugins, config),
            zone,
        }
    }

    async fn setup() -> Setup {
        setup_with(config(), Some(Slow(Some(Duration::ZERO)))).await
    }

    fn keys(n: u8) -> (MachineKey, NodeKey) {
        (
            MachineKey::from_bytes([n; 32]),
            NodeKey::from_bytes([n + 100; 32]),
        )
    }

    /// Register machine `n` under `hostname`.
    async fn join(net: &Tailnet, n: u8, hostname: &str) -> Node {
        let (machine_key, node_key) = keys(n);
        let input = RegisterInput {
            machine_key,
            node_key,
            hostname: hostname.into(),
            hostinfo: None,
            auth_key: Some("key".into()),
            expiry: None,
            followup: None,
        };
        match net.register(input).await.unwrap() {
            RegisterOutcome::Authorized { node, .. } => *node,
            other => panic!("expected authorization, got {other:?}"),
        }
    }

    /// A value shaped like an ACME challenge, told apart by its letter.
    fn value(letter: char) -> String {
        std::iter::repeat_n(letter, 43).collect()
    }

    fn challenge(hostname: &str) -> String {
        format!("_acme-challenge.{hostname}.{BASE}")
    }

    async fn publish(net: &Tailnet, n: u8, name: &str, value: &str) -> Result<(), ChallengeError> {
        let (machine_key, node_key) = keys(n);
        net.publish_challenge(&machine_key, &node_key, name, "TXT", value)
            .await
    }

    #[tokio::test]
    async fn a_node_is_told_its_own_name_and_given_https_only_with_certificates_on() {
        let Setup { net, .. } = setup().await;
        let laptop = join(&net, 1, "laptop").await;
        let map = net.netmap(laptop.id).await.unwrap().unwrap();
        assert_eq!(map.dns.cert_domains, ["laptop.ts.example.com"]);
        assert!(map.capabilities.contains_key(crate::netmap::CAP_HTTPS));

        // Each of these leaves nobody to publish a record, so a node is
        // not told it could get a certificate.
        let off = [
            CoreConfig {
                certificates: None,
                ..config()
            },
            CoreConfig {
                dns: crate::DnsChoices {
                    magic_dns: Some(false),
                    ..crate::DnsChoices::default()
                },
                ..config()
            },
        ];
        for config in off {
            let Setup { net, zone } = setup_with(config, Some(Slow(Some(Duration::ZERO)))).await;
            let laptop = join(&net, 1, "laptop").await;
            let map = net.netmap(laptop.id).await.unwrap().unwrap();
            assert!(map.dns.cert_domains.is_empty());
            assert!(!map.capabilities.contains_key(crate::netmap::CAP_HTTPS));
            let refused = publish(&net, 1, &challenge("laptop"), &value('a')).await;
            assert!(
                matches!(refused, Err(ChallengeError::NotEnabled)),
                "{refused:?}"
            );
            assert!(zone.changes().is_empty());
        }

        // Settings without a provider among the plugins, or with one
        // and nothing that looks at the public DNS, without which a
        // name in use could not be told: the same.
        for (provider, public) in [(false, false), (false, true), (true, false)] {
            let store = Arc::new(MemoryStore::new());
            let user = store.create_user("alice").await.unwrap().id;
            let zone = Arc::new(Zone::default());
            let mut plugins = Plugins::with_store(store);
            plugins.auth = vec![Arc::new(AnyKey(Grant::user(user)))];
            if provider {
                plugins.dns = Some(zone.clone());
            }
            if public {
                plugins.dns_propagation = Some(Arc::new(Slow(Some(Duration::ZERO))));
            }
            let net = Tailnet::with_config(plugins, config());
            let laptop = join(&net, 1, "laptop").await;
            let map = net.netmap(laptop.id).await.unwrap().unwrap();
            assert!(map.dns.cert_domains.is_empty());
            assert!(!map.capabilities.contains_key(crate::netmap::CAP_HTTPS));
            let refused = publish(&net, 1, &challenge("laptop"), &value('a')).await;
            assert!(
                matches!(refused, Err(ChallengeError::NotEnabled)),
                "{refused:?}"
            );
            assert!(zone.changes().is_empty());
        }
    }

    /// A name whose challenge would not fit in DNS cannot be proven.
    #[tokio::test]
    async fn a_node_whose_challenge_would_be_too_long_gets_no_certificate() {
        let base = ["b".repeat(60), "c".repeat(60), "d".repeat(60)].join(".");
        let config = CoreConfig {
            base_domain: base.clone(),
            ..config()
        };
        let Setup { net, .. } = setup_with(config, Some(Slow(Some(Duration::ZERO)))).await;
        let longest = MAX_NAME - ACME_CHALLENGE_PREFIX.len() - 1 - base.len();
        for (n, length, offered) in [(1, longest, 1), (2, longest + 1, 0)] {
            let node = join(&net, n, &"a".repeat(length)).await;
            assert_eq!(node.given_name.len(), length);
            let map = net.netmap(node.id).await.unwrap().unwrap();
            assert_eq!(map.dns.cert_domains.len(), offered, "{length}");
        }
    }

    #[tokio::test]
    async fn a_node_can_publish_only_the_challenge_of_its_own_name() {
        let Setup { net, zone } = setup().await;
        join(&net, 1, "laptop").await;
        join(&net, 2, "phone").await;
        let own = challenge("laptop");

        // All the characters of URL-safe base64.
        let first = format!("{}aZ09_-", "a".repeat(37));
        publish(&net, 1, &own, &first).await.unwrap();
        assert_eq!(zone.values_at(&own), [first]);
        let published = zone.records.lock().unwrap()[0].clone();
        assert_eq!(published.zone, ZONE);
        assert_eq!(published.ttl, Duration::from_secs(60));

        let refused = |name: String, kind: &'static str, value: String| {
            let net = net.clone();
            async move {
                let (machine_key, node_key) = keys(1);
                net.publish_challenge(&machine_key, &node_key, &name, kind, &value)
                    .await
                    .expect_err("refused")
            }
        };
        // Another node's name, the name itself, a name below it, the
        // same name in other letters, any other record in the zone.
        for name in [
            challenge("phone"),
            format!("laptop.{BASE}"),
            format!("_acme-challenge.www.laptop.{BASE}"),
            challenge("LAPTOP"),
            format!("{own}."),
            format!("_acme-challenge.{BASE}"),
            format!("www.{ZONE}"),
            String::new(),
        ] {
            let error = refused(name.clone(), "TXT", value('b')).await;
            assert!(
                matches!(error, ChallengeError::WrongName),
                "{name}: {error:?}"
            );
        }
        for kind in ["A", "CNAME", "txt", ""] {
            let error = refused(own.clone(), kind, value('b')).await;
            assert!(matches!(error, ChallengeError::NotTxt), "{kind}: {error:?}");
        }
        for bad in [
            String::new(),
            "short".to_owned(),
            format!("{}b", value('b')),
            format!("{} ", &value('b')[..42]),
            format!("{}\"", &value('b')[..42]),
            "v=spf1 include:example.org ~all".to_owned(),
        ] {
            let error = refused(own.clone(), "TXT", bad.clone()).await;
            assert!(
                matches!(error, ChallengeError::BadValue),
                "{bad}: {error:?}"
            );
        }

        // The node key of the laptop, sent from the phone's machine.
        let (phone_machine, _) = keys(2);
        let (_, laptop_node) = keys(1);
        let error = net
            .publish_challenge(&phone_machine, &laptop_node, &own, "TXT", &value('b'))
            .await
            .expect_err("refused");
        assert!(matches!(error, ChallengeError::NoSuchNode), "{error:?}");

        // Nothing but the first value ever reached the zone.
        assert_eq!(zone.changes(), ["add a"]);
    }

    #[tokio::test]
    async fn a_name_the_public_dns_already_uses_gets_no_record() {
        let address = |text: &str| PublicRecord::Address(text.parse().unwrap());
        // A web server, a mail domain, an alias, or one outside address
        // among the tailnet's own.
        for held in [
            vec![address("192.0.2.80")],
            vec![address("2001:db8::80")],
            vec![PublicRecord::Other("MX".into())],
            vec![PublicRecord::Other("CNAME".into())],
            // Nothing at the name, but hosts below it, which a wildcard
            // certificate would cover.
            vec![PublicRecord::Exists],
            // The tailnet's own address, put there by the administrator.
            // A name that holds records could have hosts below it that
            // nobody can see from here.
            vec![address("100.64.0.1")],
        ] {
            let Setup { net, zone } = setup_with(config(), Some(Holding(Some(held.clone())))).await;
            join(&net, 1, "www").await;
            let refused = publish(&net, 1, &challenge("www"), &value('a')).await;
            assert!(
                matches!(refused, Err(ChallengeError::NameInUse)),
                "{held:?}: {refused:?}"
            );
            assert!(zone.changes().is_empty(), "{held:?}");
        }

        // Not knowing is no leave to publish, and the nameserver's
        // words are kept from the node.
        let Setup { net, zone } = setup_with(config(), Some(Holding(None))).await;
        join(&net, 1, "www").await;
        let refused = publish(&net, 1, &challenge("www"), &value('a'))
            .await
            .unwrap_err();
        assert!(matches!(refused, ChallengeError::NameUnchecked(_)));
        assert!(!refused.to_string().contains("ns1"), "{refused}");
        assert!(zone.changes().is_empty());

        // A name nothing exists at or below is the node's to prove.
        let Setup { net, zone } = setup_with(config(), Some(Holding(Some(Vec::new())))).await;
        join(&net, 1, "www").await;
        publish(&net, 1, &challenge("www"), &value('a'))
            .await
            .unwrap();
        assert_eq!(zone.changes(), ["add a"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_nodes_own_challenge_does_not_count_as_its_name_being_in_use() {
        let store = Arc::new(MemoryStore::new());
        let user = store.create_user("alice").await.unwrap().id;
        let zone = Arc::new(Zone::default());
        let mut plugins = Plugins::with_store(store);
        plugins.auth = vec![Arc::new(AnyKey(Grant::user(user)))];
        plugins.dns = Some(zone.clone());
        let public = Arc::new(Mirror(zone.clone(), Mutex::default()));
        plugins.dns_propagation = Some(public.clone());
        let net = Tailnet::with_config(plugins, config());
        join(&net, 1, "laptop").await;
        let own = challenge("laptop");

        // The two values of a wildcard certificate, then the first
        // again: the name exists by now, through this server alone.
        publish(&net, 1, &own, &value('a')).await.unwrap();
        publish(&net, 1, &own, &value('b')).await.unwrap();
        publish(&net, 1, &own, &value('a')).await.unwrap();
        assert_eq!(zone.values_at(&own), [value('a'), value('b')]);

        // The name is looked at every time all the same: once it is
        // given to a web server, the node gets nothing more.
        let web = PublicRecord::Address("192.0.2.80".parse().unwrap());
        *public.1.lock().unwrap() = vec![web];
        let refused = publish(&net, 1, &own, &value('c')).await;
        assert!(
            matches!(refused, Err(ChallengeError::NameInUse)),
            "{refused:?}"
        );
        public.1.lock().unwrap().clear();

        // A value the provider would not take back stays in the zone.
        // It is still this server's, and the node is not locked out.
        zone.keeping.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(30 * 60)).await;
        assert_eq!(zone.values_at(&own), [value('a'), value('b')]);
        publish(&net, 1, &own, &value('d')).await.unwrap();
        zone.keeping.store(false, Ordering::Relaxed);
        zone.records.lock().unwrap().clear();
        join(&net, 2, "phone").await;
        let own = challenge("phone");
        publish(&net, 2, &own, &value('e')).await.unwrap();

        // A record nobody here knows of, such as one a killed server
        // left behind, is somebody else's.
        tokio::time::sleep(Duration::from_secs(30 * 60)).await;
        assert!(zone.values_at(&own).is_empty());
        zone.records.lock().unwrap().push(TxtRecord {
            zone: ZONE.into(),
            name: own.clone(),
            value: value('z'),
            ttl: Duration::from_secs(60),
        });
        let refused = publish(&net, 2, &own, &value('f')).await;
        assert!(
            matches!(refused, Err(ChallengeError::NameInUse)),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn a_node_whose_key_expired_publishes_nothing() {
        let Setup { net, zone } = setup().await;
        let laptop = join(&net, 1, "laptop").await;
        let past = SystemTime::now() - Duration::from_secs(60);
        net.set_node_expiry(Actor::Admin, laptop.id, Some(past))
            .await
            .unwrap();
        let refused = publish(&net, 1, &challenge("laptop"), &value('a')).await;
        assert!(
            matches!(refused, Err(ChallengeError::Expired)),
            "{refused:?}"
        );
        assert!(zone.changes().is_empty());
    }

    #[tokio::test]
    async fn a_device_waiting_for_approval_publishes_nothing() {
        let Setup { net, zone } = setup().await;
        let laptop = join(&net, 1, "laptop").await;
        net.set_node_approval(Actor::Admin, laptop.id, false)
            .await
            .unwrap();
        let own = challenge("laptop");
        let refused = publish(&net, 1, &own, &value('a')).await;
        assert!(
            matches!(refused, Err(ChallengeError::NoCertificateName)),
            "{refused:?}"
        );
        assert!(zone.changes().is_empty());
        let map = net.netmap(laptop.id).await.unwrap().unwrap();
        assert!(map.dns.cert_domains.is_empty());
        assert!(!map.capabilities.contains_key(crate::netmap::CAP_HTTPS));

        net.set_node_approval(Actor::Admin, laptop.id, true)
            .await
            .unwrap();
        publish(&net, 1, &own, &value('a')).await.unwrap();
        assert_eq!(zone.values_at(&own), [value('a')]);
    }

    #[tokio::test]
    async fn a_node_named_like_an_extra_record_gets_no_certificate() {
        let Setup { net, zone } = setup().await;
        let grafana = join(&net, 1, "grafana").await;
        let host = join(&net, 2, "host").await;
        let other = join(&net, 3, "other").await;
        let record = |name: &str| DnsRecord {
            name: name.into(),
            addr: "100.64.0.9".parse().unwrap(),
        };
        // One record at a node's name, one below another node's name,
        // and one that only ends in the same letters as the third's.
        net.set_extra_records(vec![
            record("grafana.ts.example.com"),
            record("app.host.ts.example.com"),
            record("another.ts.example.com"),
        ]);
        for (n, node) in [(1, &grafana), (2, &host)] {
            let map = net.netmap(node.id).await.unwrap().unwrap();
            assert!(map.dns.cert_domains.is_empty(), "{}", node.given_name);
            assert!(!map.capabilities.contains_key(crate::netmap::CAP_HTTPS));
            let refused = publish(&net, n, &challenge(&node.given_name), &value('a')).await;
            assert!(
                matches!(refused, Err(ChallengeError::NoCertificateName)),
                "{refused:?}"
            );
        }
        assert!(zone.changes().is_empty());
        let map = net.netmap(other.id).await.unwrap().unwrap();
        assert_eq!(map.dns.cert_domains, ["other.ts.example.com"]);
        publish(&net, 3, &challenge("other"), &value('a'))
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_is_answered_once_its_record_can_be_seen() {
        let shows_after = Duration::from_secs(40);
        let Setup { net, zone } = setup_with(config(), Some(Slow(Some(shows_after)))).await;
        join(&net, 1, "laptop").await;
        let own = challenge("laptop");
        let started = Instant::now();
        publish(&net, 1, &own, &value('a')).await.unwrap();
        assert_eq!(started.elapsed(), shows_after);
        assert_eq!(zone.values_at(&own), [value('a')]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_record_that_never_shows_is_given_up_on_and_removed_later() {
        let Setup { net, zone } = setup_with(config(), Some(Slow(None))).await;
        join(&net, 1, "laptop").await;
        let own = challenge("laptop");
        let started = Instant::now();
        let failed = publish(&net, 1, &own, &value('a')).await;
        assert!(
            matches!(failed, Err(ChallengeError::NotPropagated(_))),
            "{failed:?}"
        );
        assert_eq!(started.elapsed(), Duration::from_secs(120));
        // The value stays for now, so that asking again in a loop does
        // not turn into calls to the provider, and goes when its time
        // is up.
        assert_eq!(zone.values_at(&own), [value('a')]);
        tokio::time::sleep(Duration::from_secs(13 * 60)).await;
        assert!(zone.values_at(&own).is_empty());
        assert_eq!(zone.changes(), ["add a", "remove a"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_value_is_removed_ten_minutes_after_it_was_last_asked_for() {
        let Setup { net, zone } = setup_with(
            CoreConfig {
                certificates: Some(CertificateSettings {
                    zone: ZONE.into(),
                    propagation_timeout: Duration::ZERO,
                }),
                ..config()
            },
            Some(Slow(Some(Duration::ZERO))),
        )
        .await;
        join(&net, 1, "laptop").await;
        let own = challenge("laptop");
        publish(&net, 1, &own, &value('a')).await.unwrap();

        // Asked for again after nine minutes: the provider is not
        // called a second time, and the ten minutes start over.
        tokio::time::sleep(Duration::from_secs(9 * 60)).await;
        publish(&net, 1, &own, &value('a')).await.unwrap();
        assert_eq!(zone.changes(), ["add a"]);
        tokio::time::sleep(Duration::from_secs(9 * 60)).await;
        assert_eq!(zone.values_at(&own), [value('a')]);
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert!(zone.values_at(&own).is_empty());
        assert_eq!(zone.changes(), ["add a", "remove a"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_has_four_values_at_a_time() {
        let Setup { net, zone } = setup().await;
        join(&net, 1, "laptop").await;
        join(&net, 2, "phone").await;
        let own = challenge("laptop");
        for letter in ['a', 'b', 'c', 'd'] {
            publish(&net, 1, &own, &value(letter)).await.unwrap();
        }
        let refused = publish(&net, 1, &own, &value('e')).await;
        assert!(
            matches!(refused, Err(ChallengeError::TooMany)),
            "{refused:?}"
        );
        // One it already has is not a fifth.
        publish(&net, 1, &own, &value('a')).await.unwrap();
        // The limit is each node's own.
        publish(&net, 2, &challenge("phone"), &value('e'))
            .await
            .unwrap();
        assert_eq!(zone.values_at(&own).len(), 4);

        // Once the four have run out, there is room again.
        tokio::time::sleep(Duration::from_secs(13 * 60)).await;
        publish(&net, 1, &own, &value('e')).await.unwrap();
        assert_eq!(zone.values_at(&own), [value('e')]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_cannot_pile_up_requests_that_wait() {
        let Setup { net, zone } = setup_with(config(), Some(Slow(None))).await;
        join(&net, 1, "laptop").await;
        let own = challenge("laptop");
        let mut waiting = Vec::new();
        for _ in 0..4 {
            let (net, own) = (net.clone(), own.clone());
            waiting.push(tokio::spawn(async move {
                publish(&net, 1, &own, &value('a')).await
            }));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let refused = publish(&net, 1, &own, &value('a')).await;
        assert!(
            matches!(refused, Err(ChallengeError::TooMany)),
            "{refused:?}"
        );
        // A client that hangs up frees its place.
        waiting.pop().unwrap().abort();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (again_net, again_own) = (net.clone(), own.clone());
        let again =
            tokio::spawn(async move { publish(&again_net, 1, &again_own, &value('a')).await });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!again.is_finished());
        assert_eq!(zone.changes(), ["add a"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_hangs_up_while_the_provider_works_frees_its_place() {
        let Setup { net, zone } = setup().await;
        join(&net, 1, "laptop").await;
        let own = challenge("laptop");
        zone.slow.store(true, Ordering::Relaxed);
        // More hang-ups than a node has places, each while its record
        // is still being added.
        for letter in ['a', 'b', 'c', 'd', 'e', 'f'] {
            let (net, name) = (net.clone(), own.clone());
            let request =
                tokio::spawn(async move { publish(&net, 1, &name, &value(letter)).await });
            tokio::time::sleep(Duration::from_secs(1)).await;
            request.abort();
            // The record is added all the same, and removed in time.
            tokio::time::sleep(Duration::from_secs(15 * 60)).await;
            assert!(zone.values_at(&own).is_empty());
        }
        zone.slow.store(false, Ordering::Relaxed);
        publish(&net, 1, &own, &value('g')).await.unwrap();
        assert_eq!(zone.values_at(&own), [value('g')]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_value_at_a_name_waits_until_resolvers_forget_the_first() {
        let Setup { net, .. } = setup().await;
        join(&net, 1, "laptop").await;
        join(&net, 2, "phone").await;
        let own = challenge("laptop");
        let started = Instant::now();
        publish(&net, 1, &own, &value('a')).await.unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO);

        // A resolver that looked the name up for the first value keeps
        // the answer for the record's minute, and the authority may
        // have looked up to five seconds after the node was answered.
        publish(&net, 1, &own, &value('b')).await.unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(65));
        // Sending the first again does not have to wait for itself,
        // only for the second.
        publish(&net, 1, &own, &value('a')).await.unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(130));
        // Another name is nobody's cached answer.
        let before = Instant::now();
        publish(&net, 2, &challenge("phone"), &value('c'))
            .await
            .unwrap();
        assert_eq!(before.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn a_provider_that_fails_leaves_nothing_behind() {
        let Setup { net, zone } = setup().await;
        join(&net, 1, "laptop").await;
        let own = challenge("laptop");
        zone.failing.store(true, Ordering::Relaxed);
        let failed = publish(&net, 1, &own, &value('a'))
            .await
            .expect_err("fails");
        assert!(matches!(failed, ChallengeError::Provider(_)), "{failed:?}");
        // What the provider said is for the log, not for the node.
        assert!(!failed.to_string().contains("1234"), "{failed}");
        // The failed value takes up none of the node's four.
        zone.failing.store(false, Ordering::Relaxed);
        for letter in ['a', 'b', 'c', 'd'] {
            let (machine_key, node_key) = keys(1);
            let net = net.clone();
            let (own, value) = (own.clone(), value(letter));
            // Not awaited to the end: the later ones are held back.
            tokio::spawn(async move {
                net.publish_challenge(&machine_key, &node_key, &own, "TXT", &value)
                    .await
            });
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(zone.values_at(&own).len(), 4);
    }

    /// A setup whose public DNS shows what is in the zone.
    async fn mirrored() -> Setup {
        let mut setup = setup().await;
        let mirror = Mirror(setup.zone.clone(), Mutex::default());
        let mut plugins = setup.net.plugins().clone();
        plugins.dns_propagation = Some(Arc::new(mirror));
        setup.net = Tailnet::with_config(plugins, config());
        setup
    }

    #[tokio::test(start_paused = true)]
    async fn a_record_written_by_a_failed_call_does_not_lock_the_node_out() {
        let Setup { net, zone } = mirrored().await;
        join(&net, 1, "laptop").await;
        let own = challenge("laptop");
        let failed = |answer: Result<(), ChallengeError>| {
            assert!(
                matches!(answer, Err(ChallengeError::Provider(_))),
                "{answer:?}"
            );
        };

        // The record was written, though the provider says it failed: it
        // is taken out again before the node is answered.
        zone.losing_answers.store(true, Ordering::Relaxed);
        failed(publish(&net, 1, &own, &value('a')).await);
        assert_eq!(zone.changes(), ["add a", "remove a"]);
        assert!(zone.values_at(&own).is_empty());

        // The update arrives once more, after the removal. The name now
        // exists in the public DNS, by this server's own doing.
        let late = TxtRecord {
            zone: ZONE.into(),
            name: own.clone(),
            value: value('a'),
            ttl: CHALLENGE_TTL,
        };
        zone.records.lock().unwrap().push(late);
        zone.losing_answers.store(false, Ordering::Relaxed);
        publish(&net, 1, &own, &value('b')).await.unwrap();

        // The same when the removal fails too.
        join(&net, 2, "phone").await;
        let own = challenge("phone");
        zone.losing_answers.store(true, Ordering::Relaxed);
        zone.keeping.store(true, Ordering::Relaxed);
        failed(publish(&net, 2, &own, &value('c')).await);
        assert_eq!(zone.values_at(&own), [value('c')]);
        zone.losing_answers.store(false, Ordering::Relaxed);
        publish(&net, 2, &own, &value('d')).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_record_that_may_have_been_written_is_removed_again_and_forgotten() {
        let Setup { net, zone } = mirrored().await;
        join(&net, 1, "laptop").await;
        let own = challenge("laptop");
        let at_own = |letter| TxtRecord {
            zone: ZONE.into(),
            name: own.clone(),
            value: value(letter),
            ttl: CHALLENGE_TTL,
        };
        zone.losing_answers.store(true, Ordering::Relaxed);
        for letter in ['a', 'b', 'c', 'd'] {
            let failed = publish(&net, 1, &own, &value(letter)).await;
            assert!(
                matches!(failed, Err(ChallengeError::Provider(_))),
                "{failed:?}"
            );
        }
        // They count as the node's, so that a node cannot make the server
        // keep any number of them.
        let refused = publish(&net, 1, &own, &value('e')).await;
        assert!(
            matches!(refused, Err(ChallengeError::TooMany)),
            "{refused:?}"
        );
        // One of the updates arrives late, and is still cleaned up.
        zone.records.lock().unwrap().push(at_own('b'));
        zone.losing_answers.store(false, Ordering::Relaxed);
        tokio::time::sleep(CHALLENGE_LIFETIME + Duration::from_secs(1)).await;
        assert!(zone.values_at(&own).is_empty());
        // From then on, what appears under the name is somebody else's.
        zone.records.lock().unwrap().push(at_own('z'));
        let refused = publish(&net, 1, &own, &value('f')).await;
        assert!(
            matches!(refused, Err(ChallengeError::NameInUse)),
            "{refused:?}"
        );
        zone.records.lock().unwrap().clear();
        publish(&net, 1, &own, &value('f')).await.unwrap();
    }

    #[tokio::test]
    async fn a_refused_record_is_not_taken_for_this_servers_own() {
        let Setup { net, zone } = mirrored().await;
        join(&net, 1, "laptop").await;
        let own = challenge("laptop");
        zone.failing.store(true, Ordering::Relaxed);
        let refused = publish(&net, 1, &own, &value('a')).await;
        assert!(
            matches!(refused, Err(ChallengeError::Provider(_))),
            "{refused:?}"
        );
        // Nothing was written, so there is nothing to remove, and what
        // appears under the name later is somebody else's.
        assert!(zone.changes().is_empty());
        zone.failing.store(false, Ordering::Relaxed);
        zone.records.lock().unwrap().push(TxtRecord {
            zone: ZONE.into(),
            name: own.clone(),
            value: value('z'),
            ttl: CHALLENGE_TTL,
        });
        let refused = publish(&net, 1, &own, &value('b')).await;
        assert!(
            matches!(refused, Err(ChallengeError::NameInUse)),
            "{refused:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn requests_waiting_for_the_provider_publish_nothing_after_shutdown_began() {
        let Setup { net, zone } = setup().await;
        join(&net, 1, "laptop").await;
        join(&net, 2, "phone").await;
        publish(&net, 2, &challenge("phone"), &value('p'))
            .await
            .unwrap();
        zone.slow.store(true, Ordering::Relaxed);
        for letter in ['a', 'b', 'c'] {
            let net = net.clone();
            tokio::spawn(
                async move { publish(&net, 1, &challenge("laptop"), &value(letter)).await },
            );
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        // The call the provider is at work on gets a moment and no more, so
        // that there is time to take back what is published. Its own
        // record is removed too, as it may have been written.
        let started = Instant::now();
        net.close_challenges().await;
        assert_eq!(started.elapsed(), PROVIDER_SHUTDOWN_GRACE);
        assert_eq!(zone.changes(), ["add p", "remove p", "remove a"]);
        assert!(zone.records.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_removal_that_hangs_at_shutdown_is_tried_again() {
        let Setup { net, zone } = setup().await;
        join(&net, 1, "laptop").await;
        publish(&net, 1, &challenge("laptop"), &value('a'))
            .await
            .unwrap();
        zone.hanging.store(true, Ordering::Relaxed);
        // Its time is up, and the provider does not answer.
        tokio::time::sleep(CHALLENGE_LIFETIME + Duration::from_secs(125)).await;
        assert_eq!(zone.changes(), ["add a"]);
        let closing = tokio::spawn({
            let net = net.clone();
            async move { net.close_challenges().await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        zone.hanging.store(false, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(8), closing)
            .await
            .expect("in time")
            .unwrap();
        assert_eq!(zone.changes(), ["add a", "remove a"]);
    }

    #[tokio::test]
    async fn shutdown_removes_every_record_and_refuses_new_ones() {
        let Setup { net, zone } = setup().await;
        join(&net, 1, "laptop").await;
        join(&net, 2, "phone").await;
        publish(&net, 1, &challenge("laptop"), &value('a'))
            .await
            .unwrap();
        publish(&net, 2, &challenge("phone"), &value('b'))
            .await
            .unwrap();
        net.close_challenges().await;
        assert!(zone.records.lock().unwrap().is_empty());
        let refused = publish(&net, 1, &challenge("laptop"), &value('c')).await;
        assert!(
            matches!(refused, Err(ChallengeError::ShuttingDown)),
            "{refused:?}"
        );
        let mut changes = zone.changes();
        changes.sort();
        assert_eq!(changes, ["add a", "add b", "remove a", "remove b"]);
    }
}

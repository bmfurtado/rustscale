# 0018: HTTPS certificates for nodes

Status: accepted (2026-12-30), except step 4 of the challenge's life,
which is proposed (2026-12-31).

## What this is about

`tailscale cert` and `tailscale serve` over HTTPS get a node a Let's
Encrypt certificate for its MagicDNS name. The node does the work
itself. The one thing it cannot do is prove it holds the name: for that
a TXT record has to appear in public DNS, at
`_acme-challenge.<node name>`, and the node asks the control server to
put it there (`/machine/set-dns`).

## What Tailscale's own service does

1. Tailscale owns `ts.net` and runs its DNS. Every tailnet's names are
   under it.
2. An administrator turns on "HTTPS certificates" once, for the whole
   tailnet. The console warns that machine names then become public,
   because every certificate is listed in public Certificate
   Transparency logs.
3. From then on every node is told which name it may get a certificate
   for, and the service writes the TXT record when a node asks.

Nobody picks a DNS provider there, because the service is the provider.

A self-hosted server cannot copy step 1. The base domain has to be a
public domain the administrator controls, and the server has to be able
to write TXT records into it. How it writes them is the trade-off.

## Decision

### Which DNS providers ship

**One, RFC 2136 dynamic updates, behind a plugin trait.** The maintainer
chose this on 2026-12-30 over the two alternatives below.

RFC 2136 is the standard protocol for changing records on a DNS server,
signed with a shared key (TSIG). BIND, Knot, PowerDNS, Technitium and
Windows DNS accept it. An administrator whose domain is at a hosted
provider without it (Cloudflare, for example) delegates the tailnet's
subdomain to a small DNS server of their own.

Writing a record goes through a new trait, `DnsProvider`, in
`rustscale-plugin-api`. The RFC 2136 provider is the crate
`rustscale-dns-rfc2136`. A provider for a hosted service is another
crate, added when someone needs it, without touching the core.

The alternatives:

- **Headscale's list.** Headscale ships ten: acme-dns, Cloudflare,
  DigitalOcean, Gigahost, Google Cloud DNS, Hetzner, OVH, Porkbun,
  PowerDNS and RFC 2136. In Go each is one line, because the `libdns`
  project maintains them. Rust has no equivalent we can use as is: the
  closest crate (`dns-update`) compiles every provider in and brings TLS
  choices that do not fit ours. So each provider here would be an API
  client we write and keep working, and none of them can be tested
  without an account at that company.
- **RFC 2136 and Cloudflare.** The most used hosted provider, as a
  second crate now.

Why one: the list is Headscale's, not Tailscale's, each entry is code to
keep current against somebody else's API, and the trait leaves the door
open. RFC 2136 is the only one that can be tested end to end in CI,
against a real DNS server and Let's Encrypt's test CA.

### Turning it on

1. `[dns.certificates] enabled = true`, off by default, for the whole
   tailnet, as on Tailscale.
2. It needs MagicDNS (which it fixes on, note 0026), a base domain, and a provider. Anything missing
   stops the server at start.
3. `zone` names the public zone the records go into, when the base
   domain sits below the zone's top. It defaults to the base domain.
4. The documentation carries Tailscale's warning: node names become
   public.

### Which name a node gets

1. A node may get a certificate for its own MagicDNS name, and nothing
   else. The map tells it that name (`DNSConfig.CertDomains`) and gives
   it the `https` capability, which is what makes `tailscale serve`
   offer HTTPS.
2. A request to publish a record is refused unless it is a TXT record,
   at exactly `_acme-challenge.<that node's name>`, with a value shaped
   like an ACME challenge, from a node whose key has not expired. A
   device that waits for approval (0019) has no certificate name and is
   refused.
3. A node whose name is also an extra DNS record, or has extra records
   below it, gets no certificate. A device picks its own hostname, so it
   could otherwise take a certificate for a name the administrator gave
   to a service. (0006 already keeps new devices off such names; this
   covers a device that had the name first.)
4. A node whose name already holds something in the public DNS gets no
   record either: an address, an alias, a mail exchanger or any other
   record, also when a wildcard makes it up, and also when the name is
   empty but has names below it, since the same record proves the
   wildcard under the name. Tailscale's
   service needs no such rule, because nothing but tailnets lives under
   `ts.net`. Here the base domain may be shared with real hosts, and a
   device named `www` would get a certificate the world trusts for the
   web server. The zone's own nameservers are asked on every request.
   While the server has a record of its own under the name, the name
   existing with nothing at it is that record's doing and is let
   through; anything at the name still refuses.
   If they cannot be asked, the request is refused. A node's tailnet
   address that its administrator put in the public DNS refuses too: a
   name that holds records hides whether there are names below it.
   What this cannot see: a host created below a node's name while the
   server holds a record of its own there, which is at most ten minutes
   after the node last asked, or until a restart if the provider failed
   to write the record or to take it back, and a name put to use after its node got
   a certificate. The base domain is to be kept for the tailnet alone.
5. The `https` attribute in a policy's `nodeAttrs` is accepted again. It
   decides nothing: a node is given the `https` capability by the rules
   above and by nothing else, so that a client is never told of
   certificates it cannot get.

### Publishing and cleaning up

1. The server writes the record, then waits until every authoritative
   nameserver of the zone serves it, and only then answers the node. The
   node asks Let's Encrypt to check right after, and a check that comes
   too early costs a failed attempt. The wait has a limit
   (`propagation_timeout`, 2 minutes by default).
2. A node can have 4 values published at a time. That covers a normal
   and a wildcard request together, and bounds what one node can make
   the server write.
3. Clients never ask for a record to be removed. The server removes each
   value 10 minutes after it was last asked for, and all of them when it
   shuts down.
4. When the provider fails in a way that leaves open whether the record
   was written (its answer was lost, say), the server has the record
   removed before it answers the node, and remembers until it restarts
   that one of its own records may be under the name. Otherwise a record
   that was written after all would make the name look taken, and the node
   could not get a certificate any more. (This step is proposed,
   2026-12-31, for #182; the maintainer has not discussed its price: until
   that restart, a host created below the name goes unnoticed. The same
   was accepted for a record that could not be taken back.)
5. Nothing is stored. After a crash a few random TXT values stay in the
   zone until someone deletes them. They prove nothing once Let's
   Encrypt has used them.

Steps 1, 2, 3 and 5 follow Headscale, which runs them against every supported
client version.

## What is not built

- The control server's own certificate from Let's Encrypt (#77). That is
  a Headscale feature, not a Tailscale one.
- Providers other than RFC 2136.
- acme-dns. One acme-dns account answers for every name it is used for,
  so one node could get another's certificate unless each node has its
  own account. Headscale requires an account per node name in the
  configuration.

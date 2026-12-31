# 0006: MagicDNS names

Status: proposed (2026-12-25).

## Decision

- **Clients do the resolving.** The server sends each node the names of
  the peers it may see and a `DNSConfig` that turns MagicDNS on with the
  base domain as search domain: what Headscale sends, and official
  clients report identical DNS settings under both
  (`clients_report_the_same_dns_settings_as_under_headscale`). The server
  runs no DNS server, and a node cannot look up a peer the policy hides
  from it.
- **Clients answer for the nodes' addresses too.** With MagicDNS on,
  the `DNSConfig` routes the reverse-lookup zones of the address ranges
  nodes are numbered from (`64.100.in-addr.arpa` to
  `127.100.in-addr.arpa` and `0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa` by
  default) to no resolver, which hands them to the client's own
  resolver, as Headscale and Tailscale's service do. Resolvers an
  administrator sets for such a zone under split DNS are kept. A range
  that does not end on a whole octet (or hexadecimal digit, for IPv6) is
  covered by the zones that together hold exactly its addresses.
- **A node has a hostname and a given name.** The hostname is what the
  device reports, and may repeat. The given name is the DNS label, unique
  among all nodes: the hostname, or the hostname with the lowest free
  `-1`, `-2`, ... when another node has it, as Tailscale does. The stores
  enforce the uniqueness, so no path can produce two nodes with one name.
- **The given name follows the device.** When a device reports a new
  hostname the node is renamed to match, unless an administrator named
  the node (below). A node keeps its name while its
  hostname stays the same, even if a shorter name becomes free: names
  that move on their own break whatever was pointed at them.
- **MagicDNS is on by default** (`[dns] magic_dns`), like Headscale.
- **The base domain may not contain the server.** With MagicDNS on,
  clients answer every name under the base domain themselves, so a
  `server_url` inside it could not be looked up by its own nodes. The
  config is refused, as Headscale refuses it.

## Nameservers, search domains and extra records

Which of these an administrator can change while the server runs is in
note 0026.

Added with #34. The settings and their names are Headscale's
(`[dns.nameservers] global` and `split`, `override_local_dns`,
`search_domains`, `extra_records`), and official clients report
identical DNS settings under both servers
(`clients_report_the_same_nameservers_and_records_as_under_headscale`).
The server still runs no DNS server: clients forward queries to the
nameservers they are given and answer extra records themselves. Where
rustscale is stricter than Headscale:

- **A setting clients could not use stops the server from starting.**
  Headscale skips a nameserver it cannot read, with a warning. Here a
  nameserver that is neither an IP address nor an `https://` URL, a
  record that is not an address, and a name that is not a domain name
  are each refused.
- **The base domain cannot be given to a nameserver while MagicDNS is
  on.** Clients answer for it themselves.
- **A split domain needs at least one nameserver.** To clients a domain
  with none means "answer this one yourself", which is how zones would
  be announced (below), so the config does not get to say it by
  accident.

- **A record's name is not given to a node.** Clients answer a name
  that a record and a node share with the addresses of both, and users
  choose their devices' hostnames, so a device named after a record
  would receive part of what was meant for it. A record directly under
  the base domain therefore uses up its label like a node does: a
  device calling itself `grafana` becomes `grafana-1`. Headscale does
  not do this. A node that had the name before the record keeps it,
  since names do not move on their own; the administrator who adds
  such a record renames the device or picks another name.

Extra records may instead come from a JSON file in Headscale's format
(`extra_records_path`), whose changes reach clients without a restart.
The server reads the file again every two seconds rather than asking
the operating system to watch it: that needs no further dependency and
behaves the same on every platform and file system, at the price of a
delay nobody maintaining DNS records will notice. The records are held
by the core (`Tailnet::set_extra_records`), not by the file reader, so
that the API and zones can change them the same way. A file that is
missing or cannot be used keeps the last records in force, since it may
be halfway through being replaced; at start it stops the server like
any other bad setting.

The global nameservers replace a device's own unless
`override_local_dns = false`, as in Headscale. The base domain stays the
first search domain.

## Names an administrator gives

Added with `nodes rename` (#14). The maintainer decided on 2026-12-30
that this works as on Tailscale's own service, whose admin console has
a switch on each machine, "Auto-generate from OS hostname", that
renaming turns off.

- **Whether a name was chosen is stored with the node.** A name an
  administrator gives stays when the device later reports another
  hostname, whatever the name looks like. `nodes rename --from-hostname`
  turns the switch back on: the name is made from the hostname again
  and follows it. Headscale stores nothing and takes any name that is
  not the hostname, or the hostname with a number, for a chosen one,
  so there a chosen `laptop-2` on a device called `laptop` is lost at
  the next hostname change.
- **The name is checked, not corrected.** A hostname comes from the
  device and is turned into a label; a name an administrator types is
  used as written or refused. It must be a DNS label (lower-case
  letters, digits and hyphens, 1 to 63 characters, no hyphen at either
  end) that leaves room for the base domain in a 255-character name,
  that no other node has, and that is not the label of an extra record.

## NextDNS

The maintainer decided on 2026-12-30 that this works as on Tailscale's
own service.

- **NextDNS is told which device asks, unless the policy says not to.**
  A nameserver at `https://dns.nextdns.io` is sent to each node with
  the node's id, name, operating system and first address in the URL's
  query (`device_id`, `device_name`, `device_model`, `device_ip`), so
  that NextDNS's logs name devices. That hands a third party a list of
  the tailnet's devices, which is why it was put to the maintainer; a
  node with the policy attribute `nextdns:no-device-info` is sent the
  URL without them. The name is the one the node has in the tailnet.
  Headscale sends the hostname the device reports, and its 0.29
  releases leave out the id.
- **A `nextdns:<profile>` attribute replaces the profile.** A node with
  one is sent every NextDNS nameserver as
  `https://dns.nextdns.io/<profile>`, whatever profile the configuration
  names. Of several profiles, the first in alphabetical order is used,
  as in Headscale, so that the choice does not change from one map to
  the next. The policy accepts any `nextdns:` name, as Tailscale does,
  but only 1 to 64 letters, digits, `.`, `_` and `-` are used as a
  profile: the name goes into a URL, and anything else is passed to the
  client as an attribute and otherwise ignored.
- **Only NextDNS's own host counts**, compared whole, so a nameserver
  that merely starts with the same letters is never sent device
  details. Both rules apply wherever a nameserver is set: global,
  fallback and split. Tailscale does not offer NextDNS for split DNS;
  here it works the same in all three places, as in Headscale.

## Room for zones

rustscale is meant to diverge from Tailscale here: zones, subdomains of
the base domain that devices and services are placed in (#33). Nothing
of that is built, but two choices were made with it in mind. Every name
is computed in `rustscale_core::dns`, and the front ends ask the netmap
for a node's full name instead of joining labels themselves. And the
given name is unique across the tailnet, which remains valid whether
zones later require uniqueness per zone or overall.

Official clients appear able to support zones unmodified: they answer
for a peer by its full name whatever it is, and although a client takes
over only the suffix of its own name, the server can name further
suffixes for it to answer in `DNSConfig.Routes`. The core already builds
the DNS settings per node (`DnsConfig::for_node`), with the routes as a
map zones can add to. #33 has the details and
the open questions; it needs its own decision note before code.

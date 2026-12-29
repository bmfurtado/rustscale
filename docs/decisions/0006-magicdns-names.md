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
- **A node has a hostname and a given name.** The hostname is what the
  device reports, and may repeat. The given name is the DNS label, unique
  among all nodes: the hostname, or the hostname with the lowest free
  `-1`, `-2`, ... when another node has it, as Tailscale does. The stores
  enforce the uniqueness, so no path can produce two nodes with one name.
- **The given name follows the device.** When a device reports a new
  hostname the node is renamed to match, unless an administrator named
  the node (below). A node keeps its name while its hostname stays the
  same, even if a shorter name becomes free: names that move on their
  own break whatever was pointed at them.
- **MagicDNS is on by default** (`[dns] magic_dns`), like Headscale.
- **The base domain may not contain the server.** With MagicDNS on,
  clients answer every name under the base domain themselves, so a
  `server_url` inside it could not be looked up by its own nodes. The
  config is refused, as Headscale refuses it.

## Nameservers, search domains and extra records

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

The global nameservers replace a device's own unless
`override_local_dns = false`, as in Headscale. The base domain stays the
first search domain.

## Names an administrator gives

Status of this section: proposed (2026-12-29), added with
`nodes rename` (#14). The maintainer has not yet confirmed the choice
between reading the name's form and storing a flag; the first was taken
because it is what Headscale does and the second can still be added.

- **The name is checked, not corrected.** A hostname comes from the
  device and is turned into a label; a name an administrator types is
  used as written or refused. It must be a DNS label (lowercase letters,
  digits and hyphens, 1 to 63 characters, no hyphen at either end) that
  leaves room for the base domain in a 255-character name, that no other
  node has, and that is not the label of an extra record. Headscale
  checks the same, apart from the extra records.
- **A name an administrator chose stops following the device.** It
  stays when the device later reports another hostname. Renaming the
  node back to its hostname makes it follow the device again.
- **Whether a name was chosen is read from its form; nothing is
  stored.** A name that is the node's hostname, or the hostname with a
  number appended, counts as derived from the device. Any other name
  counts as chosen. Headscale tells the two apart the same way, so a
  database moved between the two behaves alike, and no migration is
  needed.

  The cost is one case that is judged wrongly: an administrator who
  deliberately names a node `laptop-2` while its device calls itself
  `laptop` has picked a name of the derived form, and that name is
  replaced when the hostname next changes. The alternative is a stored
  "chosen" flag on the node, which gets that case right at the price of
  a column, a migration and a difference from Headscale's data. It can
  be added later without changing any name that exists by then.

## Not decided here

Extra records that change without a restart (#47), and whether NextDNS
is told which device is asking (#48).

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

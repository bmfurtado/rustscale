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
  hostname the node is renamed to match. A node keeps its name while its
  hostname stays the same, even if a shorter name becomes free: names
  that move on their own break whatever was pointed at them.
- **MagicDNS is on by default** (`[dns] magic_dns`), like Headscale.
- **The base domain may not contain the server.** With MagicDNS on,
  clients answer every name under the base domain themselves, so a
  `server_url` inside it could not be looked up by its own nodes. The
  config is refused, as Headscale refuses it.

## Not decided here

Global and split nameservers, extra search domains and extra records
(#34), and renaming a node from the CLI (#14), which needs a rule for
when an administrator's name stops following the device.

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
suffixes for it to answer in `DNSConfig.Routes`. #33 has the details and
the open questions; it needs its own decision note before code.

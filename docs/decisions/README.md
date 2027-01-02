# Design decisions

One note per decision with a real trade-off. A note starts as proposed
and is discussed with the maintainer before code depends on it
([AGENTS.md](../../AGENTS.md)); once the maintainer has agreed it is
accepted, and says when. A later note that changes an earlier one says
so at the top of both.

The third line of a note is its status: `Status:` followed by
`proposed`, `accepted`, `replaced` or `rejected`, and then whatever
else there is to say. The last column below starts with the same
word. `cargo xtask conformance` fails on a note without
such a line, on one this list leaves out, and on one it lists with
another status.

| Note | Decision | Status |
| --- | --- | --- |
| [0001](0001-language-and-license.md) | Rust, BSD-3-Clause, monorepo | accepted |
| [0002](0002-plugin-traits.md) | Plugin seams are traits in one API crate | accepted, the traits have changed since: 0029, 0030, 0033, 0038, 0045 |
| [0003](0003-sqlite-store.md) | SQLite storage through rusqlite, one crate per database | accepted; a read-only connection accepted 2027-01-02 |
| [0004](0004-policy-engine.md) | Tailscale policy files, checked against Tailscale's own output | accepted, how the core asks the engine: 0030 |
| [0005](0005-oidc-login.md) | Browser login through OpenID Connect | accepted, the login trait: 0033 |
| [0006](0006-magicdns-names.md) | MagicDNS names | accepted |
| [0007](0007-transactions.md) | Operations happen whole or not at all | accepted, replaced in part by 0029; reads that never wait accepted 2027-01-02; a snapshot made from the changes accepted 2027-01-02 |
| [0008](0008-derp-relays.md) | Tailscale's public DERP relays by default | accepted |
| [0009](0009-routes.md) | Subnet routes and exit nodes | accepted |
| [0010](0010-tailscale-ssh.md) | Tailscale SSH rules | accepted |
| [0011](0011-user-roles.md) | User roles, and keys that remember who made them | accepted |
| [0013](0013-tagged-node-ownership.md) | Tagged nodes belong to their tags, also to clients | accepted |
| [0014](0014-embedded-relay.md) | A DERP relay and STUN server inside rustscale | accepted |
| [0015](0015-nodes-per-machine.md) | A machine has a node for each user | accepted |
| [0016](0016-metrics.md) | Prometheus metrics | accepted |
| [0017](0017-api-v2.md) | The Tailscale API v2 and who may call it | accepted |
| [0018](0018-node-certificates.md) | HTTPS certificates for nodes | accepted |
| [0019](0019-device-approval.md) | Device approval | accepted |
| [0020](0020-remote-client-updates.md) | Remote client updates | accepted |
| [0021](0021-router-probes.md) | Probing the routers of a shared subnet | accepted |
| [0022](0022-relays-in-the-policy.md) | Relays set in the policy file | accepted |
| [0023](0023-admin-console.md) | The admin console and signing in to it | accepted |
| [0024](0024-local-users.md) | Local users come from a provider called `local` | accepted |
| [0025](0025-client-versions.md) | Which Tailscale clients are supported | accepted |
| [0026](0026-dns-settings.md) | DNS settings in the file and in the database | accepted |
| [0027](0027-addresses-of-new-devices.md) | Addresses of new devices | accepted |
| [0029](0029-store-traits.md) | The store is three traits | accepted |
| [0030](0030-one-policy-answer.md) | The policy engine answers once for the whole tailnet | accepted |
| [0033](0033-login-providers.md) | Login providers of any kind, and several at once | accepted |
| [0034](0034-limits-per-client-address.md) | Limits per client address, behind a reverse proxy | accepted |
| [0035](0035-last-seen.md) | When devices and users were last seen | accepted |
| [0036](0036-when-map-updates-are-sent.md) | Changes are sent at once, without a batching delay | accepted |
| [0037](0037-https-at-the-proxy.md) | HTTPS is left to a reverse proxy | accepted |
| [0038](0038-third-party-plugins.md) | Plugins from others are compiled in | accepted |
| [0039](0039-dns-zones.md) | DNS zones | accepted |
| [0044](0044-policy-specification.md) | A formal specification of the policy engine, in Lean | accepted |
| [0045](0045-plugin-services.md) | A plugin can add a service that starts and stops with the server | accepted |
| [0046](0046-health-endpoint.md) | What `/health` answers | accepted |
| [0047](0047-who-asks-for-a-change.md) | The core is told who asks for every change, and checks and records it | accepted |
| [0048](0048-stored-audit-log.md) | The audit log is stored with each change and served as Tailscale's is | accepted |
| [0049](0049-the-command-line-calls-the-api.md) | The command line calls the API | accepted |
| [0050](0050-rustscales-own-api.md) | The shape of rustscale's own part of the API | accepted |
| [0051](0051-keys-for-other-users.md) | Keys for other users are made at the server | proposed |

## Numbers without a note

Numbers are handed out before the work starts, so that notes written at
the same time do not collide. These were reserved and never used: the
work needed no note of its own, and what was decided is in the note
named.

| Number | Was for | Where it went |
| --- | --- | --- |
| 0012 | Grants in the policy file | [0004](0004-policy-engine.md) |
| 0028 | Not recorded | |
| 0031 | Not recorded | |
| 0032 | Not recorded | |
| 0040 | Deleting a user with their devices | [0011](0011-user-roles.md), [0013](0013-tagged-node-ownership.md) |
| 0041 | Serving HTTPS with post-quantum key exchange | [0037](0037-https-at-the-proxy.md): HTTPS is not served |
| 0042 | Replacing the policy of a server that is stopped | [0003](0003-sqlite-store.md), [0004](0004-policy-engine.md) |
| 0043 | Nameservers used behind an exit node | [0026](0026-dns-settings.md) |

# 0013: Tagged nodes belong to their tags, also to clients

Status: accepted (2026-12-30). The maintainer chose that only a user's own
devices send each other files, as on Tailscale's own service.

## Decision

- **Clients are told a tagged node belongs to the tagged-devices account.**
  A node registered with tags is shown, in every map and in the answer to
  its registration, under one fixed account, `tagged-devices`, with the
  user id Tailscale and Headscale use for it (2147455555). It is not shown
  under the user whose key or login registered it. Clients treat nodes
  with the same user id as one owner's and let them do things to each
  other that other nodes may not, such as send files, so the user id has
  to say what the policy engine already says: a tagged node is not one of
  its user's own devices. `tailscale status` and `whois` report tagged
  nodes accordingly.
  The core keeps recording which user registered a tagged node, because
  the admin commands list and remove nodes by that user. That record
  stays as it is; only what clients are told changes.
- **Tagged nodes do not get Taildrop.** With one account for all of them,
  a client takes any two tagged nodes for the same owner's. Given the
  file-sharing capability, a node tagged `tag:web` could then send files
  to one tagged `tag:db`, whatever the policy says about the two. So the
  capability goes to untagged nodes only: a user's own devices send each
  other files, and tagged nodes neither send nor receive.

## Differences from Headscale

Headscale shows tagged nodes under the same account, and gives the
file-sharing capability to every node, tagged ones included. The second
is where rustscale is stricter. Tailscale's own service is strict in the
same way: its documentation says Taildrop does not send files to or from
tagged nodes.

## Alternatives

- Follow Headscale and give tagged nodes the capability. Simpler to
  explain as parity, but any tagged node could drop files on any other.
- Let the policy decide, through grants with the file-sharing
  capabilities (`cap/file-sharing-target`, `cap/file-send`), as
  Tailscale's own service can. That is the way to open Taildrop to
  tagged nodes or across users once grants carry capabilities (#20).

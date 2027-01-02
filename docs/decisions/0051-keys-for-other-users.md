# 0051: Keys for other users are made at the server

Status: proposed. The maintainer has been asked who may create a key
for another user; the code follows the first answer below.

## The problem

`rustscale preauthkeys` moves to the API at the socket
([0049](0049-the-command-line-calls-the-api.md)). It does things
Tailscale's key endpoints have no place for:

- a key for a named user created here (`--user`), whose devices are
  that user's, and a key made on a user's behalf (`--as`), which
  carries the tags that user may apply;
- a key that never expires, or lasts longer than Tailscale's 90 days;
- a list that tells what each key begins with, who made it and whether
  it was used, for keys that are no longer valid too;
- expiring a key now, and removing one for good. Tailscale's `DELETE`
  revokes a key and keeps it to be read.

These go under rustscale's own prefix, in the style
[0050](0050-rustscales-own-api.md) sets. What is open is who may call
them. On Tailscale a key belongs to whoever makes it: nobody makes one
for someone else. A key for another user joins devices as that user,
so whoever can make one has that user's access in the policy. The
socket's `/v1` gave that to the server's administrator alone; an
endpoint the network is served too could give it to more.

## Proposal

- `GET /api/rustscale/v1/keys` lists every pre-auth key as Tailscale's
  key object, with `prefix`, `user` and `createdBy` (login names, or
  `oauth-client:<id>`), `used` and `withdrawn` (someone revoked it;
  Tailscale's `revoked` is also set by a one-off key's use) beside it. For whoever reads keys
  through Tailscale's endpoint (scope `auth_keys:read`).
- `POST /api/rustscale/v1/keys/{id}/expire`, for whoever manages keys
  there (scope `auth_keys`): they can revoke a key already, which ends
  it as surely.
- `DELETE /api/rustscale/v1/keys/{id}` removes a key so that nothing
  of it is left to read. **It answers only the administrator at the
  server's socket**, who alone could do it before: over the network a
  key is revoked, and stays to be seen, so that whoever manages keys
  does not erase the record of what others made.
- `POST /api/rustscale/v1/keys` takes Tailscale's request for a key
  and beside it `user` and `createdBy`; without `expirySeconds` the
  key does not expire. **It answers only the administrator at the
  server's socket.** Over the network everyone is refused, whatever
  their role or scope, and creates their own keys through Tailscale's
  endpoint, within its 90 days.

The other ways:

- **Owners and Admins too.** They can change the policy, so a key for
  another user gives them nothing they could not give themselves. The
  console could then offer keys for local users. It puts a second rule
  about who may do what beside the roles.
- **Anyone who may create keys.** An IT admin or an OAuth client with
  scope `auth_keys` could then join a device as any local user and
  have that user's access, which their role does not give them today.

Keeping it at the server widens nobody's access, and can be opened
later when the console needs it.

## What it costs

- The console cannot make a key for a local user; that takes the
  command line at the server.
- `preauthkeys --output json` changes to the API's shape: Tailscale's
  key object, with `capabilities.devices.create` in place of the flat
  `reusable`, `ephemeral`, `preapproved`, `tags` and `zone`, `id` as a
  string, `createdBy` and `expires`.

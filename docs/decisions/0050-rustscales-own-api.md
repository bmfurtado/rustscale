# 0050: The shape of rustscale's own part of the API

Status: accepted. The maintainer agreed on 2027-01-02, and chose that
someone may remove their own user, except the last Owner.

## The problem

[0049](0049-the-command-line-calls-the-api.md) gives what Tailscale's
API lacks a prefix of rustscale's own, `/api/rustscale/v1`, and leaves
open the shape of what is served there. Users are the first resource
under it, and every later one (keys for a user, approving a login,
what the console reads from `/admin/api`) will follow the first.
Clients depend on the shape once it is served.

Moving the `users` command also raised whether someone may remove
their own user, which the socket never had to answer: its caller is no
user.

## Proposal

- **The own prefix answers in the style of Tailscale's API**: names
  in camel case, ids as strings, errors as `{"message": ...}`, a
  successful change answered with 200. Where Tailscale's objects have
  a field for the same thing, the name is Tailscale's (`loginName`,
  `displayName`, `profilePicUrl`). A program or the console then reads
  both prefixes the same way, and an id read from one is passed to the
  other as it is.

  The other way was to keep the shape the socket's `/v1` had (snake
  case, numeric ids), so that `users list --output json` stayed as it
  was. It leaves two styles in one API for good, to spare scripts a
  change at a time when there are no installs to break.
- **Users under the own prefix**:
  - `GET /api/rustscale/v1/users` lists every user with `id`, `name`,
    `displayName`, `email`, `profilePicUrl`, `loginName` (what the
    policy and peers know them by), `role`, and `provider` (its
    `issuer`, and the user's `subject` there). Tailscale's user object
    has no place for the name, the email or the provider, and its
    schema is checked strictly, so they are not added to
    `/api/v2/.../users`. `id`, `name`, `email` and `login` filter the
    list; `login` is what says who a command that names a user by
    login means.
  - `POST /api/rustscale/v1/users` creates a user of the `local`
    provider, from `name` and optionally `displayName`, `email`,
    `profilePicUrl`.
  - `POST /api/rustscale/v1/users/{id}/name` renames one, from
    `name`, as Tailscale's `POST /device/{id}/name` renames a device.
  - Reading needs what reading users through Tailscale's endpoints
    needs (scope `users:read`, a role that reads users), and changing
    what changing them there needs (scope `users`).
- **Roles and removal stay Tailscale's**: `POST /api/v2/users/{id}/role`
  and `POST /api/v2/users/{id}/delete`. The `users` command uses them.
- **Someone who manages users may remove their own user, except the
  last Owner.** Tailscale's API says of its delete endpoint that
  "user-based access tokens cannot delete their own user"; here an
  administrator can leave without asking another. What that would risk
  is a tailnet nobody can manage: the last Owner removing themselves,
  by mistake or from a script that goes through every user. The core
  refuses that one case, in the transaction that removes the user, so
  it holds for the API and the console alike and two Owners cannot
  both leave at once. The administrator at the socket is no user and
  removes anyone; only an Owner removes an Owner
  ([0047](0047-who-asks-for-a-change.md)).

  The other ways were Tailscale's, refusing everyone, and allowing it
  without a check.

## What it costs

- `users --output json` changes: `id` is a string, and `display_name`,
  `picture_url` and `login` are `displayName`, `profilePicUrl` and
  `loginName`.
- Here rustscale differs from Tailscale's API: a program that relies
  on a token never removing its own user finds that it can.
- A tailnet with no Owner, only other administrators, is not kept from
  losing its last one; the socket's administrator can always make
  another.

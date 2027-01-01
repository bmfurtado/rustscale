# 0011: User roles, and keys that remember who made them

Status: accepted (2026-12-30)

## Decision

Tailscale decides who may tag a device by asking who is making the
request and what role they hold. rustscale gives every user a role and
every pre-auth key a creator, and checks tags against the creator.

- **The seven roles of Tailscale, under Tailscale's names.** `owner`,
  `admin`, `network-admin`, `it-admin`, `billing-admin`, `auditor` and
  `member`, spelled as the API v2 spells them. A policy written for
  Tailscale may name any of the role autogroups, and the API v2 (#8) and
  the admin UI (#31) report a role per user, so a smaller set would have
  to be mapped back and forth and would refuse policies Tailscale
  accepts. `billing-admin` is carried although there is nothing to bill:
  it can do what `auditor` can. A new user is a `member`.
- **The admin socket is the root of authority, not a user.** Whoever can
  open the socket can already replace the policy and the database, so the
  socket acts with the rights of an Owner. Until the API v2 exists roles
  are changed there, with `rustscale users set-role <user> <role>`, or
  by the identity provider's groups where the configuration says so
  (below); `users list` shows the role.
- **The first Owner is made on the socket; nobody becomes one by logging
  in first.** Promoting the first provider login is convenient and is a
  race anyone who can reach the login page may win. A server with no
  Owner is complete: the socket is always there.
- **Any number of Owners, including none.** Tailscale has exactly one and
  a transfer procedure, because the Owner is the account holder and the
  last resort. Here the socket is the last resort, so the rule would only
  add a way to be stuck. To the API v2 an Owner is still an `owner`.
- **The identity provider's groups give roles only where the
  configuration says which.** `[oidc] role_groups = { admin =
  ["netops"] }` names, per role, the provider groups that give it.
  Without it a login refreshes name, e-mail and picture and leaves the
  role alone. With it the provider is the authority over the roles of
  the users it logs in, which is what an administrator who writes the
  mapping is asking for:
  - Every login sets the role, in the transaction that admits the node.
    A user in the groups of several roles gets the highest in Tailscale's
    order, Owner first. A user in none of them becomes a `member`, so
    leaving a group takes the role away.
  - `users set-role` still works for such a user and lasts until their
    next login. Refusing it would leave no way to act at once on someone
    whose group membership is about to change.
  - A role follows the groups when the user next logs in, not when the
    group changes at the provider: there is nothing to ask the provider
    in between. Node key expiry bounds how long that is, and `set-role`
    is the way to act sooner.
  - The groups are the `groups` claim the `allowed_groups` list already
    reads, from the verified ID token or from userinfo about the same
    subject, compared exactly. Nothing a user can type at the provider
    counts unless the provider puts it in that claim.
  - Local users and the socket are untouched: the first-Owner rule above
    stands unless the mapping names a group for `owner`.
- **Role autogroups name the holders of that role, and Owners are
  admins too.**
  `autogroup:owner`, `autogroup:admin`, `autogroup:network-admin`,
  `autogroup:it-admin`, `autogroup:billing-admin` and `autogroup:auditor`
  resolve to the users with that role, as tag owners and as sources and
  destinations of rules (their untagged devices). As auto-approvers
  they approve routes for those same devices, also at the moment a user
  is given the role. As with every approval by the policy, losing the
  role withdraws none (see `0009-routes.md`).
  `autogroup:admin` also holds the Owners, wherever it is used.
  Tailscale's service does this: an attribute targeted at
  `autogroup:admin` reaches the Owner's devices, while
  `autogroup:owner` reaches only theirs. No other role is counted in
  another's group. `autogroup:member` stays every user, whatever their
  role.
- **A role change takes effect at once.** Roles feed the packet filter
  through the role autogroups, so `set-role` is a change to the tailnet
  like a new policy: every connected node is sent its new filter and
  peer list. A demoted user does not keep the reach of the old role
  until something else happens.
- **A key records who created it**: the admin socket, or a user. This is
  separate from the user its nodes will belong to. Keys that exist when
  this arrives were all made on the socket and are recorded so.
  `rustscale preauthkeys create --as <user>` makes a key on that user's
  behalf, recorded and checked as theirs; it is how an administrator
  hands out keys limited to what a user may tag, and how the check is
  exercised by real clients before the API v2 has callers of its own.
- **The creator must own every tag on the key.** A user owns a tag when
  `tagOwners` lists them, a group they are in, a role autogroup they
  hold, or `autogroup:member`. A tag listed as an owner gives a user
  nothing: `"tag:prod": ["tag:ci"]` lets devices tagged `tag:ci` apply
  `tag:prod`, not the people who own `tag:ci`. Tailscale reads it so,
  and Headscale's `resolveTagOwners` follows it. `autogroup:tagged` as an
  owner stands for every tag the policy defines: a key or an OAuth client
  with any of them may give the tag, and a user gets nothing from it.
  Owners, Admins and Network admins may apply any defined tag, which is what
  `"tag:x": []` relies on. The socket may too. A tag still has to be
  defined in `tagOwners`, for everyone. Without a policy nothing defines
  tags and none is refused, as before.
- **Checked again when the key is used.** If the creator has since lost
  the tag, been demoted, or been removed, registration with the key is
  refused with Tailscale's message, "requested tags [...] are invalid or
  not permitted". As with an undefined tag, the refusal does not spend a
  single-use key. Nodes that already carry the tag keep it.
- **Keys go when their creator goes.** Removing a user deletes the keys
  they created and the keys made for them: `users destroy` does both, and
  deletes their devices too (see `0013-tagged-node-ownership.md`).

## What a role allows besides tags

The API v2 and the admin console authorize their callers by role
([0017](0017-api-v2.md), [0023](0023-admin-console.md)), following
Tailscale's table (policy and network settings: Owner, Admin, Network admin; users,
roles and devices: Owner, Admin, IT admin; keys: those four; read-only:
Billing admin and Auditor; Members administer nothing). That is where
"who may create a key at all" is enforced; `--as`, on the socket, checks
tags only.

## Changes to the plugin traits

- `User` gains `role`; `Store` gains `set_user_role`. Creating a user,
  locally or at first login, gives `member`.
- A new type, `Actor`, says who is asking for something: `Admin` (the
  socket) or `User(id)`. It is not named after keys because tags asked
  for by clients (#22) and callers of the API v2 (#8) are judged the
  same way.
- `AuthKey` and `NewAuthKey` gain `created_by`, an `Actor`.
- `PolicyEngine::check_tags` and `StateCtx::check_tags` take the users of
  the tailnet and the `Actor` asking. An engine without a notion of
  ownership ignores them.
- `Grant` gains `tags_by`, the `Actor` on whose authority a provider
  hands out the grant's tags. The core checks every grant's tags against
  it after the provider has answered, so ownership is enforced for any
  provider, not only for pre-auth keys. `Grant::user` sets it to the
  node's own user, never to `Admin`: a provider gets the administrator's
  freedom only by saying so.
- SQLite: one migration adding `users.role` (default `member`) and
  `auth_keys.created_by` (null for the socket).

## How it is checked

Ownership through each kind of owner, the any-tag roles, loss of
ownership and removal of the creator are tested on the policy crate and
the pre-auth provider. With official clients in the harness: a key made
`--as` a tag owner registers a tagged node; after the owner is taken out
of `tagOwners`, or demoted from a role that carried the tag, the same
key is refused and the client shows the reason. Role autogroups as rule
sources are checked by which peers a client can reach, and loses, when
roles change and nothing else does. Headscale has no
roles, so there is nothing to compare against there; Tailscale's own
captures do not cover them either.

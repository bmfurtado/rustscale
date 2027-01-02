# 0047: The core is told who asks for every change, and checks and records it

Status: accepted. The maintainer chose this on 2027-01-02.

## The problem

What a role may do was a table in the server's API code. The API and
the admin console asked it before calling the core; the admin socket
asked nothing, because whoever reaches it is the administrator. The
core itself took who asks only for keys, tokens and tags (#288). So:

- A new front end, or a new handler that forgot to ask, changed
  anything.
- A role taken away between the check and the change still made the
  change, except for keys, tokens and tags.
- Who made a change was logged by each front end in its own words, or
  not at all.

## Decision

- **The table is in `rustscale-types`**: `Role::may(Action)`. `Action`
  is one of the things the table speaks of (`WriteDevices`,
  `WritePolicy`, ...). The scope an OAuth token needs for an action
  stays in the API, because scopes are the API's words.
- **Every operation of the core that stores a change an administrator
  can ask for takes an `Actor` first**: `Actor::Admin` (the admin
  socket and the server's own commands), `Actor::User` or
  `Actor::OAuthClient`. The core reads the user's role, or that the
  client still exists, inside the transaction that makes the change,
  and answers `CoreError::NotAllowed` otherwise. The API answers that
  with 403.
- **An Owner is renamed and removed only by an Owner** or the
  administrator at the socket, as their role already was.
- **Front ends keep their own check**, before the core is called. It
  answers sooner and it is the only place an OAuth token's scopes are
  known. A front end that forgets is now refused by the core for users;
  for an OAuth client the core knows only that the client exists.
- **A change made through an OAuth token is the client's**, as on
  Tailscale, whose audit log names the client. A personal token's is
  its user's.
- **One line per change, written by the core** once the change is
  stored, to the log target `rustscale::audit`, with `by` (`admin`,
  `user:3`, `oauth-client:2`), `action` (`node.rename`, `policy.set`,
  ...) and `target` (`node:7`, `user:3`, `tailnet`, ...). What was
  refused, and what changed nothing, leaves no line. The front ends'
  own lines for the same changes are gone.
- **What a device or a person signing in does takes no `Actor`**:
  registering, logging in, answering an SSH check, opening a console
  session, and the API token a console session makes for itself. These
  are decided by the key, the provider and the policy, not by a role.
  Ending a console session does take one: anyone ends their own,
  as signing out does, and ending another's is managing users.
  An administrator deciding an SSH check for someone does take one,
  needs the right to change the policy, whose rule it overrules, and
  is recorded.
  Asking a device to update its client stores nothing, so it is
  checked when it is asked, and recorded for everyone whose request
  the device answered by starting.
  A test reads the core's sources and fails on an operation that
  stores a change and is neither told who asks nor on that short list.

## What it costs

- One more read of the user inside each transaction that changes
  something for a person.
- Every test that changes something names who does it, almost always
  `Actor::Admin`.
- The scopes of an OAuth token are still checked only by the API.
  Passing them to the core would make the core know the API's words.

## What comes next

The lines are only in the log, which the server does not keep. Tailscale
keeps its configuration audit log for 90 days and serves it through
the API; storing these records and serving them the same way is #311.

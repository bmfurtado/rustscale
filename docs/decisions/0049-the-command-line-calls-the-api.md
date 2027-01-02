# 0049: The command line calls the API

Status: accepted. The maintainer chose this on 2027-01-02.

## The problem

Three HTTP interfaces changed the same things, each with handlers and
JSON shapes of its own: `/v1` on the admin socket for the command
line, `/api/v2` for programs and the console, and `/admin/api` for what
the console needs and Tailscale's API lacks. Devices, keys, users,
routes, approval, zones, DNS settings and the policy each had a handler
in the first two, with their own parsing, views and errors, so every
feature was built twice and the two drifted (#289). The API's test of
who may call what did not cover the socket.

The other way considered was to keep both and share what is between
the handler and the core. It leaves two sets of request and answer
shapes to keep alike.

## Decision

- **The admin socket serves `/api/v2`**, the same handlers the network
  is served by. There the caller is the administrator
  (`Caller::Admin`, `Actor::Admin` to the core): no token is asked
  for, nothing is refused for who asks, and it is served whether or
  not the API is turned on for the network.
- **Only the socket's router says a request is the administrator's.**
  It marks every request it serves (`AtTheSocket`, a request
  extension); the network's router never does, and nothing a request
  carries can. A test calls every endpoint both ways.
- **The commands call the API at the socket.** A command's `--output
  json` is then what the API answers, in Tailscale's shape and names,
  and no longer a shape of the socket's own. The policy file is the
  exception: the API serves it as text, so `policy get --output json`
  still wraps it as `{"policy": ...}`, with `null` while none is set
  (the API then serves a file that says what the default allows, under
  the version `ts-default`). To the API an empty file takes the policy
  away; `policy set` refuses one, so that a file emptied by mistake
  does not.
- **The `/v1` handlers go one resource at a time**, each with the
  command that used it moved over in the same change. The settings,
  the audit log, the policy file and DNS zones are first. For the
  `zones` command the API's list of zones gained each zone's domain
  and device count ([0039](0039-dns-zones.md)).
- **What Tailscale's API lacks gets rustscale's own prefix,
  `/api/rustscale/v1`**, served like the rest to the socket, the
  network and the console, with the same callers and checks: creating
  local users, zones, keys for a user, approving a login. It comes
  with the first resource that needs it, and the console's
  `/admin/api` moves there. Users are that resource:
  `/api/rustscale/v1/users` creates and renames local users and lists
  every user with the login the policy knows them by and their
  provider's issuer and subject, none of which Tailscale's user object
  has a place for. The `users` command reads and shows that list, in
  the shape its `--output json` always had. Roles and removal go
  through Tailscale's own `/api/v2/users/{id}/role` and
  `/users/{id}/delete`; `users set-role` asks the server who a login
  names (`?login=`) and then names the user by id. As on Tailscale,
  where a person's access token cannot delete its own user, nobody
  removes themselves; the administrator at the socket is no user and
  removes anyone.
- **A few things stay on the socket alone**, because whoever may do
  them must already administer the server: making a console sign-in
  link for a user, and giving addresses to devices that lack one.
- **A key made at the socket through Tailscale's endpoint gives
  tags**, as an OAuth client's must: the administrator is no user for
  it to belong to. A key for a user is one of the things the own
  prefix is for.

## What it costs

- Scripts that read a moved command's JSON see other field names.
- The API's errors say `message` where the socket's said `error`; the
  command line reads both until the last `/v1` route is gone.
- Until every resource has moved there are two ways in at the socket.

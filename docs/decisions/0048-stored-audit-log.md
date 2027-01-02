# 0048: The audit log is stored with each change and served as Tailscale's is

Status: accepted. The maintainer chose on 2027-01-02 to store the log
and serve it as Tailscale does.

## The problem

Since [0047](0047-who-asks-for-a-change.md) the core writes one line
to the server's log for every change an administrator asks for. The
server does not keep its log, so who changed the policy last month
could be answered only by whoever collected it. Tailscale keeps a
configuration audit log for 90 days and serves it through its API
(`GET /api/v2/tailnet/{tailnet}/logging/configuration`, scope
`logs:configuration:read`); tools that read it there should be able to
read ours (#311).

## Decision

- **The record is stored in the transaction of its change.** The store
  has three more methods (`add_audit_record`, `audit_records`,
  `delete_audit_records_before`). A change that is rolled back leaves
  no record, and a record that cannot be stored fails its change: a
  change nobody can be held to is worse than one refused. The line in
  the log is written after the commit, as before.
- **What stores nothing else is recorded once it is done**: a client
  asked to update, an SSH check decided. There the request is already
  out, so a record that cannot be stored is logged as an error and the
  request is not failed.
- **A record holds** when, who (`Actor`), what the actor was called
  then, the core's name of the action (`node.rename`), the target
  (`node:7`) and the details the line has. The name is kept because a
  user can be renamed or deleted and a deleted user's record must
  still say who it was.
- **Records are kept for 90 days**, as Tailscale's are. Each new record
  clears out those that are older, so nothing runs in the background
  for it and a server where nothing changes keeps what it has.
- **The API tells each record in Tailscale's words**: the type of the
  target (`NODE`, `USER`, `API_KEY`, `TAILNET`, `ADMIN_CONSOLE`), the
  action (`CREATE`, `UPDATE`, `DELETE`, `APPROVE`, ...) and, where
  Tailscale has one, the property (`ACL_TAGS`, `MACHINE_NAME`,
  `USER_ROLE`, `ACL`, `DNS_CONFIG`, ...). Tailscale's words are
  coarser than ours (a DNS zone created is an update of the tailnet's
  DNS configuration), so `actionDetails` carries the core's own name
  and details. The filters are Tailscale's: `start` and `end`
  (required), `actor`, `target`, `event`.
- **`old` and `new`** are given for the policy file and for a user's
  role. Other changes tell the new value in `actionDetails`.
- **The line in the log leaves out a detail longer than 200 bytes or
  of more than one line**, which is the policy file, old and new; the
  line tells its length, as before, and the record has the text.
- **`origin` is worked out from who asked**, because the core is not
  told which way a request came: a person's is `ADMIN_CONSOLE`, an
  OAuth client's `CONFIG_API`, the administrator's at the socket
  `CONTROL`.
- **An OAuth client is named by the id it shows**, as an actor and as
  a target, not the number the store gave it, which a user may have
  too.
- **The `target` filter matches any part of a target's id**, as
  Tailscale's does. Tailscale's ids are unlike each other; ours are
  numbers that a device and a user can share, so the filter also takes
  one thing by kind and id, as the core names it: `node:7`.
- **Every role but Member reads the log**, as on Tailscale: it is one
  more thing the role table lets be read (`Action::ReadAuditLog`).
- **`rustscale audit`** shows it at the server's own socket, for the
  last day unless `--since` says otherwise, with the same filters.

## What it costs

- One more write in each transaction that changes something, and for a
  person one read of the users to name them.
- The policy file is stored again with every change of it, old and
  new, for 90 days.
- The mapping to Tailscale's words is a table in the API that a new
  action of the core has to be added to; a test fails until it is.
- Every event told is one of Tailscale's event names, so that its
  `event` filter finds it: a key or client deleted is `API_KEY.REVOKE`,
  since deleting is how Tailscale revokes one. Five changes have
  nothing like them there: a user renamed, a device placed in a zone
  or asked to update its client, an SSH check decided by an
  administrator, and addresses given to devices that lacked one. They
  are told as `USER.UPDATE`, `NODE.UPDATE` and `TAILNET.UPDATE`, which
  are not names of Tailscale's; a tool that asks only for Tailscale's
  events does not see them.

## What is left out

What devices and the server do by themselves (a device joining, a
login, a key expiring), `old` and `new` for other properties, the
target's name, and streaming the log elsewhere: #318.

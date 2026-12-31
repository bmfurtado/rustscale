# 0019: Device approval

Status: accepted (2026-12-30): the maintainer chose to keep the setting
in the database, changed while the server runs (see "Where the setting
lives").

## What Tailscale's own service does

- Device approval is a setting of the tailnet. An administrator turns
  it on in the admin console; the API shows it as `devicesApprovalOn`.
- With it on, a new device registers and then waits. It "cannot send or
  receive traffic" until an administrator approves it. Once approved it
  connects at once, without a restart or a new login.
- Approval belongs to the physical device, not to a node. A device
  several people share is approved once.
- An auth key can be made pre-approved. A device that joins with it
  does not wait.
- The API approves a device with `{"authorized": true}` and takes the
  approval back with `{"authorized": false}`.

Headscale main does the same, with the setting in its configuration
file (`node.device_approval`).

## Decision

### Who waits

`rustscale settings set --device-approval true` makes new devices
wait. It is off by default. When a device registers:

1. It joins with a pre-approved key (`preauthkeys create
   --preapproved`): the device is approved.
2. An administrator registers it with `nodes register`: the device is
   approved. The administrator looking at it is the review.
3. Otherwise, the machine already has a node: the new node takes the
   decision that machine has, approved or waiting.
4. Otherwise it is a new device: it waits if the setting is on, and is
   approved if the setting is off.

A login at the identity provider approves nothing. Neither does an
ordinary key.

Cases 1 and 2 also end the wait of a device that was waiting, for every
node it has.

### What stays as it was

- Every device registered before this change is approved.
- Turning the setting on or off changes no device that is registered.
- A device that reconnects, or logs in again after its key expired,
  keeps its decision.
- A device all of whose nodes were deleted is a new device when it
  comes back.

### One decision per device

A machine can hold several nodes, one per user (decision 0015). They
are always approved or waiting together. `nodes approve` and `nodes
unapprove` name one node and change all nodes of its machine.

### What a waiting device gets

It is registered and may stay connected to the server. It is told who
it is, that it is not authorized, and the relay map. Nothing else:

- no peers, and no other device is told about it;
- no packet filter, SSH rules, DNS settings or capabilities;
- it serves no routes, also ones approved for it;
- the built-in relay refuses it;
- an SSH check from it is refused.

The policy engine does not see waiting devices at all. That includes
`autoApprovers`: routes a waiting device advertises are not approved
by the policy while it waits. They are judged when the device is
approved.

The client shows "Machine is not yet approved by tailnet admin" and
prints a link to `<server_url>/admin`. That page says which command
approves a device. It is there whether the setting is on or off,
because `nodes unapprove` works either way, and it says nothing about
any device. The admin console has the same address (note 0023) and says
it there too.

### Taking approval back

`nodes unapprove` works whether the setting is on or off. The device is
cut off like a waiting one and its open connection stays.

A device that holds a reusable pre-approved key can approve itself
again by joining with it. Expire the key first. Tailscale and Headscale
behave the same way.

### Who may create pre-approved keys

Whoever may create keys. On the admin socket that is the
administrator. Through the API v2 it is the roles that manage keys
(Owner, Admin, IT admin and Network admin) and OAuth clients with the
`auth_keys` scope.

A Network admin, and a client with only `auth_keys`, may not approve
a device, but can let devices in with a pre-approved key. Tailscale
works the same way: its documentation asks only for the right to
generate keys, and for the `auth_keys` scope when an OAuth client
passes `preauthorized=true`. Tailscale's GitHub Action relies on that:
its identity needs only `auth_keys`, and the nodes it makes are
pre-approved. The maintainer chose this over asking for the right to
approve devices as well (2026-12-31).

### When the creator loses the role

(Proposed: the default until the maintainer says otherwise. It follows
the maintainer's general rule of 2026-12-31 to do as Tailscale's own
service does; this case was not put to them separately.)

The key stays as it is: valid, listed as pre-approved, and a device that
joins with it does not wait for approval, until the key expires or
someone revokes it. Only its tags are judged again at each use
(decision 0011). Whoever demotes an administrator and wants their keys
gone expires them. Keys made for a deleted user go with the user.

This follows Tailscale. Its documentation says what happens to the keys
of a suspended or deleted user, and nothing about a change of role.
Headscale's recordings of the live service show it
(`tag-member.hujson`, 2026-12-15): an administrator makes a reusable
pre-approved key and becomes a member, the key is still listed as valid
and pre-approved, and devices still join with it. Device approval was
off in that tailnet, so that such a key still spares a device the wait
is inferred from the unchanged key, not recorded.

### For the API v2

`Tailnet::set_node_approval(node, approved)` is the operation behind
`POST /device/{id}/authorized`. `Node.approved` is `authorized`,
`AuthKey.preapproved` is `preauthorized`, and
`Tailnet::device_approval()` is `devicesApprovalOn`, and
`Tailnet::set_device_approval(on)` changes it.

## Where the setting lives

In the database, as a setting of the tailnet, as on Tailscale. It is
not in the configuration file.

- `rustscale settings show` shows it. `rustscale settings set
  --device-approval true|false` changes it.
- A change takes effect at once, without a restart, and holds across
  restarts.
- It is read inside the transaction that registers a device. A device
  that registers while the setting is switched is judged by one value
  or the other, never let in by a stale one.
- Switching it changes no registered device and tells no client
  anything.
- `[node] device_approval` in the configuration file, Headscale's key,
  is refused as an unknown key. The server does not start with a
  setting it would ignore.

The `Store` trait gains `tailnet_settings` and `set_tailnet_settings`,
which read and replace one `TailnetSettings` value. Other settings of
the tailnet that Tailscale lets an administrator change while running
can join it there. Key expiry and the others that are in the
configuration file today stay there until someone decides to move
them.

The other choice was the configuration file, as Headscale does and as
every other setting of this server works. It was built first. It was
not taken because changing it takes a restart, and because the API
v2's `PATCH /tailnet/-/settings`, which Tailscale's Terraform provider
uses, could then show `devicesApprovalOn` but not change it.

## Differences from Headscale that remain

- Headscale still sends a waiting device its capabilities. Here it
  gets none.
- Headscale still hands waiting devices to its policy engine for
  filter rules. Here the engine does not see them.
- Headscale keeps the setting in its configuration file. Here it is in
  the database, as on Tailscale.

## How it is checked

`a_new_device_waits_until_an_administrator_approves_it` runs two
official clients: one joins with a pre-approved key, the other waits,
shows the client's own "not yet approved" message, cannot reach the
first, and starts working when approved, without a new login. The test
switches the setting on with the command while the server runs, and
off again at the end, after which a third client joins at once.

The pinned Headscale (0.29.8) has no device approval, so there is no
automated comparison yet. Headscale 0.30.0-beta.1 was run by hand with
the same two clients: the messages on the client and what the waiting
client is told match, apart from the capabilities above.

The rules for who waits are tested at the core, with a policy that
approves routes in force for the waiting router, and what a waiting
client is sent is tested over the control protocol.

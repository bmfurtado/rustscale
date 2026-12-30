# 0019: Device approval

Status: proposed. One choice is open for the maintainer: where the
setting lives (see "The open choice").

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

`[node] device_approval = true` makes new devices wait. It is off by
default. When a device registers:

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
any device.

### Taking approval back

`nodes unapprove` works whether the setting is on or off. The device is
cut off like a waiting one and its open connection stays.

A device that holds a reusable pre-approved key can approve itself
again by joining with it. Expire the key first. Tailscale and Headscale
behave the same way.

### For the API v2

`Tailnet::set_node_approval(node, approved)` is the operation behind
`POST /device/{id}/authorized`. `Node.approved` is `authorized`,
`AuthKey.preapproved` is `preauthorized`, and
`Tailnet::device_approval()` is `devicesApprovalOn`.

## The open choice

Where the setting lives.

- **In the configuration file** (built here, recommended for now). It
  is how every other setting of this server works today, key expiry
  included, and how Headscale does it. Changing it takes a restart. The
  API v2 can show `devicesApprovalOn` but not change it.
- **In the database, changed while running**, as on Tailscale: by a
  command now and by the API v2's `PATCH /tailnet/-/settings` later,
  which is what Tailscale's Terraform provider uses. This needs a place
  for tailnet settings in the `Store` trait, and the same question then
  arises for key expiry and the other tailnet settings Tailscale has.
  That is better decided once for all of them, with the API v2 (#8).

Moving from the first to the second later changes where one boolean is
read from. No stored device changes.

## Differences from Headscale that remain

- Headscale still sends a waiting device its capabilities. Here it
  gets none.
- Headscale still hands waiting devices to its policy engine for
  filter rules. Here the engine does not see them.

## How it is checked

`a_new_device_waits_until_an_administrator_approves_it` runs two
official clients: one joins with a pre-approved key, the other waits,
shows the client's own "not yet approved" message, cannot reach the
first, and starts working when approved, without a new login.

The pinned Headscale (0.29.8) has no device approval, so there is no
automated comparison yet. Headscale 0.30.0-beta.1 was run by hand with
the same two clients: the messages on the client and what the waiting
client is told match, apart from the capabilities above.

The rules for who waits are tested at the core, with a policy that
approves routes in force for the waiting router, and what a waiting
client is sent is tested over the control protocol.

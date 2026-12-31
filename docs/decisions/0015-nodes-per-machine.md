# 0015: A machine has a node for each user

Status: accepted (2026-12-30).

## Decision

A machine can hold several nodes: one for each user who has logged in on
it, and at most one tagged node.

### Why

Before, a machine had one node, and whoever logged in last took it over,
together with its id, name and addresses. The second person inherited
the first person's addresses, and everything the policy said about them.

Headscale gives each user their own node, and Tailscale's fast user
switching expects it: after `tailscale login` as a second person,
`tailscale switch` returns to the first without a new login, because the
first node still exists.

### Which node a registration uses

When a machine registers, the server looks at the nodes that machine
already has and picks one to renew. If none fits, it creates a new node.

A registration **without tags** (a user logging in, or a user's key):

1. The user already has a node on the machine: renew it.
2. Otherwise, the machine has a tagged node and this user is the one who
   tagged it: take it back as the user's own node.
3. Otherwise: create a new node. Other users' nodes are left alone.

A **login where the client asks for tags** (`--advertise-tags`, see
decision 0004):

1. The machine has a tagged node that this user tagged: renew it.
2. The machine has a tagged node that someone else tagged: refuse.
3. Otherwise, the user already has a node on the machine: tag that node.
4. Otherwise: create a new tagged node.

A login never changes a node that belongs to another user.

A **key with tags** (made by an administrator for that purpose):

1. The machine has a tagged node: renew it, whoever tagged it.
2. Otherwise, the key's user has a node on the machine: tag that node.
3. Otherwise, exactly one user has a node on the machine: tag that node.
4. Otherwise, the machine has no nodes: create a new tagged node.
5. Otherwise, several other users have nodes there: refuse, because the
   key cannot tell which node to take.

### Reconnecting

A client that reconnects names its node key. The server finds the node
by that key and checks it is on the machine the Noise session proved. A
node key belongs to one node. It cannot be claimed for a node on another
machine, or for another user's node on the same machine.

As on Tailscale's own service, an auth key sent along with a node key
that is still valid is ignored: it is not checked, not used up, and
changes nothing about the device (decided 2026-12-31). The official
container and `tsnet` programs send their auth key at every start, long
after a single-use key is spent, and a restart must neither lock a
device out nor undo the tags and expiry an administrator set.

To apply a new auth key to a device that has joined, run
`tailscale up --force-reauth`. The device then comes with a new node key,
and the rules above decide which node it renews. A device whose node key
has expired also needs an auth key that is accepted.

Tailscale's documentation does not say this. Headscale's repository holds
recordings of the service doing it
(`hscontrol/servertest/testdata/steps/reauth-wake.hujson`).

### Storage

Machine keys are no longer unique in the stores. `Store` has
`nodes_by_machine_key`, which returns all of a machine's nodes, in place
of `node_by_machine_key`. SQLite rebuilds the node table to drop the
constraint (migration 8).

The rules above live in one place in the core (`node_for_grant`) and run
inside the registration's transaction, so no store backend can apply
them differently.

## Differences from Headscale that remain

Headscale also lets any login take over a tagged node that joined by a
login, and has rules for which pre-auth key may re-authenticate a tagged
node. Here only the user who tagged the node takes it back.

## What this costs

A machine that changes hands leaves its old node behind, expired once
its user logged out, until an administrator removes it; and the second
node of a machine called `laptop` is named `laptop-1`.

## How it is checked

`another_user_on_the_same_machine_gets_a_second_node_as_on_headscale`
logs two users in on one official client, on rustscale and on the pinned
Headscale, switches back, and compares what was observed. The rule for
which node a registration renews is tested at the core, and every store
passes `a_machine_can_hold_several_nodes`.

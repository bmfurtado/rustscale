# 0015: A machine has a node for each user

Status: proposed (2026-12-29).

## Decision

- **Someone else logging in on a machine gets a node of their own.**
  Until now the machine's node was handed to whoever logged in last,
  with its id, name and addresses. A machine now holds a node for each
  user who logged in on it, each with its own addresses and name, as
  Headscale does and as Tailscale's fast user switching expects: after
  `tailscale login` as a second person, `tailscale switch` goes back to
  the first without a new login, because the first node is still there
  under its own node key. Handing the node over also gave the second
  person the first one's addresses, and whatever the policy and other
  people's notes said about them.
- **The node key says which node comes back.** A client that reconnects
  names its node key; the server looks the node up by it and checks that
  it is on the machine the Noise session proved. A node key belongs to
  one node: it cannot be claimed for another machine's node, nor for
  the node another user has on the same machine.
- **A machine has at most one tagged node.** A tagged node belongs to
  its tags, whoever put it there. A key with tags renews the machine's
  tagged node. If there is none, it takes over the node of the user the
  key belongs to, or else that of the one user who has a node there; it
  is refused only when several other users have nodes there, since it
  cannot tell which. A user's key or login renews that user's node, or
  takes the tagged node back if that user is the one who tagged it. A
  login whose client asks for tags does the same and then tags the
  node; it is refused where another user put the machine's tagged node
  there (see decision 0004).
- **The stores no longer keep machine keys unique.** `Store` has
  `nodes_by_machine_key`, giving all of a machine's nodes, in place of
  `node_by_machine_key`. Which of them a registration is for is decided
  in the core (`node_for_grant`), in the registration's transaction, so
  the rule lives in one place and no backend can disagree. SQLite
  rebuilds the node table to drop the constraint (migration 8).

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

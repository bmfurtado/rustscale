# 0035: When devices and users were last seen

Status: accepted by the maintainer (2027-01-01). Follows Tailscale's service, as the
maintainer asks for where its behaviour is known.

## Context

Clients show when a peer that is offline was last connected, and
Tailscale's API and console show it of devices and of users. The server
knew only who is connected now.

## Decision

1. `Node.last_seen` and `User.last_seen` hold the times, and
   `StoreOps::mark_seen` writes them, for any number of nodes and users
   at once. It never moves a time back, so writes that overtake each
   other do no harm.
2. A node's time is written when its last map stream ends. For a server
   that stops under its clients it is also written for every connected
   node when the server is asked to stop, and every 10 minutes. After a
   crash, a device that does not come back is thus shown as last seen up
   to 10 minutes too early.
3. Writing a time does not move the tailnet's generation: it would have
   every map built anew for each device that leaves. The core keeps in
   memory when each node left since the server started, and
   `Tailnet::presence` puts that before what was read from the store.
4. A user is seen with their own devices, when they log in on a device or
   sign in to the console, and while they use the console. The time is
   kept on the user because it has to outlast the device and the session:
   someone who signed out a minute ago was here a minute ago. Tagged
   devices are nobody's, and using an access token does not count.
5. Clients are sent the time of a peer that is offline, and none for one
   that is online, as by Tailscale. A client keeps the old time when it
   is told that a peer is back, which it does not show.

## Where this differs from Tailscale

- In the update that says a peer just left, Tailscale's service rounds
  the time up to the next 10 minutes, and a later full map has the exact
  one. Here it is exact at once, as in Headscale: rounded up, clients
  would show a time that has not come yet.
- A connected device whose key expired is shown offline to its peers,
  without a time. Tailscale shows it online.

## What it costs

One more method for every store, and a write for each device that leaves.
The alternative of a generic `update_node` needs a transaction that reads
the node first, and cannot mark many at once. Times in a table of their
own would keep the node rows from being written again, but every reader of
a node would have to ask twice.

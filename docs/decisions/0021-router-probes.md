# 0021: Probing the routers of a shared subnet

Status: accepted (2026-12-30): the maintainer chose "off unless
configured". It adds to [0009](0009-routes.md), which says how the router
serving a shared subnet is chosen.

## Decision

The server can ask the routers that share a subnet whether they are
still there, and move the subnet away from one that does not answer.

### Why

A router can keep its connection to the server open and still be of no
use: its process hangs, or the machine is frozen. Without a probe such a
router keeps its subnets until the connection closes, which can take
minutes or never happen.

### What the others do

- **Tailscale's service** moves a subnet when its router "goes offline".
  Its documentation gives about 15 seconds after `tailscale down` and
  says it can take longer after a network partition. It does not say how
  a router is judged offline.
- **Headscale** (0.30) probes every 10 seconds, waits 5 seconds for the
  answer, and has this on by default.

### Off unless configured

Routers are probed only when `[node.routes.ha] probe_interval` is set.
Absent or `0s`, a subnet moves only when its router's connection closes,
as before. The keys and their limits are Headscale's: an interval of at
least `2s`, and a `probe_timeout` (default `5s`) of at least `1s` and
shorter than the interval.

### One round of probes

1. The routers to probe are the connected routers that share a subnet
   with another connected router, and every router already marked as not
   answering.
2. Each is sent a request, on its map stream, to call the server back at
   an address made for this one probe.
3. A router that calls back within the timeout is healthy.
4. A router that does not is marked as not answering. It serves no
   subnet and stands by for none, shared or its own, until the mark is
   cleared.
5. The marks of a round are applied together, so a subnet moves once.

### When a mark is cleared

- The router answers a later probe.
- The router opens a new connection to the server.
- The router disconnects, or has no subnet left to serve.

A router that answers again stands by. The subnet stays with the router
that took it over, as 0009 says of any router that comes back.

When no router of a subnet answers, nobody serves it, and the first one
to answer again takes it.

### What differs from Headscale

- **Off by default**, as chosen above.
- **The answer must come over the router's own Noise connection.**
  Headscale accepts an answer from anyone who knows the probe's address.
  Here the server checks that it comes from the machine the probe was
  sent to. Official clients answer either way.
- **The first probe after a router connects never marks it.** It may not
  have taken in its first map yet. Headscale does the same, and also
  holds back the results of every router linked to it through a shared
  subnet; that is left out, because here a subnet does not move back
  when a router returns, so a late result cannot move it twice.
- **A connected router whose map stream has stopped taking requests
  counts as not answering.**

The marks are kept in memory. After a restart every router starts as
healthy.

## Trade-offs

- **The probe shows that the router's client is alive and reaches the
  server, not that it forwards packets.** A router with IP forwarding
  switched off still answers. This is what Headscale's probe shows too.
- **With probing on, a router that is slow to answer for one round loses
  its subnets** and does not get them back while another router serves
  them. A longer `probe_timeout` makes this rarer and failover slower.

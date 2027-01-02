# 0009: Subnet routes and exit nodes

Status: accepted (2027-01-02), as built. It follows Headscale wherever
Headscale has an answer; the places where it does not are listed under
trade-offs. The maintainer decided on 2026-12-30 that subnet routes
inside 100.64.0.0/10 stay allowed. [0021](0021-router-probes.md) adds
probing of routers, and the engine's answers about routes are now part
of one answer ([0030](0030-one-policy-answer.md)).

## Decision

- **A route is served once it is both advertised and approved.** A
  device advertises routes (`tailscale set --advertise-routes`,
  `--advertise-exit-node`); the server reads them from the `Hostinfo` it
  already keeps. An administrator approves routes per node with
  `rustscale nodes approve-routes`, and `rustscale nodes list-routes`
  shows what each node advertises, is approved for and serves. The
  approvals are stored on the node. Neither half does anything alone:
  an advertised route that is not approved reaches nobody, and an
  approval may be given before the device advertises the route and
  outlives the device withdrawing it.
- **Approving replaces.** `approve-routes` sets the whole list, as in
  Headscale; an empty list withdraws every approval.
- **Approvals belong to the node as it was approved.** When a machine
  registers again under another user or with other tags, it keeps its
  node and addresses but starts with no approved routes.
- **An exit node needs both exit routes.** Approving `0.0.0.0/0` or
  `::/0` approves both, because clients only offer a peer as an exit
  node when it has both.
- **One node serves a subnet at a time.** When several nodes are
  approved for the same subnet, peers are sent to one of them: the one
  already serving it while it stays connected, otherwise the connected
  one with the lowest id. A subnet whose routers are all disconnected is
  served by nobody. Exit routes are not shared out this way: every exit
  node is offered, connected or not, and each client picks its own.
- **A node's own address is not a route.** A single address inside the
  ranges nodes are numbered from stays approved if someone approves it
  but is never sent to clients, where it would take another node's
  traffic, and never counts as a route of the node's to the policy
  engine, where it would give the node peers and filter rules.
  Tailscale's service does count it there.
- **The policy engine sees served routes only.** It is handed the routes
  a node both advertises and is approved for, and compiles the filters
  for subnet routers and exit nodes from those.

- **The policy approves routes too.** The policy file's `autoApprovers`
  approve a route for a node as soon as it advertises it: an entry of
  `routes` covers the route it names and every route inside it, for the
  users, groups and tags listed, and `exitNode` covers the exit routes.
  An entry for `0.0.0.0/0` approves every IPv4 subnet and no exit node.
  The policy is asked when a node registers, when it reports other
  routes, and for every node when the policy changes. It only ever adds
  approvals: one it no longer gives stays until an administrator
  withdraws it, and one an administrator withdraws comes back the next
  time the node reports its routes if the policy still gives it. All of
  this is as in Headscale, and the decisions match what Tailscale's
  service approved in the captures where it was left to the policy.
  The engine answers through a new `PolicyEngine::auto_approved_routes`,
  which defaults to approving nothing.

- **A device is told only of the routes the policy lets it use.** A
  peer's route is left out of what a device is sent unless a rule lets
  the device send to it or be reached from it, directly or through a
  subnet the device itself routes, or the device routes the same subnet.
  A device with no rule for a subnet therefore never sends traffic that
  way, instead of sending it to a router that drops it. This is
  Headscale's rule, and it gives the routes Tailscale's service sent in
  the captures, apart from the overlapping-router captures Headscale
  also leaves out of its comparison. The engine answers through
  `PolicyEngine::peer_routes`, which defaults to keeping no route
  back (now a method of `TailnetPolicy`, see `0030-one-policy-answer.md`).
  The router itself is always told of everything it serves.
  The exit routes cover every address, so they go by another test: a
  device is told of an exit node only if a rule lets it send to the
  internet, and only of a node serving both exit routes.

- **A grant with `via` gives its sources the route on the routers it
  names.** The core tells the engine, for every router, the routes it
  serves and those it stands by for, and the engine answers with the
  routes a device is told of on each peer. For a source of a `via`
  grant that is the route on a router carrying one of the grant's tags
  and on no other: the one serving the route for everyone if it is
  among them, otherwise the one with the lowest id, even while a router
  without the tag serves the route for everyone else. A device that
  another rule lets reach the route without `via` keeps to the router
  serving it for everyone. Exit nodes are not chosen between: a source
  is offered every exit node the grant names. This is Headscale's
  `ViaRoutesForPeer`, and it gives the routes Tailscale's service sent
  in all of the grant captures.

  Two things differ from Headscale. A subnet router that is not
  connected, or whose key has run out, is nobody's way to a subnet
  here, steered or not, where Headscale still hands a steered source
  the route on its only named router while that router is away. Exit
  nodes are offered while disconnected, as before, since each client
  picks its own and sees which are online. And among several named
  routers Headscale picks the one connected longest; the core keeps no
  such record, so the lowest id is picked unless one of them already
  serves the route. Whatever an engine answers, the core only passes
  on a route on a router that can carry it now.

## Trade-offs

- **Which router serves a subnet is kept in memory, not in the store.**
  After a restart it is chosen again as routers reconnect, so a subnet
  can move once to another router. Storing it would avoid that at the
  cost of a write on every connect and disconnect; Headscale keeps it
  in memory too.
- **A router counts as able to serve while its connection to the server
  is open,** unless probing is switched on: then one that stops
  answering the server's probes is passed over too
  ([0021](0021-router-probes.md)).
- **`AllowedIPs` lists a node's addresses first, then its routes,** as
  Tailscale's own service does. Headscale sorts them together. Clients
  do not care about the order.
- **A router standing by for a shared subnet is told the subnet is its
  own to accept,** though not that it is the one serving it, as
  Tailscale's service does.

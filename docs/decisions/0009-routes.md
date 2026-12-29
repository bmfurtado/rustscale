# 0009: Subnet routes and exit nodes

Status: proposed. It follows Headscale wherever Headscale has an answer;
the places where it does not are listed under trade-offs.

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

## Trade-offs

- **Which router serves a subnet is kept in memory, not in the store.**
  After a restart it is chosen again as routers reconnect, so a subnet
  can move once to another router. Storing it would avoid that at the
  cost of a write on every connect and disconnect; Headscale keeps it
  in memory too.
- **A router counts as able to serve while its connection to the server
  is open.** Headscale also probes routers and moves a subnet away from
  one that stops answering; that is not built (#57).
- **`AllowedIPs` lists a node's addresses first, then its routes,** as
  Tailscale's own service does. Headscale sorts them together. Clients
  do not care about the order.
- **A router standing by for a shared subnet is told the subnet is its
  own to accept,** though not that it is the one serving it, as
  Tailscale's service does.

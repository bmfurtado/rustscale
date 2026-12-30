# 0016: Prometheus metrics

Status: accepted (2026-12-30): the maintainer chose "own names, open listener".

## Decision

- **Metrics get a listener of their own, off by default.**
  `metrics_listen_addr` names it, as in Headscale. `/metrics` is never
  served on `listen_addr`, the port clients reach, or on the admin
  socket.
- **The endpoint has no authentication.** Prometheus scrapes plain HTTP
  endpoints, and Headscale's is open in the same way. Who can read the
  metrics is decided by the address the listener is bound to.
- **Names are rustscale's own.** Metrics are called `rustscale_...` and
  describe what this server does (`docs/metrics.md`), not Headscale's
  internals.
- **Label values never come from a client.** They are fixed sets or the
  server's route table; a request no route matched is counted as
  `unmatched`. No metric names a node, a user or a key.
- **Store calls are timed by a wrapper in the server,** around whichever
  `Store` the config selects. The plugin API does not know about
  metrics.

## Trade-offs

- A dashboard or alert written for Headscale does not work unchanged:
  its queries name `headscale_...` metrics, several of which describe
  parts Headscale has and rustscale does not (its node store and
  batcher). Keeping Headscale's names for the few that overlap would
  make such a dashboard look half-working instead.
- Anyone who can reach the metrics address learns how many nodes are
  connected and how busy the server is. Nothing there identifies a
  node or a user, and nothing is served until the operator sets the
  address. Authentication or TLS on this listener can be added later
  without changing the metrics.
- Per-node or per-user metrics would be useful for debugging and are
  left out: their number grows with the tailnet, and they would put
  names into an unauthenticated endpoint.
- A method added to `Store` has to be added to the timing wrapper's
  list. The build fails until it is, so none can be missed.

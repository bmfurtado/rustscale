# 0014: A DERP relay and STUN server inside rustscale

Status: accepted (2026-12-30). The maintainer asked for the relay as part
of Headscale parity and accepted the choices below.

## The problem

Clients need a DERP relay before they come up, and a STUN server to find
a direct path. Until now a rustscale server either sent its nodes to
Tailscale's public relays (0008) or needed a relay someone else runs.
Headscale can serve both itself (`derp.server`); so can rustscale now.

## Decision

- **Off unless asked for.** `[derp.server] enabled = true` turns it on.
  A relay needs the server reachable from every node over TLS and a UDP
  port open for STUN, which a default install cannot promise. What a
  server without it announces is unchanged: Tailscale's relays (0008).
- **The relay answers on the server's own address,** at `/derp`, as
  Headscale's does: one hostname, one certificate, one port to open.
  Nodes are told the host and port of `server_url`. STUN is UDP and has
  its own `stun_listen_addr` (default `0.0.0.0:3478`).
- **It is a relay of your own** in the sense of 0008: a server that
  enables it fetches no relay lists unless `derp.urls` is written out.
  The administrator who sets up a relay gets traffic through that relay
  only, and adds Tailscale's as a fallback by naming the URL. Headscale
  differs: its example config lists both.
- **Only the server's nodes may use it** (`verify_clients`, on by
  default, as in Headscale). A client proves it holds a node key by the
  protocol's handshake; the relay then asks the store whether that key
  is a node's and has not expired. It asks again every minute for as
  long as the client stays connected, so a node that is deleted or whose
  login runs out loses the relay within a minute. Tailscale's `derper`
  and Headscale check at connect only. If the store cannot be asked the
  answer is no.
- **Its own key,** in `private_key_path`, apart from the Noise key:
  clients never pin it, so it can be replaced without anyone logging in
  again.
- **One relay, no mesh.** Several relays in one region forward for each
  other and need a shared mesh key. rustscale is one process; the frames
  of that protocol are refused, and there is no key that grants a client
  more than relaying.
- **A separate crate with no view of the tailnet.**
  `rustscale-derp-server` speaks DERP and STUN and is told who may
  connect through its `Admission` trait; the server crate supplies the
  HTTP upgrade and the answer from the store, behind the `derp-server`
  Cargo feature (on by default). The region reaches clients through the
  existing `DerpSource` seam; no trait in `rustscale-plugin-api` changed.
- **Ported from Tailscale's `derp`, `derpserver` and `net/stun`**
  (BSD-3-Clause), with attribution in the files. The handshake's NaCl
  box is built from the `salsa20` and `poly1305` crates and
  `x25519-dalek`, which the workspace already uses: the `crypto_box`
  crate has no release that builds against our curve25519-dalek. It is
  checked against NaCl's own test vector and by official clients.

## Trade-offs

- **The relay is only as reachable as the server's HTTPS.** Tailscale
  clients speak DERP over TLS and nothing else. rustscale serves TLS
  itself when given a certificate (`tls_cert_path`), and the relay then
  needs nothing in front of it; official clients are tested that way.
  Behind a reverse proxy instead, the proxy has to pass the
  `Upgrade: DERP` request through, which the control protocol already
  asks of it. With an `http://` server URL the relay cannot be used by
  real clients and the server says so at startup.
- **Behind a proxy the relay sees the proxy's address,** not the
  client's, unless the proxy is one of `trusted_proxies` (note 0034).
- **No rate limits.** A node can push as much through the relay as the
  server's link carries. `derper` can limit bytes per client; this does
  not yet. Each client's queue is bounded and a client that does not
  read is dropped after two seconds, so one node cannot hold memory or
  stall the others.
- **A second connection with a node's key takes over, and the first is
  left open** until it ends by itself. `derper` instead marks both as
  duplicates and stops serving a key whose connections keep fighting.
  Leaving the old one alone gives the same end (two machines sharing a
  key do not throw each other out in a loop) with far less state. The
  older connection gets the key's packets again if the newer one ends
  first, and a key holds at most four connections: a fifth closes the
  oldest, so one node cannot pile up connections.
- **STUN answers from whichever address the system picks.** On a host
  with several addresses, bind `stun_listen_addr` to the public one.
- **Admission is asked once a minute per connected client:** one indexed
  read each. At some thousands of nodes this wants a cache keyed on the
  store's generation.

## Not built

DERP over WebSocket (clients in a browser), the TLS certificate trick
that lets a client skip a round trip, `/bootstrap-dns` and
`/generate_204`, per-client rate limits, relay metrics, and Headscale's
`automatically_add_embedded_derp_region = false` (announce the relay
through a hand-written region instead).

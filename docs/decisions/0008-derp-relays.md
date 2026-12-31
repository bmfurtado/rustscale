# 0008: Tailscale's public DERP relays by default

Status: accepted (2026-12-25): the maintainer chose "on by default".

## Decision

- **A new server announces the relays Tailscale runs.** Clients need a
  DERP relay before they come up at all. Unless the config says
  otherwise, rustscale fetches the list of Tailscale's public relays
  (`https://controlplane.tailscale.com/derpmap/default`) and sends it to
  its nodes, as Headscale does. `[derp] urls` names other lists or none,
  and `[[derp.regions]]` adds relays of your own.
- **A server with relays of its own keeps to them.** When the config has
  `[[derp.regions]]` and no `urls`, nothing is fetched. Nodes choose
  their home relay by latency, so adding Tailscale's relays to such a
  server, which is every server configured before this default existed,
  would move traffic to servers its administrator never chose. Using
  both takes an explicit `urls`. Headscale differs here: its example
  config lists Tailscale's URL, so the choice is visible in the file.
- **The list is kept fresh.** It is fetched at startup and again every
  `refresh_interval` (3 hours, Headscale's default). When it changes,
  connected nodes get the new list on their open map streams.
- **Sources are merged in order,** the URLs as listed and then the
  regions in the config, and a region replaces an earlier one with the
  same id. So a relay of your own can take the place of a fetched one.
- **A list that cannot be read never stops the server.** At startup the
  server comes up without that list and asks again every 30 seconds; later
  it keeps the last list it read. The list is someone else's service, and
  an outage there should not take a control server down with it.
- **A list is taken whole or not at all.** A document that is not a DERP
  map, has no regions, has a region or node whose id disagrees with
  where it is listed, or names two nodes of a region alike is refused,
  and the previous list stays.
- **The list is fetched over https.** It decides which servers every
  node hands its traffic to, so plain http is accepted only from the
  machine itself, redirects are not followed, and a fetched list cannot
  turn off certificate checks (`InsecureForTests` is dropped).
- **Fetching is a plugin.** `rustscale-derp-url` implements `DerpSource`
  and sits behind the server's `derp-url` Cargo feature, on by default.

## Trade-offs

- **It leans on Tailscale's servers.** The relays belong to Tailscale and
  come with no promise to anyone who is not their customer. We know of no
  published terms that allow or forbid this use; Headscale has shipped the
  same default for years. Relayed packets stay encrypted end to end, but
  the relay sees which node keys talk and from which addresses. And the
  server itself contacts `controlplane.tailscale.com`, which a default
  install did not do before. The alternative, no relays until the
  administrator sets some up, makes a first install fail in a way that is
  hard to diagnose: `tailscale up` hangs.
- **Nothing is kept on disk.** If the server restarts while the list
  cannot be read, nodes are told there are no fetched relays until it can
  be, and those behind hard NATs lose each other meanwhile. Keeping the
  last list in the database would close that gap; it is left out until
  someone needs it.
- **Starting without relays is quiet.** The server logs a warning rather
  than refusing to start. Refusing would be louder, but would tie every
  restart to an outside service.

## Not decided here

A relay built into rustscale (see 0014). Removing single regions of a
fetched list, which the policy file does (see 0022). Reading lists from
files, and Tailscale's `HomeParams` region scores, which are not passed
on.

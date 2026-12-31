# 0022: Relays set in the policy file

Status: accepted (2026-12-30): the maintainer chose "accept as built".
Relays change on the word of whoever may set the policy, and
`OmitDefaultRegions` drops the built-in relay with the rest.

## The problem

A Tailscale policy file can hold a `derpMap` section. On Tailscale's own
service it changes the relays of one tailnet, starting from the relays
Tailscale runs for everyone:

- a region written under an id from 900 to 999 is added;
- a region written as `null` is removed, whatever its id;
- `OmitDefaultRegions: true` removes every relay of Tailscale's, and is
  refused unless the policy adds at least one region.

Headscale reads the section too. rustscale refused it. A rustscale
server has no relays of Tailscale's to start from, only what its
configuration says (0008, 0014), so what the section starts from and
what "default regions" means has to be said.

## Decision

- **The policy changes the relays the configuration yields.** The server
  first merges its sources as before: the fetched lists, the regions in
  the config, the built-in relay. The policy's section is then applied
  to that map, and the result is what nodes are sent. Headscale does
  the same.
- **"Default regions" are the configured ones, all of them.**
  `OmitDefaultRegions` drops every region the configuration yields,
  the built-in relay's included, and leaves only what the policy adds.
  On Tailscale the defaults are Tailscale's relays; here they are
  whatever the administrator of the server set up, which on a default
  install is the same list.
- **The policy never makes the server fetch anything.** A server with
  relays of its own still does not fetch Tailscale's (0008). A policy
  that removes region 1 on such a server removes nothing, because
  region 1 was never there.
- **A region the policy adds replaces a configured one with the same
  id.** The built-in relay is region 999 unless configured otherwise, in
  the range a policy may write, so a policy can announce another relay
  in its place. The relay itself keeps running; it is only no longer
  announced.
- **Checked as Tailscale checks it, in its words.** Ids outside 900 to
  999, a region whose `RegionID` differs from its key, a region without
  nodes, a node whose `RegionID` differs from its region's, a node named
  `tailscale.com` or under it, a field that does not exist. 34 of
  Tailscale's 35 recorded answers are matched; the last is below.
- **`HomeParams` is read and not sent,** as on Tailscale, whose devices
  were sent no region scores whatever the policy said.
- **Changes reach connected nodes at once,** on their open map streams,
  like any policy change.
- **The policy engine has the last word through its trait.**
  `TailnetPolicy::derp_map` (see `0030-one-policy-answer.md`) is given
  the configured map and returns the one to send; its default returns
  the map unchanged. The core does not know what a `derpMap` is.

## Trade-offs

- **Whoever may set the policy now chooses the relays.** Until now
  relays were set only in the server's config file, by whoever runs the
  machine. A relay sees which node keys talk and from which addresses,
  though not what they say. Setting the policy takes the admin socket
  today; once an API hands out narrower rights, the right to edit the
  policy includes this, as it does on Tailscale.
- **A policy can leave a tailnet without relays,** by removing every
  configured region one by one. Clients then cannot finish connecting.
  It is not refused, since nothing shows Tailscale refuses it; the
  server logs a warning when such a policy is put in force.
- **A client is slow to leave a relay that is taken away.** With
  official clients, a connected, idle client whose home relay was
  removed had not chosen another two minutes later: it prefers the
  relay its recent measurements favoured and measures again only
  occasionally. It picks the new relay at its next measurement. Clients
  that connect after the change are not affected. This is the client's
  behaviour on any control server.
- **One of Tailscale's refusals is not made:** a node on the IP address
  of one of Tailscale's relays. That takes Tailscale's current list of
  relays, which a server with relays of its own never fetches. Headscale
  leaves it out for the same reason. Where Tailscale says "Tailscale
  host name" of one of its relays' names, rustscale says "Tailscale
  hostname or subdomain", the words Tailscale uses for the rest of its
  domain.
- **`InsecureForTests: true` on a node is refused,** where Tailscale
  would pass it on. It turns off the check of the relay's certificate,
  which nothing rustscale sends does (0008). Refusing says so; dropping
  it silently would leave a relay that clients cannot use.
- **`Latitude`, `Longitude` and `STUNTestIP` are read and not passed
  on.** Tailscale passes them on. Clients make no use of the first two,
  and the third is for Tailscale's own tests.

## Not decided here

Region scores for the configured relays (Headscale reads them from a
file; rustscale has no place for them yet).

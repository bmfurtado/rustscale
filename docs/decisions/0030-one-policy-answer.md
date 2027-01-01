# 0030: The policy engine answers once for the whole tailnet

Status: accepted. The maintainer chose "One answer for the whole tailnet"
(2026-12-31).

## Context

To build one device's map the core asked the policy engine five separate
questions (visible peers, packet filter, SSH rules, routes, attributes),
and a sixth for the relays. That had two costs:

- The built-in engine evaluates a policy for the whole tailnet at once
  and keeps the result. For each question it had to find out whether that
  result still held, by copying every user and device and comparing.
- Each question was answered by the policy in force at that moment, so a
  map built while the policy changed could mix two policies.

## Decided

1. `PolicyEngine::evaluate(ctx, view)` replaces the six questions. It
   returns a `TailnetPolicy`: what the policy in force means for that
   tailnet.
2. The core reads the maps of all devices from that one answer. It asks
   again when the stored tailnet changes (its generation moves) or the
   engine is given another policy, and not in between.
3. An answer never changes. A device's map is built from one answer, so
   it is always by one policy.
4. `TailnetPolicy` must say who sees whom and what the packet filter is.
   SSH rules, routes, attributes and relays have defaults: no SSH, every
   route its router serves, no attributes, the configured relays.
5. `AllowAll` in `rustscale-plugin-api` is the answer where there is no
   policy. The core uses it when it has no engine.

`check`, `set_policy`, `check_tags` and `auto_approved_routes` stay on
the engine. They are asked about a policy or a device that is not in
force or stored yet.

## What follows

- **Which routers are up is told to the answer, not to `evaluate`.** That
  changes as devices connect and disconnect, without the tailnet or the
  policy changing. `TailnetPolicy::peer_routes` is therefore given the
  routers each time.
- **An answer may depend on nothing else.** An engine whose rules change
  with the time of day, say, is not asked again when the hour comes.
  Whatever a policy is to go by has to be part of the stored tailnet.
- **A failure is told in one place.** `evaluate` can fail; reading from
  its answer cannot.
- **Streams share more than the policy.** There is one value for all of
  them to read, and the nodes as they are told to others are kept with it
  (see `0036-when-map-updates-are-sent.md`).

## Alternatives

- **One answer per device, as plain data.** Simpler to write and to send
  to a plugin in another process, but the engine would still be asked for
  every device on every change, and would have to recognise the tailnet
  each time.
- **The whole answer as plain data.** With everybody allowed to see
  everybody that is a list of all devices for each device, a million
  entries for 1,000 devices, made before anyone asks.
- **Keeping the separate questions.** No change for plugins, but none of
  the above.

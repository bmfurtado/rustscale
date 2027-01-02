# 0045: A plugin can add a service that starts and stops with the server

Status: accepted. The maintainer chose this on 2027-01-02.

## The problem

A plugin was built from its settings and from then on only answered
calls (#293):

- It could not say that something changed. A change in a plugin's relays
  reached connected devices with whatever next changed their map. Our
  own fetched relays did better only because the server wired them by
  hand.
- It had nowhere to start work. `Plugin::build` has no effects, because
  `configtest` calls it too ([0038](0038-third-party-plugins.md)), so a
  plugin that refreshes something had to begin inside its first call.
- It was not told when the server stops, so it could not give back a
  lease or a record it held elsewhere.

Exit nodes from a VPN provider and posture checks both need all three: a
list or facts that change outside the server and have to reach connected
devices.

## Decision

- **A sixth kind of `Extension`, `Service`.** `build` stays without
  effects and returns it beside what the plugin adds, usually the same
  object twice. This is what `Extension::Store` already does for opening
  a database.
- **`start` is called by a server that serves, and by nothing else**,
  once, after the database is open and the policy is loaded and before
  the first request is answered. It may contact other services. Services
  start one after the other, ours first, then in the order the program
  lists its plugins.
- **A failed start stops the server.** So does one that takes longer
  than 30 seconds. The plugin decides what a failure is: the guide asks
  authors to start without a service that is down and to keep trying.
- **The service gets a `Host`** with three things: `changed()`,
  `spawn(name, work)` and `stopping()`. It gives no way to the database
  or the devices.
- **`changed()` says only that something changed.** It wakes what the
  core's own changes wake: maps are built again, and each device is sent
  what differs for it ([0036](0036-when-map-updates-are-sent.md)).
- **Work given to `spawn` is watched.** When it fails or panics, that is
  logged, counted in `rustscale_plugin_work_failures_total`, and the
  work is started again after 1 second, then 2, up to 5 minutes. The
  server keeps serving. Work that ends without an error is done.
- **`stop` is called when the server stops**, for every service at once,
  beside the requests still in progress and under the same 8 seconds the
  certificate records have. It is also called for a service whose start
  failed, and for those started before it. Then the work is dropped:
  the server waits for `stop` and not for work, since most work is a
  loop that never ends and would hold every shutdown for the 8 seconds.
  `stopping()` lets work end at a point of its choosing; what has to be
  given back is given back in `stop`.
- **Relays fetched from URLs are the first service**, so the path is in
  daily use. Their first reading is their `start`; a URL that cannot be
  read does not fail it.

Tailscale's own service gives no guidance: nobody runs code in it.

## Alternatives

- **`start` and `stop` on `Plugin`.** A `Plugin` turns settings into
  objects, and `configtest` throws those away. It would have to keep
  what it built to reach it again.
- **One long-running function and no `start`.** Smaller, but the server
  could not wait for the first relays before the first device connects.
- **A typed signal, such as "the relays changed".** Nothing needs it: a
  rebuild already sends only what differs. A kind can be added later
  beside `changed()`.
- **The handle with every call.** It gives no moment to start work and
  no stop.
- **A setting per plugin for whether a failed start is fatal.** The
  plugin's author knows better than whoever writes the configuration.

## What it costs

- One plugin that takes its 30 seconds at every start delays the server
  by as much.
- Stopping runs in the 10 seconds Docker gives a container, so a plugin
  has 8 to give things back. What it holds elsewhere has to run out by
  itself when the server is killed.
- `changed()` from a plugin that calls it without need costs a round of
  map building each time, as any change does.

## Left for later

What an exit-node plugin or a posture plugin hands to the server is
designed with those features. This is only the part they share.

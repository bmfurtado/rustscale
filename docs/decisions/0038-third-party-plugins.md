# 0038: Plugins from others are compiled in

Status: accepted. The maintainer chose this on 2027-01-01. It settles what
[0002](0002-plugin-traits.md) left open.

## The problem

Anyone could write a crate that implements a plugin trait, but there was
no way to get it into a running server short of changing rustscale's own
code.

## Decision

- **People build their own rustscale with the plugins they want**, as with
  Caddy. `rustscale_server::App` is the whole program; a `main` of a few
  lines adds plugins to it. rustscale's own binary is the same `App` with
  none, so this way in is used by every test that runs the binary.
- **A plugin is a name and a function from settings to what it adds**: the
  `Plugin` trait and the `Extension` enum in `rustscale-plugin-api`. It may
  add several things, such as a login and the relays that go with it.
- **Settings are in `[plugins.NAME]`.** The server hands them over unread,
  and the plugin parses them into a type of its own. A plugin without a
  section is off. A section without its plugin stops the start: a server
  that ran on without its login or its relays would be worse.
- **Building a plugin is synchronous and has no effects**, so that
  `configtest` can do it and check everything `serve` would. What needs
  another service is done on first use, or by a service the plugin adds
  ([0045](0045-plugin-services.md)).
- **Five kinds of plugin**: browser logins, credentials for devices,
  relays, DNS providers and databases. Our own pre-auth keys are judged
  before a plugin is asked, so a plugin does not see them. The policy
  engine stays ours: the policy commands, the API and the console expect
  Tailscale's format. A sixth kind, services that start and stop with
  the server, came with [0045](0045-plugin-services.md). A seventh, what
  tells when a DNS record can be seen, came when our own check of that
  became a plugin: one from outside takes its place.
- **The configuration says that the database is a plugin's**, with
  `backend = "plugin"` in `[store]`, besides the plugin's own section. A
  server that changed to another database because a section came or went
  would start without its users and devices.
- **The plugin keeps other servers away from its database.** Only it
  knows a lock that holds across machines. Our lock on a file beside the
  database ([0003](0003-sqlite-store.md)) is for SQLite.

## Alternatives

- **A separate process speaking gRPC**, as HashiCorp's tools have. A plugin
  could be in any language, would not need a rebuild, and would be kept
  from the server's keys. It needs a second interface that has to stay
  stable, and processes to start and watch. Today it would carry little:
  a credential is judged inside a database transaction, which must not
  wait for another process ([0007](0007-transactions.md)), and a login
  system in another language is reached through OpenID Connect.
- **WebAssembly.** Since WASI 0.3 (June 2026) a component can wait for the
  network, and Rust can build one on its stable releases. It too needs a
  second, stable interface, and a runtime to keep patched.
- **Shared libraries** stay ruled out: Rust has no stable ABI.

Tailscale's own service gives no guidance: nobody runs code in it. It is
extended from outside, through its API and login providers, and so is
rustscale.

A process or WebAssembly loader can come later without undoing this: it
would be one more implementation of the same traits. The time to look again
is when someone has a plugin that cannot be written in Rust, or that has to
be added without a rebuild.

## rustscale's own plugins come in the same way

Added on 2027-01-02, when the maintainer chose it (#292). What they
chose: our own plugins are loaded as `Plugin`s, the file stays as it is, a
plugin names the keys it reads, and there is a kind of plugin for what
tells when a DNS record can be seen. The other points below say how that
was carried out so that a server does what it did before. They were not
put to the maintainer one by one. One point was a choice of its own, which the
maintainer made the same day: see the end of this section.

What rustscale brings itself was wired into the server by hand, with its
settings as types of the server's. So the way in for plugins was used by
the example plugin alone, and the server knew every setting of what are
meant to be parts that can be left out.

- **Our own plugins are `Plugin`s too**, and every server has them before
  the ones its build adds: the fetched relays of `derp.urls`, the DNS
  provider of `[dns.certificates.provider]`, the look at a zone's
  nameservers, the SQLite and in-memory databases of `[store]`, and
  the OIDC providers of `[oidc]` and `[[oidc_providers]]`. The policy
  engine, pre-auth keys and the relay inside the server stay parts of
  the server.
- **The configuration file does not change.** A plugin can name the keys
  of the file it reads, in place of a section of its own
  (`Plugin::reads`), and gets those keys and no others. The server no
  longer knows what they mean. It still refuses a key in one of its
  sections that nothing reads.
- **A plugin that names keys is built for every server**, since leaving a
  key out can mean something: without `derp.urls`, Tailscale's relays are
  fetched. It decides itself whether it adds anything.
- **It may name a key the server reads too.** Whether the server has
  relays of its own decides what is fetched by default, so that plugin
  reads `derp.regions` and `derp.server.enabled` as well.
- **Only our own plugins may name keys.** One from outside that did
  would run in every server unasked, which is against "a plugin without a
  section is off", could take any setting of the file, and could claim a
  whole section so that no misspelt key in it is refused. The server
  does not start with one.
- **What is wrong with the settings of one of ours is said after what is
  wrong between plugins**, as it was when the server read them itself.
  Someone who has both a plugin that writes DNS records and a
  `[dns.certificates.provider]` is told to leave one out, not that the
  key of the one they meant to drop cannot be read.
- **A database keeps other processes out itself**, ours as a plugin's
  does. The SQLite one locks a file beside the database when it is
  opened, which the server did for it before. What one process opens
  twice shares the lock. A command on a stopped server is told what is
  wrong with the settings of the database, and not with those of the
  other plugins of ours, which it does not use.
- **A section that is a plugin's as a whole goes to that plugin
  alone.** `[oidc]` and `[[oidc_providers]]` hold client secrets, so the
  server gives them to the OIDC plugin and to no other of ours, whole
  or in part. It reads from them itself only what the providers are
  called and who issues their users, to tell whether a plugin's login
  provider poses as one of them.
- **An OIDC provider is asked whether it is there when the server
  starts what runs beside it**, as a service of the plugin, after
  everything else that can keep the server from starting. Before, it
  was asked while the server put itself together. What
  `only_start_if_oidc_is_available` means does not change.
- **A Cargo feature still leaves a plugin out of a build.** A build
  without `derp-url` takes a file that asks for no fetched maps and
  refuses one that asks for some, as before.

The alternative was to move these settings to `[plugins.NAME]`, which
would have every plugin configured alike. It changes a file that follows
Headscale's where it can, for no gain to whoever runs a server.

### A plugin's check takes the place of ours

The maintainer chose this on 2027-01-02, over asking both.

A build's plugin can add what tells when a DNS record can be seen. The
server then asks that plugin alone, and starts even when our own check
cannot find resolvers. A wrong `dns.certificates.resolvers` still stops
it. Two such plugins from outside stop it too.

The same check says whether a name is already in use in the zone, so
with a plugin's check our own look at the zone's nameservers is not made
at all. The alternative is to ask both and go by a record only when both
see it. That guards against a plugin that answers too soon, but a
provider whose records public DNS does not hold, which is what this kind
of plugin is for, would still need our look to work.

## What it costs

- Every new plugin or version of rustscale takes a build, and the image and
  packages we publish hold only our own plugins.
- A plugin is trusted with everything the server has.
- Until 1.0 there is no promise that the traits stay as they are. A change
  shows when a plugin is compiled, not in a running server.
- `rustscale-server` is now a library others build on, if only its `App`.

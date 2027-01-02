# Building rustscale with your own plugins

A plugin is a Rust crate that adds to what rustscale can do. To use one
that is not part of rustscale, you build your own `rustscale`: a program
of a few lines that lists the plugins. It has every command of the normal
one. Why it works this way is in
[the decision](decisions/0038-third-party-plugins.md).

Before you write one, see whether you need it. A program in any language
can work from outside, through [the API](../README.md#trying-it). Any
identity system that speaks OpenID Connect, itself or through a bridge such
as Dex, works with the `[oidc]` section.

> **A plugin runs inside the server and is trusted like the rest of it.**
> It can read the server's keys and its database. Build in only plugins
> whose code you trust.

## Using a plugin

Make a new crate. rustscale is not on crates.io yet, so name a commit of
its repository:

```toml
# Cargo.toml
[package]
name = "my-rustscale"
version = "0.1.0"
edition = "2024"

[dependencies]
rustscale-server = { git = "https://github.com/bmfurtado/rustscale", rev = "<commit>" }
acme-login = { git = "https://git.example.com/acme-login", rev = "<commit>" }
```

```rust
// src/main.rs
fn main() -> std::process::ExitCode {
    rustscale_server::App::new()
        .plugin(acme_login::AcmeLogin)
        .run()
}
```

The plugin has to name the same commit of rustscale as you do. If it does
not, the compiler says that `AcmeLogin` does not implement `Plugin`. You
can settle on one commit for both with a
[`[patch]` section](https://doc.rust-lang.org/cargo/reference/overriding-dependencies.html).

A plugin does nothing until the configuration file has a section for it,
with whatever settings it takes:

```toml
[plugins.acme-login]
server = "https://login.example.com"
```

- `configtest` checks the plugins' settings too.
- A section for a plugin that is not in the build stops the server from
  starting, so a server never runs without, say, its login by accident.
- `version` lists the plugins in the build. The server's public `/version`
  page does not.

### In Docker, with the admin console

Built with cargo alone, the server has no admin console: the console is
built with Node, which cargo does not run. This `Dockerfile`, next to your
`Cargo.toml` and `Cargo.lock`, builds both. The console comes from the
commit of rustscale that `Cargo.lock` names.

```dockerfile
FROM rust:1.97-alpine AS sources
WORKDIR /src
COPY . .
RUN cargo fetch --locked && cp -r /usr/local/cargo/git/checkouts/rustscale-*/*/web /web

FROM node:22-alpine AS console
COPY --from=sources /web /web
WORKDIR /web
RUN npm ci --ignore-scripts && npm run build

FROM sources AS build
COPY --from=console /web/dist /console
RUN RUSTSCALE_WEB_DIST=/console cargo build --release --locked \
    && install -D target/release/my-rustscale /out/rustscale

FROM ghcr.io/bmfurtado/rustscale:latest
COPY --from=build /out/rustscale /usr/local/bin/rustscale
```

The last stage takes the rest of the image, such as its user and its
directories, from rustscale's own. Until a release is published, build
that one from a checkout with
`docker build -t ghcr.io/bmfurtado/rustscale:latest .`.

## Writing a plugin

[`crates/rustscale-example`](../crates/rustscale-example/src/lib.rs) is a
complete plugin with its tests, and a build that uses it. It reads relays
from a file.

A plugin depends on `rustscale-plugin-api` alone and implements `Plugin`:
a name, a version, and `build`, which turns the settings into what the
plugin adds. That can be any number of these:

| `Extension` | Trait | What it adds |
| --- | --- | --- |
| `Login` | `InteractiveAuth` | A provider people log in through in the browser |
| `Registration` | `AuthProvider` | A credential that devices join with, given as `tailscale up --auth-key` |
| `Relays` | `DerpSource` | DERP relays |
| `Dns` | `DnsProvider` | DNS records for nodes' HTTPS certificates; needs `dns.certificates.enabled` |
| `DnsPropagation` | `DnsPropagation` | Tells when those records can be seen, in place of rustscale's look at the zone's nameservers |
| `Store` | `OpenStore`, `Store` | The database; needs `backend = "plugin"` in `[store]` |
| `Service` | `Service` | Work that starts and stops with the server, and can tell it that something changed |

The policy engine cannot be replaced.

Things to know:

- `build` must not contact anybody, write anything or start a task:
  `configtest` calls it as well. Do such work in a service; see
  [below](#work-beside-the-server).
- Each trait says what the server expects of it. Most of that is checked
  by tests you can run on your plugin with one line, such as
  `rustscale_plugin_api::interactive_auth_tests!`. They come with the
  crate's `testing` feature; see [testing.md](testing.md).
- rustscale keeps credentials that start with `rskey-` or `tskey-`, its own
  kinds, from plugins. Give yours another prefix.
- `AuthProvider::authenticate` runs while the database waits for it, so
  it must not call another service.
- A login provider vouches only for users of its own. The server does not
  start with one that claims the users of a configured OpenID Connect
  provider or the ones an administrator created.
- `DerpSource::derp_map` is called with every update of the devices'
  network maps. Answer from memory, and with the last good answer when
  something fails. Let a service do the reading.
- A database belongs to one server at a time. `OpenStore::open` takes a
  lock that ends with the process, and fails while another holds it. It
  also brings the tables up to date. `rustscale_plugin_api::store_tests!`
  checks the rest of what a `Store` has to do. One rule there is easy to
  miss: transactions run one at a time and a write on the store waits
  for the open one, but a read on the store never does. It is answered
  at once from what was committed last. rustscale does not move
  what is in one kind of database to another.
- rustscale's own plugins are loaded as yours are, before yours. Their
  settings are older than `[plugins.NAME]` and stay where they were, such
  as `derp.urls`, the `path` of `[store]` and `[oidc]`: `Plugin::reads` names the
  keys of the file such a plugin gets. It is for them alone: the server does not start with a
  plugin of yours that names keys.
- Until version 1.0 any version of rustscale may change these traits. You
  notice when your plugin no longer compiles.

### Work beside the server

A plugin that follows something outside the server, such as a list that
changes, adds a `Service`. It is usually the same object as what the
plugin adds, returned a second time:

```rust
Ok(vec![
    Extension::Relays(relays.clone()),
    Extension::Service(relays),
])
```

- `start` is called once when the server starts, and never by
  `configtest`. It may contact other services. An error, or taking longer
  than 30 seconds, stops the server from starting. So when a service you
  depend on is down, do not fail: start with what you have and keep
  trying in the background.
- `start` gets a `Host`. `host.spawn("name", || async { ... })` runs work
  for as long as the server does. If it fails or panics, the server logs
  that and starts it again, after a second at first and five minutes at
  most. Do not start tasks of your own: nobody watches those.
- `host.changed()` tells the server that what you answer with has
  changed. Connected devices then get the difference at once. It does not
  say what changed, and calling it often is fine.
- `stop` is called when the server stops, with a few seconds to give back
  what you hold elsewhere. A server that is killed does not call it. The
  server waits for `stop` alone and then drops your work, so do not leave
  the giving back to the work.
- In your tests, `rustscale_plugin_api::testing::service::TestHost` stands
  in for the server and counts the changes you report.

The example plugin does all of this for a file of relays. Why it works
this way is in [the decision](decisions/0045-plugin-services.md).

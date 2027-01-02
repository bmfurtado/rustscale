# rustscale

A self-hosted backend for [Tailscale](https://tailscale.com) clients,
written in Rust. Official, unmodified Tailscale clients use it as their
control server, and where the behaviour of Tailscale's own service is
known, rustscale does the same. The core is small and memory-safe (no
`unsafe`), and what varies between deployments sits behind a plugin
interface: logins, credentials for devices, the database, relays and
DNS providers are plugins, and you can build rustscale with
[plugins of your own](docs/plugins.md) for each of them. The policy
engine sits behind the same kind of interface but cannot be replaced.

It covers the Tailscale features that
[Headscale](https://github.com/juanfont/headscale) covers, and beyond
those the Tailscale API v2, an admin console and DNS zones. Planned are
exit nodes from a VPN provider, Mullvad first
([#299](https://github.com/bmfurtado/rustscale/issues/299)), and device
posture checks
([#300](https://github.com/bmfurtado/rustscale/issues/300)).

> **Status: pre-alpha, not ready for real use.** What works today, each
> part tested, with official clients wherever a client can observe it:
>
> - **Joining:** pre-auth keys, browser login through one or several
>   OpenID Connect providers, device approval, key expiry, ephemeral and
>   tagged devices, several users on one machine.
> - **Policy:** a Tailscale policy file (`acls`, `grants`, `groups`,
>   `hosts`, `tagOwners`, `autoApprovers`, `ssh`, `nodeAttrs`, `derpMap`,
>   `tests`, `sshTests`) decides who reaches what, who logs in over
>   Tailscale SSH, and which routes are approved. It is compared with
>   what Tailscale's service answered for the same policies.
> - **Network:** subnet routers, exit nodes, routers that stand in for
>   each other, Taildrop, Taildrive and peer relays. Devices relay
>   through Tailscale's public DERP relays, your own, or the relay and
>   STUN server built into rustscale.
> - **DNS:** MagicDNS, nameservers, split DNS, extra records, zones, and
>   HTTPS certificates for devices (`tailscale cert`).
> - **Administration:** the `rustscale` command, the Tailscale API v2 at
>   `/api/v2` (Tailscale's Kubernetes operator and most of its Terraform
>   provider work against it), the admin console at `/admin`, user
>   roles, Prometheus metrics, and remote updates of clients.
> - **Storage:** SQLite.
>
> [`conformance/manifest.toml`](conformance/manifest.toml) lists every
> feature with the tests that prove it, and for each one that is not
> finished, what is missing and the issue that tracks it. Open work is in
> the [issues](https://github.com/bmfurtado/rustscale/issues).

rustscale is not affiliated with Tailscale Inc. or the Headscale project.

## Trying it

[docs/install.md](docs/install.md) covers installing it properly: the
container image, the Debian package, release binaries with a systemd
unit, and the reverse
proxy in front. To try it from a checkout:

```sh
cargo build --release
cp config-example.toml config.toml     # set server_url
./target/release/rustscale -c config.toml serve

# in another shell
rustscale -c config.toml users create alice
rustscale -c config.toml preauthkeys create --user alice --reusable
tailscale up --login-server <server_url> --authkey <key>
rustscale -c config.toml nodes list
tailscale ping <name>                  # nodes reach each other by name

# restrict who may reach what; until then every node reaches every other
# (or none does, with `default = "deny-all"` under `[policy]` in the config)
rustscale policy check --file policy.hujson
rustscale -c config.toml policy set --file policy.hujson

# roles decide who is in `autogroup:admin` and the like, and who may tag
rustscale -c config.toml users set-role alice admin

# let a node route a subnet, or be an exit node, once it offers to
tailscale set --advertise-routes=10.0.0.0/24 --advertise-exit-node
rustscale -c config.toml nodes list-routes
rustscale -c config.toml nodes approve-routes --identifier 1 --routes 10.0.0.0/24,0.0.0.0/0

# credentials for a program that calls Tailscale's API, such as its
# Kubernetes operator: point the program at <server_url>
rustscale -c config.toml oauth-clients create \
    --scope auth_keys --scope devices:core --tag tag:k8s-operator

# with the scope auth_keys, its secret also joins devices, each with a key
# of its own. Without baseURL the secret is sent to Tailscale's servers.
tailscale up --login-server <server_url> --advertise-tags tag:k8s-operator \
    --auth-key 'tskey-client-...?baseURL=<server_url>'

# a token with which a person calls the API as themselves
rustscale -c config.toml users set-role alice admin
rustscale -c config.toml api-tokens create --user alice --days 30
```

Programs written for [Tailscale's API](https://tailscale.com/api) call
rustscale at `<server_url>/api/v2`. The first endpoints are there: OAuth
tokens, pre-auth keys, devices, users and their roles, the policy
file, and the audit log of who changed what, which `rustscale audit`
shows too. See
[docs/decisions/0017-api-v2.md](docs/decisions/0017-api-v2.md) for who
may call what.

The policy file is in [Tailscale's format](https://tailscale.com/kb/1337/policy-syntax).
A user is written with an `@`: `alice@example.com` for someone who logs in
through an identity provider, `alice@local` (or just `alice@`) for the
user `alice` made with `users create`.

To log in through a browser instead of a key, fill in the `[oidc]` section
of the config and run `tailscale up --login-server <server_url>`. The
client prints a login URL; after signing in at the provider you confirm
the device and it joins. Without `[oidc]`, the page behind that URL shows
a `rustscale nodes register` command for an administrator to run. With
more providers under `[[oidc_providers]]`, a page asks which one to sign in
with.

After `rustscale settings set --device-approval true`, a new device
registers and then waits: it reaches no other device until an
administrator approves it. `rustscale nodes list --approved false` shows
the devices waiting,
`rustscale nodes approve --identifier <id>` lets one in, and `nodes
unapprove` takes that back. A device that joins with a key made with
`preauthkeys create --preapproved` does not wait. The setting is kept in
the database, takes effect at once, and changes no device that is
already registered; `rustscale settings show` shows it.

An `ssh` rule with `"action": "check"` holds a connection until the
person connecting has shown that it is them. They are shown a link. For
a user of a login provider, it has them sign in there again and confirm
the connection. For a user the administrator created, the page behind it
names the `rustscale ssh-checks approve` command for an administrator to
run; `rustscale ssh-checks list` shows the connections waiting.

`rustscale nodes update-client <id>` asks a connected device to update
its Tailscale client, as `tailscale update` on the device does. A device
is asked only once its owner has allowed it with
`tailscale set --auto-update`. `rustscale nodes list` shows each device's
client version, and marks a client that is updating or out of date. To
know which is out of date, the server reads Tailscale's public list of
its newest clients; `check_client_versions = false` under `[auto_update]`
turns that off.

Administrators sign in to the admin console at `<server_url>/admin`,
through a login provider: every role but `member` may.
Without one, `rustscale web login --user LOGIN` prints a link
that signs a browser in once, and `rustscale web sessions list` and
`revoke` show and end sessions. The console has the tailnet's
machines, to approve, rename, tag, expire, update and remove, and to
enable the routes of, its users, to change the roles of, the policy file,
to edit, check and save, auth keys and API access tokens, to create and
revoke, the DNS settings that the configuration file leaves out, and the
setting that new devices wait for approval. See
[`docs/decisions/0023-admin-console.md`](docs/decisions/0023-admin-console.md).

With `metrics_listen_addr` set, the server serves Prometheus metrics at
`/metrics` on that address; [`docs/metrics.md`](docs/metrics.md) lists
them.

## Layout

| Path | What |
| --- | --- |
| `crates/rustscale-types` | Shared domain types (keys, nodes, users, DERP map, filter rules) |
| `crates/rustscale-plugin-api` | Every trait the core calls through; what plugin authors depend on |
| `crates/rustscale-core` | Tailnet state: registration, address allocation, netmap building |
| `crates/rustscale-noise` | Server side of the TS2021 Noise transport |
| `crates/rustscale-secrets` | Random secrets, the keys and tokens made of them, and the files that hold the server's private keys |
| `crates/rustscale-store-sqlite` | SQLite `Store` plugin, the default |
| `crates/rustscale-store-memory` | In-memory `Store` plugin, for tests |
| `crates/rustscale-auth-preauth` | Pre-auth key `AuthProvider` plugin |
| `crates/rustscale-auth-oidc` | OpenID Connect `InteractiveAuth` plugin |
| `crates/rustscale-derp-server` | The DERP relay and STUN server rustscale can run itself |
| `crates/rustscale-derp-url` | `DerpSource` plugin: DERP maps fetched from URLs, by default Tailscale's public relays |
| `crates/rustscale-dns-rfc2136` | `DnsProvider` plugin: TXT records through RFC 2136 dynamic updates, for nodes' HTTPS certificates |
| `crates/rustscale-dns-propagation` | `DnsPropagation` plugin: waits until a record shows on every nameserver of its zone |
| `crates/rustscale-policy` | Policy file parser and packet-filter compiler, and the `PolicyEngine` plugin built on them |
| `crates/rustscale-server` | The `rustscale` binary: control protocol, admin API and CLI |
| `crates/rustscale-example` | An example plugin, and a rustscale built with it |
| `crates/rustscale-web-ui` | The admin console's built files, embedded for the server to serve |
| `web` | The admin console: a TypeScript and React app, built with Vite |
| `crates/rustscale-harness` | Conformance harness: official clients, reference Headscale, a relay that is not rustscale's, a Dex identity provider, a BIND nameserver and Let's Encrypt's test certificate authority in Docker |
| `conformance/manifest.toml` | Every feature we target, the tests that prove it, and what is still missing |
| `xtask` | `cargo xtask conformance` checks the manifest and the list of decisions; `cargo xtask import-captures` refreshes the policy test fixtures |
| `Dockerfile`, `packaging` | The container image, the systemd unit, the Debian package, and the checks that the image and the package work |
| `docs/install.md` | How to install and run it |
| `docs/plugins.md` | How to build rustscale with plugins of your own, and how to write one |
| `docs/decisions` | Design decisions and their reasons; its `README.md` lists them |
| `AGENTS.md` | Rules for coding agents writing or reviewing changes |

## Development

```sh
(cd web && npm ci && npm run build)    # the admin console, which the server embeds
cargo test --workspace                 # unit tests
cargo xtask conformance                # coverage manifest summary
cargo test -p rustscale-harness -p rustscale-server -p rustscale-example -- --ignored   # needs Docker, Go, kind, kubectl, helm
```

Building the console needs Node 22 or newer, and is optional: without
it the server builds and runs, and says at `/admin` that it has no
console. `npm run dev` in `web/` serves the console with live reload
against a server on `localhost:8080`. The console's browser test is one
of the ignored tests; it needs Playwright's Chromium (`npx playwright
install chromium` in `web/`) and is skipped where a piece is missing.

`RUSTSCALE_TS_VERSION` picks the `tailscale/tailscale` image tag for
integration tests (default `stable`).

### Supported Tailscale clients

The latest ten minor releases, today 1.86 to 1.104. An older client is
refused and told to update. The tests run with the newest stable release,
the newest unstable one and the oldest supported one. See
[the decision](docs/decisions/0025-client-versions.md).

See [docs/testing.md](docs/testing.md) for how conformance is checked.

## License

BSD-3-Clause. See [LICENSE](LICENSE).

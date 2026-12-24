# rustscale

A memory-safe, self-hosted [Tailscale](https://tailscale.com) control server
written in Rust. The goal is feature parity with
[Headscale](https://github.com/juanfont/headscale), then the Tailscale
features Headscale lacks: the Tailscale API v2 (so the official Kubernetes
operator works), a web admin UI, VPN-provider exit nodes (Mullvad first) and
device posture checks.

> **Status: pre-alpha.** Official Tailscale clients can register with a
> pre-auth key or by logging in through an OpenID Connect provider, see
> each other and connect, and the server keeps its state in SQLite across
> restarts. There is no access policy yet (every node can
> reach every other), and you have to bring your own DERP relay. Not ready
> for real use; see [`conformance/manifest.toml`](conformance/manifest.toml)
> for what works.

rustscale is not affiliated with Tailscale Inc. or the Headscale project.

## Trying it

```sh
cargo build --release
cp config-example.toml config.toml     # set server_url and a DERP region
./target/release/rustscale -c config.toml serve

# in another shell
rustscale -c config.toml users create alice
rustscale -c config.toml preauthkeys create --user alice --reusable
tailscale up --login-server <server_url> --authkey <key>
rustscale -c config.toml nodes list
```

To log in through a browser instead of a key, fill in the `[oidc]` section
of the config and run `tailscale up --login-server <server_url>`. The
client prints a login URL; after signing in at the provider you confirm
the device and it joins. Without `[oidc]`, the page behind that URL shows
a `rustscale nodes register` command for an administrator to run.

## Layout

| Path | What |
| --- | --- |
| `crates/rustscale-types` | Shared domain types (keys, nodes, users, DERP map, filter rules) |
| `crates/rustscale-plugin-api` | Every trait the core calls through; what plugin authors depend on |
| `crates/rustscale-core` | Tailnet state: registration, address allocation, netmap building |
| `crates/rustscale-noise` | Server side of the TS2021 Noise transport |
| `crates/rustscale-store-sqlite` | SQLite `Store` plugin, the default |
| `crates/rustscale-store-memory` | In-memory `Store` plugin, for tests |
| `crates/rustscale-auth-preauth` | Pre-auth key `AuthProvider` plugin |
| `crates/rustscale-auth-oidc` | OpenID Connect `InteractiveAuth` plugin |
| `crates/rustscale-server` | The `rustscale` binary: control protocol, admin API and CLI |
| `crates/rustscale-harness` | Conformance harness: official clients, reference Headscale, a DERP relay and a Dex identity provider in Docker |
| `conformance/manifest.toml` | Every feature we target, and the tests that prove it |
| `xtask` | `cargo xtask conformance`: checks the manifest |
| `docs/decisions` | Design decisions and their reasons |
| `AGENTS.md` | Rules for coding agents writing or reviewing changes |

## Development

```sh
cargo test --workspace                 # unit tests
cargo xtask conformance                # coverage manifest summary
cargo test -p rustscale-harness -p rustscale-server -- --ignored   # needs Docker
```

`RUSTSCALE_TS_VERSION` picks the `tailscale/tailscale` image tag for
integration tests (default `stable`).

See [docs/testing.md](docs/testing.md) for how conformance is checked.

## License

BSD-3-Clause. See [LICENSE](LICENSE).

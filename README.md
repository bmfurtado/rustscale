# rustscale

A memory-safe, self-hosted [Tailscale](https://tailscale.com) control server
written in Rust. The goal is feature parity with
[Headscale](https://github.com/juanfont/headscale), then the Tailscale
features Headscale lacks: the Tailscale API v2 (so the official Kubernetes
operator works), a web admin UI, VPN-provider exit nodes (Mullvad first) and
device posture checks.

> **Status: pre-alpha.** The server answers `/health` and nothing else
> yet. Official clients reach it but cannot register until the TS2021
> transport is implemented ([#2](https://github.com/bmfurtado/rustscale/issues/2)).

rustscale is not affiliated with Tailscale Inc. or the Headscale project.

## Layout

| Path | What |
| --- | --- |
| `crates/rustscale-types` | Shared domain types (keys, nodes, users, DERP map, filter rules) |
| `crates/rustscale-plugin-api` | Every trait the core calls through; what plugin authors depend on |
| `crates/rustscale-core` | Tailnet state, auth chain, netmap building |
| `crates/rustscale-store-memory` | In-memory `Store` plugin |
| `crates/rustscale-server` | The `rustscale` binary: config, HTTP front end |
| `crates/rustscale-harness` | Conformance harness: official clients and reference Headscale in Docker |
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

# 0002: Plugin seams are traits in one API crate

Status: proposed (2026-12-21)

## Decision

Everything that varies between deployments is a trait in
`rustscale-plugin-api`: `AuthProvider`, `InteractiveAuth`, `Store`,
`PolicyEngine`, `DerpSource`, `DnsProvider`, `DnsPropagation`. The core
holds plugins as `Arc<dyn Trait>` in a `Plugins` set built from config at
startup. A trait is added together with what calls it, not before
([0029](0029-store-traits.md)).

- All traits share **one crate**, so a plugin author depends on one small,
  versioned surface rather than tracking several.
- Implementations are **separate crates** (`rustscale-store-memory`,
  `rustscale-auth-oidc`, later `rustscale-exit-mullvad`, ...), gated by
  Cargo features on the server binary.
- Traits use `async_trait` because native `async fn` in traits is not
  dyn-compatible on stable Rust. `PolicyEngine` is synchronous on purpose:
  compiling filters must be pure and fast.
- **Auth is a chain.** Providers are asked in order; the first answer other
  than `NotHandled` wins. A request that carries credentials nobody handles
  is `Denied`; one that carries none waits for a browser login
  ([0005](0005-oidc-login.md)). An empty chain admits nobody.

## Open: third-party plugins

A crate in another repository can already implement these traits; the
question is how it gets into a running server. Options:

1. **Compile-time:** the user builds their own binary with a builder API
   (`rustscale_server::Builder::new().auth(MyAuth)`). Simple, fast,
   no ABI issues; requires a rebuild.
2. **Out-of-process:** plugin is a separate process speaking gRPC over a
   socket, like Terraform providers. Any language, crash-isolated; slower
   and needs a wire-stable API.
3. **WASM:** sandboxed, language-agnostic; async and networking support is
   still maturing.

Native `.so`/`.dylib` loading is ruled out: Rust has no stable ABI, so a
plugin built with a different compiler version breaks.

Recommendation: the compile-time builder first, then out-of-process gRPC
for auth and exit-node providers. Not decided ([#9](https://github.com/bmfurtado/rustscale/issues/9)); no
loading mechanism is built until it is.

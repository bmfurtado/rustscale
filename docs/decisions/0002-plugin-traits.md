# 0002: Plugin seams are traits in one API crate

Status: accepted (2027-01-02), as built. The traits changed
afterwards, and the text below follows them: [0029](0029-store-traits.md) split `Store` in three and took out
the traits nothing called, [0030](0030-one-policy-answer.md) changed what
`PolicyEngine` answers, [0033](0033-login-providers.md) changed
`InteractiveAuth`, and [0038](0038-third-party-plugins.md) says how
plugins from others get in.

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

## Third-party plugins

A crate in another repository can implement these traits. It gets into a
server by being compiled in: people build their own rustscale with the
plugins they want. [0038](0038-third-party-plugins.md) has the reasons and
what else was considered.

# Working on rustscale

This project is developed with heavy AI assistance. These rules keep that
honest.

- Before claiming a feature works, add or update its entry in
  `conformance/manifest.toml` with the tests that prove it, and run
  `cargo xtask conformance`.
- Behaviour visible to Tailscale clients is checked against official clients
  through `crates/rustscale-harness`, not only against our own unit tests.
  Where Headscale implements the feature, compare against it.
- Never weaken, skip or `#[ignore]` a test to get CI green. Integration
  tests are ignored by default only because they need Docker; CI runs them.
- Design decisions with real trade-offs go in `docs/decisions/` as a short
  proposed note, and are discussed with the maintainer before code depends
  on them.
- Never copy code from projects with incompatible licenses (see
  `docs/decisions/0001-language-and-license.md`). Porting from Headscale
  (BSD-3-Clause) is fine with attribution in the file header.
- `unsafe` is forbidden workspace-wide.
- Before pushing: `cargo fmt --all`, `cargo clippy --workspace --all-targets
  -- -D warnings`, `cargo test --workspace`.
- Don't refer to project plan phases or steps in code, comments, commit
  messages or docs. Unfinished work gets a GitHub issue and a
  `TODO(#<issue>)` comment where it belongs.

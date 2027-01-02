# Guide for agents (and humans) working on rustscale

rustscale is developed with heavy AI assistance. This file is for any coding
agent writing or reviewing changes here. `CLAUDE.md` imports it, so there is
one source of truth.

## Orientation

- Read `README.md` for the layout, `docs/testing.md` for how conformance is
  checked, and `docs/decisions/` before changing anything those notes cover.
- Plugin seams are traits in `crates/rustscale-plugin-api`. The core
  (`crates/rustscale-core`) only talks to plugins through them.
- Open work is tracked in GitHub issues. Where a comment needs to mention
  future work, it is a `TODO(#<issue>)` referencing that issue.

## Commands

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask conformance
cargo test -p rustscale-policy -- --ignored   # needs Go and Lean (elan)
cargo test -p rustscale-harness -p rustscale-server -p rustscale-example -- --ignored   # needs Docker, Go, kind, kubectl, helm
```

Run the first four before every push, the fifth when you touch the policy
engine, and the Docker tests when you touch anything a Tailscale client
can observe. When you touch the admin console
(`web/`, `crates/rustscale-web-ui`, the server's `/admin` routes), build
it first with `npm ci && npm run build` in `web/` and run
`cargo test -p rustscale-server --test console -- --ignored`, which drives
it in a browser.

## Rules for authors

- Before claiming a feature works, add or update its entry in
  `conformance/manifest.toml` with the tests that prove it, and run
  `cargo xtask conformance`.
  An entry is `implemented` only when nothing is known to be
  missing; otherwise it is `partial` and its `missing` says what is not
  there and names the issue (`docs/testing.md`).
- Check behaviour visible to Tailscale clients against official clients
  through `crates/rustscale-harness`, not only against our own unit tests.
  Where Headscale implements the feature, compare against it.
- Never weaken, skip or `#[ignore]` a test to get CI green. Integration
  tests are ignored by default only because they need Docker; CI runs them.
- Design decisions with real trade-offs go in `docs/decisions/` as a short
  proposed note, and are discussed with the maintainer before code depends
  on them. List the note in `docs/decisions/README.md`, and mark it
  accepted, with the date, once the maintainer has agreed.
- Never copy code from projects with incompatible licenses (see
  `docs/decisions/0001-language-and-license.md`). Porting from Headscale
  (BSD-3-Clause) is fine with attribution in the file header.
- `unsafe` is forbidden workspace-wide. New dependencies must pass
  `cargo deny check`; prefer well-maintained crates and say why one is
  needed in the PR.
- Don't refer to project plan phases or steps in code, comments, commit
  messages or docs. If a comment needs to mention future work, write it as
  a `TODO(#<issue>)` referencing a GitHub issue (open one if none exists).
  Not every piece of unfinished work needs a comment; add one only where
  a reader of that code would otherwise be misled.
- PRs are squash-merged with the PR title and commit messages, so write
  both as permanent history: what changed and why, no review chatter.

## Rules for reviewers

Check, in this order:

1. **Claims match evidence.** Every manifest entry moved to `partial` or
   `implemented` names tests that actually exercise the behaviour through
   an official client or a trait-level test, not a test that only runs the
   code. A green CI run with the Docker jobs skipped proves nothing about
   client behaviour.
2. **Security-sensitive paths.** Noise handshake and transport, auth
   providers, API authorization (tailnet scoping, tag ownership), the
   policy engine, and anything handling keys. Look for widened access,
   trust in client-supplied identity, missing expiry checks, and secrets in
   logs. `.github/security-review-instructions.txt` has the full list.
3. **Plugin boundaries.** The core must not depend on a concrete plugin
   crate. Trait changes are API changes: they need a reason in the PR and,
   if they are trade-offs, a decision note.
4. **Tests weren't weakened.** Deleted or loosened assertions, new
   `#[ignore]`, or widened timeouts need an explanation.
5. **Licensing and provenance.** No code from noncommercial or otherwise
   incompatible sources; Headscale ports carry attribution.

Report a finding with the file and line, what goes wrong, and how to fix it.
Don't comment on formatting or lint issues; CI enforces those.

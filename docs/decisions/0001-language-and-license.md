# 0001: Rust, BSD-3-Clause, monorepo

Status: accepted (2026-12-21)

- **Rust**, for memory safety in a security-critical network service.
  Async stack: tokio and axum.
- **BSD-3-Clause**, the same license as Headscale, so logic can be ported
  from it with attribution. `cargo-deny` keeps dependencies to compatible
  licenses.
- **One repository, one Cargo workspace.** Plugins in this project are
  crates in this workspace. Splitting crates into their own repositories is
  reconsidered once the plugin API is stable; until then, changes to a trait
  and all its implementations land in one PR.
- Code from noncommercially licensed projects (e.g. railscale) is never
  copied.

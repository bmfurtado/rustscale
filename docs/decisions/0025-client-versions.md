# 0025: Which Tailscale clients are supported

Status: accepted (2026-12-31)

## The problem

The protocol between a client and its control server changes with every
Tailscale release. Tests ran with the newest clients only, and any client
could try to connect, so an old one could fail in ways nobody had seen.

## Decision

- **The latest ten minor releases are supported**, as in Headscale. Today
  that is 1.86 to 1.104. Tailscale's page on client versions names no
  minimum of its own.
- **An older client is refused, and told to update.** Nothing it asks is
  acted on: it uses up no auth key and logs no device out. `tailscale up`
  prints the reason.
- **What counts is the version the client opens its connection with**, so
  one check covers every request. The minimum is what the first patch of
  the oldest release speaks, since a later patch may speak a higher one.
- **CI runs the real-client tests with the oldest supported release**, next
  to stable and unstable.

## What follows

- When Tailscale releases a new minor version, the window moves by hand:
  `OLDEST_CLIENT` and its capability version in the server, the pinned release in CI and the README.
- A device already in the tailnet that runs an older client loses its
  connection to the server until it is updated.
- Old clients keep their own bugs. Some tests expect less of them, and say
  from which release on they expect the rest. One matters for security:
  see the login names under `autogroup:nonroot` in `0010-tailscale-ssh.md`.

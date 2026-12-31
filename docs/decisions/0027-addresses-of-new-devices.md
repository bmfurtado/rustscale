# 0027: Addresses of new devices

Status: accepted. The maintainer chose to do what Tailscale's own service
does (2026-12-31).

## Context

A new device got the lowest free address. When a device was deleted, the
next one to join got its address, and with it every policy rule, `hosts`
entry and DNS record that still named it. Nobody was told.

Tailscale does not document how its service picks addresses. Recordings of
the live service in Headscale's test data show 251 addresses over 44
tailnets, scattered over all of 100.64.0.0/10, and none that passed from
one device to another. They do not show whether the service also keeps
deleted addresses from being used again.

## Decided

1. A new device gets a random free address (`prefixes.allocation =
   "random"`). This is the default.
2. `"sequential"`, the lowest free address, stays available for those who
   want addresses in order and accept the reuse.

## What follows

- **Existing devices keep their addresses.** Only devices that join later
  are affected.
- **A server whose configuration does not set `allocation` changes with
  the upgrade.** Its new devices get random addresses. Set
  `"sequential"` to keep the old way.
- **Reuse is unlikely, not impossible.** The default range has about four
  million addresses. In a small `prefixes.v4`, a deleted address can come
  round again soon. The server keeps no list of the addresses it once
  gave out.
- **Rules that name an address still outlive the device.** Tags, users
  and groups do not have this problem.

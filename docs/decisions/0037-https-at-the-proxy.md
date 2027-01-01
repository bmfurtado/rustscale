# 0037: HTTPS is left to a reverse proxy

Status: accepted. The maintainer decided (2027-01-01) that rustscale will
always run behind a reverse proxy, and not to serve HTTPS for now.

## Context

Tailscale clients need HTTPS. rustscale could serve it itself, from a
certificate and key on disk (`tls_cert_path`, `tls_key_path`). Doing that
well asked for more: a post-quantum key exchange (#82), which needs
another cryptography library in the build, and getting certificates from
Let's Encrypt (#77). Headscale has all three. A reverse proxy has them
too, and one is in front of the server anyway.

## Decided

1. The server speaks plain HTTP only. `tls_cert_path` and `tls_key_path`
   are gone; a config that sets them is refused.
2. #77 and #82 are not built.
3. Tests that need HTTPS put an nginx in front of the server, configured
   as `docs/install.md` says.

## What follows

- **The proxy sees everything clients send over HTTPS,** logins to the
  console and API tokens included. What nodes exchange with the server
  stays encrypted through it, by Tailscale's own protocol on `/ts2021`.
- **The path between the proxy and the server is not encrypted.** They
  belong on one machine or a network of their own.
- **The embedded relay needs the proxy too.** Clients connect to relays
  over TLS only.
- The listener can come back if running without a proxy becomes a goal.

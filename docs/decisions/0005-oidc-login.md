# 0005: Browser login through OpenID Connect

Status: accepted (2027-01-02). The maintainer agreed to the choices on
2026-12-24. The login trait it describes was widened by
[0033](0033-login-providers.md), which also lets several providers be
offered at once, and local users are in [0024](0024-local-users.md).

## Decision

A node registered without a pre-auth key is sent to a login URL, as on
Tailscale and Headscale. With an `[oidc]` section in the config the user
signs in at that provider; without one an administrator approves the node
with `rustscale nodes register`.

- **The `openidconnect` crate does the protocol work**: discovery, the
  authorization code exchange, and ID token validation (signature, issuer,
  audience, expiry, nonce). Hand-rolling these on a JWT library would be
  less code to depend on and more security-critical code to own. Every
  login uses PKCE (S256), state and a nonce; there is no switch to turn
  PKCE off as Headscale has. TLS uses the system's root certificates.
  The crate depends on `rsa` 0.9, which has an open timing advisory
  (RUSTSEC-2023-0071) about private-key operations. rustscale only
  verifies signatures with the provider's public keys, so `deny.toml`
  ignores it with that reason until a fixed `rsa` can be used.
- **The seam is `InteractiveAuth`, and it knows nothing about HTTP
  frameworks.** A plugin turns a registration into a URL to send the
  browser to (`begin`) and turns the provider's callback into an identity
  or a refusal (`finish`). The core owns the waiting registrations; the
  server owns the pages, cookies, redirects and logins in progress. A
  different login method such as SAML implements the same two calls (see
  `0033-login-providers.md`).
- **Waiting registrations live in memory.** At most 10,000, for 15
  minutes each, one per machine key, and one login in progress per
  registration, so repeating a request cannot use up the slots of
  others. Only the machine key that started a registration can wait
  on it or be approved through it, so a leaked login URL does not let
  another machine join. A server restart drops them; the client asks for a
  new URL.
- **A provider user is identified by issuer and subject, never by e-mail
  or name.** A local user has a provider as well, `local` (see
  `0024-local-users.md`). `User` gains the issuer and subject, display name, e-mail
  and picture, the last three refreshed at every login. Issuer and
  subject are stored as two values, unique as a pair, each exactly as the
  provider sent it. Headscale joins them into one `<issuer>/<sub>`
  string; both parts may contain a slash, so with several providers two
  different users could get the same joined id. An import of a Headscale
  database has to split its string at the known issuer. Names are unique among local users only: two provider users may
  share one, and a provider user named like a local user does not become
  that user. Peers are shown a provider user's verified e-mail as the
  login name, or issuer and subject written out when there is none, never the name the
  user chose at the provider, because services behind `tailscale serve`
  decide access on the login name. No two users are shown under one
  login name: when the e-mail is also a local user's name or another
  provider user's e-mail, the issuer and subject are shown instead. With
  `require_verified_email = false` the provider's users choose their
  address, so whoever logs in first with an address is shown under it
  until a second user claims it. The access policy names a provider
  user by that e-mail too, or by issuer and subject written out, so
  `alice@local` or `alice@` in a policy is the local user `alice` and never a provider
  user who chose that name. A local user's name wins over a provider
  user's e-mail: logging in with an address that equals a local name
  neither gains that user's rules nor makes the name ambiguous. Matching on e-mail would hand an account to whoever controls
  that address at the provider later.
- **Signing in does not add the device; confirming does.** After the
  provider redirects back, the user sees which device is about to join and
  as whom, and has to press a button. The page is bound to the browser
  that signed in by a cookie and to the form by a token. This stops an
  attacker from sending a victim a login URL for the attacker's device and
  having it join under the victim's account when the victim, already
  signed in at the provider, merely opens the link. Headscale added the
  same step in 0.29.
- **Nodes that belong to a user expire after 180 days** by default
  (`[node] expiry`, `"0"` to disable), the default of Tailscale's own
  service, whether they joined through a login or with a pre-auth key.
  Tagged nodes do not expire, as in Headscale and Tailscale: a tag is
  how a server says nobody will be there to log in again. `use_expiry_from_token` ties expiry to the ID token instead. An
  expired node cannot reattach or rotate its key without a new login, and
  it and its peers stop seeing each other until then. Headscale's
  `node.expiry` defaults to no expiry; ours is the safer default for
  accounts that can be disabled at the provider.
- **Who may log in** is narrowed by `allowed_domains`, `allowed_users`
  and `allowed_groups`, with the same meaning as in Headscale, and
  `require_verified_email` (on by default) refuses e-mail claims the
  provider does not vouch for.

## Expired nodes and their peers

Agreed by the maintainer on 2026-12-30.

A node whose key expired, by itself, by `tailscale logout` or by
`rustscale nodes expire`, is told about nobody until it logs in again.
Its peers go on being told about it, with its expiry and as offline, as
on Headscale: their clients show it as expired and stop talking to it,
and it does not vanish from their lists only to come back later.

## How it is checked

Official clients log in through Dex in the harness, against rustscale and
against the pinned Headscale, and the test compares what the client
reports on each. Refusals (not on the allow-list, not confirmed, another
browser, expired key) are covered with real clients where a client can
observe them and at the trait or page level otherwise.

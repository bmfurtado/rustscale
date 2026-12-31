# 0033: Login providers of any kind, and several at once

Status: accepted. The maintainer chose to offer several providers at
once, with a page to choose between them (2026-12-31).

## The problem

The trait for browser logins, `InteractiveAuth`, was meant for any
provider that redirects there and back. The server around it only fitted
OpenID Connect:

1. It took an answer only as a `GET` on `/oidc/callback` with `state`,
   `code` and `error`. SAML has the browser post a form with other names.
2. The plugin made the `state`, which had to have a form that was written
   down nowhere.
3. Each plugin had to see to it by itself that an answer counts once, in
   time, and only from the browser that started the login. A mistake there
   lets someone into another person's account.
4. A server had one provider.

## Decision

- **The server keeps the logins in progress, not the plugin.** It makes
  the `state`, ties the login to the browser with a cookie, takes one
  answer, forgets a login after 15 minutes, and keeps one login per
  registration and 10,000 in all. A plugin says where to send the browser
  (`begin`) and judges the answer (`finish`). What it needs in between,
  such as a nonce, it hands to the server as a text and gets back. It is no
  longer told which device or connection the login is for.
- **The answer reaches the plugin as it came**: the names and values of the
  query or the form. The plugin names the one that carries the state
  (`RelayState` in SAML).
- **Each provider has a callback address of its own**,
  `/login/<name>/callback`. The provider of the `[oidc]` section keeps
  `/oidc/callback`, which is Headscale's too, so nothing has to be changed
  at a provider that is set up already. An answer that arrives at another
  provider's address is refused.
- **A posted answer is posted twice.** Browsers do not send our cookie with
  a form that another site posts. The server answers such a form with a
  small page that posts it again from our own site, and then the cookie
  comes with it. The other way is a cookie that is sent with every site's
  forms (`SameSite=None`). That gives up a protection for all logins,
  browsers take it over HTTPS only, and some block it. The page runs one
  fixed script, allowed by its hash, and has a button for browsers without
  scripts. It is shown only for a login that is waiting.
- **With several providers a page asks which one**, for a device and for
  the console. With one, people go straight there as before. Tailscale's
  login page lists providers as well, though a tailnet there is set up with
  one.
- **Each user belongs to one provider.** A plugin says which identities it
  vouches for, by their issuer. The server refuses a login in which a
  provider names anybody else, so one provider cannot sign people in as
  the users of another. An SSH check sends the user to the provider that
  vouches for them. A user whose provider is no longer set up is shown what
  to ask an administrator for.

- **The configuration file lists more providers under
  `[[oidc_providers]]`**, with the keys of `[oidc]`, a `name` for the
  callback address and a `title` for the page. `[oidc]` stays as it is, so
  no existing file changes. Two providers with the same issuer are refused:
  it could not be said which one's rules a user is under. `role_groups` and
  the lists of who may join are each provider's own, and a provider without
  `role_groups` gives no roles.

## What follows for administrators

- The same person at two providers is two users, as in
  `0024-local-users.md`: nobody is linked automatically.
- Every provider is trusted with the e-mail addresses it reports. When two
  report the same address, both users are named by issuer and subject from
  then on (`0005-oidc-login.md`), and a policy rule that names the address
  matches neither. A rule for a whole domain matches both. So add only
  providers whose addresses can be believed.

## What this leaves open

- A login that starts at the provider, which SAML allows, is refused: no
  browser started it here.
- A provider with no page of its own, such as passkeys, would need pages in
  the server.

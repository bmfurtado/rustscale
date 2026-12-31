# 0024: Local users come from a provider called `local`

Status: accepted (2026-12-31)

## The problem

A user either logs in through an identity provider or was created by an
administrator with `rustscale users create`. The second kind was stored
as a user with no provider, so "has no provider" stood for several
different things: cannot sign in, has an address nobody vouched for, is
named by an administrator. Every place that cared about one of them
checked for the missing provider, and a third kind of user would have
fitted neither side.

## Decision

- **Every user has a provider and an identity there.** For a user an
  administrator created the provider is `local`, and the identity is the
  user's own number, which is never given to another user. An identity
  provider is known by its issuer URL, so none can be called `local`. A
  login that claims a local identity is refused by the store.
- **What differs is asked by name.** `User` answers three questions, and
  the code asks those instead of where the user comes from:

  | Question | Local | Identity provider |
  | --- | --- | --- |
  | Can they sign in by themselves? | no | yes |
  | Does their e-mail say who they are? | no, it is for people to read | yes |
  | Who sets their name, e-mail and picture? | an administrator | the provider, at each login |

  The answers are fixed in the code. They are not settings, and there is
  no plugin for the local provider: it does nothing a plugin could do.
- **A local user is known as `<name>@local`**, to peers (`tailscale
  whois`, the `Tailscale-User-Login` header behind `tailscale serve`),
  in listings, in the API and in the policy. That is how Tailscale's
  service writes users who come from somewhere without an address of
  their own: `alice@github`, `alice@passkey`. One name everywhere means
  that what a listing shows can be written in a policy. Headscale shows
  the bare name instead, and the comparisons with it allow for that.
- **The bare name goes on working where a user is named**: `alice@` in a
  policy, and `alice` in commands.
- **`user:*@local` in a policy is every local user**, as
  `user:*@example.com` is everyone with an address there. The SSH login
  `localpart:*@local` gives nobody a login: it would turn names into
  accounts on devices, which stays with addresses an identity provider
  vouches for (see `0010-tailscale-ssh.md`).
- **A name has only letters, digits, `-`, `_` and `.`**, when a user is
  created or renamed. With an `@` it could read as an address or as
  another local user's login name. This is stricter than Headscale,
  which allows one `@`. As there, a letter may be of
  any script (`zoë`). What Unicode calls alphabetic counts as one, which
  leaves out some combining marks; a name that needs those goes in
  `--display-name`. Two spellings of one name are two names. Only
  administrators give them, so it is up to them not to make two that
  look alike.
- **An address in `@local` from an identity provider names nobody.** The
  user is known by issuer and subject instead, as when the provider
  gives no address, so that no login can pass for a local user.
- **Nobody is linked automatically.** A local user and a provider user
  with the same name or e-mail stay two users. Whoever got hold of that
  address at the provider would otherwise take over the account.

## Upgrading

A migration gives the users who had no provider the `local` one. Ids,
nodes, keys and roles stay as they are. The JSON of `users list` and the
other user commands has a `provider` for local users too, and their
`login` ends in `@local`. An application behind `tailscale serve` that
compares the login name with a bare one has to be told the new name.

No policy has to change. Users whose names have an `@` keep them, and a
policy goes on naming them as before: a local user called
`bob@example.com` is still who `bob@example.com` means, ahead of a
provider user with that address. Peers see them as
`bob@example.com@local` until they are renamed.

One case needs the administrator: local users called both `alice` and
`alice@local`. `alice@local` then fits two users, and like any such name
it means neither. The server says at startup which user to rename.

## What this leaves open

- **Passkeys** may become a second built-in provider or a way for local
  users to sign in. Both fit.
- **Several identity providers** fit how users are stored, and the server
  can offer them side by side (`0033-login-providers.md`). The
  configuration takes one.
- **Moving a local user to an identity provider** would replace the pair
  and keep the user's nodes. It has to be an administrator's explicit
  step.

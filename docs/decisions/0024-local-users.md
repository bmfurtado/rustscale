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
- **Nobody is linked automatically.** A local user and a provider user
  with the same name or e-mail stay two users. Whoever got hold of that
  address at the provider would otherwise take over the account.

## Upgrading

A migration gives the users who had no provider the `local` one. Ids,
nodes, keys and roles stay as they are. The JSON of `users list` and the
other user commands has a `provider` for local users too.

## What this leaves open

- **Passkeys** may become a second built-in provider or a way for local
  users to sign in. Both fit.
- **Several identity providers** already fit how users are stored. The
  configuration takes one, and there is no page to choose between them.
- **Moving a local user to an identity provider** would replace the pair
  and keep the user's nodes. It has to be an administrator's explicit
  step.

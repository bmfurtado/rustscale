# 0029: The store is three traits

Status: accepted (2027-01-02), as built. Replaces the part of
[0007](0007-transactions.md) that made `Transaction` extend `Store`.

## The problem

`Transaction` extended `Store`, so a transaction had a `begin`. It could
only fail: transactions do not nest. Every backend had to write that
failure, a shared test existed only to check it, and an authentication
plugin, which is handed the operation's transaction, was offered a method
it must never call.

`ExitNodeProvider` and `PostureProvider` were in the plugin API without
anything calling them. Someone could write such a plugin, and nothing
would happen.

## Decision

1. `StoreOps` holds every operation on the stored state. `Store` extends
   it with `begin`, and `Transaction` extends it with `commit`. Beginning
   a transaction in a transaction no longer compiles.
2. Whoever may be given either takes `&dyn StoreOps`: the helpers of the
   core that run inside an operation, and `StateCtx::store`, which is
   what authentication plugins see.
3. A trait joins the plugin API together with what calls it.
   `ExitNodeProvider` and `PostureProvider` are taken out until exit
   nodes and posture checks are designed. Posture could not have been
   connected as it was: a policy engine is given users and devices, and
   has no way to receive what a posture plugin found.
4. `user_by_name` is taken out as well: only tests called it.

## Alternatives

- **Keep the failing `begin`.** It costs little in our two backends, but
  every author of a store has to learn the rule and write the failure,
  and the compiler can do that for them.
- **Keep the name `Store` for the operations** and give the trait with
  `begin` a new one. Fewer signatures change, but the trait a backend is
  known by, and the one the configuration chooses, would be the new name.

## What it costs

A backend implements three traits, and still writes each operation once:
both of ours put `StoreOps` on a generic type, of which the store and its
transaction are two instances. A test that calls an operation on a
concrete store type has to import `StoreOps`; calls through
`dyn Store` do not.

This changes the plugin API, which is why it is done before plugins from
other repositories can be loaded (#9).

# 0007: Operations happen whole or not at all

Status: proposed (2026-12-25). The maintainer agreed to the design on
2026-12-25; the pieces are tracked in #37 and arrive one at a time. This
note says which are built.

## The problem

Registering a node spends a key, checks its tags, picks an address and
stores the node. Those steps cross plugins, and every `Store` call takes
effect on its own, so a failure midway leaves half an operation behind: a
single-use key spent by a registration that was then refused, for one.
What keeps steps consistent today is locks inside the server process,
which hold only while there is one process.

## Decision

- **The store has transactions** (built). `Store::begin` returns a
  `Transaction`, which offers every store operation; `commit` makes them
  take effect together, and dropping it undoes them. A call that fails
  inside one leaves it usable. Transactions do not nest.
- **Only the core begins and commits.** An operation is one transaction:
  begin, run the steps, commit, then do the work that lives in memory
  only (waking map streams, swapping the engine's compiled policy). That
  work never runs for an operation that did not commit.
- **Every plugin call takes a context first** (built; the store it
  carries is not yet a transaction). All traits get a base context: the
  operation's request id, the time it runs at, and its deadline. A
  plugin takes the time from there, so every step of one operation
  agrees on what "now" is. A call that may touch tailnet state gets one
  that adds the store to use, which is the operation's transaction once
  the core runs operations in one, and a way to ask the policy the
  operation is judged by. Such a plugin keeps no store of its own: the
  pre-auth key provider is now stateless. `PolicyEngine` and
  `DerpSource` get the base only: the policy engine stays pure because
  its context has nothing to do I/O with. So does `InteractiveAuth`,
  which talks to an identity provider and so must never be inside a
  transaction. `Store` itself takes no context: it is what the context
  carries, and a transaction already says which operation its calls
  belong to. Giving each of its methods a context would add a parameter
  that no backend has a use for.
- **Versions are counters the store keeps**, the same on every backend,
  not a feature of one database. The policy carries a version that goes
  up with every change, so an operation can say which policy it was
  judged by, and the API v2 has its ETag. One tailnet generation goes up
  with every committed change a client can see; it replaces the in-memory
  change counter, and netmaps for a generation are built from one
  snapshot read in one transaction.
- **Effects outside the store go through one interface.** A plugin that
  calls another service implements a step with `apply` and `undo`, both
  keyed and safe to repeat; `undo` must also succeed when `apply` never
  reached the service. The core writes a journal row before each step,
  undoes the finished steps in reverse when a later one fails, and cleans
  up operations a crash left unfinished, at startup and before the next
  operation of that kind. The store's commit is the last step and the
  journal lives in the store, so "finished" is written with the data: an
  operation is finished with its data stored, or unfinished and due for
  undo. A step with no real way back (a webhook, an email) decides what
  its `undo` is, nothing or a retraction, and is ordered last.
- **Out-of-process plugins never hold a transaction** (#9). They receive
  data and return a decision plus the writes to make, and their adapter
  applies them, so a transaction never waits on another process.

## How the stores implement transactions

A transaction is the same operations on a different target, so
`Transaction` extends `Store` and each backend implements both on one
type. That keeps one implementation of every operation.

Both backends run transactions one at a time, behind a gate that every
other call also passes. While one is open, other calls wait; they never
see its changes early.

- **SQLite** has one connection. A transaction is `BEGIN IMMEDIATE` to
  `COMMIT` on it, holding the gate in between. Operations that need
  several statements use savepoints, which work inside a transaction and
  outside. A dropped transaction is rolled back before the gate opens.
  The connection's thread runs operations in the order sent, so when a
  caller gives up on a call halfway (its client disconnected), the
  rollback still comes after that call's statement, never before it.
  SQLite ends a transaction by itself after some errors (disk full, I/O
  error); every later call on that transaction, and its commit, is then
  refused, so nothing of it is written on its own.
- **In-memory** copies the state at begin and swaps the copy in at
  commit.
- **Postgres**, when it comes, uses a pooled connection per transaction
  at serialisable isolation. A conflict fails the commit, so the core has
  to be able to run an operation again.

The shared store suite has the cases every backend must pass: everything
commits together, a dropped transaction leaves no trace (a key spent in
it is still unspent), a failed call does not spoil the rest, no nesting,
concurrent transactions run one at a time, and calls abandoned halfway
leave neither an open transaction nor a stray write.

## Rules

- No call to another service while a transaction is open. Browser login
  fits: the trip to the identity provider lies between two operations.
- Whoever holds a transaction makes every store call of that operation
  through it. A call on the store itself would wait for the transaction
  to end, which is itself.
- An operation must be safe to run twice, because a conflict retries it.

## What this does not give

- **Isolation outside the store.** Between `apply` and commit the other
  service already shows the effect.
- **Exactly once.** No design delivers that to another service. The
  journal lets each step choose: a service that deduplicates on the key
  may be called again after an unknown outcome; one that does not is
  never called twice for a key.
- **Instant cleanup.** `undo` can fail while a service is down. The
  operation then stays in the journal, visible to the administrator,
  until a retry gets through.

## Left open

- How long a transaction may stay open before the store gives up on it
  (#37). Until then a transaction that is never dropped stalls the store.
- Whether endpoint updates, the most frequent change, are coalesced
  before they bump the generation. They are rare for a settled node and
  bursty when many reconnect; measure first.
- Reading on a second SQLite connection, so reads do not wait for an
  open transaction.

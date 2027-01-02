# 0007: Operations happen whole or not at all

Status: accepted. The maintainer agreed to the design on 2026-12-25 and
to the note as built on 2027-01-02. Every piece is built but the journal
of steps taken at an outside service, which waits for the first plugin
that needs one (#299). Replaced in part by [0029](0029-store-traits.md):
`Transaction` no longer extends `Store`.

Added and accepted by the maintainer on 2027-01-02: that a read on the store never
waits for a transaction. It is a rule every store has to keep, a
third-party one too, and the shared suite checks it. Before, a store was
free to make reads wait, and both of ours did (#290). The parts of this
note that say so are the paragraph and the list under "How the stores
implement transactions" and the second of the "Rules".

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
- **Only the core begins and commits** (built). An operation is one
  transaction: begin, run the steps, commit, then do the work that lives
  in memory only (waking map streams, swapping the engine's compiled
  policy). That work never runs for an operation that did not commit.
  From the commit on it runs in a task of its own, so that a caller who
  goes away cannot leave a change stored that nobody was told about.
  Registering a node, completing a login, a node's own updates, removing
  a node and setting the policy each run this way, so a registration
  refused or failed at any step leaves nothing behind, a spent
  single-use key included. The locks the core held around these are
  gone: the transaction is what keeps two operations apart, and the
  store refuses a second node on an address, as it does for a name.
- **Every plugin call takes a context first** (built, with the
  differences listed under "Where the context differs"). All traits get
  a base context: the operation's request id, the time it runs at, and
  its deadline. A plugin takes the time from there, so every step of one
  operation agrees on what "now" is; the core makes the context after
  any long wait, never before. Traits that may touch tailnet state get
  one that adds the open transaction and a snapshot of the policy, and
  stop holding a store of their own: the pre-auth key provider is now
  stateless. `PolicyEngine` and `DerpSource` get the base only: the
  policy engine stays pure because its context has nothing to do I/O
  with.
- **Versions are counters the store keeps** (built), the same on every
  backend, not a feature
  of one database. The policy carries a version that goes up each time
  it is set or removed, so an operation can say which policy it was
  judged by, and the API v2 has its ETag. One tailnet generation goes up
  with every committed change a client can see; it replaces the in-memory
  change counter, and netmaps for a generation are built from one
  snapshot. The store counts policy changes by
  itself, because it sees every one. It moves the generation only when
  the core asks, inside the operation's transaction: only the core knows
  which changes a client can see, and a store that bumped on every node
  write would rebuild every netmap for changes nobody can observe.
  The core reads the users and nodes once per generation, all as of
  that generation, and builds every netmap of that generation from that
  snapshot, so all nodes are told about the same tailnet. It reads them
  on the store itself, so without waiting for the operation that is
  running, and again if the generation moved while it read. It reads
  them all only once: see "The snapshot follows the changes". Before a
  netmap it asks the store only for the generation. A write that does
  not move the generation is therefore not seen by netmaps: every
  change a client can see goes through the core, which moves it.
  Whether a node is online is kept in memory and is not part of a
  generation, so the signal that wakes map streams stays a counter in
  memory, raised after each commit and each connect or disconnect.
- **Effects outside the store go through one interface** (not built: no
  plugin takes such a step yet; it comes with the first that does, #299).
  A plugin that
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

## Where the context differs

The context as built differs from the design above in three ways. The
maintainer agreed to them on 2026-12-26.

- **`Store` takes no context.** The design says every plugin call. The
  store is what the state context carries, a transaction already says
  which operation its calls belong to, and no backend has a use for the
  parameter. Against: one signature rule with no exception.
- **`InteractiveAuth` gets the base context only**, although a login
  ends in a user being created. It talks to an identity provider, and
  nothing may wait on another service while a transaction is open; the
  core writes the user after the provider has answered.
- **The state context asks the policy in force; it holds no snapshot.**
  `check_tags` goes to the live engine. One operation is still judged
  by one policy, because the engine cannot change under it: a policy
  change stores the new text in its own transaction and hands it to the
  engine after the commit, and it cannot commit while another operation
  is open. An operation that begins between that commit and the
  hand-over would see the older policy, so each operation that judges
  by the policy first compares the stored policy version with the one
  the engine was given, and hands the engine the stored policy if they
  differ. The engine is never handed an older version than it has, so
  two changes at once leave it with the one the store kept.

## The snapshot follows the changes

Added and accepted by the maintainer on 2027-01-02: this section, and
with it the rule that every write to the store of a running server goes
through the core's handle.

Reading every node and user again after each change made the most
common change, one device reporting a new endpoint, cost as much as the
tailnet is large: with 1,000 devices in SQLite, 26 ms to read and check
the rows, and 5 ms more to copy each node as its peers are told of it,
before any map was built (#291).

One server has the database to itself, so the core has seen every
change: it made it, or handed out the transaction it was made in. It
wraps the store it is given, and the wrapper notes which nodes and users
a transaction writes and whether it writes the settings. When a
transaction that moved the generation commits, the wrapper reads those
rows in it first, and keeps them as the step from one generation to the
next. The next snapshot is the last one with the rows of the steps since
replaced, in place when nobody else holds the last one. A node that is in
no step is told to its peers as the same shared node as before, so the
streams see at a glance that it did not change. The same change now
takes 0.25 ms and 0.4 ms.

- **A generation without a step has the tailnet read in full**, as at
  startup: a change made through a handle on the store that the core did
  not wrap, a transaction that wrote more than 64 rows, or one whose rows
  could not be read. Nothing is ever assumed unchanged that the core did
  not see change.
- **Rows written without moving the generation** go with the next step,
  so a snapshot made from steps holds what one read in full would. When
  a node or a user was last seen is the exception: it is written for
  every connected node at once, and is asked of the core, not read from
  a snapshot.
- **Every write to the store of a running server goes through the
  core's handle.** The core is the only caller of the store, and a
  plugin writes through the operation's transaction, so this holds
  already; a test that writes to the store directly uses
  `Tailnet::plugins().store`. A write on another handle that does not
  move the generation may not be seen until the server restarts. Before,
  it was seen with the next change.
- **In builds with debug assertions**, which is every test in the
  workspace, each snapshot made from steps is compared with the store,
  and a node reused as told before with the node as it would be told
  now. A store method that writes a node or a user and is not noted
  fails the tests that use it.

Against: the wrapper must name the store methods that write a node, a
user or the settings. Listing what changed at each place that saves was
the alternative; plugins write through the operation's transaction too,
and the core cannot list what they wrote.

## A stuck operation

The maintainer chose this on 2026-12-26 over a limit kept by each
store.

While an operation holds its transaction every other one waits, so one
that never finishes would stall the server. The core therefore gives
every operation a deadline, `operation_timeout` after it starts (10
seconds unless configured), carried in its context. If the operation
has not got to its commit by then, the core abandons it: its
transaction is dropped, which undoes what it wrote, and the caller is
told it timed out. Time spent waiting for another operation's
transaction counts, so no operation waits longer than the limit either.

- The commit is not under the deadline. Cut off halfway, nobody would
  know whether it took effect; a commit that hangs is the database
  hanging, which a timer in the server cannot cure.
- The limit is the core's, not the store's, so it holds for every
  backend without each building a watchdog, and it is the deadline
  plugins already see. Against: a transaction that some bug kept alive
  outside an operation would not be caught. Only the core begins
  transactions, and each is held by the operation's future, so there is
  no such place today.
- A step that blocks a thread without yielding cannot be interrupted
  this way. The stores run their own work off the async threads, and
  plugins must not block.

## How the stores implement transactions

A transaction is the same operations on a different target. The
operations are one trait, `StoreOps`; `Store` adds `begin` to it and
`Transaction` adds `commit`, so a transaction that begins another does
not compile ([0029](0029-store-traits.md)). Each backend writes the
operations once, on a type that takes what tells the two apart as a
parameter.

Both backends run transactions one at a time, behind a gate that every
other write also passes. While one is open, other writes wait. A read
on the store itself does not: it is answered at once from what was
committed last, and never sees a transaction's changes early. The
operations that hold a transaction longest are the ones that ask a
plugin (a registration waits for the authentication plugin), and while
they do, every API request still has to read its token, the relay a
client's key, and every map stream the generation.

- **SQLite** has one connection that writes. A transaction is `BEGIN
  IMMEDIATE` to `COMMIT` on it, holding the gate in between. A second
  connection, read-only and on a thread of its own, answers the reads
  made on the store itself; the database is in WAL mode, where a reader
  sees the last commit while the writer writes. A transaction reads on
  the writing connection, so it sees its own changes. There is one
  reading connection, not a pool: each read is one short statement, and
  what made them slow was waiting for a transaction, not for each other. Operations that need
  several statements use savepoints, which work inside a transaction and
  outside. A dropped transaction is rolled back before the gate opens.
  The connection's thread runs operations in the order sent, so when a
  caller gives up on a call halfway (its client disconnected), the
  rollback still comes after that call's statement, never before it.
  SQLite ends a transaction by itself after some errors (disk full, I/O
  error); every later call on that transaction, and its commit, is then
  refused, so nothing of it is written on its own.
- **In-memory** copies the state at begin and swaps the copy in at
  commit. Reads on the store are answered from the committed state.
- **A third-party store** keeps to the same rules: `begin` waits until
  the open transaction has ended, and a read on the store does not. A database that could run them side by
  side needs a lock in front, for example a single writer connection. A
  Postgres store of our own is not planned (#76).

The maintainer chose this rule on 2026-12-31 over letting a store run
transactions in parallel and fail a commit that conflicts. That would
need an error that says "try again", which `PluginError` does not have,
and a core that runs the operation again. One server does not need it.
It can be allowed later without breaking a store written to this rule.

The shared store suite has the cases every backend must pass: everything
commits together, a dropped transaction leaves no trace (a key spent in
it is still unspent), a failed call does not spoil the rest,
concurrent transactions run one at a time, a read on the store is
answered while a transaction is open and shows none of it, and calls
abandoned halfway leave neither an open transaction nor a stray write.

## Rules

- No call to another service while a transaction is open. Browser login
  fits: the trip to the identity provider lies between two operations.
- Whoever holds a transaction makes every store call of that operation
  through it. A write on the store itself would wait for the
  transaction to end, which is itself, and a read would not show what
  the operation has done so far.
- An operation runs once. The core does not run it again, so a store
  reports a conflict only for what the operation asked for, such as a
  name that is taken, never for another transaction being open.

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

- Whether endpoint updates, the most frequent change, are coalesced
  before they bump the generation. They are rare for a settled node and
  bursty when many reconnect; measure first.

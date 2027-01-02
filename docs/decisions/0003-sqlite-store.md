# 0003: SQLite storage through rusqlite, one crate per database

Status: accepted (2026-12-21)

Added and accepted by the maintainer on 2027-01-02: the read-only connection, that a
database which cannot be put in WAL mode is refused, and that tests use
a database file. Before, there was one connection, and a database that
SQLite left in another mode was used as it was.

## Decision

`rustscale-store-sqlite` implements `Store` on a SQLite file and is the
default backend. `memory` remains for tests.

- **rusqlite with bundled SQLite**, not an async driver or an ORM. The
  server compiles in a known SQLite version and needs nothing installed.
  SQLite itself is C: it is the one place the server's state depends on
  memory-unsafe code, accepted because no Rust-native embedded database is
  as proven. All use goes through rusqlite's safe API.
- **One writing connection on a thread of its own**, which runs
  operations in the order they were sent. A control server writes rarely
  (registrations, endpoint changes), so serialising every write costs
  little and removes a class of locking bugs. The order matters once a
  caller can give up on a call halfway (`0007-transactions.md`).
- **One read-only connection beside it**, also on its own thread, for
  what is read outside a transaction. With a single connection every
  read waited for whatever transaction was open, for up to the
  operation timeout when a plugin was slow (#290). WAL mode lets the
  second connection read the last committed state meanwhile, so a
  database that SQLite cannot put in WAL mode, as on some network file
  systems, is refused at startup.
- **Tests use a database file too** (`SqliteStore::temporary`, in a
  directory that is deleted with the store, with `synchronous = OFF`).
  SQLite has no in-memory database that one connection can read while
  another holds a transaction open, and a store that behaved otherwise
  in tests would hide what this is for. It brings `tempfile` into the
  crate's dependencies.
- **WAL with `synchronous = FULL`.** An acknowledged change, such as a
  spent single-use key, survives power loss. Headscale's default is the
  faster `NORMAL`, which can lose the last transactions; revisit if write
  latency shows up in profiles.
- **Plain SQL, forward-only migrations.** `schema.rs` holds an append-only
  list of scripts; `PRAGMA user_version` counts how many have run. Each
  runs in a transaction. A database from a newer rustscale is refused
  rather than guessed at. There are no down-migrations: roll back by
  restoring a backup.
- **Encoding.** Keys are 32-byte blobs, times are integer nanoseconds
  since the Unix epoch, and tags, endpoints and Hostinfo are JSON text.
  Tables are `STRICT`, ids are `AUTOINCREMENT` so a deleted node's id is
  never reused, and foreign keys are enforced.
- **The file is created with mode 0600.** It holds pre-auth key hashes
  and everything about the tailnet.
- **One server per database** (maintainer, 2027-01-01). A server holds a
  lock on a file beside the database (`db.sqlite.lock`) for as long as it
  runs, so a second one does not start, and commands that change the
  database of a stopped server notice one that runs, also in another
  container. SQLite itself would let both write, and neither would tell
  its clients what the other changed.
- **One crate per database.** Another database would be its own `Store`
  crate with its own SQL, not a second dialect behind a shared query
  layer. The two would share only the trait and its conformance suite. A
  Postgres store is not planned (#76); someone who needs one can add it
  as a plugin ([0038](0038-third-party-plugins.md)).

Transactions on the writing connection are described in
`0007-transactions.md`.

## Every store passes the same suite

`rustscale_plugin_api::testing::store` (feature `testing`) holds what any
`Store` must do. Each backend has every case of the suite run by one line
in its own tests, `store_tests!`, so the in-memory store used by most tests cannot drift from
the one used in production, and third-party stores can hold themselves to
the same behaviour.

## Not decided here

- Moving data between backends (memory or Headscale's database to
  SQLite, SQLite to a third-party store).
- Backups. For now: stop the server, or use `sqlite3 db.sqlite ".backup"`.

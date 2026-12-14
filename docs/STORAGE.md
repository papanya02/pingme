# Storage

SQLite via `rusqlite` (bundled SQLite). WAL journaling, `synchronous=FULL`, foreign keys on.
Each migration runs in its own transaction and bumps `user_version`; a database from a newer
build is refused, never downgraded. Files and the data directory are created owner-only
(0600/0700) on Unix.

## Schema version 2

| Table | Purpose | Key columns |
|---|---|---|
| `settings` | key/value metadata | `key` PK, `value` |
| `identity` | exactly one local identity | `id = 1`, `public_key` (32 B), `seed` (32 B), `created_at` |
| `contacts` | known peers | `fingerprint` PK, `public_key` (32 B unique), `display_name`, `status` (`pending`/`accepted`/`rejected`), `invitation`, `peer_id`, `peer_addr`, timestamps |
| `messages` | history + outbox | `id` PK, `conversation` (contact fingerprint), `direction` (`outgoing`/`incoming`), `body`, `created_at`, `state`, `attempts`, `last_attempt_at`, `delivered_at` |

Indices: `messages(conversation, created_at, id)` for history and
`messages(direction, state, created_at)` for the outbox.

## Delivery states

| State | Meaning |
|---|---|
| `queued` | outgoing, persisted, not in flight; eligible for an attempt |
| `sent` | outgoing, one attempt in flight or returned without an ack; **not delivered** |
| `delivered` | outgoing, explicit acknowledgement received |
| `failed` | outgoing, retries exhausted or rejected |
| `received` | incoming, persisted |

On startup, every outgoing `sent` message is moved back to `queued`; attempts are preserved
(`Storage::recover_in_flight`). Incoming inserts use `ON CONFLICT(id) DO NOTHING`, so
duplicate delivery of the same message is idempotent.

## Upgrades

Opening a schema-v1 database applies migration v2 without dropping `settings`. Because v1
had no identity, PINGME generates one on first open after the upgrade and stores it in the
new `identity` table.

## Encryption at rest

**The database is NOT encrypted at rest.** The identity seed, contacts and message bodies
are readable by anyone who can read the file. Owner-only permissions are the only
protection. At-rest encryption (for example SQLCipher or an application-level encrypted
blob store with a passphrase-derived key) is required before PINGME can claim protection
against local file access.

Backups are not implemented; copying the data directory copies the identity.

# Storage

SQLite via `rusqlite` (bundled SQLite). One `settings` table in schema version 1.
WAL journaling, `synchronous=FULL`, foreign keys on. Each migration runs in a transaction and
bumps `user_version`; a database from a newer build is refused, never downgraded.
Files and the data directory are created owner-only (0600/0700) on Unix.

**Not encrypted at rest.** Nothing sensitive is stored in Phase 1. Before Phase 2 persists
identity keys, an encryption design (e.g. SQLCipher or application-level encryption with a
passphrase-derived key) must be chosen and reviewed. Backup/recovery behavior is not yet defined.

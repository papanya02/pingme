# Storage

SQLite via `rusqlite` (bundled SQLite). WAL journaling, `synchronous=FULL`, foreign keys on.
Each migration runs in its own transaction and bumps `user_version`; a database from a newer
build is refused, never downgraded. Files and the data directory are created owner-only
(0600/0700) on Unix.

## Schema version 4

| Table | Purpose | Key columns |
|---|---|---|
| `settings` | key/value metadata, including lock salt/check | `key` PK, `value` |
| `identity` | exactly one local identity | `id = 1`, `public_key` (32 B), `seed` (32 B plaintext or sealed blob), `created_at` |
| `contacts` | known peers | `fingerprint` PK, `public_key` (32 B unique), `display_name`, `status` (`pending`/`accepted`/`rejected`), `invitation`, `peer_id`, `peer_addr`, `verified` (0/1), `verified_at`, timestamps |
| `messages` | history + outbox | `id` PK, `conversation` (contact fingerprint), `direction` (`outgoing`/`incoming`), `body` (text or `enc:v1:` sealed text), `created_at`, `state`, `attempts`, `last_attempt_at`, `delivered_at` |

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

`Storage::delete_contact` removes a contact and every message in its conversation in one
transaction.

## Upgrades

Opening a schema-v1 database applies v2 (identity/contacts/messages) without dropping
`settings`. v3 adds `contacts.verified` and `contacts.verified_at`. v4 relaxes the
`identity.seed` length check so the seed can be a sealed blob. Migrations are append-only
and transactional.

## Encryption at rest

`pingme lock on` is opt-in and application-level:

- Key: Argon2id over the passphrase and a random 16-byte salt, 64 MiB memory, 3
  iterations, 1 lane.
- Cipher: XChaCha20-Poly1305, fresh 24-byte nonce per value, associated data
  `pingme/at-rest/v1:<context>` where the context is `identity-seed`, `message-body` or
  `check`.
- On disk: the seed is `PME1 || nonce || ciphertext`; message bodies are stored as
  `enc:v1:<base64(nonce || ciphertext)>` in the existing TEXT column.
- A verifier (`pingme-db-check-v1`) is sealed in `settings` so a wrong passphrase is
  rejected before any data is read.
- `pingme lock off` authenticates and decrypts every value, then removes the salt and
  verifier. `pingme lock status` reads the flag without the passphrase.

**Metadata is not encrypted.** Contact names, keys, timestamps, states and peer addresses
stay readable. Copying the data directory copies the identity seed (sealed or plaintext).

# Security

PINGME has not been audited. This document states what the code does, what it does not do,
and which guarantees are intentionally absent.

## Cryptographic design

### Identity

- Ed25519 key pair generated with the operating system CSPRNG (`ed25519-dalek` 2.2).
- Fingerprint: `SHA-256("pingme/identity-fingerprint/v1" || public_key)`, 32 bytes.
- The secret seed is stored in SQLite (`identity.seed`) and the database file is opened with
  owner-only permissions on Unix (0600 for the file, 0700 for the directory). On Windows the
  file inherits the user profile ACL; PINGME does not add a separate ACL.
- Invitations carry the public key, a random nonce and an optional label, and are not
  signed by any third party. Anyone who obtains an invitation can attempt to contact you;
  you must still accept them.

### End-to-end session

- Pattern: `Noise_XX_25519_ChaChaPoly_BLAKE2s` via the vendored upstream Snow 0.10.3.
- Prologue: `pingme/noise-xx/v1`.
- Static X25519 keys are derived from the Ed25519 identity, so a successful Noise handshake
  proves possession of the identity's signing key only after the explicit proof below.
- Initiator pins the expected responder: after message 2 it requires
  `noise_remote_static == X25519(expected_contact)`.
- Responder cannot reverse X25519 to Ed25519, so message 3 carries
  `IdentityProof { public_key, signature }` over
  `"pingme/identity-proof/v1" || initiator_x25519 || responder_x25519`. The responder
  verifies the Ed25519 signature and the derived-key equality.
- Malformed, replayed, reordered or tampered Noise messages are rejected by Snow.
- The session is not rekeyed; Snow provides nonce progression and 64 KiB message limits.
  A new process creates a new session.

### Transport layer

- libp2p Noise authenticates each TCP connection by an ephemeral PeerId.
- libp2p PeerIds are **not** contacts. Contact authentication is entirely the PINGME Noise
  XX layer and its identity proof.
- A libp2p peer that is already bound to a different PINGME identity in the same process is
  refused.

## Delivery security properties

- A message is persisted before it is sent and before it is acknowledged.
- `delivered` requires a decryptable, matching acknowledgement; transport success alone is
  never sufficient.
- Incoming messages from non-accepted contacts are rejected and not acknowledged.
- Incoming messages are deduplicated by 128-bit random message ID.
- Error codes returned to peers are sanitized ASCII tokens; message bodies never appear in
  errors.

## Storage

- SQLite (bundled), WAL, `synchronous=FULL`, foreign keys enabled.
- Schema migrations are append-only and transactional; databases from a newer build are
  refused.
- **The database is not encrypted at rest.** Anyone with access to the user's files can
  read the identity seed, contacts and message history. File permissions are the only
  protection.
- Backups are not implemented. Copying the data directory copies the identity seed.

## Transport privacy

- Only direct libp2p is implemented.
- `direct-p2p` requires explicit opt-in and reveals IP addresses to peers.
- `maximum-privacy`, `tor-only`, `i2p-only` and `tor-and-i2p` fail with a typed error
  because Arti/Emissary adapters do not exist in this build.
- There is no fallback, no hidden dial, no relay and no automatic discovery.

## Known limitations

- No independent security audit.
- No at-rest encryption.
- No forward-secret long-term identity rotation; a new process gets a new transport key but
  retains the same PINGME identity.
- No protection against a compromised endpoint, keylogger, screen capture or malicious
  local process.
- No traffic-analysis resistance, padding or cover traffic.
- No protection at the IP layer in direct mode.
- No deniability, disappearing messages, or secure deletion.
- No metadata minimization beyond what direct connections inherently leak.
- The vendored Snow crate is compiled from source with its own dependency graph; PINGME
  does not re-audit it.
- `rusqlite` bundles SQLite; CVE response depends on dependency updates.

## Reporting

This is a development project. Do not use PINGME where a failure could endanger someone.
Report security issues privately to the repository owner before public disclosure.

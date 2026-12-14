# Architecture

PINGME is a Rust workspace with UI-independent core crates. Clients contain no protocol,
crypto or storage logic.

```
apps/pingme-cli        command-line client
apps/pingme-tui        terminal UI
crates/pingme-core     orchestration: identity, contacts, outbox, node lifecycle
crates/pingme-network  libp2p node + `/pingme/1` request-response + inbound/outbound state machines
crates/pingme-crypto   Noise XX handshake, identity proof, secure transport session (Snow)
crates/pingme-identity Ed25519 identity, fingerprints, invitations, X25519 derivation
crates/pingme-messaging message IDs, validation, wire frames
crates/pingme-delivery outbox state machine, dedup, retries, restart recovery
crates/pingme-transport transport policy planner (no silent fallback)
crates/pingme-storage  SQLite schema v2 and repositories
crates/pingme-config   configuration and network privacy policy
crates/pingme-events   bounded broadcast event bus
vendor/snow            vendored upstream Snow 0.10.3 (ordinary tracked files)
third_party/*          twelve untouched upstream submodules
```

## Dependency direction

`apps → pingme-core → {network, delivery, transport, storage, identity, crypto,
messaging, events, config}`. `network → {crypto, messaging, transport, identity, config}`.
`crypto → {identity, snow}`. No crate depends on a client.

## Identity

- An identity is a locally generated Ed25519 key pair, independent of any libp2p PeerId.
- The stable identifier is a 32-byte fingerprint:
  `SHA-256("pingme/identity-fingerprint/v1" || ed25519_public_key)`, shown as 64 lowercase
  hex characters (grouped by 8 in the CLI).
- Invitations are private tokens (`PINGME-INVITE-V1:` + base64url JSON with version,
  public key, 16-byte random nonce and optional label). They are shared out-of-band; there
  is no directory, DHT or keyserver.
- X25519 static keys for Noise are derived deterministically from the Ed25519 key pair
  (`to_scalar_bytes` / `to_montgomery`), binding the Noise session to the identity.

## End-to-end session

Two layers of Noise exist:

1. **Transport Noise** (`libp2p-noise`): authenticates each TCP connection by libp2p
   PeerId. PeerIds are ephemeral per process and carry no PINGME identity.
2. **PINGME Noise XX** (`pingme-crypto` on vendored Snow):
   `Noise_XX_25519_ChaChaPoly_BLAKE2s`, prologue `pingme/noise-xx/v1`, static keys derived
   from PINGME identities.
   - The initiator pins the contact's Ed25519 identity and rejects any other responder.
   - Message 3 carries an Ed25519 `IdentityProof` over
     `"pingme/identity-proof/v1" || initiator_x25519 || responder_x25519`; the responder
     verifies the signature and that the proven key derives the observed Noise static key.

The `/pingme/1` protocol is a JSON request-response protocol over which Noise handshake
messages and encrypted `SecureFrame`s are exchanged (base64url in the JSON `data` field).
Detailed wire flow: [NETWORKING.md](NETWORKING.md).

## Delivery model

- `send` writes the message to SQLite **before** any network I/O (`queued`).
- An attempt marks it `sent`; `sent` is never displayed as delivered.
- The receiver persists the message (deduplicating by message ID) and only then returns an
  encrypted `Ack`. The sender marks the message `delivered` only after decrypting a matching
  ack.
- A send attempt that fails with a transient transport error is retried automatically
  (bounded by `MAX_ATTEMPTS = 5`, with a short delay between attempts); identity,
  protocol and rejection errors are not retried. When attempts are exhausted the message
  is marked `failed`; otherwise it stays `queued` in the outbox with its attempt counter
  preserved, so a later send or restart recovery can continue.
- On process start, `sent` messages are recovered to `queued` with attempt counters
  preserved. Inbound messages are recorded as `received`; a second message with the same
  ID is a duplicate and is still acknowledged idempotently.

## Storage

SQLite (bundled), WAL, `synchronous=FULL`, foreign keys. Schema version 4:

- `identity` (single row: Ed25519 public key + secret seed (plaintext or sealed) +
  created_at)
- `contacts` (fingerprint PK, public key, display name, status, invitation, optional
  libp2p PeerId/address, `verified` / `verified_at`)
- `messages` (message ID PK, conversation fingerprint, direction, body (text or sealed),
  timestamps, delivery state, attempts)
- `settings` (including the lock salt and key-check value)

The identity seed and message bodies can be encrypted at rest with `pingme lock on`
(Argon2id + XChaCha20-Poly1305); metadata stays plaintext. See
[SECURITY.md](SECURITY.md) and [STORAGE.md](STORAGE.md).

## Network lifecycle

`pingme-transport::ensure_direct_libp2p_allowed` is called before any socket is opened.
Only `network_mode = direct-p2p` with `direct_p2p_opt_in = true` may start the libp2p node.
All other modes return a typed error describing the missing adapter; there is no fallback.

The node runs in a tokio task. The CLI/TUI obtain a handle (`Node`) with `listen` and
`send_message`; commands are processed by a single node loop, and outbound sends are
serialized through an internal queue.

## Deliberate non-features

No placeholder crates, no simulated encryption, no fake Tor/I2P status, no hidden direct
fallback, no telemetry.

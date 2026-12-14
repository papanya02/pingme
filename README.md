# PINGME

PINGME is an independent, privacy-first peer-to-peer terminal messenger written in Rust.
It has its own long-term identity (Ed25519), private invitations, local SQLite history, a
persistent outbox with acknowledgement-gated delivery, end-to-end encryption, safety
numbers, optional at-rest encryption, a CLI and a TUI.

PINGME is **not** a fork or wrapper of another messenger. It integrates real upstream
source where that is honest and verifiable:

- The upstream **Snow** Noise implementation (pinned commit `043f45f2`) is vendored
  byte-for-byte into `vendor/snow/` and used as an ordinary Cargo dependency for PINGME's
  end-to-end Noise XX sessions.
- **rust-libp2p** (crates.io `libp2p = 0.57.1`) is the actual networking foundation:
  TCP + Noise + Yamux + `/pingme/1` request-response.
- All twelve original upstream submodules remain untouched under `third_party/`.

## Status

Implemented and tested in this milestone:

- Ed25519 identity, fingerprints and private `PINGME-INVITE-V1:` invitations.
- Contacts with `pending` / `accepted` / `rejected` states and a verified/unverified trust
  badge.
- SQLite schema v4 (identity, contacts, messages/outbox) with append-only migrations and
  restart recovery.
- Persistent outbox with `queued` → `sent` → `delivered` / `failed` states, bounded
  automatic retries for transient transport failures, and restart recovery.
- Deduplication of incoming messages by message ID.
- Real libp2p TCP transport with a PINGME Noise XX end-to-end session on top.
- Identity pinning and an Ed25519 identity proof bound to the Noise handshake.
- Acknowledgements sent only after the receiver persisted the message.
- **Safety numbers**: both contacts derive the same decimal code from their two public
  keys, compare it over a separate channel, and mark each other verified.
- **At-rest encryption** (opt-in): `pingme lock on` derives an Argon2id key from a
  passphrase and seals the identity seed and message bodies with XChaCha20-Poly1305.
  Metadata (contact names, timestamps, delivery states) remains visible; this is not
  full-database encryption.
- CLI and TUI.

Not implemented (and never silently substituted):

- Tor (Arti) and I2P (Emissary) transports. Selecting any anonymizing mode fails with an
  explicit error; PINGME never falls back to a direct connection.
- Relays, DHTs, store-and-forward servers, groups, attachments, multi-device.
- Encryption of metadata or the whole database file.
- Disappearing messages and secure deletion.

See [docs/ROADMAP.md](docs/ROADMAP.md), [docs/SECURITY.md](docs/SECURITY.md) and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Build

Requires Rust 1.89+ (the vendored Snow crate requires Rust 1.87+ and edition 2024).
On Windows the GNU toolchain needs MinGW-w64 GCC on `PATH` because `rusqlite` bundles
SQLite.

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Quick start

The CLI is designed to read like a messenger: short verbs, no required transport flags
when the contact already has a stored address.

```bash
# First machine
pingme init
pingme me                       # fingerprint, public key
pingme invite --label "Alice"   # share the token privately
pingme lock on                  # optional: passphrase-protect the local seed and bodies

# Second machine
pingme add 'PINGME-INVITE-V1:...' --name Alice
pingme accept Alice
pingme invite --label "Bob"     # send this token back to Alice
```

Both sides must add and accept each other. This build implements only the direct
transport, so enable it explicitly:

```bash
pingme net direct               # asks you to type "yes"; peers will see your IP address
pingme listen                   # prints PeerId + listen address
```

Give the listener's address to the other side once; it is stored with the contact:

```bash
pingme add 'PINGME-INVITE-V1:...' --name Bob \
  --peer 12D3KooW... --addr /ip4/203.0.113.5/tcp/4001
pingme say Bob hello there      # no --peer/--addr needed after the first time
pingme read Bob
pingme outbox
```

`say` reports `delivered` only after the recipient acknowledged that the message was
persisted. A transport failure leaves the message in the outbox (or marks it failed after
five attempts) and is reported as `NOT delivered`.

### Verify each other

A fingerprint proves that a key exists, not that it belongs to the person you think.
Compare the safety number over a different channel (in person, a call you started, another
messenger):

```bash
pingme code Alice               # both sides see the same number
pingme verify Alice '12345 67890 ...'
pingme people                   # ✓ verified / ✗ not verified
```

If the number does not match, `verify` refuses. A contact that presents a different key
is a different fingerprint and is never silently accepted.

### At-rest lock

```bash
pingme lock on                  # passphrase twice; no recovery if it is lost
pingme lock status
PINGME_PASSPHRASE=... pingme status   # non-interactive use
pingme lock off                 # asks you to type "yes"
```

The seed and message bodies are sealed with XChaCha20-Poly1305 under an Argon2id key
(64 MiB, 3 iterations). Contact names, timestamps and delivery states stay readable in
SQLite; the lock is not a substitute for full-disk encryption.

### Other commands

```bash
pingme people                   # contacts + trust badges (alias: contacts)
pingme read                     # conversations
pingme read Alice -n 50         # history (aliases: messages, log)
pingme forget Alice             # delete contact + conversation, asks for "yes"
pingme net                      # current mode and how to change it
pingme privacy                  # honest scope of this build
pingme status [--json]          # one-screen dashboard
pingme-tui
```

Old long forms such as `pingme contact add`, `pingme network set`, and
`pingme send --to Alice ...` are still accepted where they do not conflict with the new
grammar.

## Verify the vendored upstream source

```bash
git submodule update --init third_party/cryptography/snow
scripts/verify-vendor.sh
```

The script checks the pinned submodule commit and URL, that `vendor/snow` is not a
submodule, that every vendored file is Git-tracked as an ordinary file, and that the
recursive SHA-256 manifest matches upstream exactly (only `.git` is excluded).

See [docs/UPSTREAM_INTEGRATION.md](docs/UPSTREAM_INTEGRATION.md) and
[docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).

## License

MIT for PINGME's own code. Upstream components keep their own licenses; see
`docs/THIRD_PARTY_NOTICES.md` and the license files retained in `vendor/snow/`.

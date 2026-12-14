# PINGME

PINGME is an independent, privacy-first peer-to-peer terminal messenger written in Rust.
It has its own long-term identity (Ed25519), private invitations, local SQLite history, a
persistent outbox with acknowledgement-gated delivery, end-to-end encryption, a CLI and a
TUI.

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
- Contacts with `pending` / `accepted` / `rejected` states.
- SQLite schema v2 (identity, contacts, messages/outbox) with restart recovery.
- Persistent outbox with `queued` → `sent` → `delivered` / `failed` states, bounded
  automatic retries for transient transport failures, and restart recovery.
- Deduplication of incoming messages by message ID.
- Real libp2p TCP transport with a PINGME Noise XX end-to-end session on top.
- Identity pinning and an Ed25519 identity proof bound to the Noise handshake.
- Acknowledgements sent only after the receiver persisted the message.
- CLI and TUI.

Not implemented (and never silently substituted):

- Tor (Arti) and I2P (Emissary) transports. Selecting any anonymizing mode fails with an
  explicit error; PINGME never falls back to a direct connection.
- Relays, DHTs, store-and-forward servers, groups, attachments, multi-device.
- Encryption of the local database at rest.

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

```bash
cargo run -p pingme-cli -- init
cargo run -p pingme-cli -- identity
cargo run -p pingme-cli -- invite --label "Alice"
```

On the second machine (or a second data directory):

```bash
cargo run -p pingme-cli -- contact add 'PINGME-INVITE-V1:...' --name Alice
cargo run -p pingme-cli -- contact accept Alice
```

Both sides must accept each other. Direct transport only starts after both of these:

```bash
cargo run -p pingme-cli -- network set direct-p2p --allow-direct
cargo run -p pingme-cli -- listen
```

`listen` prints a libp2p PeerId and a listening multiaddress. The receiving side must know
the sender's libp2p address before it can answer a handshake, and vice versa:

```bash
cargo run -p pingme-cli -- contact add 'PINGME-INVITE-V1:...' --name Alice \
  --peer 12D3KooW... --addr /ip4/203.0.113.5/tcp/4001
cargo run -p pingme-cli -- send --to Alice --peer 12D3KooW... \
  --addr /ip4/203.0.113.5/tcp/4001 'hello'
```

`send` reports `delivered` only after the recipient acknowledged that the message was
persisted. A transport failure leaves the message in the outbox (or marks it failed after
five attempts) and is reported as `NOT delivered`.

```bash
cargo run -p pingme-cli -- messages Alice
cargo run -p pingme-cli -- outbox
cargo run -p pingme-tui
```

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

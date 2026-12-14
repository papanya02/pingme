# Third-party notices

PINGME's own source is licensed under the MIT license (see `LICENSE`).

## Vendored source

### Snow 0.10.3

- Upstream: <https://github.com/mcginty/snow>
- Pinned commit: `043f45f2c68194f9ff03b7bf940e60c3b7df44c1`
- Vendored path: `vendor/snow/`
- License: MIT OR Apache-2.0

The upstream `LICENSE-MIT` and `LICENSE-APACHE` files are retained unmodified inside
`vendor/snow/`, together with the upstream `README.md`, `Cargo.toml`, source and tests.
The copy is byte-for-byte identical to the pinned submodule (only `.git` metadata is not
copied) and is verified by `scripts/verify-vendor.sh`.

## Direct Rust dependencies

Versions are pinned in `Cargo.lock`. License identifiers below are the ones declared by the
crates; this table is an inventory, not legal advice. Review `Cargo.lock` and each crate's
license files before distributing binaries.

| Crate | Purpose | Declared license |
|---|---|---|
| `libp2p` (and `libp2p-*` crates) | TCP, Noise, Yamux, identify, request-response | MIT |
| `snow` (vendored) | PINGME Noise XX sessions and libp2p-noise | MIT OR Apache-2.0 |
| `ed25519-dalek` | Ed25519 signatures | BSD-3-Clause |
| `curve25519-dalek` (transitive) | X25519 arithmetic | BSD-3-Clause |
| `sha2` | Fingerprints | MIT OR Apache-2.0 |
| `rand_core` | CSPRNG abstraction | MIT OR Apache-2.0 |
| `zeroize` | Secret zeroization | Apache-2.0 OR MIT |
| `base64` | Encoding | MIT OR Apache-2.0 |
| `hex` | Encoding | MIT OR Apache-2.0 |
| `serde`, `serde_json` | Wire/frame serialization | MIT OR Apache-2.0 |
| `rusqlite` (bundled SQLite) | Local storage | MIT; SQLite is public domain |
| `clap` | CLI parsing | MIT OR Apache-2.0 |
| `ratatui` | TUI rendering | MIT |
| `tokio` | Async runtime | MIT |
| `futures` | Async utilities | MIT OR Apache-2.0 |
| `thiserror` | Error types | MIT OR Apache-2.0 |
| `toml` | Configuration | MIT OR Apache-2.0 |
| `directories` | Platform data directory | MIT OR Apache-2.0 |
| `tempfile` (dev) | Test temporary directories | MIT OR Apache-2.0 |

## Untouched upstream submodules

The twelve projects under `third_party/` keep their original URLs, pinned commits,
histories and license files. They are not compiled (except the separately vendored Snow
copy). Some are copyleft (Session Router GPL-3.0, SimpleX Chat/SimpleXMQ AGPL-3.0, Briar
GPL) and are used only as architectural references, never linked.

See [UPSTREAM_INTEGRATION.md](UPSTREAM_INTEGRATION.md), `UPSTREAM_PROJECTS.md` and
`LICENSE_COMPLIANCE.md`.

# Upstream integration status

Facts below were verified against the pinned submodule checkouts unless marked **unverified**.
A submodule being present does not mean it is integrated. No upstream file is modified.
License column = files found at the pinned commit; per-crate and transitive licenses still need review (see LICENSE_COMPLIANCE.md).

| # | Project | Pinned commit | Language | License files found | Category | Status | Notes |
|---|---|---|---|---|---|---|---|
| 1 | Snow | 043f45f | Rust | LICENSE-MIT, LICENSE-APACHE | Direct dependency (transitive, via libp2p-noise) | Not yet used | rust-libp2p's `libp2p-noise` depends on `snow 0.10`. PINGME will not add a second Noise stack. |
| 2 | Noise spec | ecdf084 | Spec (Markdown) | none at top level | Protocol/specification reference | Reference | Verify the spec's IPR/public-domain notice before quoting it. |
| 3 | noise-rust | ffb4de5 | Rust | LICENSE (Unlicense) | Architecture reference | Reference only | Would be a competing Noise implementation; not used at runtime. |
| 4 | Arti | 1feb307 (v2.9.0 per repo docs) | Rust | **unverified** (GitLab host unreachable from the build sandbox; submodule not checked out) | Adapter integration (candidate) | Not inspected | Must be inspected through its public API in Phase 6. Optional crates may be LGPL-3.0. |
| 5 | Session Router | 54eb48e | C++ (CMake) | LICENSE (GPL-3.0) | Not currently suitable for integration | Reference only | GPL and non-Rust; would need a separate process and a license review. |
| 6 | Emissary | 0928cf3 | Rust | LICENSE (MIT), LICENSE-APACHE | Separate process (candidate) | Not inspected beyond README | Embeddable I2P router; README lists NTCP2/SSU2 transports, I2CP and SAMv3 client protocols, HTTP and SOCKSv5 proxies. No libp2p transport is provided; any bridge is PINGME-owned. |
| 7 | rust-libp2p | 7105dc9 | Rust | LICENSE (MIT) | Direct dependency | Not yet used (Phase 4) | libp2p 0.58.0, MSRV 1.89. Enable only required features. |
| 8 | libp2p specs | 5f432e1 | Spec (Markdown) | none at top level | Protocol/specification reference | Reference | License unverified. |
| 9 | rust-yamux | 057584b | Rust | LICENSE-MIT, LICENSE-APACHE | Direct dependency (transitive, via libp2p-yamux) | Not yet used | `libp2p-yamux` depends on `yamux 0.14`. |
| 10 | SimpleX Chat | 9d5996d | Haskell | LICENSE (AGPL-3.0) | Architecture reference | Reference only | Copyleft, non-Rust. Not to be linked. |
| 11 | SimpleXMQ | 81da81c | Haskell | LICENSE (AGPL-3.0) | Architecture reference | Reference only | Same. |
| 12 | Briar | 8d30232 | Java | LICENSE.txt (GPL) | Architecture reference | Reference only | GitHub mirror of canonical GitLab source. |

## Important caveat on "direct dependency"

Cargo will resolve Snow and yamux from crates.io as transitive dependencies of libp2p. The
submodule copies stay untouched as independent, identifiable upstream sources. Whether to
point Cargo at `third_party/` paths (via `[patch]` or path dependencies) instead is an open
decision that needs explicit approval, because the pinned checkouts may not match the
versions libp2p requires.

## Vendored copies vs submodules

After running `scripts/vendor-upstream.sh`, these seven are plain files in the repository, byte-identical to
their pinned commits (upstream git history is not included; URL and SHA are recorded in
`third_party/VENDORED.tsv`, every file's SHA-256 in `third_party/VENDORED.sha256`):
Snow, Noise spec, noise-rust, rust-libp2p, libp2p specs, rust-yamux, Emissary.

These five stay submodules: Arti (host unreachable from the build sandbox, not inspected),
Session Router (GPL-3.0), SimpleX Chat (AGPL-3.0, about 300 MB), SimpleXMQ (AGPL-3.0), Briar (GPL).
Their copyleft licenses are a further reason not to copy them into an MIT tree.

Vendoring is an explicit decision by the project owner; it replaces the submodule registration for those
seven projects. Verify with `scripts/verify-vendored.sh` (add `--upstream` to diff against the originals).
The Noise spec and libp2p specs have no top-level license file; confirm their terms before redistributing.

## Integrity checks

`scripts/verify-upstream.sh` (remaining submodules) compares each submodule's checked-out commit with the SHA pinned in the
superproject and fails on any local modification.

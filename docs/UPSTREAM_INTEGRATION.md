# Upstream integration status

A submodule being present does not mean it is integrated. No upstream file in
`third_party/` is modified. Status below describes this build.

| # | Project | Pinned commit | Language | License files found | Classification | Status in this build |
|---|---|---|---|---|---|---|
| 1 | Snow | `043f45f2` | Rust | `LICENSE-MIT`, `LICENSE-APACHE` | **Vendored dependency (used)** | Byte-identical copy in `vendor/snow/` (47 files, no `.git`). Used by `pingme-crypto` for Noise XX and by `libp2p-noise` through `[patch.crates-io]`. Verified by `scripts/verify-vendor.sh`. |
| 2 | Noise specification | `ecdf084e` | Spec (Markdown) | none at top level | Reference | Used as the protocol reference for pattern/prologue choices; not compiled. Check upstream IPR notice before quoting. |
| 3 | noise-rust | `ffb4de5b` | Rust | `LICENSE` (Unlicense) | Reference only | Competing Noise implementation; not linked. |
| 4 | Arti | `1feb307b` | Rust | not verified at pinned tree in this environment | Future Tor adapter | **Not implemented.** All Tor modes return an explicit error; no direct fallback. The nested `arti-corpora` submodule is unreachable from its old pinned ref, so the top-level checkout is pinned but its nested corpus is unavailable. |
| 5 | Session Router | `54eb48e3` | C++ (CMake) | `LICENSE` (GPL-3.0) | Not suitable for linking | Reference only; GPL and non-Rust. |
| 6 | Emissary | `0928cf3b` | Rust | `LICENSE` (MIT), `LICENSE-APACHE` | Future I2P adapter/process | **Not implemented.** All I2P modes return an explicit error; no direct fallback. |
| 7 | rust-libp2p | `7105dc91` | Rust | `LICENSE` (MIT) | **Direct dependency (used)** from crates.io | `libp2p = 0.57.1` with `tokio,tcp,noise,yamux,request-response,identify,macros,json,ed25519,serde`. The pinned submodule (0.58.0, unpublished) is kept as an API reference, not compiled. |
| 8 | libp2p specs | `5f432e11` | Spec (Markdown) | none at top level | Reference | Not compiled. License unverified at the pinned tree. |
| 9 | rust-yamux | `057584bf` | Rust | `LICENSE-MIT`, `LICENSE-APACHE` | Transitive dependency | Resolved from crates.io by `libp2p-yamux 0.48.0`; the pinned submodule is not compiled. |
| 10 | SimpleX Chat | `9d5996d7` | Haskell | `LICENSE` (AGPL-3.0) | Architecture reference | Not linked. Copyleft and non-Rust. |
| 11 | SimpleXMQ | `81da81c9` | Haskell | `LICENSE` (AGPL-3.0) | Architecture reference | Not linked. |
| 12 | Briar | `8d302320` | Java | `LICENSE.txt` (GPL) | Architecture reference | Not linked. GitHub mirror of canonical GitLab source. |

## Why Snow is vendored and integrated

PINGME needs a Noise implementation for its own end-to-end identity-bound session, not only
for the libp2p hop. The pinned upstream Snow commit is copied as ordinary Git-tracked files
into `vendor/snow/` and consumed as a real Cargo dependency:

```toml
[workspace.dependencies]
snow = { path = "vendor/snow" }

[patch.crates-io]
snow = { path = "vendor/snow" }
```

`libp2p-noise 0.47` requires `snow ^0.10`; the patch makes every consumer (PINGME and
libp2p-noise) compile the vendored 0.10.3 crate. The upstream submodule remains at its
pinned commit with its URL, history and license files untouched.

## Vendoring rules

- Only `vendor/snow/` is vendored. It contains no `.git` metadata and is not registered in
  `.gitmodules`.
- Every vendored file is tracked as an ordinary Git blob (100644/100755), never a gitlink.
- `scripts/vendor-upstream.sh` refreshes the copy non-destructively from the pinned
  submodule (it refuses to run if the submodule is at the wrong commit or dirty).
- `scripts/verify-vendor.sh` verifies the pinned commit/URL, the absence of submodule
  metadata, ordinary-file tracking, and a recursive SHA-256 manifest equality with the
  upstream checkout. Only `.git` is excluded.

## Integrity of the remaining submodules

`scripts/verify-upstream.sh` compares every initialized submodule's `HEAD` with the SHA
pinned in the superproject and fails on local modifications. The CI workflow initializes
the submodules (excluding Arti, whose nested corpus ref is unreachable) before running it.

## Caveat

Cargo resolves pub crates from crates.io by version, not from `third_party/`. The pinned
`third_party/` trees are source-of-truth references and are not compiled, except for the
vendored Snow crate. License review of transitive dependencies is still required; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

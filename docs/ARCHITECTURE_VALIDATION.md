# PINGME — Phase 0 Architecture Validation Report

**Status:** Preliminary architecture validation  
**Base repository:** `papanya02/pingme`  
**Base commit inspected:** `7190bfe84e872a2d482aadfdb0e7e0395dc168c6`  
**Branch:** `phase-0/architecture-validation`

> This report records repository-level findings and architecture decisions. It does not claim that the user's local submodule working trees have been verified or that a local Rust build has passed.

## 1. Executive summary

PINGME should be implemented as an independent Rust application with its own application identity, message model, persistence, delivery state machine, and user-facing client. It should not be a thin wrapper around SimpleX Chat, Briar, or Session Router.

The repository currently acts as an upstream source collection: it contains pinned Git submodules and documentation, but no root Cargo workspace or PINGME application crates. No upstream source should be modified as part of PINGME integration.

**Architecture decision:** use rust-libp2p as the primary direct-P2P networking framework, behind PINGME-owned transport interfaces. Keep the other upstream projects isolated and integrate only where a concrete, license-compatible adapter boundary is justified.

## 2. Current repository state

The inspected root contains:

- `.gitmodules`
- `README.md`
- `UPSTREAM_PROJECTS.md`
- `SOURCE_COLLECTION.md`
- `LICENSE_COMPLIANCE.md`
- 12 upstream Git submodule entries under `third_party/`

The root currently has no `Cargo.toml`, no Cargo workspace, and no PINGME application crates. The source-collection documentation explicitly says the upstream projects are separate submodules and have not yet been integrated into an application.

This is a suitable starting point for a clean, independently-owned Rust workspace.

## 3. Upstream inventory and proposed role

| Upstream | Pinned revision | Proposed PINGME role | Initial disposition |
|---|---|---|---|
| Snow | `043f45f2c68194f9ff03b7bf940e60c3b7df44c1` | Noise implementation research / compatibility reference | Preserve unchanged; do not duplicate libp2p's Noise stack without a demonstrated need |
| Noise specification | `ecdf084ece2bf92b16b1201b6ae5c99d23fb4151` | Protocol specification reference | Preserve unchanged; reference-only |
| noise-rust | `ffb4de5b752c88256ea31c118c0c4af5269093fc` | Independent Noise implementation reference | Preserve unchanged; evaluate only behind a narrow adapter if needed |
| Arti | `1feb307b60d84e6e87d5477728d2465b785e2f42` | Tor client integration | Candidate for a separate Tor adapter/process boundary |
| Session Router | `54eb48e3b6f5d6ba14016d79444991c06b943716` | Session-network architecture/reference | Preserve isolated; not a normal Rust dependency (C/C++ project) |
| Emissary | `0928cf3bc87643c2907b4cd70a0170bcdbcab481` | I2P integration candidate | Investigate API/runtime and licensing; adapter or separate process |
| rust-libp2p | `7105dc9163976f9e748880f6b31a1c8e0bd3fa95` | Primary direct-P2P networking framework | Primary integration candidate; select features narrowly |
| libp2p specs | `5f432e114507f910297e3c1093c0b9e0eed9a1f6` | Protocol specifications | Preserve unchanged; reference-only |
| rust-yamux | `057584bf6d5a538331ac53824e2ed94060b4c3b4` | Multiplexing implementation reference | Preserve unchanged; avoid parallel integration if libp2p already supplies the required muxer |
| SimpleX Chat | `9d5996d73305bab982690d3d664b959e65a6085f` | Messaging architecture/protocol reference | Preserve isolated; not the PINGME application core |
| SimpleXMQ | `81da81c90c2c6889937968bcce7d90b324b7d2f8` | Messaging transport/reference | Preserve isolated; evaluate separately before any interoperability work |
| Briar | `8d30232061ceed195e9e1a3cfab07fd79a600b01` | Offline-first messaging/security architecture reference | Preserve isolated; Android-oriented application, not a Rust library dependency |

The table is an architectural disposition, not a claim that any project has already been integrated.

## 4. Proposed system boundaries

```text
CLI / TUI (now)                         GUI (later)
        |                                   |
        +---------- PINGME client API ------+
                         |
                 PINGME application core
       identity / contacts / conversations / messages
            groups / attachments / settings / events
                         |
                  PINGME service layer
       crypto / messaging / delivery / storage / network
                         |
                transport adapter interfaces
          direct P2P / Tor / I2P / optional relay
                         |
              independently maintained upstreams
             rust-libp2p / Arti / Emissary / etc.
```

The client must not own protocol state. A future GUI should consume the same application API and event model as the terminal client.

## 5. Core architecture decisions

### Identity

- PINGME identity is an application-level identity and is not the same thing as a libp2p `PeerId`.
- Private contact exchange is the default.
- No public user directory is required for the initial release.
- No DHT/public discovery is enabled by default.
- Key generation, backup, rotation, revocation, and device identity need explicit designs before implementation.

### Security and privacy

- End-to-end encryption is mandatory by default.
- Use established, reviewed cryptographic protocols and libraries; do not invent cryptographic primitives.
- Keep transport encryption and message-level E2EE as distinct layers with explicit responsibilities.
- Privacy modes must be strict: Tor-only and I2P-only modes must fail closed rather than silently fall back to direct connections.
- Direct P2P should be an explicit user-selected mode if it can expose network metadata.
- Document metadata that remains visible (for example timing, packet sizes, peer connectivity, and availability) rather than claiming absolute anonymity.
- Threat model and security review are release gates, not optional documentation.

### Messaging and delivery

The delivery engine must be persistent and restart-safe. A successful socket write is not proof of delivery.

Required message lifecycle:

```text
created -> queued -> attempting -> sent_to_transport
                       |                  |
                       +-> retry_wait     +-> awaiting_ack
                                                |
                                      delivered / failed
```

Implementation requirements:

- Stable unique message IDs.
- Durable outbox and inbound deduplication.
- Explicit acknowledgements.
- Bounded retry/backoff policy.
- Offline queue and restart recovery.
- Idempotent processing.
- Clear distinction between queued, transmitted, acknowledged, and read states.
- No claim of delivery or read receipt without the corresponding authenticated protocol event.

### Storage

- Local-first storage.
- SQLite is the initial persistence candidate.
- Define encryption-at-rest and key-management boundaries before storing sensitive data.
- Database migrations must be versioned and tested.
- Avoid logging message bodies, private keys, invitation secrets, or sensitive contact metadata.

### Runtime and interfaces

- Rust workspace owned by PINGME.
- Keep core logic independent from terminal rendering.
- Use typed application commands and events between client and core.
- Avoid creating empty crates solely to match a diagram; split crates when there is a real ownership or dependency boundary.
- Keep transport implementations behind traits/interfaces so Tor, I2P, relay, and direct networking can evolve independently.

## 6. Proposed workspace direction

The first implementation should be small and buildable. Initial candidates:

- `crates/pingme-core` — application orchestration and domain types
- `crates/pingme-identity` — identity and key lifecycle
- `crates/pingme-storage` — SQLite persistence and migrations
- `crates/pingme-crypto` — cryptographic protocol boundaries
- `crates/pingme-network` — network manager and transport abstractions
- `crates/pingme-transport-libp2p` — direct P2P adapter
- `apps/pingme-cli` — command-line entry point
- `apps/pingme-tui` — terminal interface, when the first core slice is stable

Do not create all of these as empty crates in one step. Start with the smallest vertical slice and extract modules when their interfaces become concrete.

## 7. Build and compatibility findings

The pinned Snow and rust-libp2p revisions appear to target modern Rust toolchains (Edition 2024). Earlier repository inspection identified rust-libp2p's declared minimum Rust version as a compatibility constraint. The exact toolchain available on the user's Arch machine has not been supplied in this audit, so local compatibility remains unverified.

No Cargo build, test suite, or runtime networking test has been executed by this report. A successful remote GitHub API read is not equivalent to a local clone/build.

## 8. License and source-preservation gate

The repository's license inventory is explicitly preliminary. Before source code is linked, copied, vendored, distributed, or used in a combined binary:

1. Verify the exact license and notice files at each pinned revision.
2. Review crate-level and optional dependency licenses.
3. Preserve upstream copyright and attribution notices.
4. Keep copyleft projects isolated until distribution and network-use obligations have been reviewed.
5. Do not edit upstream submodule files, manifests, tests, examples, or history.
6. Prefer process/adapter boundaries or reference-only use where direct linking creates avoidable license or runtime coupling.

This report is not legal advice.

## 9. Phase 0 verification checklist

| Check | Result |
|---|---|
| Root repository and documentation inspected | Complete |
| 12 submodule entries and pinned revisions inventoried | Complete from root metadata |
| GitHub-hosted pinned commit endpoints checked in prior repository audit | 11 of 11 checked |
| Arti GitLab pinned commit independently checked | Pending |
| User's local recursive submodule checkout verified | Pending user-provided terminal output |
| Local submodule worktrees confirmed clean | Pending user-provided terminal output |
| Local Rust/Cargo versions recorded | Pending user-provided terminal output |
| Exact upstream license files verified at pinned revisions | Pending |
| Root Cargo workspace/build created | Not started |
| Local build/tests | Not run |

For local verification, run from the cloned repository:

```bash
git status --short
git submodule status --recursive
git submodule foreach --recursive '
  printf "\\n--- %s ---\\n" "$displaypath"
  printf "HEAD: "; git rev-parse HEAD
  git status --short
'
rustc --version
cargo --version
```

A leading `-`, `+`, or `U` in `git submodule status` indicates an uninitialized, mismatched, or conflicted submodule respectively. Each initialized submodule should match its recorded gitlink commit and have an empty `git status --short` output.

## 10. Phase 0 exit criteria and next phase

Phase 0 is ready to close when the local recursive checkout and toolchain checks above are reviewed, the Arti revision is verified against its canonical upstream, and the exact license notices are checked.

**Next implementation milestone (Phase 1):** create the root Cargo workspace and a minimal vertical slice consisting of a CLI shell, configuration loading, SQLite initialization/migrations, structured errors, and a core command/event boundary. Do not integrate all 12 upstreams at once. The first networking slice should follow only after the core and storage contracts are testable.

## 11. Non-goals for the first release

- Rewriting or copying upstream projects into PINGME.
- Making PINGME a wrapper around SimpleX, Briar, or Session Router.
- Claiming anonymity merely because Tor or I2P is available.
- Silent direct-network fallback from privacy-restricted modes.
- Treating transport socket writes as delivery receipts.
- Building a GUI before the core API and event model are stable.
- Enabling public discovery by default.

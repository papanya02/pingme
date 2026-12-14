# Roadmap

| Phase | Scope | Status |
|---|---|---|
| 0 | Repository inspection | Done; Arti's nested corpus submodule is unreachable upstream (documented limitation) |
| 1 | Workspace, config, events, SQLite, CLI, TUI shell | Done |
| 2 | Identity, contacts, private invitations, key storage | Done (Ed25519 identity, fingerprints, invitations, contact states) |
| 3 | Message model, outbox, delivery state machine | Done (persistent outbox, acks, dedup, retries, restart recovery) |
| 4 | libp2p secure P2P, E2E encryption, acks | Done for direct TCP: libp2p Noise + PINGME Noise XX + identity proof + ack-after-persist |
| 5 | Reliable delivery | Done (attempts, requeue, recovery, failed state) |
| 6 | Network manager, Tor (Arti), I2P (Emissary), leak tests | Not started; these modes currently fail explicitly and never fall back |
| 7 | Groups, attachments, multi-device | Not started |
| 8 | Desktop client | Not started |
| 9 | Encryption at rest, key rotation, dependency audit | Partly done: opt-in Argon2id + XChaCha20-Poly1305 over identity seed and message bodies, metadata still plaintext; key rotation and audit not started |
| 10 | CLI UX and contact verification | Done: short messenger-like verbs with legacy aliases, safety numbers with verify badges, duplicate-key warning, `yes` confirmations, dashboard status |

## Near-term priorities

1. Full-database encryption (or SQLCipher) and OS-keychain integration; passphrase change
   without `lock off`/`lock on`.
2. Tor transport through Arti's public API and I2P through Emissary or a separate process,
   with leak tests proving no direct fallback.
3. Automatic address exchange that does not leak contact graphs (still no central server).
4. Session rekeying and rotation of long-term keys.
5. Disappearing messages and secure deletion.
6. Fuzzing of wire parsing and Noise state machines.
7. Independent security audit, packaging, reproducible builds and dependency auditing.

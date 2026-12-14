# Architecture (Phase 1)

Clients (`apps/pingme-cli`, `apps/pingme-tui`, future GUI) depend only on `pingme-core`.
`pingme-core` composes `pingme-config` (policy and validation), `pingme-storage` (SQLite,
versioned migrations) and `pingme-events` (bounded broadcast bus). Clients contain no
networking, crypto or storage logic.

Implemented: config and network-policy model, SQLite with migrations, event bus, CLI
(`init`, `status`, `network`, `privacy`, `diagnostics`), TUI shell with navigation.
Not implemented (no placeholder crates exist for them): identity, contacts, crypto, messaging,
delivery, libp2p, Tor, I2P, groups, attachments.

Workspace members are `apps/*` and `crates/*`; `third_party/` is excluded and never built.
Crates are added when their phase starts, so each crate has real responsibility.

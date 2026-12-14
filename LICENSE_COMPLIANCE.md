# License compliance inventory

Initial license inventory for independent upstream submodules. This is not legal advice; upstream license files and notices remain authoritative.

| Upstream | Initial license identification | Handling note |
|---|---|---|
| Snow | MIT OR Apache-2.0 | Preserve both upstream license texts and notices. |
| Noise specification | Public domain / upstream IPR notice | Preserve specification notice and attribution. |
| noise-rust | Unlicense | Preserve upstream notice. |
| Arti | MIT OR Apache-2.0; optional crates include LGPL-3.0 | Review optional crate-level licensing. |
| Session Router | GPL-3.0 | Keep isolated; review before combined distribution. |
| Emissary | MIT (verify per-crate notices) | Preserve all upstream notices. |
| rust-libp2p | MIT | Preserve upstream license and notices. |
| libp2p specs | Not independently verified | Inspect upstream license before reuse. |
| rust-yamux | MIT OR Apache-2.0 (verify upstream) | Preserve upstream notices. |
| SimpleX Chat | AGPL-3.0 | Keep isolated; review network-use and distribution obligations. |
| SimpleXMQ | AGPL-3.0 | Keep isolated; review network-use and distribution obligations. |
| Briar | GPL-3.0-or-later | GitHub repository is a mirror; preserve canonical notices. |

Do not homogenize licenses, remove LICENSE/COPYING/NOTICE files, or assume the parent project's license applies to submodules. Re-check exact license files at pinned commits before any later phase uses source code.

The only upstream project currently vendored and compiled is Snow (`vendor/snow/`,
MIT OR Apache-2.0), with both license files copied unchanged. `libp2p` and its crates are
resolved from crates.io under their declared licenses (see `docs/THIRD_PARTY_NOTICES.md`).

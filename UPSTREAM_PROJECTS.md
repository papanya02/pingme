# Upstream projects

All entries are independent Git submodules pinned to exact commits.

| Project | Upstream | Local path | Pinned commit | Initial license identification |
|---|---|---|---|---|
| Snow | [upstream](https://github.com/mcginty/snow) | `third_party/cryptography/snow` | `043f45f2c68194f9ff03b7bf940e60c3b7df44c1` | MIT OR Apache-2.0 |
| Noise specification | [upstream](https://github.com/noiseprotocol/noise_spec) | `third_party/cryptography/noise_spec` | `ecdf084ece2bf92b16b1201b6ae5c99d23fb4151` | Public domain / verify upstream notice |
| noise-rust | [upstream](https://github.com/blckngm/noise-rust) | `third_party/cryptography/noise-rust` | `ffb4de5b752c88256ea31c118c0c4af5269093fc` | Unlicense |
| Arti | [upstream](https://gitlab.torproject.org/tpo/core/arti) | `third_party/anonymity/arti` | `1feb307b60d84e6e87d5477728d2465b785e2f42` | MIT OR Apache-2.0; optional crates LGPL-3.0 |
| Session Router | [upstream](https://github.com/session-foundation/session-router) | `third_party/anonymity/session-router` | `54eb48e3b6f5d6ba14016d79444991c06b943716` | GPL-3.0 |
| Emissary | [upstream](https://github.com/eepnet/emissary) | `third_party/i2p/emissary` | `0928cf3bc87643c2907b4cd70a0170bcdbcab481` | MIT; verify crate-level notices |
| rust-libp2p | [upstream](https://github.com/libp2p/rust-libp2p) | `third_party/p2p/rust-libp2p` | `7105dc9163976f9e748880f6b31a1c8e0bd3fa95` | MIT |
| libp2p specs | [upstream](https://github.com/libp2p/specs) | `third_party/p2p/libp2p-specs` | `5f432e114507f910297e3c1093c0b9e0eed9a1f6` | Not independently verified |
| rust-yamux | [upstream](https://github.com/libp2p/rust-yamux) | `third_party/p2p/rust-yamux` | `057584bf6d5a538331ac53824e2ed94060b4c3b4` | MIT OR Apache-2.0; verify upstream |
| SimpleX Chat | [upstream](https://github.com/simplex-chat/simplex-chat) | `third_party/messaging/simplex-chat` | `9d5996d73305bab982690d3d664b959e65a6085f` | AGPL-3.0 |
| SimpleXMQ | [upstream](https://github.com/simplex-chat/simplexmq) | `third_party/messaging/simplexmq` | `81da81c90c2c6889937968bcce7d90b324b7d2f8` | AGPL-3.0 |
| Briar (GitHub mirror) | [upstream](https://github.com/briar/briar) | `third_party/messaging/briar` | `8d30232061ceed195e9e1a3cfab07fd79a600b01` | GPL-3.0-or-later; canonical GitLab source |

Notes:
- Snow is also vendored to `vendor/snow/` and compiled as a local dependency; the submodule
  remains pinned and is the source of truth for verification.
- rust-libp2p is linked from crates.io as `libp2p 0.57.1`; the pinned submodule is an API
  reference.
- Arti is pinned to the upstream v2.9.0 commit; official remote is GitLab. Its nested
  `arti-corpora` submodule ref is no longer served upstream, so a recursive checkout can
  fail for that nested submodule.
- Briar's GitHub repository is an upstream-maintained mirror of its canonical GitLab source.
- License labels are an initial inventory, not legal advice. Verify exact notices at the pinned commits before reuse.

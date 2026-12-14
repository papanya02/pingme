# pingme

Privacy-first peer-to-peer terminal messenger written in Rust. **Early development: Phase 1 foundation only.**
There is no identity, messaging or networking yet; see [docs/ROADMAP.md](docs/ROADMAP.md).

```bash
cargo build --workspace
cargo run -p pingme-cli -- init
cargo run -p pingme-cli -- status
cargo run -p pingme-tui
cargo test --workspace
```

Requires Rust 1.89+. Upstream projects live in `third_party/` as untouched submodules; see
[docs/UPSTREAM_INTEGRATION.md](docs/UPSTREAM_INTEGRATION.md). Verify them with `scripts/verify-upstream.sh`.

To store the key upstream projects (Snow, libp2p, yamux, Noise, Emissary) as full files instead of submodules, run `scripts/vendor-upstream.sh` and commit; see [third_party notes](docs/UPSTREAM_INTEGRATION.md).

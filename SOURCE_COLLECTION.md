# Source collection

The twelve upstream projects under `third_party/` are independent Git submodules pinned to
exact commits. They preserve their upstream origin and are never edited.

- Snow is additionally vendored byte-for-byte into `vendor/snow/` and is a real Cargo
  dependency of this workspace; the submodule remains the verification source of truth.
- rust-libp2p is used from crates.io (`libp2p 0.57.1`); the pinned submodule is kept as an
  API reference.
- The other submodules are architectural/protocol references and are not compiled.
- Snow vendoring is verified by `scripts/verify-vendor.sh`; remaining submodules by
  `scripts/verify-upstream.sh`.

Clone with submodules:

```bash
git clone --recurse-submodules https://github.com/papanya02/pingme.git
```

For an existing clone:

```bash
git submodule update --init --recursive
```

See [UPSTREAM_PROJECTS.md](UPSTREAM_PROJECTS.md) and [LICENSE_COMPLIANCE.md](LICENSE_COMPLIANCE.md).

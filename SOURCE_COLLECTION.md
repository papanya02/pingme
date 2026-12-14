# Source collection

Phase 1 is a collection of independent upstream source projects for future research.

- Projects are connected as Git submodules, not manually copied source trees.
- Each submodule preserves its upstream origin and is pinned to a specific commit.
- No application-level integration has been performed.
- No upstream source files, manifests, tests, examples, or history have been edited by this collection operation.
- These submodules are not part of a shared Cargo workspace and are not compiled as part of pingme.

Clone with submodules:

```bash
git clone --recurse-submodules https://github.com/papanya02/pingme.git
```

For an existing clone:

```bash
git submodule update --init --recursive
```

See [UPSTREAM_PROJECTS.md](UPSTREAM_PROJECTS.md) and [LICENSE_COMPLIANCE.md](LICENSE_COMPLIANCE.md).

#!/usr/bin/env bash
# Format (or check formatting of) only the PINGME workspace members.
#
# `cargo fmt --all` would also reformat path dependencies, and the vendored Snow
# crate (vendor/snow) must stay byte-for-byte identical to its pinned upstream
# commit (enforced by scripts/verify-vendor.sh). Formatting each member by its
# manifest avoids touching vendor/snow or third_party/.
#
# Usage:
#   scripts/fmt.sh              # format all workspace members
#   scripts/fmt.sh --check      # verify formatting (non-zero on diff)
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

shopt -s nullglob
manifests=(apps/*/Cargo.toml crates/*/Cargo.toml)
if [ "${#manifests[@]}" -eq 0 ]; then
    echo "no workspace manifests found" >&2
    exit 1
fi

for manifest in "${manifests[@]}"; do
    cargo fmt --manifest-path "$manifest" -- "$@"
done

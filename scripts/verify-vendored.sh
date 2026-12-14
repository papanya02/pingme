#!/usr/bin/env bash
# Backwards-compatible entry point. The vendored/integrated upstream source now lives in
# vendor/snow and is verified against the pinned Snow submodule by scripts/verify-vendor.sh.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
exec scripts/verify-vendor.sh "$@"

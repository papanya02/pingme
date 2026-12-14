#!/usr/bin/env bash
# Refresh vendor/snow/ from the pinned upstream Snow submodule in third_party/cryptography/snow.
#
# This script is NON-DESTRUCTIVE toward third_party/: the original Snow submodule, its URL,
# pinned commit and Git history are left untouched. It copies the pinned upstream files
# (excluding only Git metadata) into vendor/snow/ as ordinary files, verifies the pinned
# commit first, and then runs scripts/verify-vendor.sh.
#
# Usage: scripts/vendor-upstream.sh
set -euo pipefail
export LC_ALL=C

cd "$(git rev-parse --show-toplevel)"

UPSTREAM="third_party/cryptography/snow"
VENDOR="vendor/snow"
EXPECTED_COMMIT="043f45f2c68194f9ff03b7bf940e60c3b7df44c1"

if [ ! -e "$UPSTREAM/.git" ]; then
    echo "Initializing pinned Snow submodule..."
    git submodule update --init -- "$UPSTREAM"
fi

head_sha="$(git -C "$UPSTREAM" rev-parse HEAD)"
if [ "$head_sha" != "$EXPECTED_COMMIT" ]; then
    echo "ERROR: $UPSTREAM is at $head_sha, expected pinned commit $EXPECTED_COMMIT" >&2
    exit 1
fi
if [ -n "$(git -C "$UPSTREAM" status --porcelain --untracked-files=all)" ]; then
    echo "ERROR: $UPSTREAM has local modifications; refusing to vendor a dirty tree" >&2
    exit 1
fi

rm -rf "$VENDOR"
mkdir -p "$VENDOR"
# Copy the exact upstream working tree. Only .git (the submodule gitfile/dir) is excluded.
tar -C "$UPSTREAM" --exclude=./.git -cf - . | tar -C "$VENDOR" -xf -
rm -rf "$VENDOR/.git"

git add -f -- "$VENDOR"
echo "Vendored $UPSTREAM @ $EXPECTED_COMMIT into $VENDOR"
scripts/verify-vendor.sh

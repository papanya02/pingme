#!/usr/bin/env bash
# Verify vendored upstream copies. Default: check against the recorded SHA-256 manifest.
# With --upstream: also re-fetch each pinned commit from its original repository and diff.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
TSV=third_party/VENDORED.tsv
bad=0
sha256sum -c --quiet third_party/VENDORED.sha256 || bad=1
# No extra or missing tracked files compared with the manifest.
while IFS=$'\t' read -r path _ _; do
  diff <(git ls-files -- "$path" | sort) <(awk '{ $1=""; sub(/^ /,""); print }' third_party/VENDORED.sha256 | grep -F -- "$path/" | sort) >/dev/null || { echo "FILE LIST MISMATCH: $path"; bad=1; }
done < "$TSV"
if [ "${1:-}" = "--upstream" ]; then
  while IFS=$'\t' read -r path url sha; do
    tmp=$(mktemp -d)
    git -C "$tmp" init -q
    git -C "$tmp" fetch -q --depth 1 "$url" "$sha"
    git -C "$tmp" checkout -q FETCH_HEAD
    if diff -r --exclude=.git "$tmp" "$path" >/dev/null; then echo "identical to upstream: $path"; else echo "DIFFERS FROM UPSTREAM: $path"; bad=1; fi
    rm -rf "$tmp"
  done < "$TSV"
fi
[ "$bad" = 0 ] && echo "vendored sources OK"
exit "$bad"

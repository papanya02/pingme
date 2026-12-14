#!/usr/bin/env bash
# Fails if any initialized upstream submodule is not at its pinned commit or has local changes.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
bad=0
while read -r mode sha stage path; do
  [ "$mode" = 160000 ] || continue
  if [ ! -e "$path/.git" ]; then echo "SKIP (not initialized): $path"; continue; fi
  head=$(git -C "$path" rev-parse HEAD)
  if [ "$head" != "$sha" ]; then echo "MISMATCH: $path ($head != $sha)"; bad=1; fi
  if [ -n "$(git -C "$path" status --porcelain)" ]; then echo "MODIFIED: $path"; bad=1; fi
done < <(git ls-files -s | awk '$1==160000')
[ "$bad" = 0 ] && echo "upstream integrity OK"
exit "$bad"

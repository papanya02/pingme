#!/usr/bin/env bash
# Convert selected upstream submodules into plain, byte-identical files in this repository.
# Provenance (URL + pinned commit) is recorded in third_party/VENDORED.tsv, and every file's
# SHA-256 in third_party/VENDORED.sha256, so the copies stay verifiable against upstream.
# Upstream files are never edited; only the .git link/history is dropped. Run from anywhere in the repo.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

PATHS=(
  third_party/cryptography/snow
  third_party/cryptography/noise_spec
  third_party/cryptography/noise-rust
  third_party/p2p/rust-libp2p
  third_party/p2p/libp2p-specs
  third_party/p2p/rust-yamux
  third_party/i2p/emissary
)
TSV=third_party/VENDORED.tsv
: > "$TSV.new"
[ -f "$TSV" ] && cp "$TSV" "$TSV.new"

for path in "${PATHS[@]}"; do
  if ! git ls-files -s -- "$path" | grep -q '^160000'; then echo "skip (not a submodule): $path"; continue; fi
  name=$(git config -f .gitmodules --get-regexp '^submodule\..*\.path$' | awk -v p="$path" '$2==p{print $1}' | sed 's/^submodule\.//;s/\.path$//')
  url=$(git config -f .gitmodules "submodule.$name.url")
  sha=$(git ls-files -s -- "$path" | awk '{print $2}')
  git submodule update --init --depth 1 -- "$path" >/dev/null
  [ "$(git -C "$path" rev-parse HEAD)" = "$sha" ] || { echo "ERROR: $path is not at pinned $sha"; exit 1; }
  [ -z "$(git -C "$path" status --porcelain)" ] || { echo "ERROR: $path has local modifications"; exit 1; }
  tmp=$(mktemp -d)
  tar -C "$path" --exclude=.git -cf - . | tar -C "$tmp" -xf -
  git submodule deinit -f -- "$path" >/dev/null
  git rm -f -q -- "$path"
  rm -rf ".git/modules/$name" "$path"
  mkdir -p "$path"
  tar -C "$tmp" -cf - . | tar -C "$path" -xf -
  rm -rf "$tmp"
  git add -f -- "$path"
  printf '%s\t%s\t%s\n' "$path" "$url" "$sha" >> "$TSV.new"
  echo "vendored: $path @ ${sha:0:7}"
done

sort -u "$TSV.new" > "$TSV"; rm -f "$TSV.new"
# Manifest of every vendored file (tracked content, so .gitattributes quirks are caught).
: > third_party/VENDORED.sha256
while IFS=$'\t' read -r path _ _; do
  git ls-files -z -- "$path" | xargs -0 sha256sum >> third_party/VENDORED.sha256
done < "$TSV"
{
  echo "# Vendored upstream sources"; echo
  echo "Unmodified copies of upstream repositories at the commits below (history not included)."
  echo "Verify with \`scripts/verify-vendored.sh\` (add \`--upstream\` to diff against the original repositories)."; echo
  echo "| Path | Original repository | Pinned commit |"; echo "|---|---|---|"
  while IFS=$'\t' read -r p u s; do echo "| $p | $u | $s |"; done < "$TSV"
} > third_party/VENDORED.md
git add -f "$TSV" third_party/VENDORED.sha256 third_party/VENDORED.md
echo "Done. Review with 'git status', then commit."

#!/usr/bin/env bash
# Verify that vendor/snow/ is a byte-for-byte, Git-tracked ordinary-file copy of the
# pinned upstream Snow checkout in third_party/cryptography/snow.
#
# Checks performed (any failure exits non-zero):
#   1. The original Snow submodule is registered in .gitmodules and pinned to the
#      expected commit in the superproject index (gitlink).
#   2. The initialized upstream submodule is at that exact commit and has no local
#      modifications (tracked or untracked).
#   3. vendor/snow is NOT a submodule, has no .git metadata, and is not listed in
#      .gitmodules.
#   4. Every file in vendor/snow is tracked by Git as an ordinary file (100644/100755),
#      not a gitlink (160000).
#   5. The recursive file listing and SHA-256 of every regular file (and symlink
#      targets, should any exist) match between the upstream checkout and vendor/snow.
#      Only Git metadata (.git) is excluded. Missing files, differing files, and
#      unexpected extra files in vendor/snow are all reported individually.
#
# Usage: scripts/verify-vendor.sh    (run from anywhere inside the repository)

set -euo pipefail
export LC_ALL=C

cd "$(git rev-parse --show-toplevel)"

UPSTREAM="third_party/cryptography/snow"
VENDOR="vendor/snow"
EXPECTED_COMMIT="043f45f2c68194f9ff03b7bf940e60c3b7df44c1"
UPSTREAM_URL="https://github.com/mcginty/snow.git"

fail=0
err() {
    echo "FAIL: $*" >&2
    fail=1
}

# ---------------------------------------------------------------------------
# 1. Upstream submodule registration and pinned commit in the superproject.
# ---------------------------------------------------------------------------
if ! git config -f .gitmodules --get-regexp '\.path$' | awk '{print $2}' | grep -Fxq "$UPSTREAM"; then
    err "$UPSTREAM is not registered in .gitmodules"
else
    # Resolve URL by the .gitmodules entry whose .path equals $UPSTREAM.
    name="$(git config -f .gitmodules --get-regexp '\.path$' | awk -v p="$UPSTREAM" '$2 == p { print $1 }' | sed 's/^submodule\.//; s/\.path$//')"
    upstream_url="$(git config -f .gitmodules "submodule.${name}.url" || true)"
    if [ "$upstream_url" != "$UPSTREAM_URL" ]; then
        err "$UPSTREAM URL is '$upstream_url', expected '$UPSTREAM_URL'"
    fi
fi

gitlink_mode="$(git ls-files -s -- "$UPSTREAM" | awk '{print $1}' | head -n 1)"
gitlink_sha="$(git ls-files -s -- "$UPSTREAM" | awk '{print $2}' | head -n 1)"
if [ "$gitlink_mode" != "160000" ]; then
    err "$UPSTREAM is not a gitlink (mode '$gitlink_mode') in the superproject index"
fi
if [ "$gitlink_sha" != "$EXPECTED_COMMIT" ]; then
    err "$UPSTREAM gitlink is $gitlink_sha, expected pinned commit $EXPECTED_COMMIT"
fi

# ---------------------------------------------------------------------------
# 2. Upstream submodule checkout must be initialized, at the pinned commit, clean.
# ---------------------------------------------------------------------------
if [ ! -e "$UPSTREAM/.git" ]; then
    err "upstream submodule $UPSTREAM is not initialized; run: git submodule update --init $UPSTREAM"
elif [ ! -d "$UPSTREAM" ]; then
    err "upstream submodule directory $UPSTREAM is missing"
else
    head_sha="$(git -C "$UPSTREAM" rev-parse HEAD)"
    if [ "$head_sha" != "$EXPECTED_COMMIT" ]; then
        err "upstream submodule HEAD is $head_sha, expected pinned commit $EXPECTED_COMMIT"
    fi
    if [ -n "$(git -C "$UPSTREAM" status --porcelain --untracked-files=all)" ]; then
        err "upstream submodule $UPSTREAM has local modifications:"
        git -C "$UPSTREAM" status --short --untracked-files=all >&2 || true
    fi
fi

# ---------------------------------------------------------------------------
# 3. vendor/snow must be an ordinary directory, not a submodule or nested repo.
# ---------------------------------------------------------------------------
if [ ! -d "$VENDOR" ]; then
    err "vendored directory $VENDOR is missing"
fi
if [ -e "$VENDOR/.git" ] || [ -L "$VENDOR/.git" ]; then
    err "$VENDOR contains Git metadata (.git); it must be ordinary tracked files, not a repository/submodule"
fi
if git config -f .gitmodules --get-regexp '\.path$' | awk '{print $2}' | grep -Fxq "$VENDOR"; then
    err "$VENDOR is registered in .gitmodules; it must not be a submodule"
fi
if git ls-files -s -- "$VENDOR" | awk '$1 == "160000" { found=1 } END { exit !found }'; then
    err "$VENDOR is tracked as a gitlink (submodule) in the index"
fi

# ---------------------------------------------------------------------------
# 4. Every file in vendor/snow must be tracked as an ordinary file.
# ---------------------------------------------------------------------------
if [ -d "$VENDOR" ]; then
    while IFS= read -r -d '' abs; do
        rel="${abs#"$VENDOR"/}"
        entry="$(git ls-files -s -- "$VENDOR/$rel")"
        mode="$(printf '%s\n' "$entry" | awk '{print $1}' | head -n 1)"
        case "$mode" in
            100644|100755) ;;
            "") err "untracked file in vendored copy: $VENDOR/$rel" ;;
            *) err "vendored file $VENDOR/$rel has unexpected Git mode '$mode'" ;;
        esac
    done < <(find "$VENDOR" -type f -print0)
fi

# ---------------------------------------------------------------------------
# 5. Byte-for-byte comparison: relative path + SHA-256 for every file,
#    plus symlink targets. Only .git is excluded (pruned at the root).
# ---------------------------------------------------------------------------
hash_tree() {
    local root="$1"
    (
        cd "$root" || exit 2
        find . -mindepth 1 \( -path './.git' -prune \) -o \( -type f -o -type l \) -print |
            sed 's|^\./||' | LC_ALL=C sort |
            while IFS= read -r rel; do
                if [ -L "$rel" ]; then
                    printf 'symlink\t%s\t%s\n' "$rel" "$(readlink "$rel")"
                else
                    printf 'file\t%s\t%s\n' "$rel" "$(sha256sum -- "$rel" | cut -d' ' -f1)"
                fi
            done
    )
}

if [ -d "$UPSTREAM" ] && [ -d "$VENDOR" ] && [ -e "$UPSTREAM/.git" ]; then
    upstream_manifest="$(mktemp)"
    vendor_manifest="$(mktemp)"
    trap 'rm -f "$upstream_manifest" "$vendor_manifest"' EXIT

    hash_tree "$UPSTREAM" >"$upstream_manifest"
    hash_tree "$VENDOR" >"$vendor_manifest"

    if ! diff -u "$upstream_manifest" "$vendor_manifest" >/dev/null; then
        echo "Vendor contents differ from upstream Snow ($EXPECTED_COMMIT):" >&2
        # Annotate each difference for a readable report.
        join -t $'\t' -j 2 -v 1 -o 1.1,1.2,1.3,2.3 \
            <(LC_ALL=C sort -t $'\t' -k2,2 "$upstream_manifest") \
            <(LC_ALL=C sort -t $'\t' -k2,2 "$vendor_manifest") 2>/dev/null |
            while IFS=$'\t' read -r kind rel up_hash _; do
                echo "  MISSING or CHANGED in vendor: $rel" >&2
            done || true
        join -t $'\t' -j 2 -v 2 -o 1.2,1.3,2.1,2.3 \
            <(LC_ALL=C sort -t $'\t' -k2,2 "$upstream_manifest") \
            <(LC_ALL=C sort -t $'\t' -k2,2 "$vendor_manifest") 2>/dev/null |
            while IFS=$'\t' read -r rel up_hash kind _; do
                if [ -n "${up_hash:-}" ]; then
                    echo "  DIFFERS from upstream: $rel" >&2
                else
                    echo "  UNEXPECTED extra file in vendor: $rel" >&2
                fi
            done || true
        # The join annotations above are best-effort; the full manifest diff is authoritative.
        echo "--- path/hash diff (upstream vs vendor) ---" >&2
        diff -u "$upstream_manifest" "$vendor_manifest" >&2 || true
        err "vendored Snow source is not byte-for-byte identical to upstream"
    fi
    file_count="$(wc -l <"$upstream_manifest" | tr -d ' ')"
fi

if [ "$fail" -ne 0 ]; then
    echo "verify-vendor: FAILED" >&2
    exit 1
fi

echo "verify-vendor: OK — $VENDOR matches $UPSTREAM at $EXPECTED_COMMIT ($file_count files, SHA-256 verified, tracked as ordinary files)"

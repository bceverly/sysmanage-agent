#!/usr/bin/env bash
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# SHA-512 beside every published file (ROADMAP 28.28, "SHA-512 across the
# board"): GNU format ("<hex>  <name>", what sha512sum -c, shasum -a 512 -c
# and the docs' verify steps read), written in the file's own directory.
#
#   release-checksums.sh DIR
#       every file directly in DIR (the GitHub release's files) gets a
#       NAME.sha512; checksum files themselves are skipped.  A NAME.sha256
#       that exists is rewritten too, so both always describe the bytes
#       published (the .sha256 stays for one transition release).
#   release-checksums.sh --beside-sha256 DIR
#       the package repository tree (R2): every file under DIR that has a
#       NAME.sha256 gets both rewritten and a NAME.sha512.  The release signs
#       RPMs after their .sha256 was made, so the old one no longer matched
#       the signed file.
#
# Canonical in sysmanage-agent, copied to sysmanage by
# scripts/sync_repo_tooling.py.  bash, coreutils or python3 for the sums
# (the BSD legs have no sha512sum).
set -euo pipefail

usage() {
    echo "usage: $0 [--beside-sha256] DIR" >&2
    exit 2
}

MODE=all
if [ "${1:-}" = "--beside-sha256" ]; then
    MODE=beside
    shift
fi
[ "$#" -eq 1 ] || usage
DIR="$1"
[ -d "$DIR" ] || {
    echo "$0: $DIR is not a directory" >&2
    exit 1
}

gnu_sum() {
    if command -v "sha$1sum" >/dev/null 2>&1; then
        "sha$1sum" "$2"
    else
        python3 -c 'import hashlib, sys
with open(sys.argv[2], "rb") as f:
    print(hashlib.new("sha" + sys.argv[1], f.read()).hexdigest() + "  " + sys.argv[2])' "$1" "$2"
    fi
}

# NAME.sha512 (and NAME.sha256 when it exists) for the file $1.
sums() {
    local dir base
    dir="$(dirname "$1")"
    base="$(basename "$1")"
    (
        cd "$dir"
        gnu_sum 512 "$base" > "$base.sha512"
        if [ -f "$base.sha256" ]; then
            gnu_sum 256 "$base" > "$base.sha256"
        fi
    )
}

count=0
if [ "$MODE" = all ]; then
    while IFS= read -r -d '' f; do
        case "$f" in *.sha256 | *.sha512) continue ;; esac
        sums "$f"
        count=$((count + 1))
    done < <(find "$DIR" -maxdepth 1 -type f -print0)
else
    while IFS= read -r -d '' s; do
        f="${s%.sha256}"
        [ -f "$f" ] || continue
        sums "$f"
        count=$((count + 1))
    done < <(find "$DIR" -type f -name '*.sha256' -print0)
fi
echo "release-checksums: SHA-512 beside $count file(s) in $DIR"

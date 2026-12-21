#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# pinned_image.sh TAG: the digest-pinned reference of a container image the
# workflows pick by a computed version (alpine:$ALPINE_VERSION ...), from
# .github/image-pins.txt.  Fails, with the fix, for a tag not listed there,
# so a new version cannot slip in by tag alone.  Same file in sysmanage and
# sysmanage-agent.

set -eu
[ $# -eq 1 ] || { echo "usage: $0 TAG" >&2; exit 2; }
pins=$(cd "$(dirname "$0")/.." && pwd)/.github/image-pins.txt
ref=$(awk -v t="$1" '$1 == t { print $2 }' "$pins")
case "$ref" in
	"$1"@sha256:*) echo "$ref" ;;
	*)
		echo "::error::No pinned digest for container image $1. 1. Run: docker buildx imagetools inspect $1  2. Add the line '$1 $1@sha256:<index digest>' to .github/image-pins.txt in sysmanage.  3. Run python3 scripts/sync_cross_tooling.py there, and commit both sysmanage and sysmanage-agent." >&2
		exit 1
		;;
esac

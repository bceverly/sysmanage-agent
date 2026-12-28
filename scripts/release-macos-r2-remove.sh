#!/usr/bin/env bash
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Deletes a removed macOS package's R2 copy (Bryan, 2026-12-27: a shipped
# macOS package whose macOS tests fail after the release, and fail again
# when rerun, is removed; release_macos.py late-check deletes the GitHub
# release assets and says action=remove, this does the package repository).
#
#   release-macos-r2-remove.sh PREFIX NAME VERSION [LATEST_KEY]
#       deletes PREFIX/VERSION/NAME-VERSION-macos.pkg and its .sha256 and
#       .sha512.  With LATEST_KEY (the agent's agent/mac/latest.txt): when
#       it names VERSION, it is pointed back at the newest other version
#       under PREFIX that still has its package, or deleted when none has.
#
# Environment: R2_ACCOUNT_ID, R2_BUCKET, AWS_ACCESS_KEY_ID,
# AWS_SECRET_ACCESS_KEY.  Same file in sysmanage and sysmanage-agent.

set -euo pipefail

[ $# -ge 3 ] || { echo "usage: $0 PREFIX NAME VERSION [LATEST_KEY]" >&2; exit 2; }
PREFIX=${1%/}
NAME=$2
VERSION=$3
LATEST_KEY=${4:-}
case "$VERSION" in
*[!0-9.]* | "") echo "release-macos-r2-remove: not a version: $VERSION" >&2; exit 2 ;;
esac

ENDPOINT="https://${R2_ACCOUNT_ID}.r2.cloudflarestorage.com"
s3() { aws s3 "$@" --endpoint-url "$ENDPOINT" --region auto; }
BUCKET="s3://${R2_BUCKET}"

for suffix in "" .sha256 .sha512; do
	key="$PREFIX/$VERSION/$NAME-$VERSION-macos.pkg$suffix"
	if s3 ls "$BUCKET/$key" >/dev/null 2>&1; then
		s3 rm "$BUCKET/$key" --only-show-errors
		echo "deleted from R2: $key"
	fi
done
if s3 ls "$BUCKET/$PREFIX/$VERSION/$NAME-$VERSION-macos.pkg" >/dev/null 2>&1; then
	echo "::error::the package is still in R2: $PREFIX/$VERSION/$NAME-$VERSION-macos.pkg"
	exit 1
fi

[ -n "$LATEST_KEY" ] || exit 0
current=$(s3 cp "$BUCKET/$LATEST_KEY" - 2>/dev/null | tr -d '[:space:]' || true)
if [ "$current" != "$VERSION" ]; then
	echo "$LATEST_KEY names ${current:-nothing}, not $VERSION: left alone."
	exit 0
fi
# POSIX sort, field by field: NetBSD's sort has no -V, and an empty list
# here deleted latest.txt (BSD CI, 2026-12-28).
previous=""
for v in $(s3 ls "$BUCKET/$PREFIX/" | awk '$1 == "PRE" { sub(/\/$/, "", $2); print $2 }' |
	grep -E '^[0-9]+(\.[0-9]+)*$' | grep -vxF "$VERSION" |
	sort -t. -k1,1nr -k2,2nr -k3,3nr -k4,4nr -k5,5nr); do
	if s3 ls "$BUCKET/$PREFIX/$v/$NAME-$v-macos.pkg" >/dev/null 2>&1; then
		previous=$v
		break
	fi
done
if [ -n "$previous" ]; then
	printf '%s\n' "$previous" >"${RUNNER_TEMP:-/tmp}/latest.txt"
	s3 cp "${RUNNER_TEMP:-/tmp}/latest.txt" "$BUCKET/$LATEST_KEY" --only-show-errors
	echo "$LATEST_KEY: $VERSION -> $previous"
else
	s3 rm "$BUCKET/$LATEST_KEY" --only-show-errors
	echo "$LATEST_KEY deleted: no other version has a macOS package"
fi

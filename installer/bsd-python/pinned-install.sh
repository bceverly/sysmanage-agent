#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# The dependency step of installer/bsd-python/build-runtime.sh, every file
# hash-pinned, build tools included (ROADMAP 28.28):
#
#   pinned-install.sh PYTHON WORK REQUIREMENTS... [-- PIP_ARGS...]
#
# REQUIREMENTS are files in requirements-lock.txt's format.  No BSD wheels
# exist, so pip builds every compiled project from source, and each build's
# own tools (setuptools, Cython, maturin, ...) come from a build lock through
# pip's --build-constraint: hashes there put the isolated build environment
# in hash-checking mode, so an unlisted or altered build tool is refused.
#
# One build lock cannot serve every project: httptools wants
# setuptools<=82.0.1 and psycopg-c setuptools==84.1.0.  The projects in
# SEPARATE are therefore fetched and built in their own pass, each with its
# own build lock (when this repository has it), the rest with
# requirements-lock-build.txt.
#
# pip runs from the pinned wheel of requirements-lock-pip.txt
# (--build-constraint needs pip 25.3; the runtime keeps the pip ensurepip
# installed).  Every downloaded file is held to its SHA-256 and SHA-512
# (scripts/requirements_lock.py verify) before anything is built.  The
# caller's environment (CFLAGS, OPENSSL_DIR, ...) reaches every build.
#
# Same file in sysmanage and sysmanage-agent (scripts/sync_cross_tooling.py).
set -eu

[ $# -ge 3 ] || {
	echo "usage: $0 PYTHON WORK REQUIREMENTS... [-- PIP_ARGS...]" >&2
	exit 2
}
PY=$1
WORK=$2
shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
CHECK="$ROOT/scripts/requirements_lock.py"
BUILD_LOCK="$ROOT/requirements-lock-build.txt"
PIP_LOCK="$ROOT/requirements-lock-pip.txt"
# NAME:BUILD-LOCK, for the projects the shared build lock cannot build.
SEPARATE="psycopg-c:requirements-lock-psycopg-c-build.txt"

REQ_FILES=""
while [ $# -gt 0 ] && [ "$1" != "--" ]; do
	REQ_FILES="$REQ_FILES $1"
	shift
done
[ $# -gt 0 ] && shift
PIP_EXTRA="$*"

refuse() {
	echo "pinned-install.sh: $1" >&2
	exit 1
}

# filter drop|keep "NAMES" IN OUT: IN without (drop) or with only (keep)
# the named entries, compared the way pip does (case, "-", "_" and "."
# alike).  An entry is its name line and the indented --hash lines after it.
filter() {
	awk -v mode="$1" -v names="$2" '
		function norm(s) { s = tolower(s); gsub(/[-_.]+/, "-", s); return s }
		BEGIN { k = split(names, n, " "); for (i = 1; i <= k; i++) sel[norm(n[i])] = 1 }
		/^[ \t]/ { if (printing) print; next }
		/^#/ || /^$/ { next }
		{ name = $0; sub(/[ \t]*[\[<>=!~;#@ \t\\].*$/, "", name)
		  hit = (name != "" && norm(name) in sel)
		  printing = (mode == "keep") ? hit : !hit
		  if (printing) print }' "$3" > "$4"
}

# The pinned pip, from its wheel.
mkdir -p "$WORK/pip-tool" "$WORK/pip-src"
"$PY" -m pip --no-cache-dir --disable-pip-version-check download \
	--require-hashes --no-deps -d "$WORK/pip-tool" -r "$PIP_LOCK"
"$PY" -I "$CHECK" verify "$WORK/pip-tool" "$PIP_LOCK" ||
	refuse "the pip wheel is not the one requirements-lock-pip.txt pins"
PIP_WHEEL=""
for whl in "$WORK"/pip-tool/pip-*.whl; do PIP_WHEEL=$whl; done
[ -f "$PIP_WHEEL" ] || refuse "no pip wheel downloaded"
pinned_pip() {
	"$PY" "$PIP_WHEEL/pip" --no-cache-dir --disable-pip-version-check "$@"
}
# lock_of NAME: the build lock SEPARATE names for NAME.
lock_of() {
	for entry in $SEPARATE; do
		if [ "${entry%%:*}" = "$1" ]; then
			echo "$ROOT/${entry#*:}"
			return 0
		fi
	done
	return 1
}

# Split off the SEPARATE projects that this repository has a build lock for.
NAMES=""
for entry in $SEPARATE; do
	if [ -f "$ROOT/${entry#*:}" ]; then
		NAMES="$NAMES ${entry%%:*}"
	fi
done
PASSES=$NAMES
MAIN=""
n=0
for req in $REQ_FILES; do
	n=$((n + 1))
	filter drop "$NAMES" "$req" "$WORK/main-$n.txt"
	MAIN="$MAIN -r $WORK/main-$n.txt"
done

# 1. The files: the main set under the shared build lock, then each separate
# project under its own (pip prepares an sdist's metadata in a build
# environment, so the download needs the build lock too).
# shellcheck disable=SC2086  # MAIN is a word list
pinned_pip download --require-hashes --no-deps --build-constraint "$BUILD_LOCK" \
	-d "$WORK/pip-src" $MAIN
for name in $PASSES; do
	lock=$(lock_of "$name")
	: > "$WORK/separate-$name.txt"
	n=0
	for req in $REQ_FILES; do
		n=$((n + 1))
		filter keep "$name" "$req" "$WORK/separate-$name-$n.txt"
		cat "$WORK/separate-$name-$n.txt" >> "$WORK/separate-$name.txt"
	done
	[ -s "$WORK/separate-$name.txt" ] || continue
	pinned_pip download --require-hashes --no-deps --build-constraint "$lock" \
		-d "$WORK/pip-src" -r "$WORK/separate-$name.txt"
done
# shellcheck disable=SC2086  # REQ_FILES is a word list
"$PY" -I "$CHECK" verify "$WORK/pip-src" $REQ_FILES ||
	refuse "a downloaded file is not the one requirements-lock.txt pins (above); refusing it"

# 2. The install, in the same passes, from those files.
# shellcheck disable=SC2086  # MAIN and PIP_EXTRA are word lists
pinned_pip install --require-hashes --build-constraint "$BUILD_LOCK" \
	--find-links "$WORK/pip-src" --no-warn-script-location $MAIN $PIP_EXTRA
for name in $PASSES; do
	[ -s "$WORK/separate-$name.txt" ] || continue
	lock=$(lock_of "$name")
	# shellcheck disable=SC2086  # PIP_EXTRA is a word list
	pinned_pip install --require-hashes --no-deps --build-constraint "$lock" \
		--find-links "$WORK/pip-src" --no-warn-script-location \
		-r "$WORK/separate-$name.txt" $PIP_EXTRA
done
echo "pinned-install.sh: installed, every file and build tool hash-pinned"

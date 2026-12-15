#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Cross-compile the private Python of a FreeBSD / NetBSD package for a
# processor other than amd64 (ROADMAP 28.25), on a Linux x86_64 machine,
# with no emulator: the same CPython, OpenSSL 3.5, SQLite and libffi pins as
# installer/bsd-python/build-runtime.sh (which builds amd64 natively in a VM)
# and every requirement built from source for the target.  Replaces building
# under QEMU, which took hours and had no packages for riscv64 /
# powerpc64le.  From the repository root:
#
#   sh installer/cross/build.sh NAME ARCH OUTDIR [REQUIREMENTS... [-- PIP_ARGS...]]
#
#   NAME ARCH     a leg of installer/cross/targets (freebsd14 riscv64 ...)
#   OUTDIR        receives what CI's package jobs download:
#                   choice-NAME-ARCH  "system" or "bundle" (targets, CHOICE)
#                   sysmanage-python-NAME-ARCH.tar.gz  (bundle only; the
#                   server's is sysmanage-server-python-...), rooted at /
#   REQUIREMENTS  requirements files (default: requirements-prod.txt)
#   PIP_ARGS      more requirements, as build-runtime.sh takes them
#                 (the agent's CI passes netifaces)
#
# Needs (Debian / Ubuntu names): clang lld llvm make perl file curl
# pkg-config xz-utils, libssl-dev zlib1g-dev libffi-dev libsqlite3-dev (for
# the build machine's own Python), and rustup.  Nothing as root.  Downloads
# and build trees go to CROSS_CACHE (default ~/.cache/sysmanage-cross); a
# leg needs about 3 GB there.  CROSS_STEPS runs a subset of the steps
# (toolchain deps buildpy cpython rust crossenv wheels assemble parity) on
# an earlier run's trees.
#
# The toolchain alone, for building other software for a leg:
# installer/cross/toolchain.sh.  The result cannot be run here; CI's
# bsd-runtime-cross job boots each leg's release and runs build-runtime.sh's
# own checks on it (installer/cross/smoke-test.sh).
#
# Same file in sysmanage and sysmanage-agent.

set -eu

[ $# -ge 3 ] || { sed -n '5,37p' "$0" >&2; exit 2; }
CROSS_DIR=$(cd "$(dirname "$0")" && pwd)
for part in lib isa-gate deps python wheels assemble parity; do
	# shellcheck source=/dev/null  # each part is in this directory
	. "$CROSS_DIR/$part.sh"
done
cross_init "$1" "$2"
mkdir -p "$3"
OUTDIR=$(cd "$3" && pwd)
shift 3

REQS=""
while [ $# -gt 0 ] && [ "$1" != "--" ]; do
	[ -f "$1" ] || die "no requirements file $1"
	REQS="$REQS -r $(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
	shift
done
[ $# -gt 0 ] && shift
if [ -z "$REQS" ]; then
	[ -f "$REPO/requirements-prod.txt" ] ||
		die "requirements-prod.txt is missing: in sysmanage-agent run python3 scripts/update-requirements-prod.py first"
	REQS="-r $REPO/requirements-prod.txt"
fi
# Split into words but never globbed (psycopg[c]).
set -f
# shellcheck disable=SC2086  # word lists
set -- $REQS "$@"
set +f

rm -f "$OUTDIR/$ARCHIVE"
echo "$CHOICE" > "$OUTDIR/choice-$CROSS_NAME-$CROSS_ARCH"
if [ "$CHOICE" = system ]; then
	echo "$CROSS_NAME $CROSS_ARCH: the release's own Python is used (installer/cross/targets); nothing to build"
	exit 0
fi

echo "Leg $CROSS_NAME $CROSS_ARCH: $TRIPLE, $BASELINE_CFLAGS, prefix $PREFIX, cache $LEGDIR"
started=$(date +%s)
for step in ${CROSS_STEPS:-toolchain deps buildpy cpython rust crossenv wheels assemble parity}; do
	t=$(date +%s)
	case "$step" in
		toolchain) cross_toolchain ;;
		deps) cross_deps ;;
		buildpy) cross_buildpy ;;
		cpython) cross_cpython ;;
		rust) cross_rust ;;
		crossenv) cross_crossenv ;;
		wheels) cross_wheels "$@" ;;
		assemble) cross_assemble ;;
		parity) cross_parity "$@" ;;
		*) die "unknown step $step" ;;
	esac
	echo "[$step] $(($(date +%s) - t))s"
done
[ -s "$LEGDIR/$ARCHIVE" ] || die "no archive was made (did CROSS_STEPS leave out assemble?)"
cp "$LEGDIR/$ARCHIVE" "$OUTDIR/$ARCHIVE"
echo "$CROSS_NAME $CROSS_ARCH: $OUTDIR/$ARCHIVE in $(($(date +%s) - started))s"

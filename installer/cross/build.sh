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
#   REQUIREMENTS  hash-pinned requirements files in requirements-lock.txt's
#                 format (default: requirements-lock.txt and
#                 installer/bsd-python/runtime-extras.txt).  Every source
#                 archive and pure wheel they pin is fetched first and held
#                 to both digests (scripts/requirements_lock.py sources);
#                 pip then builds from that directory only (--no-index)
#   PIP_ARGS      more pip arguments (not requirements: those are pinned in
#                 runtime-extras.txt, e.g. the agent's netifaces)
#
# Needs (Debian / Ubuntu names): clang lld llvm make perl file curl
# pkg-config xz-utils, libssl-dev zlib1g-dev libffi-dev libsqlite3-dev (for
# the build machine's own Python), and rustup.  Nothing as root.  Downloads
# and build trees go to CROSS_CACHE (default ~/.cache/sysmanage-cross); a
# leg needs about 3 GB there.  CROSS_STEPS runs a subset of the steps
# (toolchain deps buildpy cpython rust crossenv serverdeps wheels assemble
# parity; serverdeps does nothing for the agent) on
# an earlier run's trees.
#
# The toolchain alone, for building other software for a leg:
# installer/cross/toolchain.sh.  The result cannot be run here; CI's
# bsd-runtime-cross job boots each leg's release and runs build-runtime.sh's
# own checks on it (installer/cross/smoke-test.sh).
#
# Same file in sysmanage and sysmanage-agent.

set -eu

[ $# -ge 3 ] || { sed -n '5,38p' "$0" >&2; exit 2; }
CROSS_DIR=$(cd "$(dirname "$0")" && pwd)
for part in lib isa-gate deps server-deps python wheels assemble parity; do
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
	REQS="-r $REPO/requirements-lock.txt -r $REPO/installer/bsd-python/runtime-extras.txt"
fi
# The pinned sources: every source archive and pure wheel the files pin,
# less RUNTIME_SKIP (as build-runtime.sh: the server's BSD runtime has no
# SAML, python3-saml needs libxmlsec1; a lock lists every dependency, so the
# projects only it needs are named too), each held to its SHA-256 and
# SHA-512, into PIPSRC.  The build then reads PIPSRC only (--no-index), from
# one "name==version ; marker" list, which is rewritten for the cross build
# the way pip compares names:
# - Pillow, if listed, gets --config-settings platform-guessing=disable:
#   otherwise it adds THIS machine's /usr/include, /usr/lib and ldconfig
#   directories to the target's build (glibc's stdlib.h).  Per requirement,
#   as pip allows, because every other build backend would be handed it too.
# - watchfiles is built from its PyPI source with the crates of
#   RELOCK_CRATES (pins: libc, mio) moved in its Cargo.lock by wheels.sh:
#   its lock names libc 0.2.169, which has no NetBSD riscv64, and Cargo will
#   not move a locked crate to a [patch] of another version.  Its line
#   points at that copy; the exact version it pins goes to relock.txt.
rm -f "$OUTDIR/$ARCHIVE"
echo "$CHOICE" > "$OUTDIR/choice-$CROSS_NAME-$CROSS_ARCH"
if [ "$CHOICE" = system ]; then
	echo "$CROSS_NAME $CROSS_ARCH: the release's own Python is used (installer/cross/targets); nothing to build"
	exit 0
fi
PIPSRC=$LEGDIR/pip-src
rm -rf "$PIPSRC"
mkdir -p "$LEGDIR"
rm -f "$LEGDIR/relock.txt"
LOCKS=""
for req in $REQS; do
	[ "$req" = "-r" ] || LOCKS="$LOCKS $req"
done
SKIPS=""
for name in ${RUNTIME_SKIP:-}; do
	SKIPS="$SKIPS --skip $name"
done
# shellcheck disable=SC2086  # word lists
python3 -I "$REPO/scripts/requirements_lock.py" sources "$PIPSRC" "$LEGDIR/requirements-pinned.txt" \
	$LOCKS $SKIPS || die "the pinned sources could not be fetched and checked (above); refusing to build"
awk -v relock="$LEGDIR/relock" '
	function norm(s) { s = tolower(s); gsub(/[-_.]+/, "-", s); return s }
	{ name = $0; sub(/[ \t]*[\[<>=!~;#@ \t].*$/, "", name)
	  if (name != "" && norm(name) == "pillow") {
		line = $0; note = ""
		if (match(line, /[ \t]+#/)) { note = substr(line, RSTART); line = substr(line, 1, RSTART - 1) }
		print line " --config-settings platform-guessing=disable" note; next }
	  if (name != "" && norm(name) == "watchfiles") {
		line = $0; sub(/[ \t]+#.*$/, "", line)
		if (line !~ /^[A-Za-z0-9_.-]+==[^ ;]+$/) { print "installer/cross: " $0 ": pin it with ==" > "/dev/stderr"; exit 1 }
		print line >> (relock ".txt")
		print name " @ file://" relock "/" norm(name); next }
	  print }' "$LEGDIR/requirements-pinned.txt" > "$LEGDIR/requirements-1.txt"
REQS="--no-index --find-links $PIPSRC -r $LEGDIR/requirements-1.txt"
# Split into words but never globbed.
set -f
# shellcheck disable=SC2086  # word lists
set -- $REQS "$@"
set +f

echo "Leg $CROSS_NAME $CROSS_ARCH: $TRIPLE, $BASELINE_CFLAGS, prefix $PREFIX, cache $LEGDIR"
started=$(date +%s)
for step in ${CROSS_STEPS:-toolchain deps buildpy cpython rust crossenv serverdeps wheels assemble parity}; do
	t=$(date +%s)
	case "$step" in
		toolchain) cross_toolchain ;;
		deps) cross_deps ;;
		buildpy) cross_buildpy ;;
		cpython) cross_cpython ;;
		rust) cross_rust ;;
		crossenv) cross_crossenv ;;
		serverdeps) cross_server_deps ;;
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

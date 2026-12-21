#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# One bsd-runtime leg: decide whether this FreeBSD / NetBSD release needs the
# package's own Python (installer/bsd-python/decide.py, ROADMAP 28.18) and,
# if so, build it (installer/bsd-python/build-runtime.sh).  Runs inside a
# machine of the target release and processor, from the repository root:
#
#   * CI's VM: cross-platform-actions for amd64 (job bsd-runtime), and
#     vmactions for the server's other processors (28.25; the agent's are
#     cross-compiled instead, installer/cross/build.sh);
#   * a lab host, through installer/bsd-lab/build-on-lab-host.sh, when a
#     processor is too slow under emulation.
#
#   sh installer/bsd-lab/runtime-leg.sh SETTINGS
#
# SETTINGS is a sh file of NAME='value' lines (cross-platform-actions passes
# no environment into its VM, so the values travel in a file):
#   PREFIX        where the runtime goes (the package's path for it)
#   NAME, ARCH    the leg (freebsd14 / aarch64): bsd-runtime/choice-NAME-ARCH
#   ARCHIVE       the runtime's file name under bsd-runtime/
#   MIN_PY        the oldest Python the product runs on (decide.py --min)
#   PIP_EXTRA     extra pip arguments, not requirements (build-runtime.sh
#                 takes the hash-pinned requirements-lock.txt and
#                 installer/bsd-python/runtime-extras.txt only)
#   FORCE_BUNDLE  true: carry our Python even where the release's would do
#   RUNTIME_PKGS, RUNTIME_DEPENDS, RUNTIME_LIBS, RUNTIME_SKIP,
#   RUNTIME_IMPORTS  passed to build-runtime.sh (see its header)
#
# Same file in sysmanage and sysmanage-agent.

set -eu

[ $# -eq 1 ] || { echo "usage: $0 SETTINGS" >&2; exit 2; }
# `. name` with no slash searches PATH, not the current directory, in
# NetBSD's sh (".: leg-settings.sh: not found"), so give it a path.
case "$1" in */*) settings=$1 ;; *) settings=./$1 ;; esac
# shellcheck disable=SC1090  # the leg's settings, written by the caller
. "$settings"
for var in PREFIX NAME ARCH ARCHIVE MIN_PY; do
	eval "value=\${$var:-}"
	[ -n "$value" ] || { echo "$1 has no $var" >&2; exit 1; }
done

# NetBSD's non-login PATH has no /sbin, and pkgsrc's tools are in /usr/pkg.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/pkg/sbin:/usr/pkg/bin
export PATH
# cross-platform-actions logs in as a user with sudo; vmactions and a lab
# shell may already be root.
if [ "$(id -u)" -eq 0 ]; then
	as_root() { "$@"; }
else
	as_root() { sudo "$@"; }
fi

mkdir -p bsd-runtime
case "$(uname -s)" in
	FreeBSD)
		as_root env ASSUME_ALWAYS_YES=yes pkg install -y python312 ;;
	NetBSD)
		# vmactions' images may come without pkgin: bootstrap it from
		# this release's and processor's binary packages (uname -p is the
		# processor, aarch64 / riscv64; uname -m is the board).
		if ! command -v pkgin >/dev/null 2>&1; then
			release=$(uname -r | cut -d_ -f1)
			as_root env PKG_PATH="https://cdn.NetBSD.org/pub/pkgsrc/packages/NetBSD/$(uname -p)/$release/All" \
				pkg_add pkgin
		fi
		as_root pkgin -y update
		as_root pkgin -y install python312 ;;
	*)
		echo "runtime-leg.sh: $(uname -s) is not a release this builds on" >&2
		exit 2 ;;
esac

echo "Leg $NAME-$ARCH on $(uname -srm) ($(uname -p))"
CHOICE=$(python3.12 installer/bsd-python/decide.py --python python3.12 --min "$MIN_PY")
if [ "$CHOICE" = system ] && [ "${FORCE_BUNDLE:-}" = true ]; then
	echo "$NAME: the release's own Python would do; bundling ours (no system-Python package form for it yet)"
	CHOICE=bundle
fi
echo "$CHOICE" > "bsd-runtime/choice-$NAME-$ARCH"
if [ "$CHOICE" = bundle ]; then
	# sudo drops the environment, so the settings go through env(1).
	# PIP_EXTRA is split into words but never globbed.
	set -f
	# shellcheck disable=SC2086  # PIP_EXTRA is a word list
	as_root env RUNTIME_PKGS="${RUNTIME_PKGS:-}" RUNTIME_DEPENDS="${RUNTIME_DEPENDS:-}" \
		RUNTIME_LIBS="${RUNTIME_LIBS:-}" RUNTIME_SKIP="${RUNTIME_SKIP:-}" \
		RUNTIME_IMPORTS="${RUNTIME_IMPORTS:-}" \
		sh installer/bsd-python/build-runtime.sh "$PREFIX" \
		"$(pwd)/bsd-runtime/$ARCHIVE" requirements-lock.txt \
		installer/bsd-python/runtime-extras.txt -- ${PIP_EXTRA:-}
	set +f
fi
as_root chown -R "$(id -u)" bsd-runtime

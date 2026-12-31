#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Cross-build the OpenBSD agent package for a processor other than amd64 on
# Linux (ROADMAP 28.37; job build-openbsd-packages-cross), in place of
# installer/bsd-lab/openbsd-package.sh in an emulated OpenBSD.  The same
# port: its do-build's one compile (_pqnative.so, by build.py's flags, for
# the release's own python) with OpenBSD's clang against the release's
# sets, its do-install run by bmake, its PLIST and DESCR; REVISION 0, so
# the package declares sysmanage-agent-VERSIONp0 as the native build does.
# Run from the repository root, after python3 installer/openbsd/
# generate-plist.py:
#
#   sh installer/openbsd/cross-package.sh VERSION NAME MACHINE OUT_DIR
#
#   NAME MACHINE  a leg of installer/cross/openbsd-targets (openbsd80 arm64)
#   OUT_DIR       receives sysmanage-agent-VERSION-openbsdNN-MACHINE.tgz,
#                 the native jobs' file name
#
# Needs OpenBSD's own clang and lld built for Linux (sh installer/cross/
# openbsd-llvm.sh NAME, or OBSD_LLVM naming one), the build machine's llvm
# tools, bmake and curl.  The package is unsigned (as the native one is
# until scripts/sign-release-packages.sh); installer/cross/smoke-openbsd.sh
# installs and runs it on its release and processor.

set -eu

[ $# -eq 4 ] || { sed -n '13,20p' "$0" >&2; exit 2; }
VERSION=${1#v}
CROSS_DIR=$(cd "$(dirname "$0")/../cross" && pwd)
# shellcheck source=installer/cross/openbsd.sh
. "$CROSS_DIR/openbsd.sh"
obsd_init "$2" "$3"
OUT=$(mkdir -p "$4" && cd "$4" && pwd)
PORT=$REPO/installer/openbsd
obsd_toolchain python

# The source as the port's distfile (GitHub's tag tarball) has it: the
# checkout less what git does not track (a developer's tree has host
# builds of _pqnative, which obsd_check_elf would rightly refuse).
say "Source tree"
WRKDIR=$WORK/port
WRKSRC=$WRKDIR/sysmanage-agent-$VERSION
rm -rf "$WRKDIR"
mkdir -p "$WRKSRC"
tar -C "$REPO" -cf - --exclude=./.git --exclude='./.venv*' --exclude=node_modules \
	--exclude=__pycache__ --exclude='*.pyc' --exclude=.pytest_cache --exclude=.mypy_cache \
	--exclude='*.so' --exclude=./build --exclude=./dist . | tar -C "$WRKSRC" -xf -

say "do-build: _pqnative.so for python $(obsd_pyvar VERSION)"
rm -f "$WRKSRC/src/security/pqnative/_pqnative.so"
obsd_build_pqnative "$WRKSRC/src/security/pqnative"

say "do-install"
FAKE=$WRKDIR/fake
obsd_fake "$PORT" "$WRKSRC" "$WRKDIR" "$FAKE"
obsd_check_elf "$FAKE"

NODOT=$(echo "$OBSD_RELEASE" | tr -d '.')
PKG=$OUT/sysmanage-agent-$VERSION-openbsd$NODOT-$OBSD_MACHINE.tgz
say "Package $(basename "$PKG")"
obsd_pack "$PORT" "$FAKE" "$PKG" "sysmanage-agent-${VERSION}p0" sysutils/sysmanage-agent \
	"$PORT/cross-depends"
ls -l "$PKG"

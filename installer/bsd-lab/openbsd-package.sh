#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Build the OpenBSD agent package from the port in installer/openbsd on an
# OpenBSD machine of the target release and processor.  One recipe for CI
# (job build-openbsd-packages and build-openbsd-packages.yml: vmactions on
# amd64, arm64 and riscv64) and for lab hardware (powerpc64, which no CI
# image runs; ROADMAP 28.25).  Run as root from the repository root, after
# python3 installer/openbsd/generate-plist.py:
#
#   sh installer/bsd-lab/openbsd-package.sh VERSION OPENBSD_VERSION OUT_DIR
#
# OUT_DIR receives sysmanage-agent-VERSION-openbsdNN.tgz on amd64 and
# sysmanage-agent-VERSION-openbsdNN-<uname -m>.tgz on every other processor
# (arm64, riscv64, powerpc64).  The port fetches the tagged source from
# GitHub, so VERSION must be a published tag.

set -eu

[ $# -eq 3 ] || { sed -n '13,18p' "$0" >&2; exit 2; }
VERSION=${1#v}
OPENBSD_VERSION=$2
OUT=$(mkdir -p "$3" && cd "$3" && pwd)
SRC=$(pwd)
NODOT=$(echo "$OPENBSD_VERSION" | tr -d '.')
ARCH=$(uname -m)
SUFFIX=""
[ "$ARCH" = amd64 ] || SUFFIX="-$ARCH"
echo "=== sysmanage-agent $VERSION on OpenBSD $OPENBSD_VERSION ($ARCH)"

# -4 is LOAD-BEARING.  QEMU's user-mode network does not route IPv6, and
# ftp(1) resolving the mirror's AAAA first fails with "No route to host"
# (broke the 7.8 and 7.9 release jobs on 2026-08-25).  cdn.openbsd.org
# first: ftp.openbsd.org refused every connection on 2026-12-03.
rm -f /tmp/ports.tar.gz
for PORTS_HOST in cdn.openbsd.org ftp.openbsd.org; do
	ftp -4 -o /tmp/ports.tar.gz "https://$PORTS_HOST/pub/OpenBSD/$OPENBSD_VERSION/ports.tar.gz" && break
	rm -f /tmp/ports.tar.gz
done
[ -s /tmp/ports.tar.gz ] || { echo "ERROR: ports.tar.gz could not be fetched from any mirror"; exit 1; }
tar xzf /tmp/ports.tar.gz -C /usr && rm /tmp/ports.tar.gz

PORT_DIR=/usr/ports/mystuff/sysutils/sysmanage-agent
rm -rf "$PORT_DIR"
mkdir -p "$PORT_DIR/files" "$PORT_DIR/pkg"
cp "$SRC/installer/openbsd/Makefile" "$SRC/installer/openbsd/distinfo" "$PORT_DIR/"
cp -r "$SRC"/installer/openbsd/files/* "$PORT_DIR/files/" 2>/dev/null || true
cp -r "$SRC"/installer/openbsd/pkg/* "$PORT_DIR/pkg/" 2>/dev/null || true
cd "$PORT_DIR"
sed -i "s/^GH_TAGNAME.*=.*/GH_TAGNAME = v${VERSION}/" Makefile
sed -i "s/^REVISION.*=.*/REVISION = 0/" Makefile
cat Makefile

make makesum 2>&1 || echo "makesum had warnings"
make package

# Ask the ports framework where it wrote the package: an /etc/mk.conf
# PACKAGE_REPOSITORY (the ports FAQ layout puts it in /usr/packages) moves
# it out of /usr/ports/packages.
PKG_FILE=$(make show=PKGFILE)
[ -f "$PKG_FILE" ] || {
	echo "ERROR: package file not found"
	find /usr/ports/packages /usr/packages -type f 2>/dev/null || true
	exit 1
}
cp "$PKG_FILE" "$OUT/sysmanage-agent-${VERSION}-openbsd${NODOT}${SUFFIX}.tgz"
ls -la "$OUT"/*.tgz

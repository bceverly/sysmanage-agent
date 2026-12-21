#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# render_aur.sh VERSION OUTDIR: the AUR files of release VERSION (PKGBUILD
# with its pkgver and the tagged source tarball's sha256sums, and
# sysmanage-agent.install) written into OUTDIR, plus OUTDIR/SHA256SUMS over
# exactly those two files.
#
# One renderer for two jobs of build-and-release.yml (2026-12-20, ROADMAP
# 28.6): the release job publishes SHA256SUMS to repo.sysmanage.org
# (agent/aur/VERSION/SHA256SUMS), the aur job pushes the same files to the
# AUR.  The Arch self-upgrade (agent_self_upgrade.upgrade_from_aur) refuses
# an AUR snapshot whose files do not match that list, so a change made on
# the AUR alone cannot reach a managed host.
set -eu

VERSION=${1:?usage: render_aur.sh VERSION OUTDIR}
OUT=${2:?usage: render_aur.sh VERSION OUTDIR}
HERE=$(cd "$(dirname "$0")/.." && pwd)
TARBALL_URL="https://github.com/bceverly/sysmanage-agent/archive/refs/tags/v${VERSION}.tar.gz"

case "$VERSION" in
	*[!0-9.]* | "") echo "render_aur.sh: not a release version: $VERSION" >&2; exit 2 ;;
esac

mkdir -p "$OUT"
TARBALL=$(mktemp)
trap 'rm -f "$TARBALL"' EXIT
# HARD FAIL: a download problem must not produce a rendered package with a
# bogus checksum (curl -f -o still creates the file, so check it is not
# empty too).
curl -fsSL --retry 3 -o "$TARBALL" "$TARBALL_URL" || {
	echo "::error::Could not download the source tarball from $TARBALL_URL" >&2
	exit 1
}
[ -s "$TARBALL" ] || {
	echo "::error::the source tarball from $TARBALL_URL is empty: refusing to render a bogus checksum" >&2
	exit 1
}
TARBALL_SHA=$(sha256sum "$TARBALL" | awk '{print $1}')

cp "$HERE/packaging/aur/PKGBUILD" "$OUT/PKGBUILD"
cp "$HERE/packaging/aur/sysmanage-agent.install" "$OUT/sysmanage-agent.install"
sed -i \
	-e "s/^pkgver=.*/pkgver=${VERSION}/" \
	-e "s/^sha256sums=.*/sha256sums=('${TARBALL_SHA}')/" \
	"$OUT/PKGBUILD"
(cd "$OUT" && sha256sum PKGBUILD sysmanage-agent.install > SHA256SUMS)

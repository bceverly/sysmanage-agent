#!/bin/sh
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# stage-deb-source.sh VERSION [DEST] -- lay out DEST (default
# ../sysmanage-agent-VERSION) and its orig tarball beside it for
# dpkg-buildpackage, from this checkout (with sbom/ and vendor/ already made;
# VENDOR names another wheel directory).
#
# Shared by the release workflow's native .deb job (amd64, arm64) and its
# cross-built one (ppc64el, s390x, riscv64; 2026-12-13, ROADMAP 28.22,
# cross-built since 28.37) so the two
# packages cannot come to differ in what they carry, and by `make
# installer-deb`, so a local .deb carries what the released one does.
set -eu

VERSION="${1:?usage: $0 VERSION [DEST]}"
DEST="${2:-../sysmanage-agent-$VERSION}"
VENDOR="${VENDOR:-vendor}"

mkdir -p "$DEST"
cp -r src "$DEST/"
cp main.py alembic.ini requirements.txt requirements-prod.txt "$DEST/"
# The locks debian/rules installs from, hash-pinned (ROADMAP 28.28), and the
# script that adds the digests of the wheels built for this processor.
cp requirements-lock.txt requirements-lock-pip.txt "$DEST/"
mkdir -p "$DEST/scripts"
cp scripts/requirements_lock.py "$DEST/scripts/"
cp README.md "$DEST/" 2>/dev/null || touch "$DEST/README.md"
cp -r installer/ubuntu/debian "$DEST/"

mkdir -p "$DEST/installer/ubuntu" "$DEST/installer/common" "$DEST/installer/python"
cp installer/ubuntu/*.service installer/ubuntu/*.sudoers installer/ubuntu/*.example \
    "$DEST/installer/ubuntu/"
cp installer/common/ensure-venv.sh installer/common/malware-scan installer/common/drill-firewall \
    installer/common/agent-helper installer/common/agent-helper-crypto installer/common/agent-helper-repos installer/common/agent-helper-files installer/common/agent-helper-plan installer/common/agent-helper-run installer/common/agent-helper-ops installer/common/agent-helper-backup \
    installer/common/agent-helper.json \
    "$DEST/installer/common/"
cp installer/python/pinned_python.py installer/python/build-python-deb.sh "$DEST/installer/python/"

# The SBOM, and the wheels for the offline pip install (debian/rules).
cp -r sbom "$DEST/"
rm -rf "$DEST/vendor"
cp -r "$VENDOR" "$DEST/vendor"

(cd "$(dirname "$DEST")" && tar czf "sysmanage-agent_$VERSION.orig.tar.gz" "$(basename "$DEST")/")

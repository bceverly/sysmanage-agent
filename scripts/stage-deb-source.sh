#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# stage-deb-source.sh VERSION -- lay out ../sysmanage-agent-VERSION and its
# orig tarball for dpkg-buildpackage, from this checkout (with sbom/ and
# vendor/ already made).
#
# Shared by the release workflow's native .deb job (amd64, arm64) and its
# emulated one (ppc64el, s390x; 2026-12-13, ROADMAP 28.22) so the two
# packages cannot come to differ in what they carry.
set -eu

VERSION="${1:?usage: $0 VERSION}"
DEST="../sysmanage-agent-$VERSION"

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
cp -r vendor "$DEST/"

(cd .. && tar czf "sysmanage-agent_$VERSION.orig.tar.gz" "sysmanage-agent-$VERSION/")

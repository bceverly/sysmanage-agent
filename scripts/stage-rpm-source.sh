#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# stage-rpm-source.sh VERSION TOPDIR VENDOR -- lay out an rpmbuild tree in
# TOPDIR for the EL spec (installer/centos/sysmanage-agent.spec) from this
# checkout: SOURCES/sysmanage-agent-VERSION.tar.gz, the vendored wheels in
# VENDOR as SOURCES/sysmanage-agent-vendor-VERSION.tar.gz (the spec installs
# them offline), and SPECS/sysmanage-agent.spec with the version and date.
#
# Shared by the release workflow's EL job and `make installer-rpm`, so a
# local RPM carries what the released one does.
set -eu

VERSION="${1:?usage: $0 VERSION TOPDIR VENDOR}"
TOPDIR="${2:?usage: $0 VERSION TOPDIR VENDOR}"
VENDOR="${3:?usage: $0 VERSION TOPDIR VENDOR}"

mkdir -p "$TOPDIR/BUILD" "$TOPDIR/RPMS" "$TOPDIR/SOURCES" "$TOPDIR/SPECS" "$TOPDIR/SRPMS"
WORK=$(mktemp -d "$TOPDIR/stage.XXXXXX")
TAR_NAME="sysmanage-agent-$VERSION"
TAR_DIR="$WORK/$TAR_NAME"
mkdir -p "$TAR_DIR"

rsync -a --exclude='htmlcov' --exclude='__pycache__' --exclude='*.pyc' --exclude='.pytest_cache' \
    src/ "$TAR_DIR/src/"
# requirements-prod.txt is generated (gitignored): make it here when absent,
# as the Makefile and the release workflow do, so a fresh checkout works.
[ -f requirements-prod.txt ] || python3 scripts/update-requirements-prod.py >/dev/null
cp main.py alembic.ini requirements-prod.txt "$TAR_DIR/"
# The hash-pinned locks the spec installs from (ROADMAP 28.28).
cp requirements-lock.txt requirements-lock-pip.txt "$TAR_DIR/"
cp README.md "$TAR_DIR/" 2>/dev/null || touch "$TAR_DIR/README.md"
cp LICENSE "$TAR_DIR/" 2>/dev/null || touch "$TAR_DIR/LICENSE"

mkdir -p "$TAR_DIR/installer/centos" "$TAR_DIR/installer/common" "$TAR_DIR/installer/python"
cp installer/centos/*.service installer/centos/*.sudoers installer/centos/*.example \
    installer/centos/sysmanage-agent.spec "$TAR_DIR/installer/centos/"
cp installer/common/ensure-venv.sh installer/common/malware-scan installer/common/drill-firewall \
    installer/common/agent-helper installer/common/agent-helper-crypto installer/common/agent-helper-repos installer/common/agent-helper-files installer/common/agent-helper-plan installer/common/agent-helper-run installer/common/agent-helper-ops installer/common/agent-helper-backup \
    installer/common/agent-helper.json \
    "$TAR_DIR/installer/common/"
cp installer/python/pinned_python.py installer/python/venv-python.sh "$TAR_DIR/installer/python/"

mkdir -p "$WORK/vendor-root"
cp -r "$VENDOR" "$WORK/vendor-root/vendor"
tar czf "$TOPDIR/SOURCES/sysmanage-agent-vendor-$VERSION.tar.gz" -C "$WORK/vendor-root" vendor
tar czf "$TOPDIR/SOURCES/$TAR_NAME.tar.gz" -C "$WORK" "$TAR_NAME/"

SPEC="$TOPDIR/SPECS/sysmanage-agent.spec"
# The changelog's date is in the RPM's header: SOURCE_DATE_EPOCH's day when it
# is set (the release workflow sets the commit's time, so a second build of
# the commit makes the same RPM; ROADMAP 28.28), otherwise today.
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    CHANGELOG_DATE=$(LC_ALL=C date -u -d "@$SOURCE_DATE_EPOCH" '+%a %b %d %Y' 2>/dev/null \
        || LC_ALL=C date -u -r "$SOURCE_DATE_EPOCH" '+%a %b %d %Y')
else
    CHANGELOG_DATE=$(LC_ALL=C date '+%a %b %d %Y')
fi
# No `sed -i`: BSD sed (NetBSD/FreeBSD/macOS) takes its next argument as the
# backup suffix, so the GNU spelling fails there (the NetBSD CI test leg).
sed -e "s/^Version:.*/Version:        $VERSION/" \
    -e "s/^\\* Mon Oct 14 2024/\\* $CHANGELOG_DATE/" \
    installer/centos/sysmanage-agent.spec > "$SPEC"
rm -rf "$WORK"
echo "rpmbuild tree ready in $TOPDIR for $VERSION"

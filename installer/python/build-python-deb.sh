#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# build-python-deb.sh VERSION DEB_ARCH OUTDIR [ARCHIVE_DIR]
#
# Builds sysmanage-agent-python_VERSION-1_DEB_ARCH.deb: the pinned
# python-build-standalone build (OpenSSL 3.5) at /opt/sysmanage-agent/python.
#
# The repo.sysmanage.org agent .deb is one package for every Debian and
# Ubuntu release.  It used to carry this Python on all of them (109 MB);
# now it depends on
#     libssl3t64 (>= 3.5) | libssl3 (>= 3.5) | sysmanage-agent-python
# so apt installs this package only where the system's OpenSSL cannot do
# post-quantum key exchange (ROADMAP 28.35; bundled-components.yaml in
# sysmanage says which releases those are).  The agent's postinst builds its
# venv with this Python when it is installed, else with the system python3.
#
# Its version is the agent's: built by the same job, so the
# Replaces/Breaks below take the files over from the agent packages that
# carried them.  With ARCHIVE_DIR the archive comes from there (no
# network), else from the python-build-standalone release; either way its
# sha256 is checked against the pin in pinned_python.py.
set -eu

VERSION="$1"
DEB_ARCH="$2"
OUTDIR="$3"
ARCHIVE_DIR="${4:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"

case "$DEB_ARCH" in
    amd64) TRIPLE=x86_64-unknown-linux-gnu ;;
    arm64) TRIPLE=aarch64-unknown-linux-gnu ;;
    ppc64el) TRIPLE=ppc64le-unknown-linux-gnu ;;
    s390x) TRIPLE=s390x-unknown-linux-gnu ;;
    riscv64) TRIPLE=riscv64-unknown-linux-gnu ;;
    *) echo "build-python-deb.sh: no pinned Python for $DEB_ARCH" >&2; exit 1 ;;
esac

STAGE="$(mktemp -d "${OUTDIR}/.agent-python.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
APP="$STAGE/opt/sysmanage-agent"
if [ -n "$ARCHIVE_DIR" ]; then
    python3 "$HERE/pinned_python.py" fetch --dest "$APP" --triple "$TRIPLE" --from "$ARCHIVE_DIR" >/dev/null
else
    python3 "$HERE/pinned_python.py" fetch --dest "$APP" --triple "$TRIPLE" >/dev/null
fi
PY_VERSION="$(python3 "$HERE/pinned_python.py" version)"

mkdir -p "$STAGE/DEBIAN"
SIZE_KB="$(du -sk "$STAGE/opt" | cut -f1)"
cat > "$STAGE/DEBIAN/control" <<EOF
Package: sysmanage-agent-python
Version: ${VERSION}-1
Architecture: ${DEB_ARCH}
Maintainer: Bryan Everly <bryan@theeverlys.com>
Installed-Size: ${SIZE_KB}
Section: admin
Priority: optional
Depends: libc6
Replaces: sysmanage-agent (<< ${VERSION})
Breaks: sysmanage-agent (<< ${VERSION})
Homepage: https://github.com/bceverly/sysmanage-agent
Description: Private Python ${PY_VERSION} with OpenSSL 3.5 for the SysManage agent
 The SysManage agent's connection to its server uses post-quantum key
 exchange, which needs OpenSSL 3.5 or later.  On releases whose own OpenSSL
 is older, the agent runs on this pinned python-build-standalone build,
 installed under /opt/sysmanage-agent/python and used by nothing else.
 Releases with OpenSSL 3.5 or later never install it.
EOF

# Removed (an OS upgrade made it unneeded, or by hand): the agent's venv was
# built on this Python, so rebuild it on the system's before the agent's
# next start finds it broken.
cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && [ -x /opt/sysmanage-agent/ensure-venv.sh ] \
        && [ -f /opt/sysmanage-agent/requirements-prod.txt ]; then
    sh /opt/sysmanage-agent/ensure-venv.sh /opt/sysmanage-agent python3 || true
    if getent passwd sysmanage-agent >/dev/null 2>&1 && [ -d /opt/sysmanage-agent/.venv ]; then
        chown -R sysmanage-agent:sysmanage-agent /opt/sysmanage-agent/.venv || true
    fi
    if [ -d /run/systemd/system ]; then
        systemctl try-restart sysmanage-agent.service >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF
chmod 755 "$STAGE/DEBIAN/postrm"

# Reproducible (ROADMAP 28.28): with SOURCE_DATE_EPOCH set (the release
# job sets it to the commit's time), no file in the package is newer than
# it, and dpkg-deb stamps the archive with it, so a second build of the same
# commit makes the same .deb.  The Python files keep their upstream times.
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    find "$STAGE" -newermt "@$SOURCE_DATE_EPOCH" -print0 \
        | xargs -0r touch -h -d "@$SOURCE_DATE_EPOCH"
fi

OUT="$OUTDIR/sysmanage-agent-python_${VERSION}-1_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$OUT" >/dev/null
echo "$OUT"

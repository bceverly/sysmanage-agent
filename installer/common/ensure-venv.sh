#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# ensure-venv.sh APP_DIR PYTHON
#
# Leave APP_DIR/.venv able to run the agent, without ever breaking one that
# already can (2026-11-24, found in the air-gap lab).
#
# The .deb and .rpm are built with every dependency installed into the
# venv from vendored wheels (the build has no network).  The install
# scripts used to DELETE that venv and rebuild it from PyPI -- so on an
# air-gapped host, or with PyPI unreachable, an upgrade left no venv at
# all: the agent could not start and nothing remote could repair it.
#
# Now:
#   1. The shipped venv is kept when every requirement in
#      requirements-prod.txt is installed in it (the normal case: the
#      package was built for this release's Python).
#   2. Otherwise a NEW venv is built beside it -- from APP_DIR/vendor when
#      the package carries wheels, else from whatever pip can reach (an
#      operator's PIP_FIND_LINKS / PIP_INDEX_URL, or PyPI) -- and swapped
#      in only when complete.  If that fails the existing venv is left as
#      it was, so a failed upgrade never takes away a working agent.
#
# Hash-pinned (ROADMAP 28.28): every install is pip --require-hashes from
# the locks the package ships -- requirements-lock.txt (each file's
# published SHA-256 and our SHA-512), requirements-lock-vendor.txt (the
# same with the SHA-256 and SHA-512 of the wheels CI built for riscv64,
# ppc64el and s390x added when the package was built) and pip's own
# requirements-lock-pip.txt.
set -u

APP_DIR="$1"
PYTHON="$2"
VENV="$APP_DIR/.venv"
NEW="$APP_DIR/.venv.new"
REQS="$APP_DIR/requirements-prod.txt"
LOCK="$APP_DIR/requirements-lock.txt"
VENDOR_LOCK="$APP_DIR/requirements-lock-vendor.txt"
[ -f "$VENDOR_LOCK" ] || VENDOR_LOCK="$LOCK"
PIP_LOCK="$APP_DIR/requirements-lock-pip.txt"

# What a venv built here was built from: the requirements, the wheels the
# package ships and the interpreter.  A venv built at install time (the
# repo.sysmanage.org .deb ships wheels, not a venv: ROADMAP 28.35) is not a
# packaged file, so an upgrade would otherwise keep it with the OLD wheels
# whenever the requirement floors did not change -- a fixed cryptography
# never installed.  A packaged venv has no stamp: dpkg / rpm replace it.
STAMP_NAME=".sysmanage-build"
build_id() {
    {
        cat "$REQS" "$LOCK"
        if [ -d "$APP_DIR/vendor" ]; then
            ls -1 "$APP_DIR/vendor"
        fi
        "$PYTHON" -c 'import os, sys; print(os.path.realpath(sys.executable))'
    } 2>/dev/null | cksum
}

venv_complete() {
    # Every requirement installed in the venv at $1, and (when it was built
    # here) built from what this package ships?
    [ -x "$1/bin/python3" ] || return 1
    if [ -f "$1/$STAMP_NAME" ] && [ "$(cat "$1/$STAMP_NAME")" != "$(build_id)" ]; then
        return 1
    fi
    "$1/bin/python3" - "$REQS" <<'PY' >/dev/null 2>&1
import importlib.metadata
import re
import sys

for line in open(sys.argv[1], encoding="utf-8"):
    line = line.split("#", 1)[0].strip()
    if not line:
        continue
    name = re.split(r"[<>=!~;\[ ]", line, maxsplit=1)[0]
    importlib.metadata.version(name)  # raises when it is not installed
PY
}

if venv_complete "$VENV"; then
    echo "Python environment: complete; kept"
    exit 0
fi

echo "Python environment: building a new one beside the current one..."
rm -rf "$NEW"
if ! "$PYTHON" -m venv "$NEW"; then
    echo "WARNING: could not create a Python environment; the current one is kept" >&2
    rm -rf "$NEW"
    exit 0
fi
installed=1
if [ -d "$APP_DIR/vendor" ]; then
    "$NEW/bin/pip" install --quiet --no-index --find-links="$APP_DIR/vendor" --require-hashes -r "$PIP_LOCK" \
        && "$NEW/bin/pip" install --quiet --no-index --find-links="$APP_DIR/vendor" --require-hashes -r "$VENDOR_LOCK" \
        && installed=0
fi
if [ "$installed" -ne 0 ]; then
    # A newer pip is welcome, not required (offline it is not there).
    "$NEW/bin/pip" install --quiet --require-hashes -r "$PIP_LOCK" || true
    "$NEW/bin/pip" install --quiet --require-hashes -r "$LOCK" \
        && installed=0
fi
if [ "$installed" -eq 0 ]; then
    build_id > "$NEW/$STAMP_NAME"
fi
if [ "$installed" -eq 0 ] && venv_complete "$NEW"; then
    rm -rf "$VENV"
    mv "$NEW" "$VENV"
    echo "Python environment: rebuilt"
    exit 0
fi
rm -rf "$NEW"
echo "WARNING: the Python dependencies could not be installed (no network or" >&2
echo "  wheels?); the current environment is kept.  Offline, run this again with" >&2
echo "  PIP_NO_INDEX=1 PIP_FIND_LINKS=<a folder of wheels>." >&2
exit 0

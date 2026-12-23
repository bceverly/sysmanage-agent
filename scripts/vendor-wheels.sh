#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# vendor-wheels.sh deb|rpm DEST ARCH -- download the wheels a package
# installs offline into DEST, hash-checked against the locks (ROADMAP 28.28).
#
#   deb: the lock's wheels for every Python a supported Debian or Ubuntu
#        release builds the venv on (ROADMAP 28.35): 3.12 (the pinned
#        sysmanage-agent-python), 3.13 (Debian 13), 3.14 (Ubuntu 26.04).
#        A Python missing here leaves that release with no agent offline,
#        so add the next one when a supported release moves to it.
#   rpm: the lock's wheels for the pinned Python the RPM bundles
#        (installer/python/pinned_python.py version).
#
# Both: pip's own wheel from requirements-lock-pip.txt (ensure-venv.sh and
# the packages upgrade pip from it first), never today's pip.
#
# ARCH is the wheel architecture (x86_64, aarch64).  PIP names the pip to
# run (default pip3).  Shared by the release workflow and `make
# installer-deb` / `make installer-rpm`, so a local package carries what the
# released one does.
set -eu

KIND="${1:?usage: $0 deb|rpm DEST ARCH}"
DEST="${2:?usage: $0 deb|rpm DEST ARCH}"
ARCH="${3:?usage: $0 deb|rpm DEST ARCH}"
PIP="${PIP:-pip3}"
PYTHON="${PYTHON:-python3}"

case "$KIND" in
    deb) PYTHONS="3.12 3.13 3.14" ;;
    rpm) PYTHONS=$("$PYTHON" installer/python/pinned_python.py version) ;;
    *) echo "unknown package kind: $KIND (deb or rpm)" >&2; exit 2 ;;
esac

mkdir -p "$DEST"
for py in $PYTHONS; do
    $PIP download --require-hashes -r requirements-lock.txt -d "$DEST" \
        --python-version "$py" \
        --platform "manylinux2014_$ARCH" \
        --platform "manylinux_2_17_$ARCH" \
        --only-binary=:all:
done
$PIP download --require-hashes -r requirements-lock-pip.txt -d "$DEST" --only-binary=:all:

# No source-distribution pass: `pip download --python-version ... --no-binary
# :all:` is refused by pip, so every package here must ship wheels; a missing
# one fails the --only-binary passes above, loudly.

# Every downloaded file against BOTH digests in requirements-lock.txt (pip's
# --require-hashes above takes either), and pip's own wheel against its lock.
"$PYTHON" scripts/requirements_lock.py verify "$DEST" requirements-lock.txt requirements-lock-pip.txt
echo "Vendored $(find "$DEST" -name '*.whl' | wc -l) wheels for $KIND ($PYTHONS, $ARCH)"

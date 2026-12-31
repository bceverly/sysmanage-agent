#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Smoke test of cross-built wheels (installer/cross/linux-wheels.sh, ROADMAP
# 28.37) on their own release and processor: as root in an emulated
# container of the release the wheels are for, the only step of the wheel
# build that runs under QEMU.
#
#   sh installer/cross/smoke-wheels.sh [--packages "PKG..."] [--site DIR] PYTHON WHEELDIR
#
#   --packages  release packages to install first with the OS's own tool
#               (apt-get, zypper, apk): the libraries the wheels link, as
#               the package's dependencies bring them on a real system
#               (an apk file among them is installed from its file)
#   --site      the wheels are already installed in DIR (a package's own
#               copy, e.g. the apk's pip-packages): import from there
#   PYTHON      the interpreter the package runs on: a path on this system
#               (python3.12, /usr/bin/python3), or the python-build-
#               standalone archive the package bundles, unpacked here
#   WHEELDIR    the wheel set
#
# Every wheel is installed into a fresh virtual environment (offline, no
# dependency resolution: the set is the whole lock), then every compiled
# module of every wheel that has one is imported: a module built for the
# wrong processor, against a library or C-library symbol this release
# lacks, or with an instruction this processor's baseline lacks fails here.
# Same file in sysmanage and sysmanage-agent.

set -eu

PACKAGES=""
SITE=""
while [ $# -gt 2 ]; do
	case "$1" in
		--packages) PACKAGES=$2 ;;
		--site) SITE=$2 ;;
		*) break ;;
	esac
	shift 2
done
[ $# -eq 2 ] || { sed -n '5,28p' "$0" >&2; exit 2; }
WHEELS=$(cd "$2" && pwd)
WORK=$(mktemp -d /tmp/smoke-wheels.XXXXXX)
fail() { echo "smoke-wheels.sh: FAIL: $*" >&2; exit 1; }
echo "Smoke test of $(find "$WHEELS" -name '*.whl' | wc -l) wheels on $(uname -srm)"

if [ -n "$PACKAGES" ]; then
	# shellcheck disable=SC2086  # a word list of package names
	if command -v apt-get >/dev/null 2>&1; then
		export DEBIAN_FRONTEND=noninteractive
		apt-get -q update >/dev/null
		apt-get -q -y install --no-install-recommends $PACKAGES >/dev/null
	elif command -v zypper >/dev/null 2>&1; then
		# The Leap image has no find or tar, which this script uses.
		zypper -n -q --gpg-auto-import-keys install --no-recommends findutils tar gzip $PACKAGES >/dev/null
	elif command -v apk >/dev/null 2>&1; then
		apk add -q --no-cache --allow-untrusted $PACKAGES
	else
		fail "no package tool for $PACKAGES"
	fi || fail "could not install $PACKAGES"
fi

case "$1" in
	*.tar.gz)
		tar -xzf "$1" -C "$WORK"
		PY=$(find "$WORK/python/bin" -name 'python3.[0-9]*' ! -name '*-config' | sort | head -1) ;;
	*) PY=$(command -v "$1") || fail "no $1" ;;
esac
if [ -n "$SITE" ]; then
	RUN=$PY
else
	"$PY" -m venv "$WORK/venv" || fail "$PY cannot make a virtual environment"
	"$WORK/venv/bin/python" -m pip -q --disable-pip-version-check install --no-index --no-deps \
		"$WHEELS"/*.whl || fail "the wheels do not install"
	RUN=$WORK/venv/bin/python
fi
"$RUN" -I - "$WHEELS" "$SITE" <<'IMPORTS' || fail "a compiled module does not import (above)"
import importlib
import platform
import sys
import zipfile
from pathlib import Path

if sys.argv[2]:
    sys.path.insert(0, sys.argv[2])

modules = []
for wheel in sorted(Path(sys.argv[1]).glob("*.whl")):
    if wheel.name.endswith("-none-any.whl"):
        continue
    with zipfile.ZipFile(wheel) as archive:
        for name in archive.namelist():
            parts = name.split("/")
            if not name.endswith(".so") or any(
                p.endswith((".libs", ".data", ".dist-info")) for p in parts
            ):
                continue
            parts[-1] = parts[-1].split(".", 1)[0]
            modules.append((wheel.name, ".".join(parts)))
print(f"{platform.machine()}: importing {len(modules)} compiled modules")
failed = 0
for wheel, module in modules:
    try:
        importlib.import_module(module)
    except ModuleNotFoundError as error:
        # Pillow's Tk bridge needs tkinter, which a release's own Python
        # ships separately (python3-tk); SysManage never uses Tk.  Any other
        # missing module is a failure.
        if error.name != "tkinter":
            failed += 1
            print(f"  FAIL {module} ({wheel}): {type(error).__name__}: {error}")
        else:
            print(f"  skip {module} ({wheel}): needs tkinter (not used)")
    except Exception as error:  # pylint: disable=broad-exception-caught
        failed += 1
        print(f"  FAIL {module} ({wheel}): {type(error).__name__}: {error}")
    else:
        print(f"  ok   {module}")
sys.exit(1 if failed or not modules else 0)
IMPORTS
rm -rf "$WORK"
echo "smoke-wheels.sh: all passed"

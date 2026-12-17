#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Smoke test of a cross-built private Python (installer/cross/build.sh) on
# its own release and processor: what installer/bsd-python/build-runtime.sh
# checks after a native build, which a cross build cannot run.  As root in a
# disposable machine of the leg (CI's vmactions VM, or a lab host), from the
# repository root:
#
#   sh installer/cross/smoke-test.sh [--release RELEASE] ARCHIVE PREFIX
#
# With --release it first checks that this machine runs RELEASE (uname -r,
# e.g. 15.2 for 15.2-RELEASE): CI boots two VMs in one job, and a step that
# reached the wrong one smoke-tested the other release (2026-12-16).
#
# It unpacks ARCHIVE at / (so the runtime sits at PREFIX, its package path),
# then fails unless: every ELF file links only base-system libraries or the
# tree's own (the real run-time linker's view, ldd); the tree holds no
# symlinks; a venv can be made and imports pip; every dependency imports with
# warnings as errors; ssl and cryptography both report OpenSSL 3.5; PyYAML
# has its C loader; and, where the network allows, a real post-quantum
# handshake negotiates X25519MLKEM768.  It ends with `pip freeze --all`.
# RUNTIME_IMPORTS overrides the modules imported (default: the agent's).
#
# Same file in sysmanage and sysmanage-agent.

set -eu

usage() { sed -n '5,25p' "$0" >&2; exit 2; }
if [ "${1:-}" = --release ]; then
    [ $# -ge 2 ] || usage
    have=$(uname -r)
    [ "${have%%-*}" = "$2" ] || {
        echo "smoke-test.sh: this machine runs $(uname -s) $have, not $2: the wrong VM" >&2
        exit 2
    }
    echo "smoke-test.sh: $(uname -s) $have, as expected"
    shift 2
fi
[ $# -eq 2 ] || usage
ARCHIVE=$1
PREFIX=$2
case "$PREFIX" in /?*) ;; *) echo "smoke-test.sh: PREFIX must be absolute" >&2; exit 2 ;; esac
[ -s "$ARCHIVE" ] || { echo "smoke-test.sh: $ARCHIVE is missing or empty" >&2; exit 2; }
[ ! -e "$PREFIX" ] || { echo "smoke-test.sh: $PREFIX exists already; use a fresh machine" >&2; exit 2; }
# NetBSD's non-login PATH has no /sbin.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/pkg/sbin:/usr/pkg/bin
export PATH

echo "Smoke test on $(uname -srm) ($(uname -p))"
tar -xzf "$ARCHIVE" -C /
PY=$PREFIX/bin/python3.12
[ -x "$PY" ] || { echo "smoke-test.sh: $ARCHIVE has no ${PREFIX#/}/bin/python3.12" >&2; exit 1; }
head -3 "$PREFIX/SYSMANAGE-RUNTIME"
WORK=$(mktemp -d /tmp/sm-smoke.XXXXXX)
BAD=0

# Every library each ELF file needs comes from the base system or the tree.
find "$PREFIX" -type f \( -name '*.so' -o -perm -u+x \) > "$WORK/files"
while read -r f; do
	file "$f" | grep -q ELF || continue
	if ldd "$f" 2>&1 | grep -q "not found"; then
		echo "  $f: a library is not found"
		BAD=1
	fi
	for lib in $(ldd "$f" 2>/dev/null | sed -n 's/.*=> *\([^ ]*\).*/\1/p'); do
		case "$lib" in
			/lib/* | /usr/lib/* | "$PREFIX"/*) ;;
			*) echo "  $f needs $lib"; BAD=1 ;;
		esac
	done
done < "$WORK/files"
if [ -n "$(find "$PREFIX" -type l)" ]; then
	echo "  symlinks in the tree:"
	find "$PREFIX" -type l
	BAD=1
fi

# A venv, as the agent makes for the icloudpd tool.
"$PY" -I -m venv "$WORK/venv" && "$WORK/venv/bin/python" -I -c "import pip; print('venv     ', pip.__version__)" || BAD=1

RUNTIME_IMPORTS=${RUNTIME_IMPORTS:-aiohttp aiofiles alembic bcrypt cryptography defusedxml mako packaging psutil sqlalchemy websockets yaml}
export RUNTIME_IMPORTS
# As build-runtime.sh: warnings are errors, except third-party
# DeprecationWarnings.
"$PY" -I -W error -W ignore::DeprecationWarning - <<'EOF' || BAD=1
import ctypes, lzma, bz2, zlib, sqlite3, ssl, importlib, os, sys
for name in os.environ["RUNTIME_IMPORTS"].split():
    importlib.import_module(name)
from cryptography.hazmat.backends.openssl import backend
print("python   ", sys.version.split()[0])
print("ssl      ", ssl.OPENSSL_VERSION)
print("crypto   ", backend.openssl_version_text())
print("sqlite   ", sqlite3.sqlite_version)
assert ssl.OPENSSL_VERSION.startswith("OpenSSL 3.5."), ssl.OPENSSL_VERSION
assert backend.openssl_version_text().startswith("OpenSSL 3.5."), "cryptography"
if "yaml" in os.environ["RUNTIME_IMPORTS"].split():
    from yaml import CLoader
    print("yaml      C loader", CLoader.__name__)
EOF
# A real post-quantum handshake, where the network allows it.
"$PY" -I - <<'EOF' || BAD=1
import ssl, urllib.request
try:
    body = urllib.request.urlopen("https://pq.cloudflareresearch.com/cdn-cgi/trace",
                                  timeout=20, context=ssl.create_default_context()).read().decode()
except OSError as error:
    print("handshake not checked:", error)
    raise SystemExit(0)
kex = [line for line in body.splitlines() if line.startswith("kex=")]
print("handshake", kex)
assert kex == ["kex=X25519MLKEM768"], kex
EOF
"$PY" -m pip freeze --all || BAD=1
rm -rf "$WORK"
[ "$BAD" = 0 ] || { echo "smoke-test.sh: checks failed" >&2; exit 1; }
echo "SMOKE TEST PASSED"

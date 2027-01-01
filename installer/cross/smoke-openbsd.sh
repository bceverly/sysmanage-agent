#!/bin/sh
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Smoke test of a cross-built OpenBSD package (installer/openbsd/
# cross-package.sh, ROADMAP 28.37) on its own release and processor, as root
# in a disposable OpenBSD (CI's emulated VM, or a lab VM): what a cross
# build cannot run on Linux.
#
#   sh installer/cross/smoke-openbsd.sh PACKAGE.tgz
#
# pkg_add installs it unsigned (-D unsigned; the release signs it later),
# with its dependencies (signed, checked by pkg_add) from one known mirror,
# https://cdn.openbsd.org, written to /etc/installurl first: CI's job lets
# the VM reach no other package host (Harden-Runner, egress-policy block).
# It must report the @name the release publishes it under.  Then, with the
# release's python:
#
#   both products   _pqnative.so loads and passes build.py's self-test (an
#                   ML-KEM-768 round trip, an ML-DSA-87 signature): the
#                   cross-compiled C runs from execute-only pages, with
#                   retguard, BTI and PAC on arm64
#   sysmanage-agent main.py imports: every dependency it names resolves
#   sysmanage       psycopg uses its C implementation (psycopg-c, linked to
#                   the release's libpq), and the web stack imports from the
#                   bundle and the release's py3-* packages
#
# Exits non-zero on the first failure.  Same file in sysmanage and
# sysmanage-agent.

set -eu

PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
[ $# -eq 1 ] || { sed -n '11,30p' "$0" >&2; exit 2; }
PKG=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
fail() { echo "smoke-openbsd.sh: FAIL: $*" >&2; exit 1; }
say() { printf '\n==> %s\n' "$*"; }
echo "Smoke test on $(uname -srm) of $(basename "$PKG")"

# OpenBSD's tar has no extract-to-stdout (-O means something else there and
# writes the file to disk instead), so read +CONTENTS from a scratch folder.
META=$(mktemp -d)
NAME=$(cd "$META" && tar -xzf "$PKG" +CONTENTS && sed -n 's/^@name //p' +CONTENTS)
rm -rf "${META:?}"
[ -n "$NAME" ] || fail "$PKG has no @name"
case "$NAME" in
	sysmanage-agent-*p0) PRODUCT=agent; APP=/usr/local/libexec/sysmanage-agent; PQ=$APP/src/security/pqnative ;;
	sysmanage-*p0) PRODUCT=server; APP=/usr/local/libexec/sysmanage; PQ=$APP/backend/security/pqnative ;;
	*) fail "$NAME: not a sysmanage package with REVISION 0" ;;
esac

say "pkg_add $NAME (from $(cat /etc/installurl 2>/dev/null || echo '?') -> https://cdn.openbsd.org/pub/OpenBSD)"
# Never PKG_PATH: pkg_add then reads only /etc/installurl.
unset PKG_PATH
echo https://cdn.openbsd.org/pub/OpenBSD > /etc/installurl
# pkg_add refuses a file not named after its @name ("Package name is not
# consistent", as the install docs say): the release's -openbsdNN-ARCH.tgz is
# installed from a copy named $NAME.tgz.
ADD=$(mktemp -d)
cp "$PKG" "$ADD/$NAME.tgz"
# The mirror can drop a download (the native build's pkg_add retries too).
tries=0
until pkg_add -I -D unsigned "$ADD/$NAME.tgz"; do
	tries=$((tries + 1))
	[ "$tries" -lt 3 ] || fail "pkg_add failed 3 times"
	sleep 30
done
rm -rf "${ADD:?}"
pkg_info -e "$NAME" >/dev/null || fail "pkg_info does not list $NAME"

say "_pqnative self-test"
python3 -I -B - "$PQ" <<-'PY' || fail "_pqnative.so did not pass its self-test"
import importlib.util, pathlib, sys
here = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("pqbuild", here / "build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
ok = build.check(here / "_pqnative.so")
print("_pqnative self-test:", "passed" if ok else "FAILED")
sys.exit(0 if ok else 1)
PY

if [ "$PRODUCT" = agent ]; then
	say "import main"
	mkdir -p /tmp/smoke-openbsd
	(cd "$APP" && env HOME=/tmp/smoke-openbsd python3 -B -c 'import main; print("main imports: passed")') ||
		fail "main.py does not import"
else
	say "psycopg-c against libpq"
	env PYTHONPATH="$APP:$APP/pip-packages" python3 -B -c '
import psycopg
impl = psycopg.pq.__impl__
print("psycopg implementation:", impl, "libpq", psycopg.pq.version())
raise SystemExit(0 if impl == "c" else 1)' || fail "psycopg does not use psycopg-c"
	env PYTHONPATH="$APP:$APP/pip-packages" python3 -B -c '
import alembic, cryptography, fastapi, pydantic, sqlalchemy, uvicorn, yaml
print("web stack imports: passed")' || fail "the server's dependencies do not import"
fi
echo
echo "smoke-openbsd.sh: $NAME passed on $(uname -srm)"

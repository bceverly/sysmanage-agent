#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Build the private Python a FreeBSD 14 or NetBSD 10 package carries
# (ROADMAP 28.18, decided 2026-12-06/07): CPython with OpenSSL 3.5, libffi
# and SQLite linked in statically, and every Python dependency built from
# source into the same tree.  The OS's own Python links OpenSSL 3.0, which
# cannot negotiate post-quantum key exchange; python-build-standalone has no
# BSD builds.  The same file in sysmanage-agent and sysmanage.
#
#   build-runtime.sh PREFIX OUT.tar.gz REQUIREMENTS... [-- PIP_ARGS...]
#
# REQUIREMENTS are hash-pinned files in requirements-lock.txt's format (the
# lock, then installer/bsd-python/runtime-extras.txt): every file pip fetches
# is held to its SHA-256 and SHA-512 (scripts/requirements_lock.py verify)
# before anything is built, and pip runs with --require-hashes, so PIP_ARGS
# may not name a requirement (an unpinned one is refused).
#
# The agent's runtime depends on nothing but the base system.  The server's
# may use OS library packages (decided 2026-12-07: libpq, libjpeg), named in
# the environment:
#   RUNTIME_PKGS     more OS packages to install for the build
#   RUNTIME_LIBS     shell patterns of library paths allowed outside the base
#                    system (the package must depend on what provides them)
#   RUNTIME_DEPENDS  the OS packages that provide them; written, one
#                    "NAME ORIGIN" per line (FreeBSD origin, pkgsrc PKGPATH),
#                    to PREFIX/SYSMANAGE-OS-PACKAGES, from which the package
#                    builder takes its dependencies
#   RUNTIME_IMPORTS  the modules every one of which must import (default: the
#                    agent's)
#   RUNTIME_SKIP     requirement names left out of the REQUIREMENTS files,
#                    each with all its --hash lines (the server's BSD runtime
#                    has no SAML, decided 2026-12-07: python3-saml needs
#                    libxmlsec1, whose crypto is the OS's OpenSSL 3.0).  A
#                    lock lists every dependency, so name also the projects
#                    only the skipped one needs (xmlsec, lxml, isodate)
#
# Runs as root in a disposable VM of the target release (CI, or a lab VM):
# it installs build tools with the OS's package manager and installs into
# PREFIX itself, the path the package will put it at.  Sources are the ones
# pinned in `pins` beside this script, each refused unless it matches both
# its pinned SHA-256 and its pinned SHA-512 (digests.sh).  It fails unless every ELF file in the tree links only base-system
# libraries, the interpreter and cryptography both report OpenSSL 3.5, and
# every dependency imports.  The tree, with a record of what went into it
# (SYSMANAGE-RUNTIME), is written to OUT.tar.gz as an absolute-path archive
# rooted at /.

set -eu

[ $# -ge 3 ] || { echo "usage: $0 PREFIX OUT.tar.gz REQUIREMENTS... [-- PIP_ARGS...]" >&2; exit 2; }
PREFIX=$1
# An empty or relative prefix configures CPython with prefix "", which then
# cannot find its own library ("module 'sys' has no attribute 'prefix'" while
# freezing modules): the v3.16.0.0 CI run, where the VM never got PREFIX.
case "$PREFIX" in
	/?*) ;;
	*) echo "build-runtime.sh: PREFIX must be an absolute path, got '$PREFIX'" >&2; exit 2 ;;
esac
# Into an empty prefix only: building over an earlier tree would mix in
# whatever it held (CI's VMs are always fresh; a lab rerun may not be).
if [ -e "$PREFIX" ]; then
	echo "build-runtime.sh: $PREFIX already exists; use a fresh VM or remove it first" >&2
	exit 2
fi
OUT=$2
shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=installer/bsd-python/pins
. "$HERE/pins"
# shellcheck source=installer/bsd-python/digests.sh
. "$HERE/digests.sh"

REQS=""
while [ $# -gt 0 ] && [ "$1" != "--" ]; do
	REQS="$REQS -r $(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
	shift
done
[ $# -gt 0 ] && shift
PIP_EXTRA="$*"

# A full PATH first: NetBSD's non-login PATH has no /sbin (sysctl), and
# pkgsrc's tools live in /usr/pkg/bin.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/pkg/sbin:/usr/pkg/bin
export PATH

OS=$(uname -s)
case "$OS" in
	FreeBSD)
		# shellcheck disable=SC2086  # a word list
		pkg install -y cmake curl gmake ninja perl5 pkgconf rust ${RUNTIME_PKGS:-}
		OPENSSLDIR=/etc/ssl
		RUNPATH="" ;;
	NetBSD)
		# shellcheck disable=SC2086  # a word list
		pkgin -y install cmake curl gmake ninja-build perl pkgconf rust ${RUNTIME_PKGS:-}
		OPENSSLDIR=/etc/openssl
		# NetBSD's run-time linker does not search /usr/pkg/lib, and
		# pg_config gives psycopg no run-path: libpq / libjpeg were "not
		# found" (lab, NetBSD 10.1, 2026-12-07).  A run-path only -- no
		# headers, which broke gevent.  /usr/X11R7/lib too: Pillow's font
		# module links the X11 base set's libfreetype where it is installed.
		RUNPATH="-Wl,-R/usr/pkg/lib -Wl,-R/usr/X11R7/lib"
		# grpcio (the server's OTLP exporter) knows no NetBSD: it needs C++17
		# said out loud (NetBSD 10's GCC 10 defaults to C++14) and pkgsrc's
		# c-ares (its bundled copy has no NetBSD configuration; libcares
		# then goes in RUNTIME_PKGS).  pkgsrc's include path goes to grpcio
		# ONLY: for every build it put pkgsrc's uv.h (cmake's libuv) ahead
		# of gevent's own libuv, which then failed.  Lab, NetBSD 10.1,
		# 2026-12-07.  -g0 here as well: CFLAGS (below) never reaches grpcio's
		# g++ lines, which kept CPython's "-g -O3", and four of them at once
		# (cygrpc.cpp is 8.7 MB) failed the NetBSD CI build (2026-12-11).
		# grpcio puts these flags last on every line, so this -g0 wins.
		GRPC_PYTHON_CFLAGS="-std=c++17 -fvisibility=hidden -fno-wrapv -fno-exceptions -g0 -I/usr/pkg/include"
		GRPC_PYTHON_LDFLAGS="-lpthread -L/usr/pkg/lib -Wl,-R/usr/pkg/lib"
		GRPC_PYTHON_BUILD_SYSTEM_CARES=1
		export GRPC_PYTHON_CFLAGS GRPC_PYTHON_LDFLAGS GRPC_PYTHON_BUILD_SYSTEM_CARES ;;
	*)
		echo "build-runtime.sh: $OS is not a target" >&2
		exit 2 ;;
esac
JOBS=$(sysctl -n hw.ncpu)
# The static libraries stay private to each shared object that links them
# (the interpreter's _ssl, _hashlib, _ctypes and _sqlite3; cryptography and
# the other extensions pip builds).  Two reasons, both from the riscv64
# cross build (installer/cross, 2026-12-15), which must link the same way:
# OpenSSL's riscv64 AES assembly calls AES_set_encrypt_key with a plain JAL,
# which lld (FreeBSD's linker) refuses against an exported symbol in a
# shared object ("R_RISCV_JAL cannot be used against symbol ...; recompile
# with -fPIC") -- a native riscv64 build would stop there too; and exported,
# our OpenSSL 3.5 could interpose on the base system's libcrypto (OpenSSL
# 3.0) for any library loaded later.  No module looks up another's
# OpenSSL, libffi or SQLite symbols, so nothing else changes.  GNU ld
# (NetBSD) and lld both take this form.
EXCLUDE_LIBS="-Wl,--exclude-libs,libcrypto.a:libssl.a:libffi.a:libsqlite3.a:libyaml.a"

# The build needs several GB (CPython, then pip's Rust builds of bcrypt and
# pydantic-core, grpcio): on the NetBSD CI VM /tmp filled up mid-pip ("No
# space left on device", 2026-12-09).  Work where the most space is free,
# and send pip's temporary build trees there too.
free_kb() { df -Pk "$1" 2>/dev/null | awk 'NR == 2 { print $4 }'; }
ROOT=/tmp
for dir in /var/tmp "${HOME:-/root}"; do
	[ -d "$dir" ] && [ -w "$dir" ] || continue
	if [ "$(free_kb "$dir")" -gt "$(free_kb "$ROOT")" ]; then
		ROOT=$dir
	fi
done
WORK=$(mktemp -d "$ROOT/sm-runtime.XXXXXX")
DEPS=$WORK/deps
mkdir -p "$DEPS" "$WORK/src" "$WORK/tmp"
TMPDIR=$WORK/tmp
export TMPDIR
say() { printf '\n==> %s\n' "$*"; }
space() { echo "Free space:"; df -h /tmp /var/tmp "$WORK" 2>/dev/null || true; }
space

# fetch NAME URL SHA256 SHA512: download into WORK/src, refuse it unless
# both digests match.
fetch() {
	file="$WORK/src/$(basename "$2")"
	curl -fsSL --retry 3 -o "$file" "$2"
	digests_verify "$1" "$file" "$3" "$4" || {
		echo "build-runtime.sh: $1: $2 is not the pinned source; refusing to build it" >&2
		exit 1
	}
	tar -xf "$file" -C "$WORK/src"
}

say "Sources"
fetch OpenSSL "$OPENSSL_URL" "$OPENSSL_SHA256" "$OPENSSL_SHA512"
fetch libffi "$LIBFFI_URL" "$LIBFFI_SHA256" "$LIBFFI_SHA512"
fetch SQLite "$SQLITE_URL" "$SQLITE_SHA256" "$SQLITE_SHA512"
fetch CPython "$PY_URL" "$PY_SHA256" "$PY_SHA512"

# Static, position-independent (they end up inside shared extension modules).
say "OpenSSL $OPENSSL_VERSION"
cd "$WORK/src/openssl-$OPENSSL_VERSION"
# Its configuration and certificates are the system's (OPENSSLDIR), as the
# OS's own OpenSSL reads them.  no-module builds the legacy provider into
# libcrypto: as a loadable module it would sit in the build tree, not the
# runtime, and cryptography warns at every start that it failed to load.
./config no-shared no-module no-tests no-docs -fPIC --prefix="$DEPS" --libdir=lib \
	--openssldir="$OPENSSLDIR"
gmake -j"$JOBS"
gmake install_sw

say "libffi $LIBFFI_VERSION"
cd "$WORK/src/libffi-$LIBFFI_VERSION"
# NetBSD aarch64: the closures call ffi_data_to_code_pointer, which libffi's
# NetBSD (PROT_MPROTECT) allocator never defines, so _ctypes failed to link
# (CI, NetBSD 10.1 and 11.0 aarch64, 2026-12-15).  pkgsrc's devel/libffi
# (patch-src_aarch64_ffi.c) skips that flush on NetBSD; the same edit as
# installer/cross/deps.sh.
if [ "$OS" = NetBSD ]; then
	perl -0pi -e 's{# ifdef _WIN32\n(  // Not using dlmalloc\.c)}{# if defined(_WIN32) || defined(__NetBSD__)\n$1}' src/aarch64/ffi.c
	grep -q 'defined(_WIN32) || defined(__NetBSD__)' src/aarch64/ffi.c ||
		{ echo "build-runtime.sh: libffi's aarch64 NetBSD edit no longer applies" >&2; exit 1; }
fi
./configure --prefix="$DEPS" --disable-shared --enable-static --with-pic \
	--disable-docs
gmake -j"$JOBS"
gmake install

say "SQLite $SQLITE_VERSION"
cd "$WORK/src/sqlite-autoconf-$SQLITE_VERSION"
CFLAGS="-O2 -fPIC" ./configure --prefix="$DEPS" --disable-shared --enable-static
gmake -j"$JOBS"
gmake install

say "CPython $PY_VERSION"
cd "$WORK/src/Python-$PY_VERSION"
# configure asks pkg-config for shared-library flags only; the static
# libsqlite3.a also needs its own dependencies (sqlite3.pc Libs.private),
# without which every sqlite3 link test fails and _sqlite3 is silently
# left out.  No readline: the agent is a daemon, and configure would link
# whatever libreadline the build machine happens to have (pkgsrc's, on
# NetBSD), which the target does not.
PKG_CONFIG_PATH="$DEPS/lib/pkgconfig" \
	LIBSQLITE3_CFLAGS="-I$DEPS/include" \
	LIBSQLITE3_LIBS="-L$DEPS/lib -lsqlite3 -lm -lz -lpthread" \
	CPPFLAGS="-I$DEPS/include" LDFLAGS="-L$DEPS/lib $EXCLUDE_LIBS" \
	./configure --prefix="$PREFIX" --with-openssl="$DEPS" \
	--with-openssl-rpath=no --with-ensurepip=install --disable-test-modules \
	--without-readline
gmake -j"$JOBS"
gmake install
PY="$PREFIX/bin/python3.12"
# The source and build trees are done with; DEPS (static libraries and
# headers that cryptography links) stays.
cd "$WORK"
rm -rf "$WORK/src"

say "Dependencies"
space
# No BSD wheels exist: pip builds every compiled one from source, and
# cryptography links the same OpenSSL 3.5 statically.  The OS cmake and
# ninja installed above are for this step: scikit-build-core (argon2-cffi-
# bindings 26) fetches CMake from PyPI when the system has none, and on the
# BSDs that is a single-threaded build of CMake itself (lab, 2026-12-07).
# Each requirements file again without the skipped names (compared the way
# pip does: case, "-", "_" and "." alike).  A lock entry is its name line and
# the indented --hash lines after it: a skipped entry goes whole, so every
# kept entry still ends its own line continuation.
FILTERED=""
n=0
for req in $REQS; do
	[ "$req" = "-r" ] && continue
	n=$((n + 1))
	awk -v skip="${RUNTIME_SKIP:-}" '
		function norm(s) { s = tolower(s); gsub(/[-_.]+/, "-", s); return s }
		BEGIN { k = split(skip, names, " "); for (i = 1; i <= k; i++) drop[norm(names[i])] = 1 }
		/^[ \t]/ { if (!dropping) print; next }
		{ name = $0; sub(/[ \t]*[\[<>=!~;#@ \t\\].*$/, "", name)
		  dropping = (name != "" && norm(name) in drop)
		  if (dropping) { print "skipped: " $0 > "/dev/stderr"; next }
		  print }' "$req" > "$WORK/requirements-$n.txt"
	FILTERED="$FILTERED $WORK/requirements-$n.txt"
done
REQS=""
for req in $FILTERED; do
	REQS="$REQS -r $req"
done
# grpcio (the server's OTLP exporter) bundles BoringSSL, whose headers clash
# with OpenSSL's on this include path; GRPC_PYTHON_BUILD_SYSTEM_OPENSSL
# builds it on our OpenSSL 3.5 instead: one TLS library (lab, 2026-12-07).
# CFLAGS=-g0: every C extension otherwise inherits CPython's "-g -O3", and
# grpcio's debug info alone filled the NetBSD CI VM's disk mid-build ("No
# space left on device", 2026-12-10) -- for symbols "Trim and strip" throws
# away anyway.  distutils puts CFLAGS after the inherited flags, so -g0 wins.
# EV_USE_INOTIFY=0: FreeBSD 14.5 (and 15) have inotify(2), so gevent's
# bundled libev configure finds it and ev.c then includes the Linux-only
# <sys/statfs.h> ("'sys/statfs.h' file not found", v3.16.1.3).  libev uses
# kqueue on the BSDs either way; ev.c keeps a -D over its config.h.
runtime_pip() {
	env CMAKE_BUILD_PARALLEL_LEVEL="$JOBS" MAKEFLAGS="-j$JOBS" CFLAGS="-g0" \
		GRPC_PYTHON_BUILD_SYSTEM_OPENSSL=1 GRPC_PYTHON_BUILD_EXT_COMPILER_JOBS="$JOBS" \
		OPENSSL_DIR="$DEPS" OPENSSL_STATIC=1 \
		CPPFLAGS="-I$DEPS/include -DEV_USE_INOTIFY=0" LDFLAGS="-L$DEPS/lib $EXCLUDE_LIBS $RUNPATH" \
		"$PY" -m pip --no-cache-dir --disable-pip-version-check "$@"
}
# The pinned files first, each held to BOTH its digests (pip's own
# --require-hashes accepts a file matching either), then the install from
# them.  pip's build isolation still reaches PyPI for the build backends
# (setuptools, Cython, maturin...): no BSD wheels of the compiled ones exist,
# so only the cross build (installer/cross, build-backends.txt) pins those.
# shellcheck disable=SC2086  # REQS and PIP_EXTRA are word lists
runtime_pip download --require-hashes --no-deps -d "$WORK/pip-src" $REQS
# shellcheck disable=SC2086  # FILTERED is a word list
"$PY" -I "$HERE/../../scripts/requirements_lock.py" verify "$WORK/pip-src" $FILTERED || {
	echo "build-runtime.sh: a downloaded file is not the one requirements-lock.txt pins (above); refusing it" >&2
	exit 1
}
# shellcheck disable=SC2086  # REQS and PIP_EXTRA are word lists
runtime_pip install --require-hashes --find-links "$WORK/pip-src" \
	--no-warn-script-location $REQS $PIP_EXTRA

say "Trim and strip"
LIB="$PREFIX/lib/python${PY_VERSION%.*}"
# ensurepip stays: the agent makes venvs with this Python (the icloudpd
# tool, cloud_backup/tool.py), and `python -m venv` fails without it.
rm -rf "$LIB/idlelib" "$LIB/tkinter" "$LIB/turtledemo" "$LIB/lib2to3" \
	"$PREFIX/share" "$PREFIX/lib/pkgconfig"
# bin/ keeps only the interpreter the wrapper runs: the agent reaches pip
# and alembic as modules (`python3.12 -m ...`), and the rest are scripts and
# the symlinks (python3 -> python3.12, ...) the package builders would
# otherwise have to carry as links.
find "$PREFIX/bin" -mindepth 1 ! -name "python3.12" -exec rm -f {} +
rm -f "$LIB"/config-*/libpython*.a
find "$PREFIX" -type f \( -name '*.so' -o -perm -u+x \) | while read -r f; do
	if file "$f" | grep -q ELF; then strip --strip-unneeded "$f"; fi
done
"$PY" -m compileall -q -j0 "$LIB" > /dev/null || true

say "Checks"
BAD=0
find "$PREFIX" -type f \( -name '*.so' -o -perm -u+x \) > "$WORK/files"
while read -r f; do
	file "$f" | grep -q ELF || continue
	# Every library it needs must come from the base system or this tree.
	ldd "$f" 2> /dev/null | sed -n 's/.*=> *\([^ ]*\).*/\1/p' | while read -r lib; do
		case "$lib" in
			/lib/* | /usr/lib/* | "$PREFIX"/*) ;;
			*)
				allowed=""
				for pattern in ${RUNTIME_LIBS:-}; do
					# shellcheck disable=SC2254  # a pattern, on purpose
					case "$lib" in $pattern) allowed=1 ;; esac
				done
				[ -n "$allowed" ] || { echo "  $f needs $lib"; echo bad >> "$WORK/bad"; } ;;
		esac
	done
	if ldd "$f" 2>&1 | grep -q "not found"; then
		echo "  $f: a library is not found"
		echo bad >> "$WORK/bad"
	fi
done < "$WORK/files"
[ -f "$WORK/bad" ] && BAD=1
if [ -n "$(find "$PREFIX" -type l)" ]; then
	echo "  symlinks in the tree (the package builders take files only):"
	find "$PREFIX" -type l
	BAD=1
fi
# A venv, as the agent makes for the icloudpd tool.
"$PY" -I -m venv "$WORK/venv" && "$WORK/venv/bin/python" -I -c "import pip" || BAD=1
RUNTIME_IMPORTS=${RUNTIME_IMPORTS:-aiohttp aiofiles alembic bcrypt cryptography defusedxml mako packaging psutil sqlalchemy websockets yaml}
export RUNTIME_IMPORTS
# Warnings are errors (OpenSSL's legacy-provider warning would print at
# every start), except third-party DeprecationWarnings: pyasn1's, raised
# while ldap3 imports it, is the server's (lab, 2026-12-07).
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
[ "$BAD" = 0 ] || { echo "build-runtime.sh: checks failed" >&2; exit 1; }

{
	echo "SysManage private Python, built $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "on $(uname -srm)"
	echo "CPython $PY_VERSION, OpenSSL $OPENSSL_VERSION, SQLite $SQLITE_VERSION, libffi $LIBFFI_VERSION"
	echo
	"$PY" -m pip freeze --all
} > "$PREFIX/SYSMANAGE-RUNTIME"
: > "$PREFIX/SYSMANAGE-OS-PACKAGES"
for dep in ${RUNTIME_DEPENDS:-}; do
	case "$OS" in
		FreeBSD) pkg query '%n %o' "$dep" ;;
		NetBSD) origin=$(pkg_info -Q PKGPATH "$dep") && echo "$dep $origin" ;;
	esac >> "$PREFIX/SYSMANAGE-OS-PACKAGES" || { echo "build-runtime.sh: $dep is not installed" >&2; exit 1; }
done

say "Archive"
mkdir -p "$(dirname "$OUT")"
tar -czf "$OUT" -C / "${PREFIX#/}"
du -sh "$PREFIX" "$OUT"
rm -rf "$WORK"

#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Cross-build the PostgreSQL server on Linux for the BSD processors whose
# package repository the server cannot take it from: FreeBSD riscv64 and
# powerpc64le (pkg.FreeBSD.org has only base and kmods there) and NetBSD 11
# riscv64 (pkgsrc publishes no checksum list for it, so the air-gap media
# cannot carry its packages).  Decided 2026-12-22: cross-build, never drop
# a target.  The same PostgreSQL as the static libpq of server-deps.sh (the
# PG_* pins), with OpenSSL 3.5 linked in.
#
#   sh installer/cross/build-postgresql.sh NAME ARCH OUT.tar.gz
#
# The tree is laid out as the OS's own packages lay out theirs, under
# BASE_PREFIX (/usr/local on FreeBSD, /usr/pkg on NetBSD): programs in
# bin/, libpq.so.5 in lib/, modules in lib/postgresql/, data in
# share/postgresql/; time zones from the system (/usr/share/zoneinfo).
# Headers, static libraries and PGXS are left out: this is the server and
# its client programs, not a development kit.  OUT is rooted at / (the
# package-cross.sh input).  Fails unless every ELF file is for the
# processor and links only base libraries or the tree's own (never the base
# OpenSSL), and nothing exceeds rv64gc on riscv64 (installer/cross/
# finish.sh).  initdb, start and a connection are smoke-packages.sh's job,
# in an emulated VM.
#
# Host tools: bison and flex (the server's grammars), perl.
# Same file in sysmanage and sysmanage-agent.

set -eu

[ $# -eq 3 ] || { sed -n '5,28p' "$0" >&2; exit 2; }
OUT=$3
case "$OUT" in /*) ;; *) OUT=$(pwd)/$OUT ;; esac
CROSS_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=installer/cross/lib.sh
. "$CROSS_DIR/lib.sh"
# shellcheck source=installer/cross/isa-gate.sh
. "$CROSS_DIR/isa-gate.sh"
# shellcheck source=installer/cross/finish.sh
. "$CROSS_DIR/finish.sh"
cross_init "$1" "$2"
cross_toolchain >&2
for tool in bison flex perl; do
	command -v "$tool" >/dev/null 2>&1 || die "no $tool on PATH (apt install bison flex perl)"
done

PGWORK=$LEGDIR/postgresql
PGDEPS=$PGWORK/deps
PGSTAGE=$PGWORK/stage
rm -rf "$PGWORK"
mkdir -p "$PGWORK/src" "$PGDEPS" "$PGSTAGE"
PATH="$TOOLS:$PATH"
export PATH

say "Sources"
cross_fetch "$PG_URL" "$DL/$(basename "$PG_URL")" "$PG_SHA256" "$PG_SHA512"
cross_fetch "$OPENSSL_URL" "$DL/$(basename "$OPENSSL_URL")" "$OPENSSL_SHA256" "$OPENSSL_SHA512"
tar -xf "$DL/$(basename "$PG_URL")" -C "$PGWORK/src"
tar -xf "$DL/$(basename "$OPENSSL_URL")" -C "$PGWORK/src"

say "OpenSSL $OPENSSL_VERSION ($OPENSSL_TARGET)"
# The system's configuration directory and CA store, as the OS's own
# PostgreSQL uses.
cross_build_openssl "$PGWORK/src/openssl-$OPENSSL_VERSION" "$PGDEPS" "$OPENSSLDIR" "$PGWORK/openssl"
rm -f "$PGDEPS"/lib/*.so*

say "PostgreSQL $PG_VERSION for $CROSS_NAME $CROSS_ARCH"
cd "$PGWORK/src/postgresql-$PG_VERSION"
# Every choice spelled out:
#   --with-ssl=openssl           our static OpenSSL 3.5 (TLS 1.3 groups
#                                 include X25519MLKEM768)
#   --with-system-tzdata         the OS's zone files: PostgreSQL's own need
#                                 zic, built for the target, run at install
#   --with-zlib                  the base system's zlib (pg_dump)
#   --without-icu, --without-readline, --without-zstd, --without-lz4,
#   --without-libxml, --without-gssapi, --without-ldap, --without-pam,
#   --without-perl, --without-python, --without-tcl, --without-llvm,
#   --disable-nls                nothing outside the base system
# Static OpenSSL inside libpq.so and the programs stays private to each
# (--exclude-libs).  The server must export its own symbols to its modules
# (-Wl,--export-dynamic), but configure probes that flag by RUNNING a test
# program and, cross-compiling, "assumed no": the first build's initdb then
# failed with dict_snowball.so "Undefined symbol str_tolower" (FreeBSD 14.5
# riscv64, lab 2026-12-22).  lld supports both flags, so say so.
cross_logged "$PGWORK/configure.log" env CC="$CROSS_CC" CXX="$CROSS_CXX" \
	AR="$LLVM_BIN/llvm-ar" RANLIB="$LLVM_BIN/llvm-ranlib" STRIP="$LLVM_BIN/llvm-strip" \
	CFLAGS="-O2 -g0" CPPFLAGS="-I$PGDEPS/include" \
	LDFLAGS="-L$PGDEPS/lib -Wl,--exclude-libs,libssl.a:libcrypto.a" \
	./configure --build="$BUILD_TRIPLE" --host="$TRIPLE" --prefix="$BASE_PREFIX" \
	--with-ssl=openssl --with-system-tzdata=/usr/share/zoneinfo --with-zlib \
	--without-icu --without-readline --without-zstd --without-lz4 --without-libxml \
	--without-gssapi --without-ldap --without-pam --without-perl --without-python \
	--without-tcl --without-llvm --disable-nls \
	pgac_cv_prog_cc_LDFLAGS_EX_BE__Wl___export_dynamic=yes \
	pgac_cv_prog_cc_LDFLAGS__Wl___as_needed=yes
grep -Eq '^LDFLAGS_EX_BE = +-Wl,--export-dynamic' src/Makefile.global ||
	die "configure did not take -Wl,--export-dynamic for the server"
# libpq's own check that it never calls exit(): the static OpenSSL inside
# it references atexit and pthread_exit, which PostgreSQL's Makefile says
# the check cannot tell apart where libpq's infrastructure is linked
# statically (as server-deps.sh's libpq).  libpq's code is unchanged.
cross_logged "$PGWORK/libpq.log" make -C src/interfaces/libpq -j"$JOBS" all-shared-lib
touch src/interfaces/libpq/libpq-refs-stamp
cross_logged "$PGWORK/build.log" make -j"$JOBS"
cross_logged "$PGWORK/install.log" make install DESTDIR="$PGSTAGE"
P=$PGSTAGE$BASE_PREFIX
rm -rf "$P/include" "$P/lib/pkgconfig" "$P/lib/postgresql/pgxs"
find "$P/lib" -name '*.a' -delete
# Regular files only (the package builders take no symlinks): each library
# under its SONAME, the name programs load it by (libpq.so.5), and no
# development link (libpq.so).
find "$P/lib" -type l -name '*.so' -delete
find "$P/lib" -type l | while read -r link; do
	mv -f "$(dirname "$link")/$(readlink "$link")" "$link"
done
[ -z "$(find "$PGSTAGE" -type l)" ] || die "symlinks remain in the tree: $(find "$PGSTAGE" -type l)"
[ -x "$P/bin/postgres" ] && [ -x "$P/bin/initdb" ] && [ -x "$P/bin/psql" ] ||
	die "the install has no postgres, initdb or psql"
[ -f "$P/share/postgresql/postgres.bki" ] || die "the install has no postgres.bki"

say "Checks"
cross_finish "$PGSTAGE"
"$LLVM_BIN/llvm-readelf" -d "$P/bin/psql" | grep -q 'NEEDED.*libpq.so.5' ||
	die "psql does not link libpq.so.5"
# A module's call into the server resolves only if the server exports it.
"$LLVM_BIN/llvm-readelf" --dyn-syms "$P/bin/postgres" | grep -qw str_tolower ||
	die "postgres does not export its symbols to its modules"
strings "$P/bin/postgres" | grep -q "^OpenSSL $OPENSSL_VERSION " ||
	die "postgres does not carry OpenSSL $OPENSSL_VERSION"
{
	echo "postgresql $PG_VERSION $PG_SHA256"
	echo "openssl $OPENSSL_VERSION $OPENSSL_SHA256"
	echo "os $CROSS_NAME $CROSS_RELEASE $CROSS_ARCH (cross-built on $(uname -sm), $TRIPLE)"
	echo "prefix $BASE_PREFIX"
} > "$P/share/postgresql/SYSMANAGE-POSTGRESQL"

if tar --version 2>/dev/null | grep -q 'GNU tar'; then
	OWNER="--owner=0 --group=0 --numeric-owner"
else
	OWNER="--uid 0 --gid 0 --numeric-owner"
fi
mkdir -p "$(dirname "$OUT")"
# shellcheck disable=SC2086  # OWNER is a word list
(cd "$PGSTAGE" && tar $OWNER -czf "$OUT" "${BASE_PREFIX#/}")
ls -l "$OUT"

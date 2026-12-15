# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Steps "buildpy" and "cpython" of installer/cross/build.sh.  Sourced; needs
# lib.sh's cross_init (and, for cpython, the toolchain and deps steps).
# Same file in sysmanage and sysmanage-agent.

# buildpy: the same CPython for the BUILD machine (Linux x86_64), with its
# own OpenSSL so pip works.  A cross build of CPython 3.12 needs
# --with-build-python of the same X.Y, and crossenv runs on it.  Shared by
# every leg; built once.  Needs the build machine's libssl, zlib, libffi and
# SQLite headers (apt: libssl-dev zlib1g-dev libffi-dev libsqlite3-dev).
cross_buildpy() {
	if [ -x "$BUILDPY/bin/python$PY_XY" ]; then
		"$BUILDPY/bin/python$PY_XY" -V
		return 0
	fi
	cross_fetch "$PY_URL" "$DL/$(basename "$PY_URL")" "$PY_SHA256" "$PY_SHA512"
	rm -rf "$CROSS_CACHE/buildpy-src"
	mkdir -p "$CROSS_CACHE/buildpy-src"
	tar -xf "$DL/$(basename "$PY_URL")" -C "$CROSS_CACHE/buildpy-src"
	cd "$CROSS_CACHE/buildpy-src/Python-$PY_VERSION" || die "cd failed"
	log=$CROSS_CACHE/buildpy.log
	cross_logged "$log" ./configure --prefix="$BUILDPY" --with-ensurepip=install --disable-test-modules
	cross_logged "$log.make" make -j"$JOBS"
	cross_logged "$log.install" make install
	"$BUILDPY/bin/python$PY_XY" -c 'import ssl, ctypes, sqlite3, zlib; print(ssl.OPENSSL_VERSION)' ||
		die "the build Python lacks ssl, ctypes, sqlite3 or zlib (install the -dev packages above)"
	cd "$REPO" || die "cd failed"
	rm -rf "$CROSS_CACHE/buildpy-src"
}

# cpython: CPython for the target into $STAGE$PREFIX, configured as
# build-runtime.sh configures it (same OpenSSL, SQLite flags, no readline,
# no test modules), with the BSD cross patch and config.site-bsd.
cross_cpython() {
	bpy=$BUILDPY/bin/python$PY_XY
	[ -x "$bpy" ] || die "no build Python: run the buildpy step first"
	rm -rf "$WORK/py-src" "$STAGE"
	mkdir -p "$WORK/py-src" "$STAGE"
	tar -xf "$DL/$(basename "$PY_URL")" -C "$WORK/py-src"
	src=$WORK/py-src/Python-$PY_VERSION
	python3 -I "$CROSS_DIR/patch-configure-bsd.py" "$src/configure" >&2
	cd "$src" || die "cd failed"
	say "CPython $PY_VERSION for $TRIPLE"
	# Only our libraries' .pc files, never the build machine's; the base
	# system's zlib, bz2, lzma, ncurses and uuid are found by plain header and
	# library checks against the sysroot.  ensurepip is not run (it would run
	# the target's Python); pip goes in from its bundled wheel at assembly.
	cross_logged "$WORK/py-configure.log" env CONFIG_SITE="$CROSS_DIR/config.site-bsd" \
		PKG_CONFIG_LIBDIR="$DEPS/lib/pkgconfig" PKG_CONFIG_PATH= \
		CC="$CROSS_CC" CXX="$CROSS_CXX" AR="$LLVM_BIN/llvm-ar" RANLIB="$LLVM_BIN/llvm-ranlib" \
		READELF="$LLVM_BIN/llvm-readelf" STRIP="$LLVM_BIN/llvm-strip" \
		LIBSQLITE3_CFLAGS="-I$DEPS/include" \
		LIBSQLITE3_LIBS="-L$DEPS/lib -lsqlite3 -lm -lz -lpthread" \
		CPPFLAGS="-I$DEPS/include" LDFLAGS="-L$DEPS/lib $EXCLUDE_LIBS" \
		./configure --build="$BUILD_TRIPLE" --host="$TRIPLE" \
		--with-build-python="$bpy" --prefix="$PREFIX" \
		--with-openssl="$DEPS" --with-openssl-rpath=no \
		--with-ensurepip=no --disable-test-modules --without-readline
	grep -E '^checking (MACHDEP|for --with-openssl|whether OpenSSL)' "$WORK/py-configure.log" >&2 || true
	cross_logged "$WORK/py-make.log" make -j"$JOBS"
	sed -n '/The necessary bits to build these optional modules were not found/,/^$/p
		/Following modules built successfully but were removed/,/^$/p
		/Failed to build these modules/,/^$/p' "$WORK/py-make.log" >&2
	cross_logged "$WORK/py-install.log" make install DESTDIR="$STAGE"
	lib=$STAGE$PREFIX/lib/python$PY_XY
	missing=""
	for module in _ssl _hashlib _ctypes _sqlite3 zlib _bz2 _lzma _uuid _decimal pyexpat; do
		ls "$lib/lib-dynload/$module".*.so >/dev/null 2>&1 || missing="$missing $module"
	done
	[ -z "$missing" ] || die "CPython for $TRIPLE was built without:$missing (see $WORK/py-make.log)"
	cd "$REPO" || die "cd failed"
}

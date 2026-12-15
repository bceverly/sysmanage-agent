# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Step "deps" of installer/cross/build.sh: OpenSSL 3.5, libffi and SQLite as
# installer/bsd-python/build-runtime.sh builds them (static, position-
# independent, from the same pins), plus libyaml for PyYAML's C extension,
# all for the target, into $DEPS.  Sourced; needs lib.sh's cross_init and
# cross_toolchain first.  Same file in sysmanage and sysmanage-agent.

cross_sources() {
	cross_fetch "$PY_URL" "$DL/$(basename "$PY_URL")" "$PY_SHA256" "$PY_SHA512"
	cross_fetch "$OPENSSL_URL" "$DL/$(basename "$OPENSSL_URL")" "$OPENSSL_SHA256" "$OPENSSL_SHA512"
	cross_fetch "$LIBFFI_URL" "$DL/$(basename "$LIBFFI_URL")" "$LIBFFI_SHA256" "$LIBFFI_SHA512"
	cross_fetch "$SQLITE_URL" "$DL/$(basename "$SQLITE_URL")" "$SQLITE_SHA256" "$SQLITE_SHA512"
	cross_fetch "$LIBYAML_URL" "$DL/$(basename "$LIBYAML_URL")" "$LIBYAML_SHA256" "$LIBYAML_SHA512"
}

# A log per library; its tail on failure.
cross_logged() {
	log=$1
	shift
	"$@" > "$log" 2>&1 || { tail -40 "$log" >&2; die "failed: $* (log: $log)"; }
}

cross_deps() {
	cross_sources
	rm -rf "$WORK/deps-src" "$DEPS"
	mkdir -p "$WORK/deps-src" "$DEPS"
	for url in "$OPENSSL_URL" "$LIBFFI_URL" "$SQLITE_URL" "$LIBYAML_URL"; do
		tar -xf "$DL/$(basename "$url")" -C "$WORK/deps-src"
	done
	PATH="$TOOLS:$PATH"
	export PATH
	ar=$LLVM_BIN/llvm-ar
	ranlib=$LLVM_BIN/llvm-ranlib

	say "OpenSSL $OPENSSL_VERSION ($OPENSSL_TARGET)"
	# As build-runtime.sh: no-shared no-module (the legacy provider inside
	# libcrypto), the system's configuration directory.  riscv64 is no-asm
	# (decided 2026-12-15): its assembly carries Zvkned / Zvkg / Zvbc / V /
	# Zbb paths, .word-encoded so -march cannot stop them, chosen at run time
	# from OPENSSL_riscvcap_P; nothing on FreeBSD or NetBSD probes the CPU
	# (riscvcap.c knows only Linux's hwprobe), so only the OPENSSL_riscvcap
	# environment variable could switch them on, and an operator who set it
	# would get SIGILL.  The ISA gate would fail them anyway.
	asm=""
	[ "$CROSS_ARCH" = riscv64 ] && asm=no-asm
	cd "$WORK/deps-src/openssl-$OPENSSL_VERSION" || die "cd failed"
	# shellcheck disable=SC2086  # asm is empty or one word
	cross_logged "$WORK/openssl-configure.log" env CC="$CROSS_CC" AR="$ar" RANLIB="$ranlib" \
		./Configure "$OPENSSL_TARGET" $asm no-shared no-module no-tests no-docs -fPIC \
		--prefix="$DEPS" --libdir=lib --openssldir="$OPENSSLDIR"
	cross_logged "$WORK/openssl-build.log" make -j"$JOBS"
	cross_logged "$WORK/openssl-install.log" make install_sw

	say "libffi $LIBFFI_VERSION"
	cd "$WORK/deps-src/libffi-$LIBFFI_VERSION" || die "cd failed"
	# NetBSD: libffi's aarch64 closures call ffi_data_to_code_pointer, which
	# its NetBSD (PROT_MPROTECT) allocator never defines, so _ctypes failed
	# to link ("undefined hidden symbol: ffi_data_to_code_pointer",
	# 2026-12-15; a native build would too).  NetBSD's own libffi (pkgsrc
	# devel/libffi, patch-src_aarch64_ffi.c) skips that second cache flush
	# on NetBSD exactly like this; the same edit here.
	if [ "$CROSS_OS" = netbsd ]; then
		perl -0pi -e 's{# ifdef _WIN32\n(  // Not using dlmalloc\.c)}{# if defined(_WIN32) || defined(__NetBSD__)\n$1}' src/aarch64/ffi.c
		grep -q 'defined(_WIN32) || defined(__NetBSD__)' src/aarch64/ffi.c || die "libffi's aarch64 NetBSD edit no longer applies"
	fi
	cross_logged "$WORK/libffi-configure.log" env CC="$CROSS_CC" CXX="$CROSS_CXX" AR="$ar" RANLIB="$ranlib" \
		./configure --build="$BUILD_TRIPLE" --host="$TRIPLE" --prefix="$DEPS" \
		--disable-shared --enable-static --with-pic --disable-docs
	cross_logged "$WORK/libffi-build.log" make -j"$JOBS"
	cross_logged "$WORK/libffi-install.log" make install

	say "SQLite $SQLITE_VERSION"
	cd "$WORK/deps-src/sqlite-autoconf-$SQLITE_VERSION" || die "cd failed"
	cross_logged "$WORK/sqlite-configure.log" env CC="$CROSS_CC" AR="$ar" RANLIB="$ranlib" CFLAGS="-O2 -fPIC" \
		./configure --build="$BUILD_TRIPLE" --host="$TRIPLE" --prefix="$DEPS" \
		--disable-shared --enable-static
	cross_logged "$WORK/sqlite-build.log" make -j"$JOBS"
	cross_logged "$WORK/sqlite-install.log" make install

	say "libyaml $LIBYAML_VERSION"
	cd "$WORK/deps-src/yaml-$LIBYAML_VERSION" || die "cd failed"
	cross_logged "$WORK/libyaml-configure.log" env CC="$CROSS_CC" AR="$ar" RANLIB="$ranlib" CFLAGS="-O2 -fPIC" \
		./configure --build="$BUILD_TRIPLE" --host="$TRIPLE" --prefix="$DEPS" \
		--disable-shared --enable-static --with-pic
	cross_logged "$WORK/libyaml-build.log" make -j"$JOBS"
	cross_logged "$WORK/libyaml-install.log" make install

	for lib in libcrypto.a libssl.a libffi.a libsqlite3.a libyaml.a; do
		[ -f "$DEPS/lib/$lib" ] || die "$DEPS/lib/$lib was not built"
	done
	cd "$REPO" || die "cd failed"
}

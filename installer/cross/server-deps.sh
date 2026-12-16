# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Step "serverdeps" of installer/cross/build.sh, the server's runtime only:
# the libraries its extensions link, built static and position-independent
# from the pins (installer/cross/pins) into $DEPS, after the crossenv step
# (CMake and Ninja come from its tools venv, tools.txt):
#
#   libpq          psycopg's C implementation (psycopg[c]), with OpenSSL 3.5
#   libjpeg-turbo  Pillow's JPEG support
#   c-ares         grpcio's resolver (its bundled copy knows no NetBSD)
#
# A native build (installer/bsd-python/build-runtime.sh) links the OS
# packages' shared libraries instead.  Here they are static: the runtime may
# not carry a run path (assemble.sh's ELF checks), and FreeBSD riscv64 /
# powerpc64le have no packages to depend on (decided 2026-12-15: we build
# and bundle them).  Each stays private to the extension that links it
# (EXCLUDE_LIBS, lib.sh).  Sourced; needs lib.sh's cross_init and the
# earlier steps.  Same file in sysmanage and sysmanage-agent.

cross_server_sources() {
	cross_fetch "$PG_URL" "$DL/$(basename "$PG_URL")" "$PG_SHA256" "$PG_SHA512"
	cross_fetch "$JPEG_URL" "$DL/$(basename "$JPEG_URL")" "$JPEG_SHA256" "$JPEG_SHA512"
	cross_fetch "$CARES_URL" "$DL/$(basename "$CARES_URL")" "$CARES_SHA256" "$CARES_SHA512"
}

# A CMake toolchain file for the leg (the wrappers carry target and sysroot).
cross_cmake_toolchain() {
	case "$CROSS_OS" in
		freebsd) system=FreeBSD ;;
		netbsd) system=NetBSD ;;
	esac
	cat > "$WORK/toolchain.cmake" <<-CMAKE
	set(CMAKE_SYSTEM_NAME $system)
	set(CMAKE_SYSTEM_PROCESSOR $CROSS_ARCH)
	set(CMAKE_C_COMPILER $CROSS_CC)
	set(CMAKE_CXX_COMPILER $CROSS_CXX)
	set(CMAKE_AR $LLVM_BIN/llvm-ar)
	set(CMAKE_RANLIB $LLVM_BIN/llvm-ranlib)
	set(CMAKE_SYSROOT $SYSROOT)
	set(CMAKE_FIND_ROOT_PATH $SYSROOT $DEPS)
	set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
	set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
	set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
	set(CMAKE_POSITION_INDEPENDENT_CODE ON)
	CMAKE
}

# cross_cmake_build SRC NAME -D...: configure, build and install one project
# (logs $WORK/NAME-*.log).  sh has no local variables, and cross_logged sets
# "log": these names are this function's own.
cross_cmake_build() {
	cmake_src=$1
	cmake_name=$2
	shift 2
	cross_logged "$WORK/$cmake_name-configure.log" "$TOOLVENV/bin/cmake" -S "$cmake_src" \
		-B "$cmake_src/build" -G Ninja -DCMAKE_MAKE_PROGRAM="$TOOLVENV/bin/ninja" \
		-DCMAKE_TOOLCHAIN_FILE="$WORK/toolchain.cmake" -DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_C_FLAGS=-g0 -DCMAKE_INSTALL_PREFIX="$DEPS" -DCMAKE_INSTALL_LIBDIR=lib "$@"
	cross_logged "$WORK/$cmake_name-build.log" "$TOOLVENV/bin/cmake" --build "$cmake_src/build" -j "$JOBS"
	cross_logged "$WORK/$cmake_name-install.log" "$TOOLVENV/bin/cmake" --install "$cmake_src/build"
}

cross_server_deps() {
	[ "$PRODUCT" = server ] || return 0
	cross_server_sources
	[ -x "$TOOLVENV/bin/cmake" ] && [ -x "$TOOLVENV/bin/ninja" ] ||
		die "no CMake / Ninja in $TOOLVENV (the crossenv step installs them from tools.txt)"
	rm -rf "$WORK/server-src"
	mkdir -p "$WORK/server-src"
	for url in "$PG_URL" "$JPEG_URL" "$CARES_URL"; do
		tar -xf "$DL/$(basename "$url")" -C "$WORK/server-src"
	done
	PATH="$TOOLS:$PATH"
	export PATH
	cross_cmake_toolchain

	say "libjpeg-turbo $JPEG_VERSION"
	# Its riscv64 SIMD is RVV (the vector extension), which the rv64gc
	# baseline does not have and the ISA gate refuses; plain C there.
	# aarch64's NEON and powerpc64le's AltiVec are in their baselines.
	jpeg_simd=ON
	[ "$CROSS_ARCH" = riscv64 ] && jpeg_simd=OFF
	cross_cmake_build "$WORK/server-src/libjpeg-turbo-$JPEG_VERSION" jpeg \
		-DENABLE_SHARED=OFF -DENABLE_STATIC=ON -DWITH_TURBOJPEG=OFF -DWITH_TOOLS=OFF -DWITH_TESTS=OFF \
		-DWITH_SIMD="$jpeg_simd"

	say "c-ares $CARES_VERSION"
	cross_cmake_build "$WORK/server-src/c-ares-$CARES_VERSION" cares \
		-DCARES_STATIC=ON -DCARES_SHARED=OFF -DCARES_STATIC_PIC=ON -DCARES_BUILD_TOOLS=OFF -DCARES_BUILD_TESTS=OFF

	say "libpq (PostgreSQL $PG_VERSION)"
	cd "$WORK/server-src/postgresql-$PG_VERSION" || die "cd failed"
	# configure requires bison and flex, but only the server's grammars use
	# them (the release tarball no longer carries their output since
	# PostgreSQL 17) and libpq has none: stand-ins that report a version and
	# refuse to run, so a step that did need them fails loudly.
	mkdir -p "$WORK/pg-stubs"
	for tool in bison:"bison (GNU Bison) 3.8.2" flex:"flex 2.6.4"; do
		cat > "$WORK/pg-stubs/${tool%%:*}" <<-STUB
		#!/bin/sh
		[ "\$1" = --version ] && { echo "${tool#*:}"; exit 0; }
		echo "installer/cross: ${tool%%:*} was run (\$*), but the libpq build needs none" >&2
		exit 1
		STUB
		chmod +x "$WORK/pg-stubs/${tool%%:*}"
	done
	# The client library alone, on our static OpenSSL 3.5: no ICU, readline,
	# zlib or NLS (libpq uses none of them).
	cross_logged "$WORK/pg-configure.log" env CC="$CROSS_CC" CXX="$CROSS_CXX" \
		BISON="$WORK/pg-stubs/bison" FLEX="$WORK/pg-stubs/flex" \
		AR="$LLVM_BIN/llvm-ar" RANLIB="$LLVM_BIN/llvm-ranlib" STRIP="$LLVM_BIN/llvm-strip" \
		CFLAGS="-O2 -g0" CPPFLAGS="-I$DEPS/include" LDFLAGS="-L$DEPS/lib" LIBS="-lpthread" \
		./configure --build="$BUILD_TRIPLE" --host="$TRIPLE" --prefix="$DEPS" \
		--with-ssl=openssl --without-icu --without-readline --without-zlib \
		--without-zstd --without-lz4 --disable-nls
	# The generated headers libpq, common and port include, all made by
	# Perl; NO_GENERATED_HEADERS then stops each directory asking for the
	# rest (parser/gram.h and jsonpath_gram.h, which need bison).
	cross_logged "$WORK/pg-headers.log" make -C src/backend submake-catalog-headers \
		submake-nodes-headers ../../src/include/storage/lwlocknames.h
	cross_logged "$WORK/pg-utils-headers.log" make -C src/backend/utils \
		../../../src/include/utils/header-stamp
	for dir in src/include src/common src/port; do
		cross_logged "$WORK/pg-$(basename "$dir").log" make -C "$dir" -j"$JOBS" \
			NO_GENERATED_HEADERS=1 install
	done
	# libpq.a and its headers, never libpq.so: libpq's "all" checks that the
	# shared library calls no exit(), which the static OpenSSL inside it does
	# (atexit, pthread_exit).  PostgreSQL's own Makefile says the check
	# cannot hold where libpq's infrastructure is linked statically; the
	# runtime links the static library alone (below).
	cross_logged "$WORK/pg-libpq.log" make -C src/interfaces/libpq -j"$JOBS" \
		NO_GENERATED_HEADERS=1 all-static-lib install-lib-static
	mkdir -p "$DEPS/include/postgresql/internal"
	for header in libpq-fe.h libpq-events.h; do
		install -m 644 "src/interfaces/libpq/$header" "$DEPS/include/"
	done
	for header in libpq-int.h fe-auth-sasl.h pqexpbuffer.h; do
		install -m 644 "src/interfaces/libpq/$header" "$DEPS/include/postgresql/internal/"
	done
	# Static only: with libpq.so gone, -lpq reaches the script below.
	rm -f "$DEPS"/lib/libpq.so*
	# psycopg links -lpq alone, but a static libpq also needs PostgreSQL's
	# common and port libraries and OpenSSL: a linker script by libpq.so's
	# name hands lld all of them (as glibc's libc.so does).
	cat > "$DEPS/lib/libpq.so" <<-LDSCRIPT
	/* installer/cross/server-deps.sh: the static libpq and what it needs. */
	GROUP ( $DEPS/lib/libpq.a $DEPS/lib/libpgcommon_shlib.a $DEPS/lib/libpgport_shlib.a $DEPS/lib/libssl.a $DEPS/lib/libcrypto.a )
	LDSCRIPT
	# psycopg's build asks pg_config, which the target's build cannot run
	# here: a build-machine one with the answers it reads.
	mkdir -p "$DEPS/host-bin"
	cat > "$DEPS/host-bin/pg_config" <<-PGCONFIG
	#!/bin/sh
	# installer/cross/server-deps.sh: pg_config for the cross build of psycopg.
	for arg in "\$@"; do
		case "\$arg" in
			--version) echo "PostgreSQL $PG_VERSION" ;;
			--includedir) echo "$DEPS/include" ;;
			--includedir-server) echo "$DEPS/include/postgresql/server" ;;
			--libdir) echo "$DEPS/lib" ;;
			--bindir) echo "$DEPS/host-bin" ;;
			--ldflags | --ldflags_sl | --cflags | --cppflags | --libs) echo "" ;;
			*) echo "pg_config (cross): \$arg is not answered" >&2; exit 1 ;;
		esac
	done
	PGCONFIG
	chmod +x "$DEPS/host-bin/pg_config"
	for lib in libjpeg.a libcares.a libpq.a libpgcommon_shlib.a libpgport_shlib.a; do
		[ -s "$DEPS/lib/$lib" ] || die "$lib was not built"
	done
}

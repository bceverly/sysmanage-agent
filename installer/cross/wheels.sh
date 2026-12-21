# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Steps "rust", "crossenv" and "wheels" of installer/cross/build.sh: every
# requirement built from source for the target with crossenv, Rust ones
# (cryptography, bcrypt) with the pinned nightly.  Sourced; needs lib.sh's
# cross_init and the earlier steps.
# Same file in sysmanage and sysmanage-agent.

# The optional C accelerators these ship besides their pure-Python wheels
# (decided 2026-12-15: shipped).  pip on the BSDs takes the pure
# py3-none-any wheels, so a native build-runtime.sh run has none of them;
# here they are built from source.
SPEEDUPS=websockets,aiohttp,sqlalchemy,frozenlist,multidict,propcache,yarl

# The Rust environment: the pinned nightly; -Zbuild-std for tier-3 targets
# (no prebuilt std); cargo, cc-rs and openssl-sys pointed at the wrappers.
# No RUSTFLAGS: each target's own default CPU is the baseline (rv64gc for
# riscv64gc-*), and anything raising it is refused.
cross_rust_env() {
	case "${RUSTFLAGS:-}${CARGO_ENCODED_RUSTFLAGS:-}" in
		*target-cpu* | *target-feature*) die "RUSTFLAGS must not change the CPU baseline" ;;
	esac
	unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
	PATH="$HOME/.cargo/bin:$TOOLS:$PATH"
	# shellcheck disable=SC2153  # RUST_TOOLCHAIN is in installer/cross/pins
	RUSTUP_TOOLCHAIN=$RUST_TOOLCHAIN
	CARGO_BUILD_TARGET=$RUST_TARGET
	export PATH RUSTUP_TOOLCHAIN CARGO_BUILD_TARGET
	if [ "$RUST_STD" = build-std ]; then
		CARGO_UNSTABLE_BUILD_STD=std,panic_abort
		export CARGO_UNSTABLE_BUILD_STD
	else
		unset CARGO_UNSTABLE_BUILD_STD
	fi
	upper=$(echo "$RUST_TARGET" | tr '[:lower:]-' '[:upper:]_')
	lower=$(echo "$RUST_TARGET" | tr '-' '_')
	eval "CARGO_TARGET_${upper}_LINKER=\$CROSS_CC; export CARGO_TARGET_${upper}_LINKER"
	eval "CC_${lower}=\$CROSS_CC CXX_${lower}=\$CROSS_CXX AR_${lower}=\$LLVM_BIN/llvm-ar"
	eval "export CC_${lower} CXX_${lower} AR_${lower}"
	CARGO_TARGET_DIR=$LEGDIR/cargo
	export CARGO_TARGET_DIR
}

# rust: install the pinned toolchain (rustup verifies its downloads), then
# build a cdylib (what a pyo3 extension is) and a program as a check.
cross_rust() {
	PATH="$HOME/.cargo/bin:$PATH"
	command -v rustup >/dev/null 2>&1 || die "no rustup (https://rustup.rs)"
	rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --component rust-src >&2
	if [ "$RUST_STD" = prebuilt ]; then
		rustup target add --toolchain "$RUST_TOOLCHAIN" "$RUST_TARGET" >&2
	fi
	cross_rust_env
	isa_rust_gate
	dir=$WORK/rust-hello
	rm -rf "$dir"
	mkdir -p "$dir/src"
	printf '[package]\nname = "hello"\nversion = "0.1.0"\nedition = "2021"\n[lib]\ncrate-type = ["cdylib"]\npath = "src/lib.rs"\n[[bin]]\nname = "hello"\npath = "src/main.rs"\n' > "$dir/Cargo.toml"
	echo '#[no_mangle] pub extern "C" fn answer() -> u64 { std::env::args().count() as u64 + 41 }' > "$dir/src/lib.rs"
	echo 'fn main() { println!("hello {}", std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)); }' > "$dir/src/main.rs"
	(
		cd "$dir" || exit 1
		CARGO_TARGET_DIR=$dir/target
		export CARGO_TARGET_DIR
		cross_logged "$WORK/rust-hello.log" cargo build --release
	)
	file "$dir/target/$RUST_TARGET/release/hello" "$dir/target/$RUST_TARGET/release/libhello.so" >&2
}

# cross_pip_checked DIR REQUIREMENTS PIP...: the files REQUIREMENTS pins,
# downloaded by PIP (a pip command and its general options) into DIR, each
# checked against BOTH its SHA-256 and its SHA-512 (pip_digests.py; pip's
# own --require-hashes takes either one), then installed from DIR only.
# Options of the download and install commands both go in the environment
# (PIP_ONLY_BINARY, PIP_NO_DEPS): pip takes them only after the command.
cross_pip_checked() {
	dir=$1
	req=$2
	shift 2
	rm -rf "$dir"
	mkdir -p "$dir"
	"$@" download --require-hashes -d "$dir" -r "$req" >&2 || die "cannot download what $req pins"
	# The build machine's CPython (the buildpy step's): once crossenv is
	# activated, python3 on PATH is the TARGET's, whose hashlib cannot load.
	"$BUILDPY/bin/python$PY_XY" -I "$CROSS_DIR/pip_digests.py" check "$req" "$dir" ||
		die "a file $req pins is not the pinned one (above); refusing it"
	"$@" install --require-hashes --no-index --find-links "$dir" -r "$req" >&2
}

# crossenv: a virtual environment whose pip builds for the target, over the
# staged target CPython.  crossenv itself from tools.txt (both digests).
cross_crossenv() {
	bpy=$BUILDPY/bin/python$PY_XY
	if [ ! -x "$TOOLVENV/bin/python" ] || ! cmp -s "$CROSS_DIR/tools.txt" "$TOOLVENV/tools.txt"; then
		rm -rf "$TOOLVENV"
		"$bpy" -m venv "$TOOLVENV"
		PIP_ONLY_BINARY=:all: cross_pip_checked "$CROSS_CACHE/tools-dl" "$CROSS_DIR/tools.txt" \
			"$TOOLVENV/bin/python" -m pip --disable-pip-version-check -q
		cp "$CROSS_DIR/tools.txt" "$TOOLVENV/tools.txt"
	fi
	rm -rf "$XENV"
	# No --sysroot: crossenv turns it into CPATH / LIBRARY_PATH, which the
	# build machine's gcc also reads, so every Rust build script and
	# proc-macro linked against the BSD's libc ("cannot open /lib/libc.so.7").
	# The wrappers carry --sysroot themselves.
	# The target's own uname, as a native build there sees it.  crossenv
	# makes one up for a BSD: sysname "Freebsd14" (from sys.platform), the
	# triple's processor as the machine ("ppc64le", where FreeBSD's uname -m
	# says "powerpc": greenlet then added GCC's -fno-tree-dominator-opts,
	# which clang refuses) and no release.  Requirement markers and every
	# setup.py that asks platform.machine() must see what they see natively.
	case "$CROSS_OS:$CROSS_ARCH" in
		freebsd:aarch64) uname_m=arm64 ;;
		freebsd:riscv64 | netbsd:riscv64) uname_m=riscv ;;
		freebsd:powerpc64le) uname_m=powerpc ;;
		netbsd:aarch64) uname_m=evbarm ;;
		*) die "no uname -m known for $CROSS_OS $CROSS_ARCH" ;;
	esac
	case "$CROSS_OS" in
		freebsd) uname_s=FreeBSD uname_r=$CROSS_RELEASE-RELEASE ;;
		netbsd) uname_s=NetBSD uname_r=$CROSS_RELEASE ;;
	esac
	"$TOOLVENV/bin/python" -m crossenv --cc "$CROSS_CC" --cxx "$CROSS_CXX" --ar "$LLVM_BIN/llvm-ar" \
		--machine "$uname_m" "$STAGE$PREFIX/bin/python$PY_XY" "$XENV" >&2
	"$TOOLVENV/bin/python" -I - "$XENV/lib" "$uname_s" "$uname_r" "$uname_m" "$CROSS_ARCH" <<-'UNAME'
	import re, sys
	from pathlib import Path
	lib, system, release, machine, processor = sys.argv[1:]
	# crossenv's two uname patches: os.uname() (sysname, nodename, release,
	# version, machine) and platform.uname() (... machine, processor).
	for name, fields in (("os-patch.py", 5), ("platform-patch.py", 6)):
	    path = Path(lib) / name
	    text = path.read_text()
	    want = [system, "build", release, "", machine, processor][:fields]
	    new, count = re.subn(
	        r"(_uname_result = [\w.]+\(\n(?:\s*\(\n)?)((?:\s*(?:'[^']*'|\"[^\"]*\"),\n){%d})" % fields,
	        lambda m: m.group(1) + "".join("        %r,\n" % v for v in want),
	        text,
	    )
	    if count != 1:
	        sys.exit("installer/cross: crossenv's %s is not laid out as expected" % name)
	    path.write_text(new)
	UNAME
	"$XENV/cross/bin/python" -c 'import sys, sysconfig; print(sys.platform, sysconfig.get_platform())' >&2
}

# cross_relock: each requirement build.sh listed in relock.txt, from its PyPI
# source with the crates of RELOCK_CRATES (pins) moved in its Cargo.lock,
# into $LEGDIR/relock/NAME, where build.sh pointed its line.  A project's
# lock can name crates too old for a tier-3 target (watchfiles 1.1.0: libc
# 0.2.169 and mio 1.0.3 on NetBSD riscv64), and Cargo moves a locked crate
# only by `cargo update`.  Each crate is fetched and checked against both of
# its digests here, and the new lock must name it with the same SHA-256, so
# Cargo builds exactly the bytes checked.
# shellcheck disable=SC2154  # crate_* are assigned by eval from pins
cross_relock() {
	rm -rf "$LEGDIR/relock"
	[ -s "$LEGDIR/relock.txt" ] || return 0
	mkdir -p "$LEGDIR/relock/sdist"
	for crate in $RELOCK_CRATES; do
		crate_var=$(echo "$crate" | tr 'a-z-' 'A-Z_')_CRATE
		eval "crate_url=\$${crate_var}_URL crate_sha256=\$${crate_var}_SHA256 crate_sha512=\$${crate_var}_SHA512"
		cross_fetch "$crate_url" "$DL/$(basename "$crate_url")" "$crate_sha256" "$crate_sha512"
	done
	while read -r spec; do
		relock_name=$(echo "${spec%%==*}" | tr 'A-Z_.' 'a-z--')
		relock_dir=$LEGDIR/relock/$relock_name
		# From PIPSRC only: the source build.sh fetched and held to both digests.
		build-pip --disable-pip-version-check -q download --no-deps --no-build-isolation \
			--no-index --find-links "$PIPSRC" \
			--no-binary :all: -d "$LEGDIR/relock/sdist" "$spec" ||
			die "could not download the source of $spec"
		relock_sdist=$(find "$LEGDIR/relock/sdist" -maxdepth 1 \
			-iname "$(echo "${spec%%==*}" | tr -- '-.' '__')-*.tar.gz" | head -1)
		[ -n "$relock_sdist" ] || die "no source archive for $spec in $LEGDIR/relock/sdist"
		mkdir -p "$relock_dir"
		tar -xzf "$relock_sdist" -C "$relock_dir" --strip-components=1
		for crate in $RELOCK_CRATES; do
			crate_var=$(echo "$crate" | tr 'a-z-' 'A-Z_')_CRATE
			eval "crate_version=\$${crate_var}_VERSION crate_sha256=\$${crate_var}_SHA256"
			grep -q "^name = \"$crate\"$" "$relock_dir/Cargo.lock" || continue
			(cd "$relock_dir" && cargo update -q -p "$crate" --precise "$crate_version") ||
				die "$spec: cargo update of $crate to $crate_version failed"
			locked=$(awk -v c="$crate" -v v="$crate_version" '
				$0 == "name = \"" c "\"" { inside = 1; next }
				inside && /^version = / { ok = ($0 == "version = \"" v "\"") }
				inside && /^checksum = / { gsub(/"/, "", $3); print (ok ? $3 : "wrong-version"); inside = 0 }' \
				"$relock_dir/Cargo.lock")
			[ "$locked" = "$crate_sha256" ] ||
				die "$spec: Cargo.lock's $crate is not $crate_version with SHA-256 $crate_sha256 ($locked)"
			echo "$spec: Cargo.lock moved to $crate $crate_version" >&2
		done
	done < "$LEGDIR/relock.txt"
}

# cross_server_env: the server's build settings for its extras, exported
# (crossenv activated).  cross_wheels builds with them and the parity
# step resolves with them: pip asks the same build hooks for metadata.
cross_server_env() {
	[ "$PRODUCT" = server ] || return 0
	# The server's extras (server-deps.sh built the libraries), with the
	# same choices as build-runtime.sh: grpcio on our OpenSSL 3.5 (its
	# BoringSSL's headers clash) and on our c-ares (its own has no NetBSD
	# configuration); no inotify for gevent's libev, which would include
	# the Linux-only <sys/statfs.h>; pg_config answering for psycopg.
	# argon2-cffi-bindings builds with scikit-build-core, i.e. CMake: our
	# pinned CMake and Ninja (tools.txt) beside pg_config, and the target
	# toolchain (CMake reads CMAKE_TOOLCHAIN_FILE from the environment),
	# without which it compiles argon2's x86 SSE2 code for this machine's
	# processor.  SSE2 is refused outright as well.
	ln -sf "$TOOLVENV/bin/cmake" "$TOOLVENV/bin/ninja" "$DEPS/host-bin/"
	CMAKE_TOOLCHAIN_FILE=$WORK/toolchain.cmake
	ARGON2_CFFI_USE_SSE2=0
	# CMake will not ask a cross build's Python interpreter anything
	# without an emulator to run it (CMP0190).  crossenv's interpreter
	# runs here and answers for the target already: a pass-through.
	SKBUILD_CMAKE_DEFINE="Python_CROSSCOMPILING_EMULATOR=/usr/bin/env"
	# Pillow looks for its libraries in its own list of directories,
	# never the sysroot: zlib from the release's base system, libjpeg
	# from server-deps.sh.
	ZLIB_ROOT=$SYSROOT/usr
	JPEG_ROOT=$DEPS
	PATH="$DEPS/host-bin:$PATH"
	# gevent's resolver on our static c-ares, not the copy gevent embeds:
	# that one is compiled into the module itself, so --exclude-libs
	# cannot hide it and the server would export a second c-ares
	# beside grpcio's (assemble.sh refuses that).
	GEVENTSETUP_EMBED_CARES=0
	CPPFLAGS="${CPPFLAGS:-} -DEV_USE_INOTIFY=0"
	GRPC_PYTHON_BUILD_SYSTEM_OPENSSL=1
	GRPC_PYTHON_BUILD_SYSTEM_CARES=1
	GRPC_PYTHON_BUILD_EXT_COMPILER_JOBS=$JOBS
	# grpcio's setup.py sets its compiler and linker flags for Linux, macOS
	# and Windows only: none at all for a BSD.  Its Linux ones, said here
	# (as build-runtime.sh does on NetBSD), and -g0, which CFLAGS never
	# reaches on grpcio's C++ lines (cygrpc.cpp alone is 8.7 MB).
	GRPC_PYTHON_CFLAGS="-std=c++17 -fvisibility=hidden -fno-wrapv -fno-exceptions -g0"
	GRPC_PYTHON_LDFLAGS="-lpthread"
	# gevent runs its bundled libev's and c-ares' configure with no
	# --host (`sh ./configure -C`), which would configure them for this
	# Linux machine (epoll, inotify).  autoconf reads CONFIG_SITE before
	# it settles the host and compiler: this one names the target, so
	# both are configured for the BSD and its sysroot, and no test
	# program is run.
	cat > "$LEGDIR/config.site-server" <<-SITE
	# installer/cross/wheels.sh: autoconf projects built inside a wheel.
	cross_compiling=yes
	host_alias=$TRIPLE
	build_alias=$BUILD_TRIPLE
	CC='$CROSS_CC'
	CXX='$CROSS_CXX'
	SITE
	CONFIG_SITE=$LEGDIR/config.site-server
	export PATH CPPFLAGS GRPC_PYTHON_BUILD_SYSTEM_OPENSSL GRPC_PYTHON_BUILD_SYSTEM_CARES \
		GRPC_PYTHON_BUILD_EXT_COMPILER_JOBS CONFIG_SITE CMAKE_TOOLCHAIN_FILE ARGON2_CFFI_USE_SSE2 \
		SKBUILD_CMAKE_DEFINE ZLIB_ROOT JPEG_ROOT GEVENTSETUP_EMBED_CARES \
		GRPC_PYTHON_CFLAGS GRPC_PYTHON_LDFLAGS
}

# wheels REQUIREMENTS_ARGS...: every requirement (and the pip extras) built
# from source for the target into $WHEELS, with the build backends
# installed as build-machine packages and --no-build-isolation.
cross_wheels() {
	cross_rust_env
	# Cargo's target directory starts empty too: Cargo does not see a change
	# to the linker wrapper's flags, so a rerun relinked nothing and kept an
	# earlier run's objects (bcrypt with lld's four segments on NetBSD after
	# lib.sh gained its two-segment flags, 2026-12-16).
	rm -rf "$WHEELS" "$LEGDIR/tmp" "$LEGDIR/cargo"
	mkdir -p "$WHEELS" "$LEGDIR/tmp"
	TMPDIR=$LEGDIR/tmp
	export TMPDIR
	# shellcheck disable=SC1091  # crossenv's, made by the crossenv step
	. "$XENV/bin/activate"
	# Build-machine tools pip installed (maturin, cython): after cross/bin.
	PATH="$PATH:$XENV/build/bin"
	PKG_CONFIG_LIBDIR="$DEPS/lib/pkgconfig"
	PKG_CONFIG_PATH=
	CFLAGS="-g0"
	CPPFLAGS="-I$DEPS/include"
	LDFLAGS="-L$DEPS/lib $EXCLUDE_LIBS"
	# openssl-sys: our static OpenSSL 3.5, as build-runtime.sh; pyo3: cross.
	OPENSSL_DIR=$DEPS
	OPENSSL_STATIC=1
	OPENSSL_NO_VENDOR=1
	PYO3_CROSS=1
	PYO3_CROSS_PYTHON_VERSION=$PY_XY
	PYO3_CROSS_LIB_DIR=$STAGE$PREFIX/lib/python$PY_XY
	# PyYAML silently drops its C extension when libyaml is missing.
	PYYAML_FORCE_LIBYAML=1
	MAKEFLAGS="-j$JOBS"
	CMAKE_BUILD_PARALLEL_LEVEL=$JOBS
	export PATH PKG_CONFIG_LIBDIR PKG_CONFIG_PATH CFLAGS CPPFLAGS LDFLAGS OPENSSL_DIR OPENSSL_STATIC \
		OPENSSL_NO_VENDOR PYO3_CROSS PYO3_CROSS_PYTHON_VERSION PYO3_CROSS_LIB_DIR PYYAML_FORCE_LIBYAML \
		MAKEFLAGS CMAKE_BUILD_PARALLEL_LEVEL
	cross_server_env
	say "Build backends"
	cross_pip_checked "$LEGDIR/pip-build" "$CROSS_DIR/build-backends.txt" \
		build-pip --disable-pip-version-check -q
	PIP_ONLY_BINARY=:all: PIP_NO_DEPS=1 cross_pip_checked "$LEGDIR/pip-cross" \
		"$CROSS_DIR/cross-backends.txt" cross-pip --disable-pip-version-check -q
	cross_relock
	say "Requirements for $TRIPLE"
	cross_logged "$WORK/wheels.log" cross-pip --disable-pip-version-check --no-cache-dir wheel \
		--no-build-isolation --no-binary "$SPEEDUPS" -w "$WHEELS" "$@"
	# maturin names the platform from the BUILD machine's uname when cross
	# compiling to a BSD (cryptography-...-freebsd_7_0_0_34_generic_riscv.whl,
	# 7.0.0-34-generic being the Linux kernel): retag every wheel to the target
	# Python's own tag so pip installs it.  The content is unaffected.
	tag=$(cross-python -c 'import sysconfig; print(sysconfig.get_platform().replace("-", "_").replace(".", "_"))')
	for whl in "$WHEELS"/*.whl; do
		case "$whl" in *-none-any.whl | *"$tag".whl) continue ;; esac
		build-python -m wheel tags --remove --platform-tag "$tag" "$whl" >/dev/null
		echo "retagged $(basename "$whl") -> $tag" >&2
	done
	deactivate
	ls "$WHEELS" >&2
}

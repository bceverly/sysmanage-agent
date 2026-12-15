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
	"$TOOLVENV/bin/python" -m crossenv --cc "$CROSS_CC" --cxx "$CROSS_CXX" --ar "$LLVM_BIN/llvm-ar" \
		"$STAGE$PREFIX/bin/python$PY_XY" "$XENV" >&2
	"$XENV/cross/bin/python" -c 'import sys, sysconfig; print(sys.platform, sysconfig.get_platform())' >&2
}

# wheels REQUIREMENTS_ARGS...: every requirement (and the pip extras) built
# from source for the target into $WHEELS, with the build backends
# installed as build-machine packages and --no-build-isolation.
cross_wheels() {
	cross_rust_env
	rm -rf "$WHEELS" "$LEGDIR/tmp"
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
	say "Build backends"
	cross_pip_checked "$LEGDIR/pip-build" "$CROSS_DIR/build-backends.txt" \
		build-pip --disable-pip-version-check -q
	PIP_ONLY_BINARY=:all: PIP_NO_DEPS=1 cross_pip_checked "$LEGDIR/pip-cross" \
		"$CROSS_DIR/cross-backends.txt" cross-pip --disable-pip-version-check -q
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

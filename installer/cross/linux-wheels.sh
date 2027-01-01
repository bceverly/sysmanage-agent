#!/bin/sh
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Cross-build the wheels of a Linux processor the release used to build
# under QEMU (ROADMAP 28.37): riscv64, ppc64le and s390x, glibc (the
# Launchpad and OBS wheel sets, riscv64-wheels.yml) and Alpine's musl (the
# apks).  On an x86_64 machine, with crossenv over the TARGET's own Python
# and the build machine's clang + lld (installer/cross/linux-toolchain.sh)
# against the release's own packages (installer/cross/linux-sysroot.sh);
# Rust with the target's prebuilt standard library.  Nothing runs under
# emulation; installer/cross/smoke-wheels.sh then imports every compiled
# module on the target, emulated.
#
#   sh installer/cross/linux-wheels.sh LIBC ARCH SYSROOT.tar.gz PYTHON OUTDIR PIP-ARGS...
#   sh installer/cross/linux-wheels.sh packages DISTRO
#
#   LIBC      gnu or musl
#   ARCH      riscv64, ppc64le, s390x (x86_64 and aarch64 for a test)
#   SYSROOT   linux-sysroot.sh's archive, made with the packages
#             `linux-wheels.sh packages DISTRO` lists (and, for the
#             release's own Python, that Python's -dev package)
#   PYTHON    the Python the wheels are for: the python-build-standalone
#             archive for ARCH that the package bundles (the pinned Python),
#             or "sysroot" for the release's own python3.X in SYSROOT
#   OUTDIR    receives every wheel: PyPI's where one fits the release
#             (manylinux / musllinux up to its C library), the rest
#             compiled here
#   PIP-ARGS  what `pip wheel` builds, e.g. --require-hashes -r LOCK
#
#   packages DISTRO  prints the release packages (ubuntu, leap, alpine) the
#                    sysroot needs for this repository's wheels
#
# BUILD_PYTHON (default python3) runs crossenv: a CPython of the same X.Y
# for the build machine (the pinned Python's x86_64 build for a pinned
# target).  Build tools come from requirements-lock-build.txt (pip
# --require-hashes) and crossenv from tools.txt (both digests).  Refuses a
# compiled module that is not for ARCH, needs a library the release does
# not have, or (riscv64) holds an instruction past rv64gc.  Work files go
# under CROSS_CACHE (default ~/.cache/sysmanage-cross).  Same file in
# sysmanage and sysmanage-agent.

set -eu

CROSS_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$CROSS_DIR/../.." && pwd)
say() { printf '\n==> %s\n' "$*" >&2; }
die() { echo "linux-wheels.sh: $*" >&2; exit 1; }
if [ -d "$REPO/src/sysmanage_agent" ]; then PRODUCT=agent; else PRODUCT=server; fi

# The release packages each product's wheels link (their headers and
# libraries, from the release itself), by distribution.  The server's are
# what the emulated builds installed; Alpine builds only what PyPI has no
# musllinux wheel for, with the C library alone (APKBUILD).
packages() {
	case "$PRODUCT:$1" in
		server:ubuntu)
			echo "libffi-dev libssl-dev libyaml-dev libpq-dev libjpeg-dev zlib1g-dev libxml2-dev" \
				"libxslt1-dev libxmlsec1-dev libfreetype-dev" ;;
		# libtool: libltdl, which xmlsec links on Leap; libjpeg8-devel by
		# name (for pkgconfig(libjpeg) zypper took libjpeg62-devel).
		server:leap)
			echo "libtool pkgconfig(libffi) pkgconfig(openssl) pkgconfig(yaml-0.1) pkgconfig(libpq)" \
				"libjpeg8-devel pkgconfig(zlib) pkgconfig(libxml-2.0) pkgconfig(libxslt)" \
				"pkgconfig(xmlsec1) pkgconfig(xmlsec1-openssl) pkgconfig(freetype2)" ;;
		agent:ubuntu) echo "libffi-dev libssl-dev libyaml-dev" ;;
		*:alpine) echo "python3-dev" ;;
		*) die "no package list for $PRODUCT on $1" ;;
	esac
}
if [ "${1:-}" = packages ]; then
	[ $# -eq 2 ] || die "usage: linux-wheels.sh packages DISTRO"
	packages "$2"
	exit 0
fi

[ $# -ge 6 ] || { sed -n '5,42p' "$0" >&2; exit 2; }
LIBC=$1
ARCH=$2
SYSROOT_TAR=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
PYTHON=$4
case "$PYTHON" in sysroot) ;; *) PYTHON=$(cd "$(dirname "$4")" && pwd)/$(basename "$4") ;; esac
mkdir -p "$5"
OUTDIR=$(cd "$5" && pwd)
shift 5
BUILD_PYTHON=${BUILD_PYTHON:-python3}
# shellcheck source=installer/cross/linux-toolchain.sh
. "$CROSS_DIR/linux-toolchain.sh"
# shellcheck source=installer/cross/pins
. "$CROSS_DIR/pins"

CROSS_CACHE=${CROSS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/sysmanage-cross}
W=$CROSS_CACHE/wheels-$PRODUCT-$LIBC-$ARCH
rm -rf "$W"
mkdir -p "$W/tmp"
logged() {
	log=$1
	shift
	"$@" > "$log" 2>&1 || { tail -60 "$log" >&2; die "failed: $* (log: $log)"; }
}
linux_cross_init "$LIBC" "$ARCH" "$SYSROOT_TAR" "$W"

say "The target's Python"
if [ "$PYTHON" = sysroot ]; then
	HOST_PY=$(find "$SYSROOT/usr/bin" -maxdepth 1 -name 'python3.[0-9]*' ! -name '*-config' -type f | sort | tail -1)
	[ -n "$HOST_PY" ] || die "$SYSROOT_TAR has no python3.X (add the release's Python -dev package)"
	PY_LIB=$(dirname "$(find "$SYSROOT/usr/lib" -maxdepth 3 -name '_sysconfigdata_*.py' | head -1)")
	PY_HOME=$SYSROOT/usr
else
	mkdir -p "$W/target-python"
	tar -xzf "$PYTHON" -C "$W/target-python"
	HOST_PY=$(find "$W/target-python/python/bin" -maxdepth 1 -name 'python3.[0-9]*' ! -name '*-config' | sort | head -1)
	[ -n "$HOST_PY" ] || die "$PYTHON is not a python-build-standalone archive"
	PY_LIB=$(dirname "$(find "$W/target-python/python/lib" -maxdepth 2 -name '_sysconfigdata_*.py' | head -1)")
	PY_HOME=$W/target-python/python
fi
linux_cross_check_elf "$HOST_PY" "*" || die "$HOST_PY is not a Python for $ARCH"
PY_XY=${HOST_PY##*python}
[ "$("$BUILD_PYTHON" -c 'import sys; print("%d.%d" % sys.version_info[:2])')" = "$PY_XY" ] ||
	die "BUILD_PYTHON ($BUILD_PYTHON) is not Python $PY_XY, the target's"
echo "  $HOST_PY (Python $PY_XY, $PY_LIB)" >&2

# The platform tags of the target, as pip there would list them: its own
# linux_ARCH, and PyPI's binary wheels up to the release's C library
# (crossenv takes the list as given, so every tag is named).
TAGS="--platform-tag linux_$MACHINE"
if [ "$LIBC" = gnu ]; then
	libc=$(find "$SYSROOT/usr/lib" "$SYSROOT/usr/lib64" "$SYSROOT/lib" -name 'libc.so.6' 2>/dev/null | head -1)
	minor=$("$LLVM_BIN/llvm-readelf" -V "$libc" | grep -o 'GLIBC_2\.[0-9]*' | sed 's/GLIBC_2\.//' | sort -n | tail -1)
	[ -n "$minor" ] || die "cannot tell the glibc version of $libc"
	TAGS="$TAGS --platform-tag manylinux2014_$MACHINE"
	n=17
	while [ "$n" -le "$minor" ]; do
		TAGS="$TAGS --platform-tag manylinux_2_${n}_$MACHINE"
		n=$((n + 1))
	done
	echo "  glibc 2.$minor: PyPI wheels up to manylinux_2_$minor" >&2
else
	for n in 0 1 2; do
		TAGS="$TAGS --platform-tag musllinux_1_${n}_$MACHINE"
	done
fi

say "crossenv"
# tools.txt, every file held to both digests, then installed offline.
logged "$W/build-python.log" "$BUILD_PYTHON" -m venv "$W/tools"
logged "$W/tools-download.log" "$W/tools/bin/python" -m pip --disable-pip-version-check download \
	--only-binary :all: --require-hashes -d "$W/tools-dl" -r "$CROSS_DIR/tools.txt"
"$W/tools/bin/python" -I "$CROSS_DIR/pip_digests.py" check "$CROSS_DIR/tools.txt" "$W/tools-dl" ||
	die "a file tools.txt pins is not the pinned one (above)"
logged "$W/tools-install.log" "$W/tools/bin/python" -m pip --disable-pip-version-check install \
	--require-hashes --no-index --find-links "$W/tools-dl" -r "$CROSS_DIR/tools.txt"
XENV=$W/xenv
# shellcheck disable=SC2086  # TAGS is a word list
logged "$W/crossenv.log" "$W/tools/bin/python" -m crossenv --cc "$CROSS_CC" --cxx "$CROSS_CXX" \
	--ar "$TOOLS/$TRIPLE-ar" $TAGS "$HOST_PY" "$XENV"
"$XENV/cross/bin/python" -c 'import sys, sysconfig; print(" ", sys.platform, sysconfig.get_platform(), sysconfig.get_config_var("EXT_SUFFIX"))' >&2
# pip at its pinned version and digest on both sides; the build tools on
# the build side only (cross-python imports them from there): build
# isolation would fetch them for the TARGET (maturin, cmake and ninja are
# programs), so every sdist builds with --no-build-isolation against
# requirements-lock-build.txt.
logged "$W/pip.log" "$XENV/bin/build-pip" --disable-pip-version-check install --require-hashes \
	-r "$REPO/requirements-lock-pip.txt"
logged "$W/pip-cross.log" "$XENV/bin/cross-pip" --disable-pip-version-check install --require-hashes \
	-r "$REPO/requirements-lock-pip.txt"
logged "$W/build-tools.log" "$XENV/bin/build-pip" --disable-pip-version-check install --only-binary :all: \
	--require-hashes -r "$REPO/requirements-lock-build.txt"

say "Rust $RUST_TOOLCHAIN for $ARCH"
case "$LIBC:$ARCH" in
	gnu:riscv64) RUST_TARGET=riscv64gc-unknown-linux-gnu ;;
	gnu:ppc64le) RUST_TARGET=powerpc64le-unknown-linux-gnu ;;
	gnu:s390x) RUST_TARGET=s390x-unknown-linux-gnu ;;
	musl:riscv64) RUST_TARGET=riscv64gc-unknown-linux-musl ;;
	musl:ppc64le) RUST_TARGET=powerpc64le-unknown-linux-musl ;;
	musl:s390x) RUST_TARGET=s390x-unknown-linux-musl ;;
	*:x86_64 | *:aarch64) RUST_TARGET=$ARCH-unknown-linux-$LIBC ;;
esac
PATH="$HOME/.cargo/bin:$PATH"
command -v rustup >/dev/null 2>&1 || die "no rustup (https://rustup.rs)"
logged "$W/rustup.log" rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --component rust-src
RUSTUP_TOOLCHAIN=$RUST_TOOLCHAIN
export RUSTUP_TOOLCHAIN
# s390x musl is a tier-3 target: no prebuilt standard library.
if [ "$RUST_TARGET" = s390x-unknown-linux-musl ]; then
	CARGO_UNSTABLE_BUILD_STD=std,panic_abort
	export CARGO_UNSTABLE_BUILD_STD
else
	logged "$W/rustup-target.log" rustup target add --toolchain "$RUST_TOOLCHAIN" "$RUST_TARGET"
fi
# The baseline is each target's default CPU (rv64gc, POWER8, z10): nothing
# may raise it.
case "${RUSTFLAGS:-}${CARGO_ENCODED_RUSTFLAGS:-}" in
	*target-cpu* | *target-feature*) die "RUSTFLAGS must not change the CPU baseline" ;;
esac
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
rust_features=$(rustc --print cfg --target "$RUST_TARGET" | sed -n 's/^target_feature="\(.*\)"$/\1/p' | tr '\n' ' ')
case "$ARCH" in
	riscv64) rust_allowed=" a c d f m relax zaamo zalrsc zca zcd zicsr zifencei zmmul " ;;
	ppc64le) rust_allowed=" altivec partword-atomics power8-altivec power8-crypto power8-vector quadword-atomics vsx " ;;
	*) rust_allowed="" ;;
esac
if [ -n "$rust_allowed" ]; then
	for f in $rust_features; do
		# crt-static (the musl targets' static C run-time) is no instruction.
		[ "$f" = crt-static ] && continue
		case "$rust_allowed" in *" $f "*) ;; *) die "ISA gate: rustc targets $RUST_TARGET beyond the baseline: $f" ;; esac
	done
fi
echo "  $RUST_TARGET: $rust_features" >&2
upper=$(echo "$RUST_TARGET" | tr '[:lower:]-' '[:upper:]_')
lower=$(echo "$RUST_TARGET" | tr '-' '_')
CARGO_BUILD_TARGET=$RUST_TARGET
eval "CARGO_TARGET_${upper}_LINKER=\$CROSS_CC; export CARGO_TARGET_${upper}_LINKER"
eval "CC_${lower}=\$CROSS_CC CXX_${lower}=\$CROSS_CXX AR_${lower}=\$TOOLS/\$TRIPLE-ar"
eval "export CC_${lower} CXX_${lower} AR_${lower}"
CARGO_TARGET_DIR=$W/cargo
export CARGO_BUILD_TARGET CARGO_TARGET_DIR

say "Wheels for $TRIPLE ($SYSROOT_RELEASE, Python $PY_XY)"
# pkg-config answers from the release's .pc files only, under the sysroot.
PKG_CONFIG_SYSROOT_DIR=$SYSROOT
PKG_CONFIG_LIBDIR=$SYSROOT/usr/lib/$TRIPLE/pkgconfig:$SYSROOT/usr/lib64/pkgconfig:$SYSROOT/usr/lib/pkgconfig:$SYSROOT/usr/share/pkgconfig
PKG_CONFIG_PATH=
PKG_CONFIG_ALLOW_CROSS=1
# pyo3: the target's interpreter; PyYAML must not drop its C extension;
# Pillow must not add this machine's /usr/include and /usr/lib.
PYO3_CROSS=1
PYO3_CROSS_PYTHON_VERSION=$PY_XY
PYO3_CROSS_LIB_DIR=$PY_LIB
PYYAML_FORCE_LIBYAML=1
# -g0: the extensions otherwise inherit -g from the interpreter.
CFLAGS="-g0"
# CMake projects (argon2-cffi-bindings, through scikit-build-core): the
# target's toolchain, else CMake configures for this machine (argon2 then
# picks its x86 SSE2 code).  CMake will not ask a cross build's Python
# anything without an emulator: crossenv's runs here and answers for the
# target, so a pass-through.
cat > "$W/toolchain.cmake" <<CMAKE
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR $MACHINE)
set(CMAKE_C_COMPILER $CROSS_CC)
set(CMAKE_CXX_COMPILER $CROSS_CXX)
set(CMAKE_AR $TOOLS/$TRIPLE-ar)
set(CMAKE_RANLIB $TOOLS/$TRIPLE-ranlib)
set(CMAKE_SYSROOT $SYSROOT)
set(CMAKE_FIND_ROOT_PATH $SYSROOT $PY_HOME)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
CMAKE
CMAKE_TOOLCHAIN_FILE=$W/toolchain.cmake
SKBUILD_CMAKE_DEFINE="Python_CROSSCOMPILING_EMULATOR=/usr/bin/env"
ARGON2_CFFI_USE_SSE2=0
MAKEFLAGS="-j$JOBS"
CMAKE_BUILD_PARALLEL_LEVEL=$JOBS
GRPC_PYTHON_BUILD_EXT_COMPILER_JOBS=$JOBS
TMPDIR=$W/tmp
export PKG_CONFIG_SYSROOT_DIR PKG_CONFIG_LIBDIR PKG_CONFIG_PATH PKG_CONFIG_ALLOW_CROSS PYO3_CROSS \
	PYO3_CROSS_PYTHON_VERSION PYO3_CROSS_LIB_DIR PYYAML_FORCE_LIBYAML CFLAGS MAKEFLAGS \
	CMAKE_BUILD_PARALLEL_LEVEL GRPC_PYTHON_BUILD_EXT_COMPILER_JOBS TMPDIR CMAKE_TOOLCHAIN_FILE \
	SKBUILD_CMAKE_DEFINE ARGON2_CFFI_USE_SSE2
# Pillow adds this machine's /usr/include and /usr/lib to the target's
# build unless told not to, which only a per-requirement setting can do
# (any other build backend would be handed it too): each requirements
# file is copied with that setting on Pillow's line.
n=0
for arg in "$@"; do
	shift
	if [ "${prev:-}" = -r ]; then
		n=$((n + 1))
		awk '{
			if (tolower($1) ~ /^pillow==/ && $2 == "\\") { print $1 " --config-settings platform-guessing=disable \\"; next }
			print }' "$arg" > "$W/requirements-$n.txt"
		arg=$W/requirements-$n.txt
	fi
	set -- "$@" "$arg"
	prev=$arg
done
# shellcheck disable=SC1091  # crossenv's, made above
. "$XENV/bin/activate"
# The build tools' programs (maturin, cmake, ninja), after cross/bin.
PATH="$PATH:$XENV/build/bin"
# lxml and xmlsec are always compiled here, against the release's libxml2:
# xmlsec refuses an lxml whose libxml2 is not its own ("lxml & xmlsec
# libxml2 library version mismatch"), and PyPI's lxml carries a libxml2 of
# its own (jammy ppc64le smoke test, 2026-12-31).
logged "$W/wheels.log" cross-pip --disable-pip-version-check --no-cache-dir wheel \
	--no-build-isolation --prefer-binary --no-binary lxml,xmlsec -w "$OUTDIR" "$@"
deactivate

say "Checks"
# Every wheel compiled here (its bytes are in no lock: PyPI's are): each
# ELF file for ARCH, needing only libraries of the release, the wheel's
# own, or the C library.
mkdir -p "$W/built"
built=0
for whl in "$OUTDIR"/*.whl; do
	case "$whl" in *-none-any.whl) continue ;; esac
	sum=$(sha256sum "$whl" | cut -d' ' -f1)
	if [ $# -gt 0 ] && grep -rqs "sha256:$sum" "$REPO"/requirements-lock*.txt "$REPO"/installer/alpine/requirements-lock*.txt; then
		continue
	fi
	built=$((built + 1))
	dest=$W/built/$(basename "$whl" .whl)
	mkdir -p "$dest"
	"$W/tools/bin/python" -m zipfile -e "$whl" "$dest"
done
echo "  $built wheels compiled here" >&2
find "$SYSROOT" \( -name '*.so' -o -name '*.so.*' \) -exec basename {} \; | sort -u > "$W/release-libs"
find "$W/built" -name '*.so*' -type f -exec basename {} \; >> "$W/release-libs"
allowed=$(sort -u "$W/release-libs" | tr '\n' ' ')
find "$W/built" -name '*.so*' -type f > "$W/built-modules"
bad=0
while read -r so; do
	linux_cross_check_elf "$so" "$allowed" || bad=1
done < "$W/built-modules"
[ "$bad" = 0 ] || die "a compiled module fails the checks above"
# riscv64: nothing past rv64gc (isa-gate.sh's binary gate), unless the
# release itself is built for more: Ubuntu 25.10 and later require RVA23,
# and the C library's start files and libgcc.a, which every module links
# statically, carry its instructions (__divdc3 in cffi, 2026-12-31).  Our
# own code is still compiled for rv64gc (the compiler gate above).
release_arch=$("$LLVM_BIN/llvm-readelf" -A "$gcc_dir/crtbeginS.o" 2>/dev/null | awk '/TagName: arch/ {getline; print $2; exit}')
if [ "$ARCH" = riscv64 ] && [ "$built" -gt 0 ]; then
	case "$release_arch" in
		*_v[0-9]*)
			echo "ISA gate (binaries): skipped; $SYSROOT_RELEASE itself is built past rv64gc ($release_arch)" >&2 ;;
		*)
			CROSS_ARCH=riscv64
			LEGDIR=$W
			# shellcheck source=installer/cross/isa-gate.sh
			. "$CROSS_DIR/isa-gate.sh"
			isa_binary_gate "$W/built" ;;
	esac
fi
ls "$OUTDIR" >&2

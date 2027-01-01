#!/bin/sh
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# OpenBSD's own clang and lld, built to run on Linux (ROADMAP 28.37).
#
#   sh installer/cross/openbsd-llvm.sh NAME [OUT]
#
# NAME is a release of installer/cross/openbsd-targets (openbsd79,
# openbsd80); OUT (default $CROSS_CACHE/openbsd-llvm-NAME) receives
# bin/clang, bin/clang++, bin/ld.lld and clang's own headers.
# installer/cross/openbsd.sh compiles and links every OpenBSD leg with it.
#
# WHY NOT UPSTREAM'S CLANG
#   OpenBSD builds its packages with the LLVM in its source tree (gnu/llvm),
#   which carries patches upstream does not have: retguard (-fret-protector:
#   every function that saves its return address checks it against a
#   per-function random cookie, __retguard_*, in .openbsd.randomdata, before
#   it returns; arm64, not riscv64), -fwrapv by default, and an lld that
#   writes execute-only text (code pages with no read permission) by default
#   on arm64 and riscv64, which the kernel enforces since 7.3/7.4.  The stock
#   clang/lld of a Linux runner do neither retguard nor riscv64 execute-only.
#
# THE SOURCES (pinned in openbsd-targets, both digests)
#   The release's src.tar.gz: gnu/llvm/{llvm,clang,lld} and libunwind's
#   headers (lld's Mach-O part includes them), and the version its own build
#   records (gnu/usr.bin/clang/include/llvm/Config/llvm-config.h.in).
#   Upstream's llvm-project-V.src.tar.xz of the same version: only cmake/
#   and third-party/, which OpenBSD's tree leaves out (its BSD makefiles
#   need neither); CMake needs them.
#
# OPENBSD-HOSTED DEFAULTS
#   Some of OpenBSD's patches test the machine the compiler RUNS on
#   (#ifdef __OpenBSD__), not the target: on Linux they would fall back to
#   upstream's behavior, and execute-only, -pie, BTI PLT headers, RELRO
#   .got.plt, PT_OPENBSD_RANDOMIZE (7.9's lld), -fwrapv (8.0's clang) and
#   riscv64's -mno-relax would all be lost.  This toolchain only ever
#   targets OpenBSD, so every such test in clang/lib and lld (lld/ELF and
#   two clang driver files, 2026-12-31) also accepts
#   OPENBSD_TARGET_DEFAULTS, which the build defines.  A form of the test
#   this script does not know stops the build (a new OpenBSD release that
#   adds one is looked at, never half-converted).  The __OpenBSD__ tests in
#   the rest of LLVM (llvm/lib/Support ...) are about the build machine
#   itself and stay as they are.
#
# Built with the build machine's clang and lld, CMake and Ninja from
# installer/cross/tools.txt (both digests), Release, no assertions, AArch64
# and RISC-V only.  About an hour on four cores; the release takes it from
# the prebuilt store (.github/workflows/openbsd-llvm.yml).  Nothing runs as
# root.  Same file in sysmanage and sysmanage-agent.

set -eu

CROSS_DIR=$(cd "$(dirname "$0")" && pwd)
# cross_fetch, say, die, cross_llvm_bin.
# shellcheck source=installer/cross/lib.sh
. "$CROSS_DIR/lib.sh"

[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: openbsd-llvm.sh NAME [OUT]"
vars=$(python3 -I "$CROSS_DIR/openbsd_targets.py" toolchain "$1") || exit 2
eval "$vars"
CROSS_CACHE=${CROSS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/sysmanage-cross}
DL=$CROSS_CACHE/dl
OUT=${2:-$CROSS_CACHE/openbsd-llvm-$OBSD_NAME}
WORK=$CROSS_CACHE/openbsd-llvm-work-$OBSD_NAME
LLVM_BIN=$(cross_llvm_bin)
JOBS=${JOBS:-$(nproc)}
# Where OpenBSD-hosted defaults are looked for (see the header); clang's
# definition of the target's __OpenBSD__ macro is no test.
HOSTED="clang/lib lld"
TARGET_MACRO='Builder.defineMacro("__OpenBSD__");'

# What decides the toolchain: its sources and this recipe.
stamp="openbsd-llvm $OBSD_NAME $OBSD_LLVM_VERSION $OBSD_LLVM_SOURCES $(sha256sum "$0" | cut -d' ' -f1)"
if [ "$(cat "$OUT/openbsd-llvm.txt" 2>/dev/null)" = "$stamp" ] && [ -x "$OUT/bin/clang" ]; then
	echo "openbsd-llvm.sh: $OUT is current" >&2
	exit 0
fi

say "OpenBSD $OBSD_RELEASE's LLVM $OBSD_LLVM_VERSION: sources"
mkdir -p "$DL"
tree="" upstream=""
# shellcheck disable=SC2086  # URL SHA256 SHA512 triples
set -- $OBSD_LLVM_SOURCES
while [ $# -ge 3 ]; do
	case "$1" in
		*/src.tar.gz) tree=$DL/openbsd-$OBSD_RELEASE-src.tar.gz; file=$tree ;;
		*) upstream=$DL/$(basename "$1"); file=$upstream ;;
	esac
	cross_fetch "$1" "$file" "$2" "$3"
	shift 3
done
[ -n "$tree" ] && [ -n "$upstream" ] || die "openbsd-targets gave no src.tar.gz or llvm-project for $OBSD_NAME"

rm -rf "$WORK"
mkdir -p "$WORK/unpack" "$WORK/src"
tar -xzf "$tree" -C "$WORK/unpack" gnu/llvm/llvm gnu/llvm/clang gnu/llvm/lld gnu/llvm/libunwind/include \
	gnu/usr.bin/clang/include/llvm/Config/llvm-config.h.in || die "src.tar.gz lacks OpenBSD's LLVM"
recorded=$(sed -n 's/^#define LLVM_VERSION_STRING "\(.*\)"$/\1/p' \
	"$WORK/unpack/gnu/usr.bin/clang/include/llvm/Config/llvm-config.h.in")
[ "$recorded" = "$OBSD_LLVM_VERSION" ] ||
	die "OpenBSD $OBSD_RELEASE builds LLVM $recorded, openbsd-targets pins upstream's $OBSD_LLVM_VERSION"
for part in llvm clang lld; do
	mv "$WORK/unpack/gnu/llvm/$part" "$WORK/src/$part"
done
mkdir -p "$WORK/src/libunwind"
mv "$WORK/unpack/gnu/llvm/libunwind/include" "$WORK/src/libunwind/include"
top=llvm-project-$OBSD_LLVM_VERSION.src
tar -xJf "$upstream" -C "$WORK/src" --strip-components=1 "$top/cmake" "$top/third-party" ||
	die "$upstream lacks cmake/ or third-party/"
rm -rf "$WORK/unpack"
find "$WORK/src" -name CVS -type d -prune -exec rm -rf {} +

say "OpenBSD-hosted defaults (see the header)"
cd "$WORK/src"
# shellcheck disable=SC2086  # HOSTED is a list of paths
files=$(grep -rlF '__OpenBSD__' $HOSTED | while read -r f; do
	grep -F '__OpenBSD__' "$f" | grep -qvF "$TARGET_MACRO" && echo "$f"
done || true)
[ -n "$files" ] || die "no OpenBSD-hosted defaults in $HOSTED: is this OpenBSD's tree?"
for f in $files; do
	unknown=$(grep -nF '__OpenBSD__' "$f" | grep -vF "$TARGET_MACRO" |
		grep -vE ':[[:space:]]*#[[:space:]]*(ifdef __OpenBSD__|ifndef __OpenBSD__|if defined\(__OpenBSD__\))[[:space:]]*$' || true)
	[ -z "$unknown" ] || die "$f: a form of the __OpenBSD__ test this script does not know: $unknown"
	sed -i -E \
		-e 's/^([[:space:]]*)#([[:space:]]*)ifdef __OpenBSD__[[:space:]]*$/\1#\2if defined(__OpenBSD__) || defined(OPENBSD_TARGET_DEFAULTS)/' \
		-e 's/^([[:space:]]*)#([[:space:]]*)if defined\(__OpenBSD__\)[[:space:]]*$/\1#\2if defined(__OpenBSD__) || defined(OPENBSD_TARGET_DEFAULTS)/' \
		-e 's/^([[:space:]]*)#([[:space:]]*)ifndef __OpenBSD__[[:space:]]*$/\1#\2if !defined(__OpenBSD__) \&\& !defined(OPENBSD_TARGET_DEFAULTS)/' \
		"$f"
	echo "  $f: $(grep -c 'OPENBSD_TARGET_DEFAULTS' "$f") test(s)" >&2
done
cd - >/dev/null

say "CMake and Ninja (installer/cross/tools.txt)"
python3 -m venv "$WORK/tools"
"$WORK/tools/bin/python" -m pip --disable-pip-version-check -q download \
	--only-binary :all: --require-hashes -d "$WORK/tools-dl" -r "$CROSS_DIR/tools.txt"
"$WORK/tools/bin/python" -I "$CROSS_DIR/pip_digests.py" check "$CROSS_DIR/tools.txt" "$WORK/tools-dl" ||
	die "a file tools.txt pins is not the pinned one (above)"
"$WORK/tools/bin/python" -m pip --disable-pip-version-check -q install \
	--require-hashes --no-index --find-links "$WORK/tools-dl" -r "$CROSS_DIR/tools.txt"

say "Configure (clang and lld for AArch64 and RISC-V)"
rm -rf "$OUT"
# CLANG_VENDOR: the compiler names itself as the release's does ("OpenBSD
# clang version V" in every object's .comment).  Link jobs capped: each
# clang link takes a few GB.  ARCMT: LLVM 19 refuses it without the static
# analyzer (LLVM 22 has neither option and ignores it).  OPENBSD_LD_IS_LLD:
# 7.9's tree tests it in two CMakeLists (an empty one is a CMake error);
# the build links with lld.
PATH=$WORK/tools/bin:$PATH "$WORK/tools/bin/cmake" -G Ninja -S "$WORK/src/llvm" -B "$WORK/build" \
	-DCMAKE_BUILD_TYPE=Release \
	-DCMAKE_INSTALL_PREFIX="$OUT" \
	-DCMAKE_C_COMPILER="$LLVM_BIN/clang" \
	-DCMAKE_CXX_COMPILER="$LLVM_BIN/clang++" \
	-DCMAKE_C_FLAGS=-DOPENBSD_TARGET_DEFAULTS \
	-DCMAKE_CXX_FLAGS=-DOPENBSD_TARGET_DEFAULTS \
	-DLLVM_USE_LINKER=lld -DOPENBSD_LD_IS_LLD=ON \
	-DLLVM_PARALLEL_LINK_JOBS=2 \
	-DLLVM_ENABLE_PROJECTS="clang;lld" \
	-DLLVM_TARGETS_TO_BUILD="AArch64;RISCV" \
	-DCLANG_VENDOR=OpenBSD \
	-DLLVM_ENABLE_ASSERTIONS=OFF \
	-DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF -DLLVM_INCLUDE_BENCHMARKS=OFF \
	-DLLVM_INCLUDE_DOCS=OFF -DLLVM_BUILD_UTILS=OFF -DLLVM_ENABLE_BINDINGS=OFF \
	-DCLANG_INCLUDE_TESTS=OFF -DCLANG_INCLUDE_DOCS=OFF \
	-DCLANG_ENABLE_STATIC_ANALYZER=OFF -DCLANG_ENABLE_ARCMT=OFF -DCLANG_PLUGIN_SUPPORT=OFF \
	-DLLVM_ENABLE_ZLIB=OFF -DLLVM_ENABLE_ZSTD=OFF -DLLVM_ENABLE_LIBXML2=OFF \
	-DLLVM_ENABLE_LIBEDIT=OFF -DLLVM_ENABLE_LIBPFM=OFF \
	> "$WORK/configure.log" 2>&1 || { tail -40 "$WORK/configure.log" >&2; die "CMake failed (log above)"; }

say "Build and install into $OUT (-j$JOBS)"
PATH=$WORK/tools/bin:$PATH "$WORK/tools/bin/ninja" -C "$WORK/build" -j "$JOBS" \
	install-clang-stripped install-clang-resource-headers-stripped install-lld-stripped \
	> "$WORK/build.log" 2>&1 || { tail -40 "$WORK/build.log" >&2; die "the build failed (log above)"; }

version=$("$OUT/bin/clang" --version | head -1)
case "$version" in
	"OpenBSD clang version $OBSD_LLVM_VERSION"*) ;;
	*) die "built $version, not OpenBSD clang $OBSD_LLVM_VERSION" ;;
esac
[ -x "$OUT/bin/ld.lld" ] && [ -e "$OUT/bin/clang++" ] || die "$OUT lacks ld.lld or clang++"
echo "$stamp" > "$OUT/openbsd-llvm.txt"
rm -rf "$WORK"
echo "openbsd-llvm.sh: $OUT: $version" >&2

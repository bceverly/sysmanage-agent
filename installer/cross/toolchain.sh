#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# The cross toolchain for one BSD leg, for any script that builds C for it
# (installer/cross/build.sh's Python runtime; a cross-built sudo next).  On a
# Linux x86_64 machine with clang, lld and llvm (apt install clang lld llvm),
# no root:
#
#   eval "$(sh installer/cross/toolchain.sh NAME ARCH)"
#
# NAME ARCH is a leg of installer/cross/targets (freebsd14 riscv64 ...).  It
# downloads and verifies the release's base system (cached), unpacks the
# sysroot, writes the compiler wrappers, checks that a C and a C++ program
# link and that the compiler stays at the leg's CPU baseline, and prints
# (only that, on stdout; progress goes to stderr) these sh assignments,
# all exported:
#
#   CC, CXX        $TRIPLE-cc / $TRIPLE-c++ wrappers: clang with --target,
#                  --sysroot, the baseline (BASELINE_CFLAGS) and lld built
#                  in, so a plain `$CC foo.c` is right; add nothing that
#                  raises the CPU (-march / -mcpu)
#   AR RANLIB NM STRIP OBJCOPY OBJDUMP READELF   the LLVM binutils
#   TOOLS          the directory of all of these, triple-named
#                  ($TRIPLE-cc, $TRIPLE-ar ...): put it first on PATH for a
#                  configure run with --host=$TRIPLE --build=$BUILD_TRIPLE
#   TRIPLE         the target (aarch64-unknown-freebsd14.5 ...)
#   BUILD_TRIPLE   x86_64-pc-linux-gnu
#   SYSROOT        the release's /lib, /usr/lib, /usr/include
#   BASELINE_CFLAGS  the CPU baseline already in CC (for reference)
#   BASE_PREFIX    where the OS's add-on software lives: /usr/local
#                  (FreeBSD), /usr/pkg (NetBSD)
#   PREFIX         the private Python's path for this product
#   OPENSSLDIR     the system's OpenSSL configuration directory
#   CROSS_NAME CROSS_ARCH CROSS_OS CROSS_RELEASE  the leg
#   LLVM_BIN       the build machine's LLVM programs
#   RUST_TARGET RUST_STD  rustc's target, and whether its std is prebuilt
#
# Same file in sysmanage and sysmanage-agent.

set -eu
[ $# -eq 2 ] || { sed -n '5,39p' "$0" >&2; exit 2; }
CROSS_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=installer/cross/lib.sh
. "$CROSS_DIR/lib.sh"
# shellcheck source=installer/cross/isa-gate.sh
. "$CROSS_DIR/isa-gate.sh"
cross_init "$1" "$2"
cross_toolchain >&2
cross_contract

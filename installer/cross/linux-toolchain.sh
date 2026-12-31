# shellcheck shell=sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# clang + lld for a Linux processor the release used to build under QEMU
# (ROADMAP 28.37): riscv64, ppc64le and s390x, with glibc or musl.  The
# Linux twin of lib.sh's cross_toolchain, sourced by the Linux cross builds
# (installer/nginx-pq/build-nginx-linux-cross.sh, installer/alpine/
# cross-apk.sh), which set CROSS_DIR (this directory) first and then call
#
#   linux_cross_init LIBC ARCH SYSROOT.tar.gz WORKDIR
#
#   LIBC     gnu or musl
#   ARCH     riscv64, ppc64le, s390x (x86_64 and aarch64 work too, for tests)
#   SYSROOT  linux-sysroot.sh's archive: the C library of the release the
#            binary is for, from that release's own packages
#   WORKDIR  where the sysroot is unpacked and the wrappers written
#
# It sets TRIPLE, MACHINE (uname -m), OPENSSL_TARGET, BASELINE_CFLAGS,
# SYSROOT, TOOLS, LLVM_BIN, CROSS_CC, CROSS_CXX, JOBS and BUILD_TRIPLE, writes
# $TOOLS/$TRIPLE-cc / -c++ / -ar ... (clang with --target, --sysroot, the
# baseline and lld), links a C program, and refuses a compiler that reaches
# past the baseline.  Same file in sysmanage and sysmanage-agent.

# The leg's settings.  BASELINE is explicit on every processor: Ubuntu's
# clang 21 defaults riscv64 to RVA23 (lib.sh says what that cost on
# FreeBSD); the distributions' own baselines are rv64gc (Ubuntu 22.04,
# Alpine), POWER8 (EL8, Debian, Alpine) and z196 (Debian 12, Alpine; EL8's
# z13 is above it, so z196 runs on every s390x the packages serve).
# shellcheck disable=SC2034  # read by the files that source this one
linux_cross_leg() {
	case "$1:$2" in
		gnu:riscv64) TRIPLE=riscv64-linux-gnu ;;
		gnu:ppc64le) TRIPLE=powerpc64le-linux-gnu ;;
		gnu:s390x) TRIPLE=s390x-linux-gnu ;;
		gnu:x86_64) TRIPLE=x86_64-linux-gnu ;;
		gnu:aarch64) TRIPLE=aarch64-linux-gnu ;;
		musl:riscv64 | musl:s390x | musl:x86_64 | musl:aarch64) TRIPLE=$2-alpine-linux-musl ;;
		musl:ppc64le) TRIPLE=powerpc64le-alpine-linux-musl ;;
		*) echo "linux-toolchain.sh: no leg $1 $2" >&2; return 1 ;;
	esac
	MACHINE=$2
	case "$2" in
		riscv64) OPENSSL_TARGET=linux64-riscv64; BASELINE_CFLAGS="-march=rv64gc -mabi=lp64d" ;;
		ppc64le) OPENSSL_TARGET=linux-ppc64le; BASELINE_CFLAGS="-mcpu=power8" ;;
		s390x) OPENSSL_TARGET=linux64-s390x; BASELINE_CFLAGS="-march=z196" ;;
		x86_64) OPENSSL_TARGET=linux-x86_64; BASELINE_CFLAGS="-march=x86-64" ;;
		aarch64) OPENSSL_TARGET=linux-aarch64; BASELINE_CFLAGS="-march=armv8-a" ;;
	esac
}

linux_cross_init() {
	[ $# -eq 4 ] || { echo "linux_cross_init LIBC ARCH SYSROOT.tar.gz WORKDIR" >&2; return 2; }
	LIBC=$1
	linux_cross_leg "$1" "$2" || return 1
	mkdir -p "$4"
	SYSROOT=$(cd "$4" && pwd)/sysroot
	TOOLS=$(cd "$4" && pwd)/tools
	BUILD_TRIPLE=x86_64-pc-linux-gnu
	JOBS=$(nproc)
	if [ -n "${CROSS_LLVM_BIN:-}" ]; then
		LLVM_BIN=$CROSS_LLVM_BIN
	else
		LLVM_BIN=$(dirname "$(readlink -f "$(command -v clang)")") ||
			{ echo "linux-toolchain.sh: no clang (apt install clang lld llvm)" >&2; return 1; }
	fi
	for tool in clang clang++ llvm-ar llvm-ranlib llvm-nm llvm-strip llvm-objcopy llvm-readelf; do
		[ -x "$LLVM_BIN/$tool" ] || { echo "linux-toolchain.sh: no $LLVM_BIN/$tool (apt install clang lld llvm)" >&2; return 1; }
	done
	rm -rf "$SYSROOT" "$TOOLS"
	mkdir -p "$SYSROOT" "$TOOLS"
	tar -xzf "$3" -C "$SYSROOT"
	read -r sr_id sr_version sr_arch < "$SYSROOT/SYSROOT"
	[ "$sr_arch" = "$2" ] || { echo "linux-toolchain.sh: $3 is for $sr_arch, not $2" >&2; return 1; }
	SYSROOT_RELEASE="$sr_id $sr_version"
	# The release's ABI choices (linux-sysroot.sh: ppc64le's long double).
	if [ -f "$SYSROOT/SYSROOT-CFLAGS" ]; then
		BASELINE_CFLAGS="$BASELINE_CFLAGS $(cat "$SYSROOT/SYSROOT-CFLAGS")"
	fi
	# Absolute symlinks point into the BUILD machine: make them relative.
	find "$SYSROOT" -type l | while read -r link; do
		to=$(readlink "$link")
		case "$to" in
			/*) ln -sfn "$(realpath -m --relative-to="$(dirname "$link")" "$SYSROOT$to")" "$link" ;;
		esac
	done
	# The release's GCC run-time files (crtbegin*.o, libgcc.a), named
	# explicitly: clang's search would also look at this machine's.
	# (usr/lib64/gcc on SUSE).
	gcc_dir=$(find "$SYSROOT/usr/lib/gcc" "$SYSROOT/usr/lib64/gcc" -mindepth 2 -maxdepth 2 -type d 2>/dev/null | sort | tail -1)
	[ -n "$gcc_dir" ] && [ -f "$gcc_dir/crtbeginS.o" ] ||
		{ echo "linux-toolchain.sh: no GCC run-time files in $3" >&2; return 1; }
	CROSS_CC=$TOOLS/$TRIPLE-cc
	CROSS_CXX=$TOOLS/$TRIPLE-c++
	for tool in cc c++; do
		driver=clang
		[ "$tool" = c++ ] && driver=clang++
		cat > "$TOOLS/$TRIPLE-$tool" <<-WRAPPER
		#!/bin/sh
		# installer/cross/linux-toolchain.sh: $TRIPLE on $SYSROOT_RELEASE, baseline $BASELINE_CFLAGS
		exec "$LLVM_BIN/$driver" --target=$TRIPLE --sysroot="$SYSROOT" --gcc-install-dir="$gcc_dir" $BASELINE_CFLAGS -fuse-ld=lld -rtlib=libgcc -unwindlib=libgcc -Wno-unused-command-line-argument "\$@"
		WRAPPER
		chmod +x "$TOOLS/$TRIPLE-$tool"
	done
	ln -sf "$TOOLS/$TRIPLE-cc" "$TOOLS/$TRIPLE-gcc"
	# Scripts, never symlinks: the LLVM binutils take their personality from
	# the name they run by (lib.sh says how that went wrong).
	for tool in ar nm ranlib strip objcopy objdump readelf; do
		rm -f "$TOOLS/$TRIPLE-$tool"
		printf '#!/bin/sh\nexec "%s" "$@"\n' "$LLVM_BIN/llvm-$tool" > "$TOOLS/$TRIPLE-$tool"
		chmod +x "$TOOLS/$TRIPLE-$tool"
	done
	printf '#include <stdio.h>\nint main(void){puts("hello");return 0;}\n' > "$TOOLS/hello.c"
	"$CROSS_CC" -O2 -fPIE -pie -o "$TOOLS/hello" "$TOOLS/hello.c" ||
		{ echo "linux-toolchain.sh: the C compiler cannot link for $TRIPLE" >&2; return 1; }
	linux_isa_gate
}

# The compiler must stay at the baseline: no instruction a processor the
# packages serve may lack (the riscv64 vector and bit-manipulation
# extensions, POWER9, the z13 vector facility).
linux_isa_gate() {
	case "$MACHINE" in
		riscv64)
			deny="__riscv_vector __riscv_v __riscv_zba __riscv_zbb __riscv_zbc __riscv_zbs __riscv_zicond __riscv_zfa __riscv_zfh __riscv_zcb __riscv_zicbom"
			need="__riscv_m __riscv_a __riscv_f __riscv_d __riscv_c" ;;
		ppc64le)
			deny="_ARCH_PWR9 _ARCH_PWR10 __POWER9_VECTOR__"
			need="_ARCH_PWR8 __VSX__ __LITTLE_ENDIAN__" ;;
		s390x)
			deny="__VX__ __VEC__ __LONG_DOUBLE_VX__"
			need="__s390x__ __zarch__" ;;
		x86_64 | aarch64) deny=""; need="" ;;
	esac
	macros=$("$CROSS_CC" -dM -E -x c /dev/null) || { echo "linux-toolchain.sh: $CROSS_CC does not run" >&2; return 1; }
	bad=""
	for m in $deny; do
		echo "$macros" | grep -q "^#define $m " && bad="$bad +$m"
	done
	for m in $need; do
		echo "$macros" | grep -q "^#define $m " || bad="$bad -$m"
	done
	# s390x: __ARCH__ is the architecture level; z196 is 9.
	if [ "$MACHINE" = s390x ]; then
		level=$(echo "$macros" | sed -n 's/^#define __ARCH__ //p')
		[ "${level:-99}" -le 9 ] || bad="$bad __ARCH__=$level"
	fi
	[ -z "$bad" ] || { echo "linux-toolchain.sh: ISA gate: $CROSS_CC is not at the $MACHINE baseline ($BASELINE_CFLAGS):$bad" >&2; return 1; }
	echo "ISA gate (compiler, $MACHINE $BASELINE_CFLAGS): passed" >&2
}

# linux_cross_check_elf FILE ALLOWED: FILE is an ELF file for MACHINE whose
# every NEEDED library matches one of ALLOWED (shell patterns).
linux_cross_check_elf() {
	header=$("$LLVM_BIN/llvm-readelf" -h "$1") || { echo "  $1 is not an ELF file" >&2; return 1; }
	case "$MACHINE" in
		riscv64) want="RISC-V" ;;
		ppc64le) want="PowerPC64" ;;
		s390x) want="IBM S/390" ;;
		x86_64) want="X86-64" ;;
		aarch64) want="AArch64" ;;
	esac
	echo "$header" | grep -q "Machine: *$want" || { echo "  $1 is not for $MACHINE" >&2; return 1; }
	ok=0
	set -f
	for lib in $("$LLVM_BIN/llvm-readelf" -d "$1" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
		found=0
		for pat in $2; do
			# shellcheck disable=SC2254  # the entry IS the pattern
			case "$lib" in $pat) found=1 ;; esac
		done
		[ "$found" = 1 ] || { echo "  $1 needs $lib" >&2; ok=1; }
	done
	set +f
	return "$ok"
}

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Shared settings and the toolchain for installer/cross (ROADMAP 28.25).
# Sourced by build.sh, toolchain.sh and isa-gate.sh, which set CROSS_DIR
# (this directory) first and then call
#
#   cross_init NAME ARCH    the leg's settings (targets.py) and paths
#   cross_toolchain         sysroot + clang/lld wrappers, idempotent
#
# Everything large lives under CROSS_CACHE (default ~/.cache/sysmanage-cross;
# /tmp is often a small tmpfs): dl/ the verified downloads, NAME-ARCH/ one
# leg's sysroot, wrappers, libraries and build trees.  Nothing runs as root.
# Same file in sysmanage and sysmanage-agent.

say() { printf '\n==> %s\n' "$*" >&2; }
die() { echo "installer/cross: $*" >&2; exit 1; }
# digests_verify / digests_match: both digests of every download.
# shellcheck source=installer/bsd-python/digests.sh
. "$CROSS_DIR/../bsd-python/digests.sh"

# The build machine's LLVM: CROSS_LLVM_BIN, else the directory clang really
# lives in (/usr/lib/llvm-NN/bin on Debian and Ubuntu), which also holds
# llvm-ar, llvm-readelf and the rest.
cross_llvm_bin() {
	if [ -n "${CROSS_LLVM_BIN:-}" ]; then
		echo "$CROSS_LLVM_BIN"
		return
	fi
	clang_path=$(command -v clang) || die "no clang on PATH (apt install clang lld llvm)"
	dirname "$(readlink -f "$clang_path")"
}

# shellcheck disable=SC2034  # read by the files that source this one
cross_init() {
	[ $# -eq 2 ] || die "cross_init NAME ARCH"
	REPO=$(cd "$CROSS_DIR/../.." && pwd)
	# shellcheck source=installer/bsd-python/pins
	. "$CROSS_DIR/../bsd-python/pins"
	# shellcheck source=installer/cross/pins
	. "$CROSS_DIR/pins"
	leg=$(python3 -I "$CROSS_DIR/targets.py" shell "$1" "$2") || exit 2
	eval "$leg"
	CROSS_CACHE=${CROSS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/sysmanage-cross}
	DL=$CROSS_CACHE/dl
	# One tree per product: the runtime's prefix is built into CPython, so
	# the agent's and the server's legs cannot share their staged trees.
	if [ -d "$REPO/src/sysmanage_agent" ]; then PRODUCT=agent; else PRODUCT=server; fi
	case "$PRODUCT" in
		agent) LEGDIR=$CROSS_CACHE/$CROSS_NAME-$CROSS_ARCH ;;
		server) LEGDIR=$CROSS_CACHE/server-$CROSS_NAME-$CROSS_ARCH ;;
	esac
	SYSROOT=$LEGDIR/sysroot
	TOOLS=$LEGDIR/tools          # the triple-named cc, c++, ar ... wrappers
	DEPS=$LEGDIR/deps            # static OpenSSL, libffi, SQLite, libyaml
	WORK=$LEGDIR/work            # source and build trees
	STAGE=$LEGDIR/stage          # DESTDIR: the runtime lands in $STAGE$PREFIX
	WHEELS=$LEGDIR/wheels
	XENV=$LEGDIR/xenv            # crossenv's virtual environment
	BUILDPY=$CROSS_CACHE/buildpy-$PY_VERSION   # the same CPython for the build machine
	TOOLVENV=$CROSS_CACHE/tools-venv           # crossenv itself (tools.txt)
	BUILD_TRIPLE=x86_64-pc-linux-gnu
	PY_XY=${PY_VERSION%.*}
	# The same paths and names as installer/bsd-lab/build-on-lab-host.sh,
	# which tells the products apart by src/sysmanage_agent.  CROSS_PREFIX
	# overrides the runtime's path.
	# shellcheck disable=SC2153  # CROSS_OS comes from targets.py's eval above
	case "$CROSS_OS" in
		freebsd) BASE_PREFIX=/usr/local; OPENSSLDIR=/etc/ssl ;;
		netbsd) BASE_PREFIX=/usr/pkg; OPENSSLDIR=/etc/openssl ;;
	esac
	if [ "$PRODUCT" = agent ]; then
		PREFIX=${CROSS_PREFIX:-$BASE_PREFIX/lib/sysmanage-agent/python}
		ARCHIVE=sysmanage-python-$CROSS_NAME-$CROSS_ARCH.tar.gz
	else
		PREFIX=${CROSS_PREFIX:-$BASE_PREFIX/lib/sysmanage/python}
		ARCHIVE=sysmanage-server-python-$CROSS_NAME-$CROSS_ARCH.tar.gz
	fi
	LLVM_BIN=$(cross_llvm_bin)
	for tool in clang clang++ llvm-ar llvm-ranlib llvm-nm llvm-strip llvm-objcopy llvm-objdump llvm-readelf; do
		[ -x "$LLVM_BIN/$tool" ] || die "$LLVM_BIN/$tool is missing (apt install clang lld llvm)"
	done
	command -v ld.lld >/dev/null 2>&1 || [ -x "$LLVM_BIN/ld.lld" ] || die "no ld.lld (apt install lld)"
	JOBS=$(nproc)
	CROSS_CC=$TOOLS/$TRIPLE-cc
	CROSS_CXX=$TOOLS/$TRIPLE-c++
	# The static libraries stay private to each shared object.  OpenSSL's
	# riscv64 assembly calls AES_set_encrypt_key with a plain JAL, which lld
	# refuses against a preemptible (exported) symbol ("R_RISCV_JAL cannot be
	# used against symbol ...; recompile with -fPIC"); and an exported OpenSSL
	# 3.5 would interpose on the base system's libcrypto.
	EXCLUDE_LIBS="-Wl,--exclude-libs,libcrypto.a:libssl.a:libffi.a:libsqlite3.a:libyaml.a"
	# The server's static libpq, libjpeg and c-ares too (server-deps.sh).
	if [ "$PRODUCT" = server ]; then
		EXCLUDE_LIBS="$EXCLUDE_LIBS:libpq.a:libpgcommon_shlib.a:libpgport_shlib.a:libjpeg.a:libcares.a"
	fi
}

# cross_download URL FILE: fetch URL into FILE, retrying on every error (a
# transfer cut short included, curl exit 18), then the same path on the
# master site when URL is NetBSD's CDN, which has outages.  Any site is safe:
# cross_fetch refuses a file without both pinned digests.
cross_download() {
	for _url in "$1" $(cross_mirrors "$1"); do
		rm -f "$2"
		curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors --proto '=https' \
			-o "$2" "$_url" && return 0
		echo "installer/cross: $_url failed; trying the next site" >&2
	done
	return 1
}

# cross_mirrors URL: other sites carrying the same file (none for most).
cross_mirrors() {
	case "$1" in
	https://cdn.netbsd.org/*) echo "https://ftp.netbsd.org/${1#https://cdn.netbsd.org/}" ;;
	https://cdn.NetBSD.org/*) echo "https://ftp.NetBSD.org/${1#https://cdn.NetBSD.org/}" ;;
	esac
}

# cross_fetch URL FILE SHA256 SHA512: download URL to FILE unless FILE is
# there already with both digests; refuse a download unless it has both
# (installer/bsd-python/digests.sh).  Each digest's result is printed, the
# cached file's too.
cross_fetch() {
	if ! digests_match "$2" "$3" "$4"; then
		mkdir -p "$(dirname "$2")"
		cross_download "$1" "$2.part" || die "cannot download $1"
		if ! digests_verify "$(basename "$2")" "$2.part" "$3" "$4"; then
			rm -f "$2.part"
			die "$1 is not the pinned file (above); refusing it"
		fi
		mv "$2.part" "$2"
		return 0
	fi
	digests_verify "$(basename "$2")" "$2" "$3" "$4" || die "$2 changed while it was checked"
}

# Unpack the libraries and headers of one base-system archive into SYSROOT.
# Only the directories the set has (NetBSD's base has no /usr/include; its
# comp has no /lib).  GNU tar on the build machine; FreeBSD's archives carry
# file flags (SCHILY.fflags) it does not know and need not.
cross_unpack_set() {
	listing=$(tar -tf "$1" --warning=no-unknown-keyword | sed -n 's#^\./\(lib\|usr/lib\|usr/include\|usr/libdata\)/.*#\1#p' | sort -u)
	members=""
	for dir in $listing; do members="$members ./$dir"; done
	[ -n "$members" ] || die "$1 holds no libraries or headers"
	# shellcheck disable=SC2086  # a list of member names
	tar -xf "$1" -C "$SYSROOT" --warning=no-unknown-keyword $members
}

# The sysroot (from the pinned sets) and the wrappers every consumer uses:
# $TOOLS/$TRIPLE-cc / -c++ carry --target, --sysroot, the baseline and lld,
# so OpenSSL, libffi, CPython, cc-rs, maturin and setuptools all get them.
cross_toolchain() {
	mkdir -p "$DL" "$SYSROOT" "$TOOLS"
	stamp="$CROSS_SETS"
	if [ "$(cat "$SYSROOT/.sets" 2>/dev/null)" != "$stamp" ]; then
		say "Sysroot for $CROSS_NAME $CROSS_ARCH ($CROSS_RELEASE)"
		rm -rf "$SYSROOT"
		mkdir -p "$SYSROOT"
		# shellcheck disable=SC2086  # URL SHA256 SHA512 triples
		set -- $CROSS_SETS
		while [ $# -ge 3 ]; do
			file=$DL/$CROSS_NAME-$CROSS_ARCH-$(basename "$1")
			cross_fetch "$1" "$file" "$2" "$3"
			cross_unpack_set "$file"
			shift 3
		done
		# Absolute symlinks would point into the BUILD machine: make them
		# relative to the sysroot.
		find "$SYSROOT" -type l | while read -r link; do
			to=$(readlink "$link")
			case "$to" in
				/*) ln -sfn "$(realpath -m --relative-to="$(dirname "$link")" "$SYSROOT$to")" "$link" ;;
			esac
		done
		echo "$stamp" > "$SYSROOT/.sets"
	fi
	# NetBSD's base compiler is GCC with libstdc++ (in comp, /usr/include/g++),
	# but clang assumes libc++ for NetBSD/aarch64: say which.
	stdlib=""
	if [ "$CROSS_OS" = netbsd ] && [ -d "$SYSROOT/usr/include/g++" ]; then
		stdlib=-stdlib=libstdc++
	fi
	# NetBSD's run-time linker loads only objects with exactly two PT_LOAD
	# segments (text, data), as GNU ld writes them; lld writes four ("wrong
	# number of segments (4 != 2)", CI 2026-12-16).  Read-only data goes in
	# the text segment, as with GNU ld, and every segment starts on a page
	# of the file at its own offset, so assemble.sh's elf_segments.py can
	# describe the RELRO and other writable data as one segment.  Pages are
	# 4 KiB on NetBSD aarch64 and riscv64; lld's aarch64 default of 64 KiB
	# would pad each of the ~120 objects by up to 128 KiB.
	ldflags=""
	if [ "$CROSS_OS" = netbsd ]; then
		ldflags="-Wl,--no-rosegment -Wl,-z,separate-loadable-segments -Wl,-z,max-page-size=4096"
	fi
	# NetBSD's newer ports (riscv64) take some types and limits from macros
	# GCC predefines and clang does not: __WCHAR_MIN__ / __WINT_MIN__
	# (sys/common_wchar_limits.h; every <stdint.h> failed, "__WCHAR_MIN__ or
	# __WCHAR_MAX__ not defined") and __SIG_ATOMIC_TYPE__ (machine/signal.h;
	# OpenSSL failed, "unknown type name '__SIG_ATOMIC_TYPE__'"), 2026-12-15.
	# Define those clang lacks, as GCC does, from clang's own types.
	gccdefs=""
	macros=$("$LLVM_BIN/clang" --target="$TRIPLE" -dM -E -x c /dev/null)
	has() { echo "$macros" | grep -q "^#define $1 "; }
	if grep -qs common_wchar_limits "$SYSROOT/usr/include/machine/wchar_limits.h"; then
		if has __WCHAR_UNSIGNED__; then w=0U; else w='(-__WCHAR_MAX__-1)'; fi
		if has __WINT_UNSIGNED__; then i=0U; else i='(-__WINT_MAX__-1)'; fi
		has __WCHAR_MIN__ || gccdefs="$gccdefs '-D__WCHAR_MIN__=$w'"
		has __WINT_MIN__ || gccdefs="$gccdefs '-D__WINT_MIN__=$i'"
	fi
	# NetBSD's <stdlib.h> declares alloca as a plain function and relies on
	# GCC to take it as its builtin; clang does that only in GNU language
	# modes, and CPython 3.12 builds with -std=c11, so _ctypes called an
	# alloca that NetBSD's libc does not have ("Undefined PLT symbol
	# \"alloca\"", CI 2026-12-16, every NetBSD leg).  The header's own PCC
	# branch does the same thing: alloca is the compiler's builtin.
	if [ "$CROSS_OS" = netbsd ]; then
		gccdefs="$gccdefs -Dalloca=__builtin_alloca"
	fi
	if grep -qs __SIG_ATOMIC_TYPE__ "$SYSROOT/usr/include/machine/signal.h" && ! has __SIG_ATOMIC_TYPE__; then
		# clang's sig_atomic_t is a signed int on every target here.
		echo "$macros" | grep -qx '#define __SIG_ATOMIC_MAX__ 2147483647' || die "unexpected sig_atomic_t for $TRIPLE"
		gccdefs="$gccdefs -D__SIG_ATOMIC_TYPE__=int"
	fi
	for tool in cc c++; do
		driver=clang
		extra=""
		if [ "$tool" = c++ ]; then driver=clang++; extra=$stdlib; fi
		cat > "$TOOLS/$TRIPLE-$tool" <<-WRAPPER
		#!/bin/sh
		# installer/cross: $CROSS_NAME $CROSS_ARCH ($TRIPLE), baseline $BASELINE_CFLAGS
		# A build that names /usr/include or /usr/lib itself means the
		# target's, never this machine's glibc: grpcio does for its system
		# OpenSSL and c-ares (-I/usr/include), Pillow did before its platform
		# guessing was turned off.  Those two are the sysroot's own defaults
		# already, so they are dropped, as GCC drops an -I naming a system
		# directory (kept, the sysroot's /usr/include would come before the
		# C++ library's headers and break its #include_next).  A path below
		# them gets "=", which clang and lld read inside the sysroot.
		pending=""
		for arg; do
			shift
			if [ -n "\$pending" ]; then
				pending=""
				case "\$arg" in
					/usr/include | /usr/include/) continue ;;
					/usr/*) arg="=\$arg" ;;
				esac
				set -- "\$@" -isystem "\$arg"
				continue
			fi
			case "\$arg" in
				-isystem) pending=1; continue ;;
				-I/usr/include | -I/usr/include/ | -L/usr/lib | -L/usr/lib/ | -isystem/usr/include | -isystem/usr/include/) continue ;;
				-I/usr/*) arg="-I=\${arg#-I}" ;;
				-isystem/usr/*) arg="-isystem=\${arg#-isystem}" ;;
				-L/usr/*) arg="-L=\${arg#-L}" ;;
			esac
			set -- "\$@" "\$arg"
		done
		[ -z "\$pending" ] || set -- "\$@" -isystem
		exec "$LLVM_BIN/$driver" --target=$TRIPLE --sysroot="$SYSROOT" $BASELINE_CFLAGS $gccdefs $extra $ldflags -fuse-ld=lld -Wno-unused-command-line-argument "\$@"
		WRAPPER
		chmod +x "$TOOLS/$TRIPLE-$tool"
	done
	ln -sf "$TOOLS/$TRIPLE-cc" "$TOOLS/$TRIPLE-gcc"
	ln -sf "$TOOLS/$TRIPLE-c++" "$TOOLS/$TRIPLE-g++"
	# Scripts, never symlinks: the LLVM binutils choose their personality
	# from the name they are run by, after dropping what looks like an
	# extension, so a symlink riscv64-unknown-freebsd14.5-ar was read as
	# "riscv64-unknown-freebsd14" and refused to run ("not ranlib, ar, lib
	# or dlltool"), -strip ran as objcopy (stripping nothing) and -readelf
	# as llvm-readobj (another output format), 2026-12-15.  rm first: a
	# redirection onto an old symlink would write through it.
	for tool in ar nm ranlib strip objcopy objdump readelf; do
		rm -f "$TOOLS/$TRIPLE-$tool"
		printf '#!/bin/sh\nexec "%s" "$@"\n' "$LLVM_BIN/llvm-$tool" > "$TOOLS/$TRIPLE-$tool"
		chmod +x "$TOOLS/$TRIPLE-$tool"
	done
	# A C and a C++ program must link, and the compiler must not reach past
	# the baseline (isa-gate.sh).
	printf '#include <stdio.h>\nint main(void){puts("hello");return 0;}\n' > "$TOOLS/hello.c"
	printf '#include <iostream>\nint main(){std::cout<<"hi"<<std::endl;}\n' > "$TOOLS/hello.cc"
	"$CROSS_CC" -O2 -o "$TOOLS/hello" "$TOOLS/hello.c" || die "the C compiler cannot link for $TRIPLE"
	"$CROSS_CXX" -O2 -o "$TOOLS/hellocc" "$TOOLS/hello.cc" || die "the C++ compiler cannot link for $TRIPLE"
	isa_compiler_gate
}

# A log per build step; its tail on failure.
cross_logged() {
	log=$1
	shift
	"$@" > "$log" 2>&1 || { tail -40 "$log" >&2; die "failed: $* (log: $log)"; }
}

# cross_build_openssl SRC DEST OPENSSLDIR LOG: the static, position-
# independent OpenSSL every cross build links (the private Python's
# deps.sh, sysmanage-nginx, the PostgreSQL server), from an unpacked
# OPENSSL_VERSION tree SRC into DEST (DEST/lib/libssl.a ...).  As
# build-runtime.sh: no-shared no-module (the legacy provider inside
# libcrypto).  riscv64 is no-asm (decided 2026-12-15): its assembly carries
# Zvkned / Zvkg / Zvbc / V / Zbb paths, .word-encoded so -march cannot stop
# them, chosen at run time from OPENSSL_riscvcap_P; nothing on FreeBSD or
# NetBSD probes the CPU (riscvcap.c knows only Linux's hwprobe), so only the
# OPENSSL_riscvcap environment variable could switch them on, and an
# operator who set it would get SIGILL.  The ISA gate would fail them anyway.
cross_build_openssl() {
	asm=""
	[ "$CROSS_ARCH" = riscv64 ] && asm=no-asm
	(
		cd "$1" || die "cd $1 failed"
		# shellcheck disable=SC2086  # asm is empty or one word
		cross_logged "$4-configure.log" env CC="$CROSS_CC" AR="$LLVM_BIN/llvm-ar" \
			RANLIB="$LLVM_BIN/llvm-ranlib" ./Configure "$OPENSSL_TARGET" $asm \
			no-shared no-module no-tests no-docs -fPIC \
			--prefix="$2" --libdir=lib --openssldir="$3"
		cross_logged "$4-build.log" make -j"$JOBS"
		cross_logged "$4-install.log" make install_sw
	) || exit 1
	for ossl_lib in libcrypto.a libssl.a; do
		[ -f "$2/lib/$ossl_lib" ] || die "$2/lib/$ossl_lib was not built"
	done
}

# The environment contract toolchain.sh prints (see its header).
cross_contract() {
	for var in CROSS_NAME CROSS_ARCH CROSS_OS CROSS_RELEASE TRIPLE BUILD_TRIPLE SYSROOT \
		TOOLS LLVM_BIN BASELINE_CFLAGS BASE_PREFIX PREFIX OPENSSLDIR RUST_TARGET RUST_STD; do
		value=""
		eval "value=\$$var"
		printf "%s='%s'\n" "$var" "$value"
	done
	printf "CC='%s'\nCXX='%s'\n" "$CROSS_CC" "$CROSS_CXX"
	for tool in ar ranlib nm strip objcopy objdump readelf; do
		printf "%s='%s'\n" "$(echo "$tool" | tr '[:lower:]' '[:upper:]')" "$TOOLS/$TRIPLE-$tool"
	done
	echo "export CROSS_NAME CROSS_ARCH CROSS_OS CROSS_RELEASE TRIPLE BUILD_TRIPLE SYSROOT TOOLS LLVM_BIN BASELINE_CFLAGS BASE_PREFIX PREFIX OPENSSLDIR RUST_TARGET RUST_STD CC CXX AR RANLIB NM STRIP OBJCOPY OBJDUMP READELF"
}

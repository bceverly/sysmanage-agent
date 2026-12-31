# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# OpenBSD cross builds (ROADMAP 28.37): the packages for the processors
# other than amd64, built on Linux with OpenBSD's own clang and lld (the
# release's gnu/llvm, built for Linux by installer/cross/openbsd-llvm.sh)
# against a sysroot of the release's own base and comp sets, instead of in
# an emulated OpenBSD.
# Sourced by installer/openbsd/cross-package.sh (each product's), which sets
# CROSS_DIR (this directory) first and then calls
#
#   obsd_init NAME MACHINE          a leg of installer/cross/openbsd-targets
#   obsd_toolchain [PACKAGE...]     sysroot + compiler wrapper; PACKAGE is a
#                                   pinned package's name (python, the
#                                   default; postgresql-client)
#   obsd_pyvar NAME                 the target Python's sysconfig value
#   obsd_build_pqnative DIR         _pqnative.so in DIR (build.py's flags)
#   obsd_fake PORTDIR WRKSRC WRKDIR FAKE
#                                   the port's own do-install, by bmake
#   obsd_pack PORTDIR FAKE OUT NAME PKGPATH DEPENDS [--generate]
#                                   the binary package (openbsd_package.py)
#   obsd_check_elf DIR              every ELF file under DIR is built the
#                                   way OpenBSD loads it (see below)
#
# What OpenBSD needs of the objects (checked by obsd_check_elf, against the
# native 3.16.1.73 packages' _pqnative.so and psycopg-c, 2026-12-31):
#   - ELF OS/ABI OpenBSD, which clang's *-unknown-openbsd* targets write;
#   - no system calls outside libc: since 7.5 the kernel accepts a system
#     call only from the addresses ld.so pinned for libc.so and ld.so
#     (pinsyscalls(2); msyscall before it), so an object with its own svc /
#     ecall dies.  Python extensions call libc, so none may contain one;
#   - execute-only text on both processors: no loadable segment that is
#     both readable and executable (OpenBSD's lld writes code segments with
#     PF_X alone, and the kernel enforces it since 7.3/7.4);
#   - arm64: BTI and PAC properties (see openbsd-targets, BASELINE), and
#     retguard: __retguard_* cookies (.openbsd.randomdata) beyond the ones
#     the release's start files bring, and the compiler proven to emit the
#     check (obsd_retguard_probe).  OpenBSD's clang implements
#     -fret-protector on arm64, not riscv64, so the native riscv64 objects
#     have none either;
#   - PT_OPENBSD_RANDOMIZE (the stack protector's __guard_local, and the
#     retguard cookies, filled with random bytes by ld.so), and .comment
#     names only OpenBSD's lld and clang of the release's version (on
#     riscv64 OpenBSD's clang writes no ident, natively too);
#   - shared objects name only libraries the release has (DT_NEEDED found in
#     the sysroot), no run path, and no interpreter;
#   - riscv64: nothing beyond rv64gc (isa-gate.sh's binary gate).
# Executables are dynamic PIE with /usr/libexec/ld.so as their interpreter
# and the OpenBSD ident note (the toolchain's test program is checked for
# that); none of the packages ships one: static binaries, which would need
# the PT_OPENBSD_SYSCALLS table, are never built here.
#
# Everything large lives under CROSS_CACHE (~/.cache/sysmanage-cross), as
# lib.sh's legs: dl/ the verified downloads, [server-]NAME-MACHINE/ a leg.
# Nothing runs as root.  Same file in sysmanage and sysmanage-agent.

# shellcheck source=installer/cross/lib.sh
. "$CROSS_DIR/lib.sh"
# shellcheck source=installer/cross/isa-gate.sh
. "$CROSS_DIR/isa-gate.sh"

# shellcheck disable=SC2034  # read by the files that source this one
obsd_init() {
	[ $# -eq 2 ] || die "obsd_init NAME MACHINE"
	REPO=$(cd "$CROSS_DIR/../.." && pwd)
	leg=$(python3 -I "$CROSS_DIR/openbsd_targets.py" shell "$1" "$2") || exit 2
	eval "$leg"
	CROSS_NAME=$OBSD_NAME
	CROSS_CACHE=${CROSS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/sysmanage-cross}
	DL=$CROSS_CACHE/dl
	if [ -d "$REPO/src/sysmanage_agent" ]; then PRODUCT=agent; else PRODUCT=server; fi
	case "$PRODUCT" in
		agent) LEGDIR=$CROSS_CACHE/$OBSD_NAME-$OBSD_MACHINE ;;
		server) LEGDIR=$CROSS_CACHE/server-$OBSD_NAME-$OBSD_MACHINE ;;
	esac
	SYSROOT=$LEGDIR/sysroot
	TOOLS=$LEGDIR/tools
	WORK=$LEGDIR/work
	# The build machine's llvm-readelf / llvm-objdump / llvm-nm read the
	# objects; OpenBSD's own clang and lld (openbsd-llvm.sh) make them.
	LLVM_BIN=$(cross_llvm_bin)
	for tool in llvm-readelf llvm-objdump llvm-nm; do
		[ -x "$LLVM_BIN/$tool" ] || die "$LLVM_BIN/$tool is missing (apt install llvm)"
	done
	OBSD_LLVM=${OBSD_LLVM:-$CROSS_CACHE/openbsd-llvm-$OBSD_NAME}
	[ -x "$OBSD_LLVM/bin/clang" ] && [ -x "$OBSD_LLVM/bin/ld.lld" ] ||
		die "no OpenBSD compiler in $OBSD_LLVM: run sh installer/cross/openbsd-llvm.sh $OBSD_NAME (or set OBSD_LLVM)"
	case "$("$OBSD_LLVM/bin/clang" --version | head -1)" in
		"OpenBSD clang version $OBSD_LLVM_VERSION"*) ;;
		*) die "$OBSD_LLVM/bin/clang is not OpenBSD $OBSD_RELEASE's clang $OBSD_LLVM_VERSION" ;;
	esac
	BMAKE=${BMAKE:-bmake}
	command -v "$BMAKE" >/dev/null 2>&1 || die "no bmake (apt install bmake), or set BMAKE"
	CROSS_CC=$TOOLS/$TRIPLE-cc
	JOBS=$(nproc)
}

# obsd_unpack ARCHIVE DEST PATTERN...: the members matching PATTERNs.
obsd_unpack() {
	archive=$1
	dest=$2
	shift 2
	mkdir -p "$dest"
	tar -xzf "$archive" -C "$dest" --wildcards --no-anchored --warning=no-unknown-keyword "$@" ||
		die "cannot unpack $* from $archive"
}

# obsd_toolchain [PACKAGE...]: the sysroot from the pinned sets and
# packages, the compiler wrapper, a test program and the ISA gate.
obsd_toolchain() {
	[ $# -gt 0 ] || set -- python
	wanted="$*"
	mkdir -p "$DL" "$SYSROOT" "$TOOLS"
	stamp="$OBSD_SETS $OBSD_PACKAGES | $wanted"
	if [ "$(cat "$SYSROOT/.sets" 2>/dev/null)" != "$stamp" ]; then
		say "Sysroot for $OBSD_NAME $OBSD_MACHINE ($OBSD_RELEASE)"
		rm -rf "$SYSROOT"
		mkdir -p "$SYSROOT/usr/local"
		# shellcheck disable=SC2086  # URL SHA256 SHA512 triples
		set -- $OBSD_SETS
		while [ $# -ge 3 ]; do
			file=$DL/$OBSD_NAME-$OBSD_MACHINE-$(basename "$1")
			cross_fetch "$1" "$file" "$2" "$3"
			# The C library, start files and headers; ld.so for the record.
			tar -tzf "$file" | grep -qx './usr/include/stdio.h' && obsd_unpack "$file" "$SYSROOT" './usr/include/*'
			obsd_unpack "$file" "$SYSROOT" './usr/lib/*'
			shift 3
		done
		# shellcheck disable=SC2086  # URL SHA256 SHA512 triples
		set -- $OBSD_PACKAGES
		while [ $# -ge 3 ]; do
			stem=$(basename "$1" .tgz | sed 's/-[0-9][^-]*$//')
			case " $wanted " in
				*" $stem "*)
					file=$DL/$OBSD_NAME-$OBSD_MACHINE-$(basename "$1")
					cross_fetch "$1" "$file" "$2" "$3"
					# Package members are relative to /usr/local: the
					# headers, the shared libraries, the interpreter's
					# sysconfig.
					obsd_unpack "$file" "$SYSROOT/usr/local" 'include/*' 'lib/lib*.so.*'
					if [ "$stem" = python ]; then
						obsd_unpack "$file" "$SYSROOT/usr/local" 'lib/python3.*/_sysconfigdata_*.py'
					fi ;;
			esac
			shift 3
		done
		[ -f "$SYSROOT/usr/include/stdio.h" ] || die "the sets gave no /usr/include"
		ls "$SYSROOT"/usr/lib/libc.so.* >/dev/null 2>&1 || die "the sets gave no libc.so"
		echo "$stamp" > "$SYSROOT/.sets"
	fi
	# OpenBSD's clang driver supplies what the target needs (PIE, the start
	# files, -fwrapv, retguard on arm64) and its lld execute-only text and
	# the highest version of each versioned library (libc.so.104.0, there
	# is no libc.so).  The pinned python and libpq are under /usr/local.
	cat > "$CROSS_CC" <<-WRAPPER
	#!/bin/sh
	# installer/cross/openbsd.sh: $OBSD_NAME $OBSD_MACHINE ($TRIPLE), baseline $BASELINE_CFLAGS
	exec "$OBSD_LLVM/bin/clang" --target=$TRIPLE --sysroot="$SYSROOT" $BASELINE_CFLAGS --ld-path="$OBSD_LLVM/bin/ld.lld" -L"$SYSROOT/usr/local/lib" -Wno-unused-command-line-argument "\$@"
	WRAPPER
	chmod +x "$CROSS_CC"
	printf '#include <stdio.h>\nint main(void){puts("hello");return 0;}\n' > "$TOOLS/hello.c"
	"$CROSS_CC" -O2 -o "$TOOLS/hello" "$TOOLS/hello.c" || die "the C compiler cannot link for $TRIPLE"
	obsd_check_program "$TOOLS/hello"
	obsd_retguard_probe
	isa_compiler_gate
	echo "$CROSS_CC: ready" >&2
}

# obsd_check_program FILE: a dynamic PIE that OpenBSD's ld.so runs.
obsd_check_program() {
	head=$("$LLVM_BIN/llvm-readelf" -h -l -d -n "$1") || die "$1 is not ELF"
	echo "$head" | grep -q 'OS/ABI: *UNIX - OpenBSD' || die "$1: OS/ABI is not OpenBSD"
	echo "$head" | grep -q 'Type: *DYN' || die "$1: not a position-independent executable"
	echo "$head" | grep -q 'Requesting program interpreter: /usr/libexec/ld.so\]' ||
		die "$1: interpreter is not /usr/libexec/ld.so"
	echo "$head" | grep -Eq '^ *OpenBSD +0x' || die "$1: no OpenBSD ident note"
	echo "$head" | grep -q 'OPENBSD_RANDOMIZE' || die "$1: no PT_OPENBSD_RANDOMIZE (stack protector cookie)"
	# Dynamic: libc.so.N.M from the release, so no syscall table of its own
	# (PT_OPENBSD_SYSCALLS marks a static program that carries libc).
	echo "$head" | grep -q '(NEEDED) *Shared library: \[libc\.so\.[0-9]*\.[0-9]*\]' ||
		die "$1: does not load the release's libc.so (linked static?)"
	echo "$head" | grep -q 'OPENBSD_SYSCALLS' && die "$1: carries its own syscall table (static libc)"
	why=$(obsd_hardening "$1" -)
	[ -z "$why" ] || die "$1: $why"
	echo "OpenBSD program check: $(basename "$1"): passed" >&2
}

# obsd_cookies FILE: how many retguard cookies (__retguard_*) FILE has.
obsd_cookies() {
	"$LLVM_BIN/llvm-nm" "$1" 2>/dev/null | grep -c ' __retguard_' || true
}

# obsd_retguard_probe: on arm64, the compiler guards a function that needs
# it (a call through a pointer and a local array: the return address is
# saved), and OBSD_CRT_COOKIES is set to the cookies OpenBSD's own start
# files (crtbeginS.o, crtendS.o) bring into every shared object, which
# obsd_hardening does not count as the object's own (a stock clang's
# object still has those, 2026-12-31).
obsd_retguard_probe() {
	OBSD_CRT_COOKIES=0
	[ "$CROSS_ARCH" = aarch64 ] || return 0
	: > "$TOOLS/empty.c"
	"$CROSS_CC" -shared -fPIC -o "$TOOLS/empty.so" "$TOOLS/empty.c" || die "cannot link a shared object for $TRIPLE"
	OBSD_CRT_COOKIES=$(obsd_cookies "$TOOLS/empty.so")
	printf 'int h(int (*p)(int *)) { int a[8] = {0}; return p(a) + a[1]; }\n' > "$TOOLS/rg.c"
	"$CROSS_CC" -O2 -c -o "$TOOLS/rg.o" "$TOOLS/rg.c" || die "cannot compile for $TRIPLE"
	"$LLVM_BIN/llvm-objdump" -d --no-show-raw-insn "$TOOLS/rg.o" | grep -Eq 'eor[[:space:]]+x15, x15, x30' ||
		die "$CROSS_CC does not emit retguard (no eor x15, x15, x30 in a function that saves its return address)"
	echo "retguard probe: passed (the start files bring $OBSD_CRT_COOKIES cookie(s))" >&2
}

# obsd_hardening FILE [-]: why FILE is not hardened as OpenBSD's own
# compiler hardens it (nothing when it is): execute-only text, the
# random-data segment, only OpenBSD's lld (and clang) in .comment, and on
# arm64 retguard cookies of its own beyond the start files' ("-": a
# program, whose start files differ; obsd_retguard_probe covers the
# compiler).
obsd_hardening() {
	segs=$("$LLVM_BIN/llvm-readelf" -lW "$1")
	# Flags are the column before the alignment: "  E" execute-only,
	# "R E" readable code.
	echo "$segs" | grep -E '^ *LOAD ' | grep -Eq ' R E | RWE ' &&
		echo "a readable code segment (text is not execute-only)"
	echo "$segs" | grep -q 'OPENBSD_RANDOMIZE' || echo "no PT_OPENBSD_RANDOMIZE segment"
	# Every tool .comment names must be OpenBSD's of the release's version
	# (the start files are the release's own, built by the same clang).
	# On riscv64 OpenBSD's clang writes no ident at all, natively too.
	comment=$("$LLVM_BIN/llvm-readelf" -p .comment "$1" 2>/dev/null | sed -n 's/^ *\[ *[0-9a-f]*\] //p')
	echo "$comment" | grep -qx "Linker: LLD $OBSD_LLVM_VERSION" ||
		echo "not linked by OpenBSD's lld $OBSD_LLVM_VERSION (.comment)"
	other=$(echo "$comment" | grep -vx "Linker: LLD $OBSD_LLVM_VERSION" |
		grep -vx "OpenBSD clang version $OBSD_LLVM_VERSION" | tr '\n' ';')
	[ -z "$other" ] || echo "built with other tools too (.comment: $other)"
	if [ "$CROSS_ARCH" = aarch64 ] && [ "${2:-}" != - ]; then
		cookies=$(obsd_cookies "$1")
		[ "$cookies" -gt "${OBSD_CRT_COOKIES:?obsd_toolchain first}" ] ||
			echo "no retguard cookies of its own ($cookies; the start files bring $OBSD_CRT_COOKIES): built without retguard"
	fi
}

# obsd_check_elf DIR: every ELF shared object under DIR (see the header).
obsd_check_elf() {
	n=0
	bad=0
	find "$1" -type f > "$LEGDIR/elf-files"
	while read -r f; do
		[ "$(head -c 4 "$f" | od -An -c | tr -d ' ')" = 177ELF ] || continue
		n=$((n + 1))
		rel=${f#"$1"/}
		out=$("$LLVM_BIN/llvm-readelf" -h -l -d -n "$f")
		fail() { echo "  FAIL $rel: $*" >&2; bad=1; }
		echo "$out" | grep -q 'OS/ABI: *UNIX - OpenBSD' || fail "OS/ABI is not OpenBSD"
		echo "$out" | grep -q 'Type: *DYN' || fail "not a shared object"
		echo "$out" | grep -q 'Requesting program interpreter' && fail "has an interpreter"
		echo "$out" | grep -Eq '\((RPATH|RUNPATH)\)' && fail "has a run path"
		echo "$out" | grep -E 'LOAD|GNU_STACK' | grep -q 'RWE' && fail "a writable and executable segment"
		case "$CROSS_ARCH" in
			aarch64)
				echo "$out" | grep -q 'Machine: *AArch64' || fail "not AArch64"
				echo "$out" | grep -q 'aarch64 feature: BTI, PAC' || fail "no BTI and PAC properties" ;;
			riscv64)
				echo "$out" | grep -q 'Machine: *RISC-V' || fail "not RISC-V"
				echo "$out" | grep -q 'double-float ABI' || fail "not the lp64d ABI" ;;
		esac
		for lib in $(echo "$out" | sed -n 's/.*(NEEDED) *Shared library: \[\(.*\)\]/\1/p'); do
			[ -f "$SYSROOT/usr/lib/$lib" ] || [ -f "$SYSROOT/usr/local/lib/$lib" ] ||
				fail "needs $lib, which OpenBSD $OBSD_RELEASE does not have"
		done
		hardening=$(obsd_hardening "$f")
		[ -z "$hardening" ] || echo "$hardening" | while read -r why; do echo "  FAIL $rel: $why" >&2; done
		[ -z "$hardening" ] || bad=1
		calls=$("$LLVM_BIN/llvm-objdump" -d --no-show-raw-insn "$f" | awk -F'\t' 'NF >= 2 && $1 ~ /^ *[0-9a-f]+:/ {print $2}' | grep -Ec '^(svc|ecall)\b' || true)
		[ "$calls" = 0 ] || fail "$calls system call instruction(s): only libc may make system calls (pinsyscalls)"
	done < "$LEGDIR/elf-files"
	[ "$n" -gt 0 ] || { echo "  FAIL: no ELF files under $1" >&2; bad=1; }
	[ "$bad" = 0 ] || die "OpenBSD ELF check failed"
	echo "OpenBSD ELF check: $n shared object(s) passed" >&2
	isa_binary_gate "$1"
}

# obsd_pyvar NAME: a build-time variable of the target's Python, from its
# _sysconfigdata (a literal dict; read, never run).
obsd_pyvar() {
	data=$(find "$SYSROOT/usr/local/lib" -path '*/python3.*/_sysconfigdata_*.py' 2>/dev/null | head -1)
	[ -n "$data" ] || die "no target Python sysconfig in the sysroot (obsd_toolchain python)"
	python3 -I -c '
import ast, sys
tree = ast.parse(open(sys.argv[1], encoding="utf-8").read())
for node in tree.body:
    if isinstance(node, ast.Assign) and node.targets[0].id == "build_time_vars":
        print(ast.literal_eval(node.value).get(sys.argv[2], ""))
' "$data" "$1"
}

# obsd_build_pqnative DIR: _pqnative.so in DIR (src/security/pqnative or
# backend/security/pqnative), with build.py's own compiler arguments, the
# build machine's Python headers swapped for the target's.
obsd_build_pqnative() {
	pyinc=$SYSROOT/usr/local/include/python$(obsd_pyvar VERSION)
	[ -f "$pyinc/Python.h" ] || die "no Python.h in $pyinc"
	python3 -I -B - "$1" "$CROSS_CC" "$pyinc" <<-'PY' || die "_pqnative.so did not build"
	import importlib.util, subprocess, sys, sysconfig
	here, cc, pyinc = sys.argv[1:4]
	spec = importlib.util.spec_from_file_location("pqbuild", f"{here}/build.py")
	build = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(build)
	host = "-I" + sysconfig.get_paths()["include"]
	args = build.command(cc, build.HERE / "_pqnative.so")
	assert host in args, args
	args[args.index(host)] = "-I" + pyinc
	print(" ".join(args))
	sys.exit(subprocess.run(args, check=False).returncode)
	PY
	[ -f "$1/_pqnative.so" ] || die "no $1/_pqnative.so"
}

# obsd_bmake PORTDIR ARG...: bmake on the port's Makefile, with a stand-in
# for bsd.port.mk that defines only what do-install uses (the commands
# OpenBSD's ports framework gives INSTALL_*), and an empty sys.mk.
obsd_bmake() {
	portdir=$1
	shift
	shim=$LEGDIR/mk
	mkdir -p "$shim"
	: > "$shim/sys.mk"
	cat > "$shim/bsd.port.mk" <<-'MK'
	# installer/cross/openbsd.sh: the part of the ports framework a port's
	# do-install reads; nothing else.
	INSTALL_DATA_DIR ?= install -d -m 755
	INSTALL_PROGRAM_DIR ?= install -d -m 755
	INSTALL_SCRIPT_DIR ?= install -d -m 755
	INSTALL_MAN_DIR ?= install -d -m 755
	INSTALL_PROGRAM ?= install -c -m 755
	INSTALL_SCRIPT ?= install -c -m 755
	INSTALL_DATA ?= install -c -m 644
	INSTALL_MAN ?= install -c -m 644
	MK
	(cd "$portdir" && "$BMAKE" -m "$shim" -f Makefile "$@")
}

# obsd_fake PORTDIR WRKSRC WRKDIR FAKE: the port's do-install into FAKE,
# with the variables the ports framework sets for it.
obsd_fake() {
	rm -rf "$4"
	python3 -I "$CROSS_DIR/openbsd_package.py" mtree "$4"
	(
		umask 022
		obsd_bmake "$1" do-install \
			WRKSRC="$2" WRKDIR="$3" FILESDIR="$1/files" \
			WRKINST="$4" DESTDIR="$4" PREFIX="$4/usr/local" TRUEPREFIX=/usr/local \
			LOCALBASE=/usr/local SYSCONFDIR=/etc LOCALSTATEDIR=/var \
			MODPY_BIN=python3 CC="$CROSS_CC"
	) || die "the port's do-install failed"
}

# obsd_port_var PORTDIR NAME: a variable of the port's Makefile.
obsd_port_var() {
	obsd_bmake "$1" -V "$2"
}

# obsd_pack PORTDIR FAKE OUT NAME PKGPATH DEPENDS [--generate]: the package.
# DEPENDS holds "RELEASE SPEC" lines, the @depend lines the native build
# writes for each release; each default package must be in the release's
# package index for this processor.
obsd_pack() {
	portdir=$1
	fake=$2
	out=$3
	name=$4
	pkgpath=$5
	depends=$6
	shift 6
	set -- "$@" --subst "SYSCONFDIR=/etc" --subst "LOCALSTATEDIR=/var"
	found=0
	index=$WORK/index.txt
	cross_download "https://cdn.openbsd.org/pub/OpenBSD/$OBSD_RELEASE/packages/$CROSS_ARCH/index.txt" "$index" ||
		die "cannot fetch the $OBSD_RELEASE $CROSS_ARCH package index"
	while read -r rel spec; do
		case "$rel" in "#"* | "") continue ;; esac
		[ "$rel" = "$OBSD_RELEASE" ] || continue
		default=${spec##*:}
		grep -q " $default\.tgz\$" "$index" ||
			die "$default (a dependency) is not in OpenBSD $OBSD_RELEASE's $CROSS_ARCH packages"
		set -- "$@" --depend "$spec"
		found=$((found + 1))
	done < "$depends"
	[ "$found" -gt 0 ] || die "$depends has no dependencies for $OBSD_RELEASE"
	[ -f "$portdir/pkg/MESSAGE" ] && set -- "$@" --display "$portdir/pkg/MESSAGE"
	python3 -I "$CROSS_DIR/openbsd_package.py" "$fake" "$out" \
		--name "$name" --pkgpath "$pkgpath" --arch "$OBSD_PKGARCH" \
		--version "$OBSD_PLIST_VERSION" --plist "$portdir/pkg/PLIST" \
		--comment "$(obsd_port_var "$portdir" COMMENT)" --descr "$portdir/pkg/DESCR" \
		--maintainer "$(obsd_port_var "$portdir" MAINTAINER)" \
		--www "$(obsd_port_var "$portdir" HOMEPAGE)" \
		--epoch "${SOURCE_DATE_EPOCH:-0}" "$@" || die "packing $out failed"
}

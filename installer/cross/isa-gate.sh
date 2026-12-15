#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# ISA gate: nothing built for a leg may need more than its CPU baseline
# (installer/cross/targets, BASELINE).  Clang 21 defaults riscv64 to RVA23,
# and FreeBSD 14.5's rv64gc userland died with SIGILL at the first vector
# instruction (smoke test, 2026-12-15); this keeps that from coming back.
#
#   sh installer/cross/isa-gate.sh NAME ARCH DIR
#
# Three checks (sourced by lib.sh's callers, which run them as they build):
#   isa_compiler_gate    every processor: the wrapper compiler predefines no
#                        feature macro beyond the baseline (riscv64: no V, B,
#                        Zicond ...; aarch64: no SVE, LSE, crypto, CRC beyond
#                        armv8-a; powerpc64le: POWER8, not POWER9 or later)
#   isa_rust_gate        every processor: rustc's target features for the
#                        target are the baseline's (nothing in RUSTFLAGS may
#                        raise them; wheels.sh refuses -C target-cpu too)
#   isa_binary_gate DIR  riscv64 only: every ELF file's arch attribute, and a
#                        disassembly with every optional extension decoded,
#                        hold nothing beyond rv64gc.  Not done for aarch64 or
#                        powerpc64le: OpenSSL's assembly there carries
#                        crypto-extension / POWER9 paths it chooses at run time
#                        from the CPU's own report (FreeBSD's elf_aux_info,
#                        NetBSD's sysctl), which a scan cannot tell from a
#                        compiler mistake; the compiler and Rust gates cover
#                        everything compiled.  On riscv64 OpenSSL is built
#                        no-asm instead (deps.sh), because nothing on FreeBSD
#                        or NetBSD probes RISC-V extensions.
#
# Same file in sysmanage and sysmanage-agent.

# isa_compiler_gate: macros the wrapper must not define, and must define.
isa_compiler_gate() {
	case "$CROSS_ARCH" in
		riscv64)
			deny="__riscv_vector __riscv_v __riscv_zba __riscv_zbb __riscv_zbc __riscv_zbs __riscv_zicond __riscv_zfa __riscv_zfh __riscv_zcb __riscv_zicbom"
			need="__riscv_m __riscv_a __riscv_f __riscv_d __riscv_c" ;;
		aarch64)
			deny="__ARM_FEATURE_SVE __ARM_FEATURE_SVE2 __ARM_FEATURE_SME __ARM_FEATURE_ATOMICS __ARM_FEATURE_CRYPTO __ARM_FEATURE_AES __ARM_FEATURE_SHA2 __ARM_FEATURE_SHA3 __ARM_FEATURE_CRC32 __ARM_FEATURE_RCPC __ARM_FEATURE_DOTPROD"
			need="__ARM_NEON" ;;
		powerpc64le)
			deny="_ARCH_PWR9 _ARCH_PWR10 __POWER9_VECTOR__"
			need="_ARCH_PWR8 __VSX__ __LITTLE_ENDIAN__" ;;
		*) die "no ISA gate for $CROSS_ARCH: add one to isa-gate.sh" ;;
	esac
	macros=$("$CROSS_CC" -dM -E -x c /dev/null) || die "the compiler for $TRIPLE does not run"
	bad=""
	for m in $deny; do
		echo "$macros" | grep -q "^#define $m " && bad="$bad +$m"
	done
	for m in $need; do
		echo "$macros" | grep -q "^#define $m " || bad="$bad -$m"
	done
	[ -z "$bad" ] || die "ISA gate: $CROSS_CC is not at the $CROSS_ARCH baseline ($BASELINE_CFLAGS):$bad"
	echo "ISA gate (compiler, $CROSS_ARCH $BASELINE_CFLAGS): passed" >&2
}

# isa_rust_gate: rustc's target_feature set, which must be exactly the
# baseline's (as rustc nightly-2026-12-01 reports it for each target).
isa_rust_gate() {
	case "$CROSS_ARCH" in
		riscv64) allowed=" a c d f m relax zaamo zalrsc zca zcd zicsr zifencei zmmul " ;;
		aarch64) allowed=" neon outline-atomics fp-armv8 " ;;
		powerpc64le) allowed=" altivec partword-atomics power8-altivec power8-crypto power8-vector quadword-atomics vsx " ;;
		*) die "no Rust ISA gate for $CROSS_ARCH" ;;
	esac
	bad=""
	for f in $(rustc --print cfg --target "$RUST_TARGET" | sed -n 's/^target_feature="\(.*\)"$/\1/p'); do
		case "$allowed" in *" $f "*) ;; *) bad="$bad $f" ;; esac
	done
	[ -z "$bad" ] || die "ISA gate: rustc targets $RUST_TARGET beyond the baseline:$bad"
	echo "ISA gate (Rust, $RUST_TARGET): passed" >&2
}

# rv64gc = i m a f d c + zicsr zifencei; LLVM also records what those imply:
# zmmul (m), zaamo / zalrsc (a), zca / zcd (c with d).
RV_ALLOWED=" m a f d c zicsr zifencei zmmul zaamo zalrsc zca zcd "
RV_MATTR=+v,+zba,+zbb,+zbs,+zbc,+zbkb,+zbkc,+zbkx,+zicond,+zfa,+zfh,+zcb,+zicbom,+zicbop,+zicboz,+zihintntl,+zawrs,+zvbb,+zvbc,+zvkg,+zvkned,+zvknhb,+zvksed,+zvksh,+zvkb,+zimop,+zcmop
# Mnemonics outside rv64gc (anchored; vector is "anything starting with v").
RV_DENY='^(v[a-z0-9.]*|sh[123]add(\.uw)?|add\.uw|slli\.uw|zext\.w|andn|orn|xnor|clzw?|ctzw?|cpopw?|maxu?|minu?|sext\.[bh]|zext\.h|rolw?|rori?w?|orc\.b|rev8|brev8|unzip|zip|pack[hw]?|bclri?|bexti?|binvi?|bseti?|clmul[hr]?|xperm[48]|czero\.(eqz|nez)|fli\.[sdh]|fminm\.[sdh]|fmaxm\.[sdh]|froundn?x?\.[sdh]|fcvtmod\.w\.d|fleq\.[sdh]|fltq\.[sdh]|fmvh\.x\.d|fmvp\.d\.x|c\.(lbu|lhu|lh|sb|sh|zext\.[bhw]|sext\.[bh]|not|mul)|cbo\.[a-z]+|prefetch\.[rwi]|ntl\.[a-z.]+|wrs\.(nto|sto)|mop\.[a-z0-9.]+|c\.mop\.[0-9]+)$'

# isa_binary_gate DIR: every RISC-V ELF file under DIR (see the header).
isa_binary_gate() {
	if [ "$CROSS_ARCH" != riscv64 ]; then
		echo "ISA gate (binaries): riscv64 only; $CROSS_ARCH is covered by the compiler and Rust gates" >&2
		return 0
	fi
	bad=0
	n=0
	noattr=0
	find "$1" -type f > "$LEGDIR/isa-files"
	while read -r f; do
		file "$f" | grep -q 'ELF.*RISC-V' || continue
		n=$((n + 1))
		rel=${f#"$1"/}
		arch=$("$LLVM_BIN/llvm-readelf" -A "$f" 2>/dev/null | awk '/TagName: arch/ {getline; print $2; exit}')
		if [ -z "$arch" ]; then
			noattr=$((noattr + 1))
		else
			extra=""
			for ext in $(echo "$arch" | tr '_' '\n' | sed '1s/^rv64i[0-9p]*$//; s/[0-9]*p[0-9]*$//'); do
				case "$RV_ALLOWED" in *" $ext "*) ;; *) extra="$extra $ext" ;; esac
			done
			if [ -n "$extra" ]; then echo "  FAIL attr  $rel:$extra" >&2; bad=1; fi
		fi
		hits=$("$LLVM_BIN/llvm-objdump" -d --no-show-raw-insn --mattr="$RV_MATTR" "$f" 2>/dev/null |
			awk -F'\t' 'NF >= 2 && $1 ~ /^ *[0-9a-f]+:/ {print $2}' | grep -E "$RV_DENY" |
			sort | uniq -c | sort -rn | head -5 | awk '{printf "%s %s, ", $2, $1}')
		if [ -n "$hits" ]; then echo "  FAIL insn  $rel: $hits" >&2; bad=1; fi
	done < "$LEGDIR/isa-files"
	echo "ISA gate (binaries, rv64gc): $n ELF files, $noattr without an arch attribute (disassembly-checked only)" >&2
	[ "$n" -gt 0 ] || { echo "  FAIL: no RISC-V ELF files under $1" >&2; bad=1; }
	[ "$bad" = 0 ] || die "ISA gate (binaries) failed"
	echo "ISA gate (binaries): passed" >&2
}

case "$0" in
	*isa-gate.sh)
		set -eu
		[ $# -eq 3 ] || { sed -n '5,33p' "$0" >&2; exit 2; }
		CROSS_DIR=$(cd "$(dirname "$0")" && pwd)
		# shellcheck source=installer/cross/lib.sh
		. "$CROSS_DIR/lib.sh"
		cross_init "$1" "$2"
		[ -x "$CROSS_CC" ] || die "no compiler wrappers yet: run toolchain.sh $1 $2 first"
		isa_compiler_gate
		if command -v rustc >/dev/null 2>&1; then
			RUSTUP_TOOLCHAIN=$RUST_TOOLCHAIN
			export RUSTUP_TOOLCHAIN
			isa_rust_gate
		fi
		isa_binary_gate "$3" ;;
esac

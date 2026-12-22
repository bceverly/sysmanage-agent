# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# The last step of every cross-built program tree that is not the private
# Python (sysmanage-nginx, the PostgreSQL server, NetBSD's sudo): sourced
# after lib.sh's cross_init and cross_toolchain, and isa-gate.sh.
#
#   cross_finish ROOT [REFUSED]
#
# For every ELF file under ROOT (the staged tree, as it will be installed):
#   * strip it (--strip-unneeded);
#   * NetBSD: join its writable segments into one (elf_segments.py; the
#     run-time linker takes exactly two PT_LOAD segments), and on riscv64
#     unbind PLT slots of weak symbols nothing defines (plt_weak.py; the
#     riscv loader fails a whole dlopen() on one), as assemble.sh does for
#     the runtime;
#   * check it is for the leg's processor, and that every library it needs
#     is a base-system library of the release (in the sysroot's /lib or
#     /usr/lib) or one ROOT itself provides -- never one of REFUSED
#     (shell patterns, default libssl.so.* libcrypto.so.*: the base
#     system's OpenSSL is older than the 3.5 linked in, and linking it by
#     accident would lose post-quantum key exchange);
# then the ISA gate (isa_binary_gate: nothing beyond rv64gc on riscv64).
# Same file in sysmanage and sysmanage-agent.

# The ELF files under $1, one per line.
cross_elf_files() {
	find "$1" -type f | while read -r cef_file; do
		if file "$cef_file" | grep -q ELF; then echo "$cef_file"; fi
	done
}

cross_finish() {
	cf_root=$1
	cf_refused=${2:-"libssl.so.* libcrypto.so.*"}
	case "$CROSS_ARCH" in
		riscv64) cf_machine=RISC-V ;;
		powerpc64le) cf_machine=PowerPC64 ;;
		aarch64) cf_machine=AArch64 ;;
		*) die "cross_finish: no machine name for $CROSS_ARCH" ;;
	esac
	cross_elf_files "$cf_root" > "$LEGDIR/finish-files"
	[ -s "$LEGDIR/finish-files" ] || die "cross_finish: no ELF files under $cf_root"
	while read -r cf_file; do
		"$LLVM_BIN/llvm-strip" --strip-unneeded "$cf_file"
	done < "$LEGDIR/finish-files"
	if [ "$CROSS_OS" = netbsd ]; then
		tr '\n' '\0' < "$LEGDIR/finish-files" |
			xargs -0 python3 -I "$CROSS_DIR/elf_segments.py" ||
			die "could not bring every ELF object to NetBSD's two segments"
		if [ "$CROSS_ARCH" = riscv64 ]; then
			python3 -I "$CROSS_DIR/plt_weak.py" --lib "$SYSROOT/lib" --lib "$SYSROOT/usr/lib" "$cf_root" ||
				die "could not unbind the PLT slots of weak symbols nothing defines"
			python3 -I "$CROSS_DIR/plt_weak.py" --check --lib "$SYSROOT/lib" --lib "$SYSROOT/usr/lib" "$cf_root" ||
				die "PLT slots of undefined weak symbols are still bound"
		fi
	fi
	cf_bad=0
	cf_n=0
	while read -r cf_file; do
		cf_n=$((cf_n + 1))
		cf_rel=${cf_file#"$cf_root"}
		cf_got=$("$LLVM_BIN/llvm-readelf" -h "$cf_file" | sed -n 's/^ *Machine: *//p')
		[ "$cf_got" = "$cf_machine" ] || { echo "  $cf_rel is for '$cf_got', not $CROSS_ARCH" >&2; cf_bad=1; }
		for cf_lib in $("$LLVM_BIN/llvm-readelf" -d "$cf_file" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
			if cross_refused "$cf_lib" "$cf_refused"; then
				echo "  $cf_rel links $cf_lib, which this build must not use" >&2
				cf_bad=1
			elif [ -e "$SYSROOT/lib/$cf_lib" ] || [ -e "$SYSROOT/usr/lib/$cf_lib" ]; then
				:
			elif [ -n "$(find "$cf_root" -name "$cf_lib" -print -quit)" ]; then
				:
			else
				echo "  $cf_rel needs $cf_lib: not a base library of $CROSS_NAME, nor in the tree" >&2
				cf_bad=1
			fi
		done
	done < "$LEGDIR/finish-files"
	echo "ELF files checked: $cf_n ($cf_machine, $CROSS_NAME)" >&2
	[ "$cf_bad" = 0 ] || die "ELF checks failed under $cf_root"
	isa_binary_gate "$cf_root"
}

# cross_refused LIB PATTERNS: whether LIB matches one of the patterns.
cross_refused() {
	set -f
	for cr_pat in $2; do
		# shellcheck disable=SC2254  # the entry IS the pattern
		case "$1" in $cr_pat) set +f; return 0 ;; esac
	done
	set +f
	return 1
}

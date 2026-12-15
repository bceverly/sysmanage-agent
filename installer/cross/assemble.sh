# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Step "assemble" of installer/cross/build.sh: install the cross-built
# wheels (and pip) into the staged tree, trim and strip it as
# installer/bsd-python/build-runtime.sh does, check every ELF file, run the
# ISA gate, and write the archive.  Sourced; needs lib.sh's cross_init and
# the earlier steps.  Same file in sysmanage and sysmanage-agent.

# What llvm-readelf says of the leg's processor and of its OS's ABI note.
cross_elf_expect() {
	case "$CROSS_ARCH" in
		riscv64) MACHINE='RISC-V' ;;
		aarch64) MACHINE='AArch64' ;;
		powerpc64le) MACHINE='PowerPC64' ;;
	esac
	case "$CROSS_OS" in
		freebsd) ABI_NOTE='NT_FREEBSD_ABI_TAG' ;;
		netbsd) ABI_NOTE='\.note\.netbsd\.ident' ;;
	esac
}

# cross_check_elf ROOT: every ELF file is for the leg's processor and OS,
# little-endian, has no run path, needs only libraries of the base system or
# of the tree, and exports none of the static libraries' symbols.
cross_check_elf() {
	root=$1
	cross_elf_expect
	baselibs=$(find "$SYSROOT/lib" "$SYSROOT/usr/lib" -maxdepth 1 \( -type f -o -type l \) -exec basename {} \; | sort -u)
	bad=0
	n=0
	find "$root" -type f > "$LEGDIR/files"
	while read -r f; do
		file "$f" | grep -q ELF || continue
		header=$("$LLVM_BIN/llvm-readelf" -h "$f")
		# config-3.12/python.o is a relocatable object (a native build keeps it too).
		echo "$header" | grep -q 'Type:.*REL ' && continue
		n=$((n + 1))
		echo "$header" | grep -q "Machine:.*$MACHINE" || { echo "  $f: not $MACHINE" >&2; bad=1; }
		echo "$header" | grep -q 'little endian' || { echo "  $f: not little-endian" >&2; bad=1; }
		"$LLVM_BIN/llvm-readelf" -n "$f" | grep -q "$ABI_NOTE" || { echo "  $f: no $CROSS_OS ABI note" >&2; bad=1; }
		dynamic=$("$LLVM_BIN/llvm-readelf" -d "$f")
		if echo "$dynamic" | grep -qE 'RPATH|RUNPATH'; then echo "  $f: has a run path" >&2; bad=1; fi
		for lib in $(echo "$dynamic" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
			echo "$baselibs" | grep -qx "$lib" && continue
			[ -n "$(find "$root" -name "$lib" -print -quit)" ] && continue
			echo "  $f needs $lib (in neither the base system nor the tree)" >&2
			bad=1
		done
		if "$LLVM_BIN/llvm-nm" -D --defined-only "$f" 2>/dev/null |
			grep -qE ' (OPENSSL_init_crypto|SSL_new|EVP_DigestInit_ex|ffi_call|sqlite3_open|yaml_parser_initialize)$'; then
			echo "  $f exports the static libraries' symbols" >&2
			bad=1
		fi
	done < "$LEGDIR/files"
	echo "ELF files checked: $n ($MACHINE, $CROSS_OS)" >&2
	[ "$n" -gt 0 ] || bad=1
	if [ -n "$(find "$root" -type l)" ]; then
		echo "  symlinks in the tree (the package builders take files only):" >&2
		find "$root" -type l >&2
		bad=1
	fi
	[ "$bad" = 0 ] || die "ELF checks failed for $CROSS_NAME $CROSS_ARCH"
}

cross_assemble() {
	root=$STAGE$PREFIX
	lib=$root/lib/python$PY_XY
	bpy=$BUILDPY/bin/python$PY_XY
	# shellcheck disable=SC1091  # crossenv's, made by the crossenv step
	. "$XENV/bin/activate"
	say "Install the wheels and pip into $root"
	# pip from the wheel ensurepip carries (native: --with-ensurepip=install).
	# --ignore-installed: pip and packaging are in crossenv's own cross
	# site-packages already, and pip would otherwise leave them OUT of --root.
	pipwhl=$(ls "$lib"/ensurepip/_bundled/pip-*.whl)
	cross-pip --disable-pip-version-check -q install --ignore-installed --no-deps --no-index \
		--no-compile --root "$STAGE" --prefix "$PREFIX" "$pipwhl" "$WHEELS"/*.whl
	say "Trim and strip"
	# As build-runtime.sh: ensurepip stays (the agent makes venvs); bin/
	# holds the interpreter alone.
	rm -rf "$lib/idlelib" "$lib/tkinter" "$lib/turtledemo" "$lib/lib2to3" "$root/share" "$root/lib/pkgconfig"
	find "$root/bin" -mindepth 1 ! -name "python$PY_XY" -exec rm -f {} +
	rm -f "$lib"/config-*/libpython*.a
	find "$root" -type f \( -name '*.so' -o -perm -u+x \) | while read -r f; do
		if file "$f" | grep -q ELF; then "$LLVM_BIN/llvm-strip" --strip-unneeded "$f"; fi
	done
	# pip records the local wheel path of a file install; a PyPI one would not.
	find "$lib/site-packages" -name direct_url.json -path '*.dist-info/*' -delete
	# The build's sysconfig names the wrappers; on the target the compiler is
	# plain cc / c++ (as a native build records), so a later `pip install` of
	# a C extension there finds one.  -L / -I to the build-only deps go (a
	# native build's point at its deleted temporary directory too);
	# EXCLUDE_LIBS stays, as build-runtime.sh records it.
	for sc in "$lib"/_sysconfigdata_*.py "$lib"/config-"$PY_XY"*/Makefile; do
		sed -i -e "s#$TOOLS/$TRIPLE-c++#c++#g" -e "s#$TOOLS/$TRIPLE-cc#cc#g" \
			-e "s#$LLVM_BIN/llvm-ar#ar#g" -e "s#$LLVM_BIN/llvm-ranlib#ranlib#g" \
			-e "s#$LLVM_BIN/llvm-readelf#readelf#g" -e "s#$LLVM_BIN/llvm-strip#strip#g" \
			-e "s#-L$DEPS/lib##g" -e "s#-I$DEPS/include##g" "$sc"
	done
	"$bpy" -m compileall -q -j0 -d "$PREFIX/lib/python$PY_XY" "$lib" >/dev/null || true
	{
		echo "SysManage private Python, cross-built $(date -u +%Y-%m-%dT%H:%M:%SZ)"
		echo "on $(uname -srm) for $TRIPLE (installer/cross)"
		echo "CPython $PY_VERSION, OpenSSL $OPENSSL_VERSION, SQLite $SQLITE_VERSION, libffi $LIBFFI_VERSION, libyaml $LIBYAML_VERSION"
		echo
		# What `python3.12 -m pip freeze --all` prints on the target.
		cross-pip --disable-pip-version-check list --path "$lib/site-packages" --format=freeze
	} > "$root/SYSMANAGE-RUNTIME"
	# The agent's runtime links nothing outside the base system (the server's
	# OS library packages are not supported by the cross build yet).
	: > "$root/SYSMANAGE-OS-PACKAGES"
	deactivate

	say "Checks"
	cross_check_elf "$root"
	isa_binary_gate "$root"
	echo "Files still naming the build machine's paths (informational):" >&2
	grep -rlI --exclude='*.pyc' "$CROSS_CACHE" "$root" | sed "s#^$root/#  #" >&2 || true

	say "Archive"
	# Rooted at /, as build-runtime.sh writes it; owned by root.
	tar -czf "$LEGDIR/$ARCHIVE" --owner=0 --group=0 --numeric-owner -C "$STAGE" "${PREFIX#/}"
	du -sh "$root" "$LEGDIR/$ARCHIVE" >&2
}

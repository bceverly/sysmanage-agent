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

# cross_check_symbols ROOT: every symbol an ELF file of the tree takes from
# elsewhere at run time (undefined, not weak) is defined by a library of the
# base system or by a file of the tree (the interpreter included: extension
# modules take Python's own symbols from it).  The run-time linker refuses
# the rest only when the file is loaded, on the target ("Undefined PLT
# symbol \"alloca\"" from _ctypes on NetBSD, CI 2026-12-16), so it is
# checked here, where the build can still fail.
cross_check_symbols() {
	root=$1
	symdir=$LEGDIR/symbols
	rm -rf "$symdir"
	mkdir -p "$symdir"
	# C collation: sort and comm must agree on the order.
	find "$SYSROOT/lib" "$SYSROOT/usr/lib" -maxdepth 1 -type f \( -name '*.so' -o -name '*.so.*' \) |
		while read -r f; do "$LLVM_BIN/llvm-nm" -D --defined-only "$f" 2>/dev/null; done |
		awk '{print $NF}' | sed 's/@.*//' | LC_ALL=C sort -u > "$symdir/base"
	: > "$symdir/elfs"
	while read -r f; do
		file "$f" | grep -qE 'ELF.*(shared object|executable)' && echo "$f" >> "$symdir/elfs"
	done < "$LEGDIR/files"
	while read -r f; do "$LLVM_BIN/llvm-nm" -D --defined-only "$f" 2>/dev/null; done < "$symdir/elfs" |
		awk '{print $NF}' | sed 's/@.*//' | LC_ALL=C sort -u > "$symdir/tree"
	[ -s "$symdir/base" ] || die "no symbols read from the base system's libraries in $SYSROOT"
	LC_ALL=C sort -u "$symdir/base" "$symdir/tree" > "$symdir/all"
	missing=0
	while read -r f; do
		"$LLVM_BIN/llvm-nm" -D --undefined-only "$f" 2>/dev/null | awk '$1 == "U" {print $2}' |
			sed 's/@.*//' | LC_ALL=C sort -u | LC_ALL=C comm -23 - "$symdir/all" > "$symdir/missing"
		if [ -s "$symdir/missing" ]; then
			echo "  ${f#"$root"/} takes symbols nothing here defines: $(tr '\n' ' ' < "$symdir/missing")" >&2
			missing=1
		fi
	done < "$symdir/elfs"
	echo "undefined symbols checked in $(wc -l < "$symdir/elfs") files against $(wc -l < "$symdir/base") of the base system" >&2
	[ "$missing" = 0 ]
}

# cross_check_elf ROOT: every ELF file is for the leg's processor and OS,
# little-endian, has two PT_LOAD segments on NetBSD, has no run path, needs
# only libraries of the base system or of the tree, takes only symbols they
# define, and exports none of the static libraries' symbols.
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
		if [ "$CROSS_OS" = netbsd ]; then
			loads=$("$LLVM_BIN/llvm-readelf" -lW "$f" | grep -c '^  LOAD ')
			[ "$loads" = 2 ] || { echo "  $f: $loads PT_LOAD segments (NetBSD loads 2 only)" >&2; bad=1; }
		fi
		dynamic=$("$LLVM_BIN/llvm-readelf" -d "$f")
		if echo "$dynamic" | grep -qE 'RPATH|RUNPATH'; then echo "  $f: has a run path" >&2; bad=1; fi
		for lib in $(echo "$dynamic" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
			echo "$baselibs" | grep -qx "$lib" && continue
			[ -n "$(find "$root" -name "$lib" -print -quit)" ] && continue
			echo "  $f needs $lib (in neither the base system nor the tree)" >&2
			bad=1
		done
		if "$LLVM_BIN/llvm-nm" -D --defined-only "$f" 2>/dev/null |
			grep -qE ' (OPENSSL_init_crypto|SSL_new|EVP_DigestInit_ex|ffi_call|sqlite3_open|yaml_parser_initialize|PQconnectdb|jpeg_CreateDecompress|ares_init)$'; then
			echo "  $f exports the static libraries' symbols" >&2
			bad=1
		fi
	done < "$LEGDIR/files"
	echo "ELF files checked: $n ($MACHINE, $CROSS_OS)" >&2
	[ "$n" -gt 0 ] || bad=1
	cross_check_symbols "$root" || bad=1
	if [ "$CROSS_OS" = netbsd ] && [ "$CROSS_ARCH" = riscv64 ]; then
		"$BUILDPY/bin/python$PY_XY" -I "$CROSS_DIR/plt_weak.py" --check \
			--lib "$SYSROOT/lib" --lib "$SYSROOT/usr/lib" "$root" || bad=1
	fi
	# Extensions whose build may fail quietly (gevent's c-ares resolver is
	# "optional" to its setup.py; an import of the package still works).
	if [ "$PRODUCT" = server ]; then
		for ext in gevent/resolver/cares PIL/_imaging psycopg_c/_psycopg; do
			[ -n "$(find "$root" -path "*/site-packages/$ext.*so" -print -quit)" ] ||
				{ echo "  no $ext extension module was built" >&2; bad=1; }
		done
	fi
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
	# NetBSD's run-time linker takes two PT_LOAD segments only (lib.sh).
	if [ "$CROSS_OS" = netbsd ]; then
		find "$root" -type f -exec sh -c 'file "$1" | grep -q ELF' _ {} \; -print0 |
			xargs -0 -r "$bpy" -I "$CROSS_DIR/elf_segments.py" ||
			die "could not bring every ELF object to NetBSD's two segments"
	fi
	# NetBSD's riscv run-time linker fails a whole dlopen() under RTLD_NOW
	# when a PLT slot names a weak symbol nothing defines (plt_weak.py).
	if [ "$CROSS_OS" = netbsd ] && [ "$CROSS_ARCH" = riscv64 ]; then
		"$bpy" -I "$CROSS_DIR/plt_weak.py" --lib "$SYSROOT/lib" --lib "$SYSROOT/usr/lib" "$root" ||
			die "could not unbind the PLT slots of weak symbols nothing defines"
	fi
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
		if [ "$PRODUCT" = server ]; then
			echo "static: libpq (PostgreSQL $PG_VERSION), libjpeg-turbo $JPEG_VERSION, c-ares $CARES_VERSION"
		fi
		echo
		# What `python3.12 -m pip freeze --all` prints on the target.
		cross-pip --disable-pip-version-check list --path "$lib/site-packages" --format=freeze
	} > "$root/SYSMANAGE-RUNTIME"
	# Nothing outside the base system: the agent's runtime needs none, and the
	# server's libpq, libjpeg and c-ares are linked in statically
	# (server-deps.sh), so its package depends on no OS library package.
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

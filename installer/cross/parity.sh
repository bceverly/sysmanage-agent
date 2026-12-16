# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Step "parity" of installer/cross/build.sh: how the cross-built tree
# compares with what installer/bsd-python/build-runtime.sh would build
# natively from the same pins, requirements and configure flags.  A report,
# except that it FAILS when a distribution the requirements resolve to (or
# pip, or PyYAML's C extension) is missing from the tree.  Sourced; needs
# the earlier steps.  Same file in sysmanage and sysmanage-agent.

# Why a CPython module may be missing, when a native build lacks it too.
cross_module_reason() {
	case "$1" in
		_gdbm) echo "no gdbm in the base system (native: same)" ;;
		_tkinter) echo "no Tcl/Tk (native: same)" ;;
		readline) echo "--without-readline (native: same)" ;;
		_test* | _xxtestfuzz | _ctypes_test | xxsubtype) echo "--disable-test-modules (native: same)" ;;
		_scproxy) echo "macOS only (native: same)" ;;
		spwd) echo "no shadow.h on the BSDs (native: same)" ;;
		_crypt) echo "NetBSD: crypt is in libcrypt, which 3.12's configure does not link (native: same)" ;;
		_curses | _curses_panel) echo "NetBSD's base curses is not ncurses, the only one 3.12 looks for (native: same)" ;;
		*) echo "CHECK: no native reason known" ;;
	esac
}

# cross_parity REQUIREMENTS_ARGS...
cross_parity() {
	root=$STAGE$PREFIX
	lib=$root/lib/python$PY_XY
	src=$WORK/py-src/Python-$PY_VERSION
	cross_rust_env   # maturin needs the target to prepare cryptography's metadata
	TMPDIR=$LEGDIR/tmp
	mkdir -p "$TMPDIR"
	export TMPDIR
	# shellcheck disable=SC1091  # crossenv's, made by the crossenv step
	. "$XENV/bin/activate"
	PATH="$PATH:$XENV/build/bin"
	bad=0

	say "1. CPython modules (the same configure flags as a native build)"
	echo "lib-dynload: $(find "$lib/lib-dynload" -name '*.so' | wc -l) modules"
	echo "not built, and why:"
	sed -n 's/^MODULE_\([A-Z0-9_]*\)_STATE=\(.*\)$/\1 \2/p' "$src/Makefile" | grep -v ' yes$' |
		while read -r module state; do
			module=$(echo "$module" | tr '[:upper:]' '[:lower:]')
			printf '  %-22s %-9s %s\n' "$module" "$state" "$(cross_module_reason "$module")"
		done
	echo "  (xxlimited and xxlimited_35 ARE built: in 3.12 they depend only on"
	echo "  --with-trace-refs, so a native build-runtime.sh run installs them too)"

	say "2. Distributions: the requirements resolved now for the target vs the tree"
	cross_server_env
	cross-pip --disable-pip-version-check -q --no-cache-dir install --dry-run --ignore-installed \
		--no-build-isolation --report "$WORK/resolve.json" "$@" >"$WORK/resolve.log" 2>&1 ||
		{ tail -20 "$WORK/resolve.log" >&2; die "the requirements do not resolve for $TRIPLE"; }
	"$BUILDPY/bin/python$PY_XY" -I "$CROSS_DIR/parity.py" "$WORK/resolve.json" "$lib/site-packages" \
		"$lib/ensurepip/_bundled" || bad=1

	say "3. Compiled code beyond a native run"
	echo "  the optional C accelerators (native pip takes these packages' pure wheels):"
	for package in websockets aiohttp sqlalchemy frozenlist multidict propcache yarl; do
		printf '    %-11s %s .so\n' "$package" "$(find "$lib/site-packages/$package" -name '*.so' 2>/dev/null | wc -l)"
	done
	count=$(find "$lib/site-packages/yaml" -name '_yaml*.so' | wc -l)
	echo "  PyYAML's C extension (yaml/_yaml*.so): $count (native: none, no libyaml there)"
	[ "$count" -ge 1 ] || { echo "  FAIL: yaml._yaml is missing" >&2; bad=1; }
	for package in pip packaging; do
		[ -d "$lib/site-packages/$package" ] || { echo "  FAIL: $package is missing" >&2; bad=1; }
	done

	say "4. Other differences from a native run"
	asm="with assembly"
	[ "$CROSS_ARCH" = riscv64 ] && asm="no-asm (decided 2026-12-15)"
	echo "  - OpenSSL: $asm; native configures with assembly."
	echo "  - CPU: explicit $BASELINE_CFLAGS; native uses the base compiler's default."
	echo "  - sysconfig records this machine's build paths; CC / AR are rewritten to cc / ar."
	echo "  - Platform tag $(cross-python -c 'import sysconfig; print(sysconfig.get_platform())'); only later pip installs of binary wheels see it (none exist for the BSDs)."
	echo "  - No run-time check here (nothing runs the target): the CI smoke test imports, handshakes and makes a venv in a VM."
	deactivate
	[ "$bad" = 0 ] || die "parity check failed (a distribution is missing)"
	echo "PARITY CHECK PASSED" >&2
}

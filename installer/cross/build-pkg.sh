#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Cross-build pkg(8) itself (ports-mgmt/pkg) for the FreeBSD processors that
# have no package repository (riscv64 and powerpc64le: pkg.FreeBSD.org has
# only base and kmods there).  A stock FreeBSD 14 / 15 system has only the
# bootstrapper /usr/sbin/pkg, which would download the real pkg from that
# repository, so on these processors nobody could install any .pkg, ours
# included.  The release ships this package beside the agent's, and the
# bootstrapper installs it from the local file.
#
#   sh installer/cross/build-pkg.sh NAME ARCH OUTDIR
#
#   NAME    the FreeBSD leg (freebsd14, freebsd15)
#   ARCH    riscv64 or powerpc64le (pkg ABI names); aarch64 also builds
#   OUTDIR  where pkg-VERSION.pkg is written
#
# The toolchain comes from installer/cross/toolchain.sh NAME ARCH, whose
# output (sh assignments: CC, AR, RANLIB, STRIP, READELF, SYSROOT, TRIPLE,
# LLVM_BIN ...) is evaluated here; CROSS_TOOLCHAIN names another script with
# the same contract.  PKG_WORK keeps the download and build tree (default: a
# temporary directory, removed at the end).
#
# The package is what the official one holds (pkg.FreeBSD.org's
# FreeBSD:14:amd64 pkg-2.9.4.pkg, compared 2026-12-15): pkg and pkg-static
# in /usr/local/sbin, libpkg, headers, man pages, periodic scripts,
# etc/pkg.conf.sample, rc.d/pkg_triggers and the ports framework's files,
# described by installer/cross/pkg_tool_manifest.py and packed with bsdtar
# as the agent's package is.  pkg's NEEDED libraries are all base libraries
# (checked here against the sysroot); sqlite, libucl, Lua, libfetch and the
# rest are pkg's own copies, linked in.
#
# Installing it with the base system's bootstrapper, /usr/sbin/pkg (proven
# on a fresh FreeBSD 14.5 riscv64, 2026-12-15, then the agent's package):
#
#   fetch -o pkg-VERSION.pkg URL-of-pkg-VERSION-NAME-ARCH.pkg
#   pkg add ./pkg-VERSION.pkg
#   pkg add ./sysmanage-agent-AGENTVERSION-NAME-ARCH.pkg
#
# The file name matters: the bootstrapper takes "pkg add FILE" as a local
# install of pkg only when FILE's name is pkg.pkg or pkg-<anything without a
# dash>.pkg (usr.sbin/pkg/pkg.c, pkg_is_pkg_pkg).  Any other name, the
# release's pkg-VERSION-NAME-ARCH.pkg included, falls through to a network
# bootstrap from pkg.FreeBSD.org, which fails on these processors ("A
# pre-built version of pkg could not be found for your system").  No
# signature is needed: a local bootstrap checks one only when SIGNATURE_TYPE
# is set in the environment or in /usr/local/etc/pkg.conf (which does not
# exist before pkg is installed); the signature_type of /etc/pkg/FreeBSD.conf
# applies to its repositories, not to a local file (usr.sbin/pkg/config.c,
# releng/14.5 and releng/15.1).  Where an operator has set one, add
# "env SIGNATURE_TYPE=none" before the pkg add.  The bootstrapper then runs
# the package's own pkg-static add FILE; no prompt, no network.

set -eu

[ $# -eq 3 ] || { echo "usage: $0 NAME ARCH OUTDIR" >&2; exit 2; }
NAME=$1
ARCH=$2
OUTDIR=$3
HERE=$(cd "$(dirname "$0")" && pwd)

# pkg 2.9.4, the version FreeBSD's ports tree builds (ports-mgmt/pkg,
# DISTVERSION 2.9.4).  The SHA-256 is the one ports-mgmt/pkg/distinfo
# records for freebsd-pkg-2.9.4_GH0.tar.gz (distinfo TIMESTAMP 1795796431,
# fetched 2026-12-15 from github.com/freebsd/freebsd-ports main); the
# tarball GitHub served that day had the same digest.  PKG_SHA512 is our own
# SHA-512 of the same, distinfo-checked bytes (computed 2026-12-15); the
# tarball must match both (installer/bsd-python/digests.sh).  A new
# release: take DISTVERSION and the SHA256 line from the port's Makefile and
# distinfo together, check the downloaded tarball against that SHA-256, and
# change all three lines here (PKG_SHA512 from the same bytes).
# .github/workflows/pinned-python.yml (scripts/pinned_cross_refresh.py) does
# exactly that when the port moves, and proposes it.
PKG_VERSION=2.9.4
PKG_SHA256=a565406cbf7e9290f2bb3c2fd3c1ada9084a8064241527c8f4a1fd98a894f118
PKG_SHA512=1e63128095be8be91620f2e6c5f71b47a5809fad2a9cf7c1d182bcf351cbb320874a9d0671040c8f50b382775916eae477fe3851ddfd3fe42a43c1f84397ede3
PKG_URL=https://codeload.github.com/freebsd/pkg/tar.gz/$PKG_VERSION

# The ISA baseline, added here as well as by the toolchain so a toolchain
# that forgot it can never produce code the target cannot run: Ubuntu's
# clang 21 defaults riscv64 to RVA23 (vector, bit-manipulation...), and
# FreeBSD 14.5 runs rv64gc userland only (SIGILL, 2026-12-15).
case "$ARCH" in
	riscv64) BASELINE="-march=rv64gc -mabi=lp64d" ;;
	powerpc64le) BASELINE="-mcpu=power8" ;;
	aarch64) BASELINE="-march=armv8-a" ;;
	*) echo "build-pkg.sh: no FreeBSD cross build for $ARCH" >&2; exit 2 ;;
esac
case "$NAME" in
	freebsd[0-9]*) MAJOR=${NAME#freebsd} ;;
	*) echo "build-pkg.sh: $NAME is not a FreeBSD leg" >&2; exit 2 ;;
esac

TOOLCHAIN=${CROSS_TOOLCHAIN:-$HERE/toolchain.sh}
[ -f "$TOOLCHAIN" ] || { echo "build-pkg.sh: no toolchain script $TOOLCHAIN" >&2; exit 1; }
# Not eval "$(...)" directly: that would hide the script's failure.
ASSIGNMENTS=$(sh "$TOOLCHAIN" "$NAME" "$ARCH") || {
	echo "build-pkg.sh: $TOOLCHAIN $NAME $ARCH failed" >&2
	exit 1
}
eval "$ASSIGNMENTS"
for var in CC AR RANLIB STRIP READELF SYSROOT TRIPLE LLVM_BIN; do
	eval "value=\${$var:-}"
	[ -n "$value" ] || { echo "build-pkg.sh: the toolchain set no $var" >&2; exit 1; }
done
# The LLVM binutils pick their mode from the name they are called by, and
# read a triple-named link such as riscv64-unknown-freebsd14.5-strip as
# "riscv64-unknown-freebsd14" plus an extension (2026-12-15): -ar and
# -ranlib refuse to run ("not ranlib, ar, lib or dlltool"), -strip runs as
# llvm-objcopy and strips nothing, -readelf runs as llvm-readobj and prints
# another format.  Call the LLVM programs by their own names instead.
AR=$LLVM_BIN/llvm-ar
RANLIB=$LLVM_BIN/llvm-ranlib
STRIP=$LLVM_BIN/llvm-strip
READELF=$LLVM_BIN/llvm-readelf
for tool in "$AR" "$RANLIB" "$STRIP" "$READELF"; do
	[ -x "$tool" ] || { echo "build-pkg.sh: no $tool" >&2; exit 1; }
done

mkdir -p "$OUTDIR"
OUTDIR=$(cd "$OUTDIR" && pwd)
if [ -n "${PKG_WORK:-}" ]; then
	WORK=$PKG_WORK
	mkdir -p "$WORK"
	WORK=$(cd "$WORK" && pwd)
else
	WORK=$(mktemp -d "${TMPDIR:-/tmp}/build-pkg.XXXXXX")
	trap 'rm -rf "$WORK"' EXIT
fi

say() { printf '\n==> %s\n' "$*"; }
die() { echo "build-pkg.sh: $*" >&2; exit 1; }

# shellcheck source=installer/bsd-python/digests.sh
. "$HERE/../bsd-python/digests.sh"

TARBALL=$WORK/freebsd-pkg-${PKG_VERSION}_GH0.tar.gz
if ! digests_match "$TARBALL" "$PKG_SHA256" "$PKG_SHA512"; then
	curl -fsSL --retry 3 --proto '=https' -o "$TARBALL.part" "$PKG_URL"
	mv "$TARBALL.part" "$TARBALL"
fi
digests_verify "freebsd-pkg-${PKG_VERSION}_GH0.tar.gz" "$TARBALL" "$PKG_SHA256" "$PKG_SHA512" ||
	die "freebsd-pkg-${PKG_VERSION}_GH0.tar.gz is not the pinned tarball -- refusing to build it."

SRC=$WORK/src-$NAME-$ARCH
rm -rf "$SRC"
mkdir -p "$SRC"
tar -xzf "$TARBALL" -C "$SRC"
SRC=$SRC/pkg-$PKG_VERSION
[ -x "$SRC/configure" ] || die "the pkg $PKG_VERSION tarball has no configure"
# pkg's configure (bbuild, plain sh) has no --host: it takes the machine it
# builds for from config.guess beside it, else from uname, which would be
# this Linux machine (and then it wants libbsd).  Answer with the target.
printf '#!/bin/sh\necho %s\n' "$TRIPLE" >"$SRC/config.guess"
chmod 0755 "$SRC/config.guess"

BUILD=$WORK/build-$NAME-$ARCH
STAGE=$WORK/stage-$NAME-$ARCH
rm -rf "$BUILD" "$STAGE"
mkdir -p "$BUILD" "$STAGE"
# The makefiles take CFLAGS from the environment (CFLAGS?=) and add their
# own warnings to it; configure records it for its checks.
CFLAGS="${CFLAGS:-} $BASELINE -O2 -pipe"
export CFLAGS

say "Configuring pkg $PKG_VERSION for $NAME $ARCH ($TRIPLE)"
cd "$BUILD"
# The same arguments as the port (CONFIGURE_ARGS).
CC=$CC AR=$AR RANLIB=$RANLIB STRIP=$STRIP \
	sh "$SRC/configure" --prefix=/usr/local --mandir=/usr/local/share/man \
	>"$WORK/configure-$NAME-$ARCH.log" 2>&1 || {
	tail -40 "$WORK/configure-$NAME-$ARCH.log" >&2
	exit 1
}
grep -q "^Host: $TRIPLE\$" "$WORK/configure-$NAME-$ARCH.log" ||
	die "configure did not build for $TRIPLE (see $WORK/configure-$NAME-$ARCH.log)"
# OSMAJOR names the default INDEX file and gates major-version upgrades;
# configure reads it from the sysroot's <sys/param.h>.
grep -q "^#define OSMAJOR	$MAJOR\$" libpkg/pkg.h || die "libpkg/pkg.h has no OSMAJOR $MAJOR"
grep -q "^#define HAVE_STATIC 1" pkg_config.h || die "configure will not build pkg-static"

say "Building"
JOBS=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
make -j"$JOBS" >"$WORK/make-$NAME-$ARCH.log" 2>&1 || {
	tail -40 "$WORK/make-$NAME-$ARCH.log" >&2
	exit 1
}

say "Staging"
make install DESTDIR="$STAGE" >"$WORK/install-$NAME-$ARCH.log" 2>&1 || {
	tail -40 "$WORK/install-$NAME-$ARCH.log" >&2
	exit 1
}
L=$STAGE/usr/local
# What the port and the ports framework add (ports-mgmt/pkg Makefile:
# post-install, PORTDOCS, USE_LDCONFIG, USE_RC_SUBR, @dir; the license and
# SBOM files), with the official package's contents.
install -m 0644 "$SRC/src/pkg.conf.sample" "$L/etc/pkg.conf.sample"
mkdir -p "$L/lib/compat/pkg" "$L/libdata/ldconfig" "$L/share/doc/pkg" \
	"$L/etc/rc.d" "$L/share/licenses/pkg-$PKG_VERSION" "$L/share/sbom/pc"
echo /usr/local/lib/compat/pkg >"$L/libdata/ldconfig/pkg"
install -m 0644 "$SRC/NEWS" "$L/share/doc/pkg/NEWS"
# ports-mgmt/pkg/files/pkg_triggers.in with %%PREFIX%% replaced.
cat >"$L/etc/rc.d/pkg_triggers" <<'RC'
#!/bin/sh

# KEYWORD: firstboot
# PROVIDE: pkg_triggers
# REQUIRE: mountcritlocal
# BEFORE: LOGIN

# Triggers are deferred when packages are installed or removed with a root
# directory other than /, for example while preparing an installation image.
# They can only be executed from the installed system, on its first boot.
#

. /etc/rc.subr

name="pkg_triggers"
rcvar="pkg_triggers_enable"

: ${pkg_triggers_enable:="YES"}
: ${pkg_triggers_command:="/usr/local/sbin/pkg"}
: ${pkg_triggers_dir:="/var/db/pkg/triggers"}

start_cmd="pkg_triggers_start"
stop_cmd=":"

pkg_triggers_start()
{
	# Nothing to do when no trigger has been deferred.
	set -- "${pkg_triggers_dir}"/*
	if [ ! -e "$1" ]; then
		return 0
	fi
	"${pkg_triggers_command}" triggers
}

load_rc_config "${name}"
run_rc_command "$1"
RC
LIC=$L/share/licenses/pkg-$PKG_VERSION
printf '%s\n%s\n' "The license: BSD2CLAUSE (BSD 2-clause Simplified License) is standard," \
	"please read from the web." >"$LIC/BSD2CLAUSE"
echo "This package has a single license: BSD2CLAUSE (BSD 2-clause Simplified License)." >"$LIC/LICENSE"
cat >"$LIC/catalog.mk" <<CATALOG
_LICENSE=BSD2CLAUSE
_LICENSE_NAME=BSD 2-clause Simplified License
_LICENSE_PERMS=dist-mirror dist-sell pkg-mirror pkg-sell auto-accept
_LICENSE_GROUPS=FSF OSI COPYFREE
_LICENSE_DISTFILES=freebsd-pkg-${PKG_VERSION}_GH0.tar.gz
CATALOG
cat >"$L/share/sbom/pc/pkg.pc" <<SBOM
pkgversion=$PKG_VERSION
origin=ports-mgmt/pkg

Name: pkg
Description: Package manager
Version: $PKG_VERSION
License: BSD2CLAUSE
Maintainer: pkg@FreeBSD.org
URL: https://github.com/freebsd/pkg
Source: https://codeload.github.com/freebsd/pkg/tar.gz/$PKG_VERSION?dummy=/freebsd-pkg-${PKG_VERSION}_GH0.tar.gz
FreeBSD-Pkgversion: $PKG_VERSION
FreeBSD-Origin: ports-mgmt/pkg
SBOM
# As the ports framework installs programs and shared libraries (-s).
for f in "$L/sbin/pkg" "$L/sbin/pkg-static" "$L/lib/libpkg.so.4"; do
	"$STRIP" "$f"
done

say "Checking the binaries"
# The machine, the C library's ABI tag, and the libraries: pkg-static must
# need none, and everything pkg and libpkg need must be a base library of
# this release (never /usr/local: there is nothing there to depend on).
case "$ARCH" in
	riscv64) WANT_MACHINE=RISC-V ;;
	powerpc64le) WANT_MACHINE=PowerPC64 ;;
	aarch64) WANT_MACHINE=AArch64 ;;
esac
REQUIRES=""
for f in "$L/sbin/pkg" "$L/sbin/pkg-static" "$L/lib/libpkg.so.4"; do
	rel=${f#"$STAGE"}
	machine=$("$READELF" -h "$f" | sed -n 's/^ *Machine: *//p')
	[ "$machine" = "$WANT_MACHINE" ] || die "$rel is for '$machine', not $ARCH"
	"$READELF" -n "$f" | grep -q 'FreeBSD' || [ "$rel" = /usr/local/lib/libpkg.so.4 ] ||
		die "$rel carries no FreeBSD ABI note"
	needed=$("$READELF" -d "$f" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
	echo "$rel: $(echo "$needed" | tr '\n' ' ')"
	if [ "$rel" = /usr/local/sbin/pkg-static ]; then
		[ -z "$needed" ] || die "pkg-static is not static: $needed"
		"$READELF" -l "$f" | grep -q 'INTERP' && die "pkg-static has a dynamic loader"
		continue
	fi
	for lib in $needed; do
		[ -e "$SYSROOT/lib/$lib" ] || [ -e "$SYSROOT/usr/lib/$lib" ] ||
			die "$rel needs $lib, which is not a base library of $NAME"
		case " $REQUIRES " in *" $lib "*) ;; *) REQUIRES="$REQUIRES $lib" ;; esac
	done
done
[ "$("$READELF" -d "$L/lib/libpkg.so.4" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')" = libpkg.so.4 ] ||
	die "libpkg.so.4 has another SONAME"

# The ISA gate (installer/cross/isa-gate.sh): on riscv64 every ELF file's
# arch attribute, and a disassembly with every optional extension decoded,
# must hold nothing beyond rv64gc, or FreeBSD 14.5 would die with SIGILL.
# pkg-static carries the release's own static libraries too, so they are
# checked as well.  The other processors are covered by the toolchain's
# compiler gate.
# shellcheck disable=SC2034  # read by isa-gate.sh's isa_binary_gate
CROSS_ARCH=$ARCH LEGDIR=$WORK
# shellcheck source=installer/cross/isa-gate.sh
. "$HERE/isa-gate.sh"
isa_binary_gate "$STAGE"

# __FreeBSD_version of the sysroot: the package's FreeBSD_version
# annotation, which pkg compares with the running system's.
OSVERSION=$(printf '#include <sys/param.h>\n__FreeBSD_version\n' | "$CC" -E -x c - | tail -n 1)
case "$OSVERSION" in
	"$MAJOR"[0-9][0-9][0-9][0-9][0-9]) ;;
	*) die "__FreeBSD_version '$OSVERSION' is not of FreeBSD $MAJOR" ;;
esac

say "Packing"
ABI=FreeBSD:$MAJOR:$ARCH
MEMBERS=$WORK/members-$NAME-$ARCH
REQUIRE_ARGS=""
for lib in $REQUIRES; do REQUIRE_ARGS="$REQUIRE_ARGS --require $lib"; done
# shellcheck disable=SC2086  # REQUIRE_ARGS is a word list without spaces
python3 -I "$HERE/pkg_tool_manifest.py" "$STAGE" "$PKG_VERSION" "$ABI" "$OSVERSION" \
	"$MEMBERS" $REQUIRE_ARGS --provide libpkg.so.4
chmod 0644 "$STAGE/+COMPACT_MANIFEST" "$STAGE/+MANIFEST"
PKG_FILE=$OUTDIR/pkg-$PKG_VERSION.pkg
rm -f "$PKG_FILE"
cd "$STAGE"
# As the agent's package: zstd, pax, root:wheel, and ABSOLUTE member paths
# (pkg matches archive entries to the manifest by full path).  -n with the
# member list: only what the manifest lists, no directory entries.
bsdtar --zstd -cPf "$PKG_FILE" --format=pax --options='compression-level=19' \
	--uid 0 --gid 0 --uname root --gname wheel -n -s ',^usr,/usr,' -T "$MEMBERS"
LISTED=$(python3 -I -c 'import json, sys; m = json.load(open(sys.argv[1])); print(len(m["files"]) + len(m["directories"]))' "$STAGE/+MANIFEST")
PACKED=$(bsdtar -tf "$PKG_FILE" | grep -c '^/usr/')
[ "$LISTED" -gt 0 ] && [ "$LISTED" -eq "$PACKED" ] ||
	die "manifest lists $LISTED entries, archive holds $PACKED"
FIRST=$(bsdtar -tf "$PKG_FILE" | head -n 2 | tr '\n' ' ')
[ "$FIRST" = "+COMPACT_MANIFEST +MANIFEST " ] || die "the manifests are not first: $FIRST"

echo "pkg $PKG_VERSION for $NAME $ARCH ($TRIPLE, $ABI, FreeBSD_version $OSVERSION)"
echo "source $PKG_URL"
echo "sha256 $PKG_SHA256"
echo "sha512 $PKG_SHA512"
echo "cflags $CFLAGS"
echo "requires$REQUIRES"
echo "$PKG_FILE: $LISTED entries, $(digest_of sha256 "$PKG_FILE")"

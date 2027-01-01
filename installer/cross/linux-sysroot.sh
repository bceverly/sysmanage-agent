#!/bin/sh
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# The sysroot of a Linux cross build (ROADMAP 28.37: cross-compile what was
# built under QEMU): the target processor's C library, kernel headers and
# GCC run-time files (crtbegin, libgcc), taken from the SAME distribution
# release the native build used to run in, by that release's own package
# manager, which checks every package's signature.
#
#   linux-sysroot.sh ARCH OUT.tar.gz [PACKAGE...]
#
#   ARCH     riscv64, ppc64le, s390x (or x86_64, aarch64, for a test)
#   OUT      the sysroot as a tar archive (usr/include, usr/lib, lib ...)
#   PACKAGE  more of the release's packages for ARCH, with everything they
#            depend on: the libraries (and Python) a cross build of wheels
#            links (installer/cross/linux-wheels.sh); their pkg-config
#            files and Python installation are kept
#
# Runs as root in a NATIVE (amd64) container of the release the binary is
# for -- the image the emulated build ran in, without --platform -- so the
# C library is the oldest one served and nothing is emulated:
#   Alpine     apk --arch ARCH --root (keys from /usr/share/apk/keys/ARCH)
#   AlmaLinux  dnf download --forcearch=ARCH, rpm -K, then unpacked
#   Ubuntu     the ports archive as a foreign dpkg architecture,
#              apt-get install --download-only (signed archive), unpacked
#   Leap       zypper for ARCH (zypp.conf's arch) into an empty root,
#              download only, rpm -K, then unpacked
# Nothing from the packages runs (no install scripts); the compiler is the
# build machine's clang (installer/cross/linux-toolchain.sh).  Same file in
# sysmanage and sysmanage-agent.

set -eu

[ $# -ge 2 ] || { sed -n '5,32p' "$0" >&2; exit 2; }
ARCH=$1
OUT=$2
shift 2
case "$OUT" in /*) ;; *) OUT=$(pwd)/$OUT ;; esac
die() { echo "linux-sysroot.sh: $*" >&2; exit 1; }
case "$ARCH" in
	x86_64 | aarch64 | riscv64 | ppc64le | s390x) ;;
	*) die "no such processor: $ARCH" ;;
esac
. /etc/os-release
ROOT=$(mktemp -d /tmp/linux-sysroot.XXXXXX)
PKGS=$(mktemp -d /tmp/linux-sysroot-pkgs.XXXXXX)
# apt downloads as _apt: the directory must be open to it.
chmod 0755 "$PKGS"

# What the extra packages bring that the cleanup below would remove: the
# pkg-config files of usr/share and the Python interpreter (crossenv reads
# the installation next to it; nothing of it runs).  Moved to $ROOT.keep.
keep_extras() {
	[ -n "$EXTRAS" ] || return 0
	mkdir -p "$ROOT.keep/usr/share" "$ROOT.keep/usr/bin"
	[ ! -d "$ROOT/usr/share/pkgconfig" ] || mv "$ROOT/usr/share/pkgconfig" "$ROOT.keep/usr/share/"
	for py in "$ROOT"/usr/bin/python3*; do
		[ ! -e "$py" ] || mv "$py" "$ROOT.keep/usr/bin/"
	done
}

unpack_rpms() {
	for pkg in "$PKGS"/*.rpm; do
		case "$pkg" in *."$ARCH".rpm | *.noarch.rpm) ;; *) die "$pkg is not for $ARCH" ;; esac
		# The distribution's key (already in the image's rpm database).
		rpm -K "$pkg" | grep -q 'digests signatures OK' || die "$pkg: bad or missing signature"
		(cd "$ROOT" && rpm2cpio "$pkg" | cpio -idm --quiet)
	done
}

# /lib64 and /lib are symlinks into /usr on a merged-/usr release (from a
# package not unpacked here): libc.so names /lib64/libc.so.6.
usr_merge() {
	for dir in lib lib64; do
		[ -L "$ROOT/$dir" ] && continue
		mkdir -p "$ROOT/usr/$dir"
		if [ -d "$ROOT/$dir" ]; then
			cp -a "$ROOT/$dir/." "$ROOT/usr/$dir/"
			rm -rf "${ROOT:?}/$dir"
		fi
		ln -s "usr/$dir" "$ROOT/$dir"
	done
}

# ppc64le: the release's GCC decides the long double of its ABI (IBM
# double-double, or IEEE quad since Ubuntu 26.04), and clang must match it
# (Ubuntu's clang 21 defaults to IEEE, which jammy's glibc headers refuse).
# Read from the configuration the release's own gcc driver records, into
# SYSROOT-CFLAGS for linux-toolchain.sh.  A musl gcc (64-bit long double)
# records neither, and gets nothing.
long_double_abi() {
	[ "$ARCH" = ppc64le ] || return 0
	config=$(grep -a -o -h -r 'with-long-double-format=[a-z]*\|with-long-double-128' "$@" 2>/dev/null | sort -u)
	case "$config" in
		*format=ieee*) echo "-mabi=ieeelongdouble" > "$ROOT/SYSROOT-CFLAGS" ;;
		*long-double-128*) echo "-mabi=ibmlongdouble" > "$ROOT/SYSROOT-CFLAGS" ;;
	esac
}

EXTRAS="$*"
case "$ID" in
alpine)
	# The release's own repositories, the processor's signing keys.
	KEYS=/usr/share/apk/keys/$ARCH
	[ -d "$KEYS" ] || die "this Alpine has no signing keys for $ARCH"
	mkdir -p "$ROOT/etc/apk"
	cp /etc/apk/repositories "$ROOT/etc/apk/repositories"
	# gcc for crtbegin*.o and libgcc.a only; its programs are for ARCH and
	# never run.  --no-scripts: nothing of the target's runs here.
	apk add --quiet --root "$ROOT" --arch "$ARCH" --initdb --no-scripts \
		--keys-dir "$KEYS" --repositories-file "$ROOT/etc/apk/repositories" \
		musl-dev linux-headers gcc "$@"
	long_double_abi "$ROOT/usr/bin" "$ROOT/usr/libexec"
	keep_extras
	rm -rf "${ROOT:?}/etc" "${ROOT:?}/var" "${ROOT:?}/usr/bin" "${ROOT:?}/usr/libexec" "${ROOT:?}/usr/share" \
		"${ROOT:?}/bin" "${ROOT:?}/sbin" "${ROOT:?}/usr/sbin" "${ROOT:?}/dev" "${ROOT:?}/proc" "${ROOT:?}/sys" ;;
almalinux | rocky | centos | rhel)
	[ $# -eq 0 ] || die "more packages are not supported on $ID"
	dnf -y -q install cpio dnf-plugins-core >/dev/null
	# gcc for crtbegin*.o, libgcc.a and libgcc_s.so (the linker script).
	# Its own metadata cache: the image's is the native processor's, and
	# dnf would pick x86_64 packages from it.  The log only on failure: dnf
	# lists every module stream of the native processor it cannot resolve.
	(cd "$PKGS" && dnf -q download --setopt=cachedir="$PKGS/.cache" \
		--forcearch="$ARCH" --arch="$ARCH,noarch" \
		glibc glibc-devel glibc-headers kernel-headers libgcc gcc libxcrypt libxcrypt-devel \
		> "$PKGS/.dnf.log" 2>&1) || { tail -20 "$PKGS/.dnf.log" >&2; die "dnf download failed"; }
	unpack_rpms
	long_double_abi "$ROOT/usr/bin" "$ROOT/usr/libexec"
	rm -rf "${ROOT:?}/usr/bin" "${ROOT:?}/usr/libexec" "${ROOT:?}/usr/share" "${ROOT:?}/usr/sbin" \
		"${ROOT:?}/sbin" "${ROOT:?}/etc" "${ROOT:?}/var"
	usr_merge ;;
opensuse-leap | sles)
	zypper -n -q install cpio findutils tar gzip >/dev/null
	# zypper for ARCH: its own configuration names the processor, so the
	# repositories' $basearch (and the solver) are ARCH's.  An empty root:
	# the whole dependency closure is downloaded, nothing installed.  zypper
	# checks each repository's signed metadata; rpm -K each package below.
	printf '[main]\narch = %s\n' "$ARCH" > "$PKGS/.zypp.conf"
	mkdir -p "$PKGS/root"
	ZYPP_CONF="$PKGS/.zypp.conf" zypper -n --gpg-auto-import-keys --installroot "$PKGS/root" \
		--pkg-cache-dir "$PKGS/cache" install --download-only --no-recommends \
		glibc-devel linux-glibc-devel gcc "$@" > "$PKGS/.zypper.log" 2>&1 ||
		{ tail -20 "$PKGS/.zypper.log" >&2; die "zypper download failed"; }
	find "$PKGS/cache" -name '*.rpm' -exec mv {} "$PKGS/" \;
	unpack_rpms
	# SUSE's filesystem package makes /usr/lib and /usr/lib64 read-only
	# (555): the toolchain, unpacking as a user, rewrites links in them.
	chmod -R u+w "$ROOT"
	long_double_abi "$ROOT/usr/bin" "$ROOT/usr/libexec"
	keep_extras
	rm -rf "${ROOT:?}/usr/bin" "${ROOT:?}/usr/libexec" "${ROOT:?}/usr/share" "${ROOT:?}/usr/sbin" \
		"${ROOT:?}/sbin" "${ROOT:?}/bin" "${ROOT:?}/etc" "${ROOT:?}/var" "${ROOT:?}/run" "${ROOT:?}/srv" \
		"${ROOT:?}/opt" "${ROOT:?}/boot" "${ROOT:?}/home" "${ROOT:?}/root" "${ROOT:?}/mnt" "${ROOT:?}/tmp"
	usr_merge ;;
ubuntu | debian)
	case "$ARCH" in
		x86_64) DEB=amd64 ;;
		aarch64) DEB=arm64 ;;
		ppc64le) DEB=ppc64el ;;
		*) DEB=$ARCH ;;
	esac
	NATIVE=$(dpkg --print-architecture)
	if [ "$DEB" != "$NATIVE" ]; then
		dpkg --add-architecture "$DEB"
		if [ "$ID" = ubuntu ]; then
			# The native archive keeps its own processor; the others are on
			# ports.ubuntu.com, signed with the same archive key.  24.04 and
			# later list the archive in deb822 form (ubuntu.sources).
			sed -i "s/^deb http/deb [arch=$NATIVE] http/" /etc/apt/sources.list
			DEB822=/etc/apt/sources.list.d/ubuntu.sources
			[ ! -f "$DEB822" ] || sed -i "/^Types:/a Architectures: $NATIVE" "$DEB822"
			for pocket in "" -updates -security; do
				echo "deb [arch=$DEB] http://ports.ubuntu.com/ubuntu-ports $VERSION_CODENAME$pocket main"
			done > /etc/apt/sources.list.d/ports.list
		fi
	fi
	apt-get -q update >/dev/null
	GCCV=$(apt-cache depends gcc | sed -n 's/.*Depends: gcc-\([0-9][0-9]*\)$/\1/p' | head -1)
	[ -n "$GCCV" ] || die "cannot tell this release's GCC version"
	# Debian 13 ships the kernel headers once for every processor
	# (Architecture: all), and apt refuses linux-libc-dev:ARCH there.
	KHDR="linux-libc-dev:$DEB"
	if apt-cache show linux-libc-dev 2>/dev/null | grep -q '^Architecture: all$'; then
		KHDR=linux-libc-dev
	fi
	if [ $# -eq 0 ]; then
		(cd "$PKGS" && apt-get -q download \
			"libc6:$DEB" "libc6-dev:$DEB" "$KHDR" "libgcc-$GCCV-dev:$DEB" \
			"libgcc-s1:$DEB" "libcrypt1:$DEB" "libcrypt-dev:$DEB" >/dev/null)
	else
		# With their dependencies: apt resolves them for ARCH (nothing of
		# ARCH is installed here, so the whole closure is downloaded, and
		# held to the signed archive's digests) and installs nothing.
		extras=""
		for pkg in "$@"; do
			extras="$extras $pkg:$DEB"
		done
		mkdir -p "$PKGS/partial"
		# shellcheck disable=SC2086  # a word list of package names
		apt-get -q -y install --download-only --no-install-recommends \
			-o Dir::Cache::Archives="$PKGS" \
			"libc6-dev:$DEB" "$KHDR" "libgcc-$GCCV-dev:$DEB" "libcrypt-dev:$DEB" \
			$extras > "$PKGS/.apt.log" 2>&1 || { tail -20 "$PKGS/.apt.log" >&2; die "apt-get failed"; }
	fi
	for pkg in "$PKGS"/*.deb; do
		case "$pkg" in *_"$DEB".deb | *_all.deb) ;; *) continue ;; esac
		dpkg-deb -x "$pkg" "$ROOT"
	done
	if [ "$ARCH" = ppc64le ]; then
		# The gcc driver (gcc-N, or gcc-N-TRIPLE since 24.04), read only.
		mkdir -p "$PKGS/gcc"
		for pkg in "gcc-$GCCV:$DEB" "gcc-$GCCV-powerpc64le-linux-gnu:$DEB"; do
			(cd "$PKGS/gcc" && apt-get -q download "$pkg" >/dev/null 2>&1) || true
		done
		for pkg in "$PKGS"/gcc/*.deb; do
			dpkg-deb -x "$pkg" "$PKGS/gcc/x"
		done
		long_double_abi "$PKGS/gcc/x/usr"
	fi
	keep_extras
	rm -rf "${ROOT:?}/usr/bin" "${ROOT:?}/usr/share" "${ROOT:?}/usr/sbin" "${ROOT:?}/sbin" "${ROOT:?}/etc" "${ROOT:?}/var"
	# 24.04 and later ship the C library under /usr only (/lib is
	# base-files' symlink, not unpacked); libc.so still names /lib.
	usr_merge ;;
*)
	die "no sysroot recipe for $ID" ;;
esac

if [ -d "$ROOT.keep" ]; then
	cp -a "$ROOT.keep/." "$ROOT/"
	rm -rf "$ROOT.keep"
fi
# Absolute symlinks are made relative where the sysroot is unpacked
# (linux-toolchain.sh): Alpine's busybox realpath cannot.
# What it holds, for the build's record.
printf '%s %s %s\n' "$ID" "$VERSION_ID" "$ARCH" > "$ROOT/SYSROOT"
mkdir -p "$(dirname "$OUT")"
(cd "$ROOT" && tar -czf "$OUT" .)
rm -rf "$ROOT" "$PKGS"
ls -l "$OUT"

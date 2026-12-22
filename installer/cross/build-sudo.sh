#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Cross-build sudo where the agent cannot take it from the OS's package
# repository:
#
#   FreeBSD riscv64 / powerpc64le (pkg.FreeBSD.org has only base and kmods
#     there): the PRIVATE sudo the FreeBSD agent package carries, so the
#     package's usual dependency on security/sudo is never needed;
#   NetBSD 11 riscv64 (pkgsrc has a sudo, but publishes no checksum list,
#     so the air-gap media cannot carry it; decided 2026-12-22): a sudo
#     laid out as pkgsrc's (/usr/pkg/bin/sudo, /usr/pkg/sbin/visudo,
#     /usr/pkg/etc/sudoers.d), which package-cross.sh packages as
#     sysmanage-sudo, and the agent package's +INSTALL finds as it finds
#     pkgsrc's.
#
#   sh installer/cross/build-sudo.sh NAME ARCH OUTDIR
#
#   NAME    the leg (freebsd14, freebsd15, netbsd11)
#   ARCH    riscv64 or powerpc64le (pkg ABI names; NetBSD: riscv64)
#   OUTDIR  where sysmanage-sudo-NAME-ARCH.tar.gz is written
#
# The toolchain comes from installer/cross/toolchain.sh NAME ARCH, whose
# output (sh assignments: CC, AR, RANLIB, READELF, SYSROOT, TRIPLE,
# BUILD_TRIPLE, BASELINE_CFLAGS ...) is evaluated here; CROSS_TOOLCHAIN
# names another script with the same contract.  SUDO_WORK
# keeps the download and build tree (default: a temporary directory, removed
# at the end).
#
# FreeBSD: the archive's tree is rooted at usr/local/lib/sysmanage-agent/sudo:
#
#   bin/sudo          setuid root (4511), sudoers policy linked in, no
#                     plugin loading, no noexec / intercept preload
#   etc/sudo.conf     0644, fixed settings only
#   etc/sudoers       0440, ONLY "@include" of the package's rules file
#                     /usr/local/etc/sudoers.d/sysmanage-agent
#   SYSMANAGE-SUDO    what was built, from what, and how
#
# Its own paths never touch a ports-built security/sudo (/usr/local/bin/sudo,
# /usr/local/etc/sudoers, /var/run/sudo, /var/db/sudo), so the two can be
# installed side by side.  build_pkg_manifest.py sets the modes and owners
# again from its PERMS table; the ones set here only make the archive honest.
#
# NetBSD: the archive's tree is rooted at usr/pkg, with bin/sudo (4511),
# sbin/visudo, share/examples/sudo/sudoers (0440: "@includedir
# /usr/pkg/etc/sudoers.d", root's rule, nothing else; the package installs
# it as etc/sudoers when there is none) and share/doc/sysmanage-sudo/
# SYSMANAGE-SUDO.  Run and state directories are pkgsrc sudo's
# (/var/run/sudo, /var/db/sudo), so the two are interchangeable.
#
# Same file in sysmanage and sysmanage-agent.

set -eu

[ $# -eq 3 ] || { echo "usage: $0 NAME ARCH OUTDIR" >&2; exit 2; }
NAME=$1
ARCH=$2
OUTDIR=$3
HERE=$(cd "$(dirname "$0")" && pwd)

# Sudo 1.9.17p2, the current stable release (sudo.ws, 2025-07-26).  The
# SHA-256 below was computed 2026-12-15 from the tarball whose detached
# signature (sudo-1.9.17p2.tar.gz.sig) verified good against Todd C. Miller's
# release key 59D1 E9CC BA2B 3767 04FD  D35B A9F4 C021 CEA4 70FB (the key from
# https://www.sudo.ws/dist/PGPKEYS and keys.openpgp.org agreed), and it is
# the same digest FreeBSD's ports tree records (security/sudo/distinfo).
# sudo.ws publishes the signature, not a checksum: the SHA-256 is the
# upstream digest of the signed bytes, and SUDO_SHA512 our own SHA-512 of
# the same bytes (computed 2026-12-15).  The tarball must match both
# (installer/bsd-python/digests.sh).  A new release: download it and its
# .sig, verify the signature against that key, then change the version and
# both digests together.  .github/workflows/pinned-python.yml
# (scripts/pinned_cross_refresh.py) does exactly that when sudo.ws has a
# newer stable release, and proposes it.
SUDO_VERSION=1.9.17p2
SUDO_SHA256=4a38a1ab3adb1199257edc2a7c4a2bd714665eb605b04368843b06dada2cfcfb
SUDO_SHA512=c8abd6ca56e54a081c9ef1e9f6579d1db5b93ff857e60d1f58d1f425d7dc23c31c58d40b7819780688f66dfdf87a1f3bbe0a78387b007e2beb1b0e546203ea93
SUDO_URL=https://www.sudo.ws/dist/sudo-$SUDO_VERSION.tar.gz

case "$NAME" in
	freebsd*)
		OS=freebsd
		SUDO_PREFIX=/usr/local/lib/sysmanage-agent/sudo
		SYSCONFDIR=$SUDO_PREFIX/etc
		RULES=/usr/local/etc/sudoers.d/sysmanage-agent
		# Same as the PATH installer/freebsd/sysmanage-agent.rc gives the
		# agent (and as security/sudo's default secure_path): base first.
		SECURE_PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin ;;
	netbsd*)
		OS=netbsd
		SUDO_PREFIX=/usr/pkg
		SYSCONFDIR=/usr/pkg/etc
		RULES_DIR=/usr/pkg/etc/sudoers.d
		# pkgsrc sudo's secure_path is unset; this is the agent's PATH
		# (installer/netbsd/sysmanage-agent-wrapper.sh), base system first.
		SECURE_PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/pkg/sbin:/usr/pkg/bin:/usr/local/sbin:/usr/local/bin ;;
	*) echo "build-sudo.sh: $NAME is not a FreeBSD or NetBSD leg" >&2; exit 2 ;;
esac

# The ISA baseline, added here as well as by the toolchain so a toolchain
# that forgot it can never produce code the target cannot run: Ubuntu's
# clang 21 defaults riscv64 to RVA23 (vector, bit-manipulation...), and
# FreeBSD 14.5 runs rv64gc userland only (SIGILL, 2026-12-15).
case "$OS:$ARCH" in
	*:riscv64) BASELINE="-march=rv64gc -mabi=lp64d" ;;
	freebsd:powerpc64le) BASELINE="-mcpu=power8" ;;
	*)
		echo "build-sudo.sh: $NAME $ARCH has a package repository with a sudo" \
			"(and its checksums); the agent's package uses that one" >&2
		exit 2 ;;
esac

TOOLCHAIN=${CROSS_TOOLCHAIN:-$HERE/toolchain.sh}
[ -f "$TOOLCHAIN" ] || { echo "build-sudo.sh: no toolchain script $TOOLCHAIN" >&2; exit 1; }
# Not eval "$(...)" directly: that would hide the script's failure.
ASSIGNMENTS=$(sh "$TOOLCHAIN" "$NAME" "$ARCH") || {
	echo "build-sudo.sh: $TOOLCHAIN $NAME $ARCH failed" >&2
	exit 1
}
eval "$ASSIGNMENTS"
for var in CC AR RANLIB READELF SYSROOT TRIPLE LLVM_BIN; do
	eval "value=\${$var:-}"
	[ -n "$value" ] || { echo "build-sudo.sh: the toolchain set no $var" >&2; exit 1; }
done

mkdir -p "$OUTDIR"
OUTDIR=$(cd "$OUTDIR" && pwd)
if [ -n "${SUDO_WORK:-}" ]; then
	WORK=$SUDO_WORK
	mkdir -p "$WORK"
else
	WORK=$(mktemp -d "${TMPDIR:-/tmp}/build-sudo.XXXXXX")
	trap 'rm -rf "$WORK"' EXIT
fi

# shellcheck source=installer/bsd-python/digests.sh
. "$HERE/../bsd-python/digests.sh"

TARBALL=$WORK/sudo-$SUDO_VERSION.tar.gz
if ! digests_match "$TARBALL" "$SUDO_SHA256" "$SUDO_SHA512"; then
	curl -fsSL --retry 3 --proto '=https' -o "$TARBALL.part" "$SUDO_URL"
	mv "$TARBALL.part" "$TARBALL"
fi
digests_verify "sudo-$SUDO_VERSION.tar.gz" "$TARBALL" "$SUDO_SHA256" "$SUDO_SHA512" || {
	echo "build-sudo.sh: sudo-$SUDO_VERSION.tar.gz is not the pinned tarball -- refusing to build it." >&2
	exit 1
}

SRC=$WORK/src-$NAME-$ARCH
rm -rf "$SRC"
mkdir -p "$SRC"
tar -xzf "$TARBALL" -C "$SRC"
SRC=$SRC/sudo-$SUDO_VERSION

# Every option is spelled out, even where it is today's default, so a
# change of upstream default cannot quietly widen what this setuid binary
# does.  Why each one:
#   --disable-shared, --enable-static-sudoers, --disable-shared-libutil
#       the sudoers policy and I/O plugins are linked into bin/sudo and
#       sudo can load no other plugin (no dlopen of a path from sudo.conf);
#       this also removes noexec and intercept, which work by preloading a
#       shared library into the command;
#   --with-noexec=no, --disable-intercept   the same, stated outright;
#   --without-pam      FreeBSD's base system has no "sudo" PAM service, and
#       security/sudo's /usr/local/etc/pam.d/sudo is not ours to ship (it
#       would collide).  Every rule in the package's sudoers file is
#       NOPASSWD, so no authentication happens; a rule an operator adds
#       without NOPASSWD falls back to sudo's own password check against
#       master.passwd;
#   --with-logincap, --with-bsm-audit       as security/sudo: the command
#       runs with root's login class, and every use is in the BSM audit
#       trail (libutil and libbsm are base libraries); NetBSD has login
#       classes but no BSM audit, and no PAM service for sudo either;
#   --with-logfac=authpriv                  as security/sudo: syslog only;
#   --with-logpath     a private name, should anyone ever turn on a log file;
#   --without-sendmail, --without-mail-if-no-user   no mail is ever sent;
#   --without-lecture                       nothing to print or to record;
#   --without-insults
#   --with-secure-path                      compiled-in secure_path (the
#       private sudoers sets it again);
#   --with-nsswitch=no, --with-netsvc=no    never read sudoers sources from
#       the shared /etc/nsswitch.conf (there is no LDAP / SSSD anyway);
#   --without-ldap, --without-sssd, --without-kerb5, --without-opie,
#   --disable-sasl, --disable-python, --disable-openssl, --enable-zlib=no,
#   --disable-log-server, --disable-log-client, --disable-nls
#       nothing outside the base system, and no log server / client, Python
#       plugin, TLS or translated messages;
#   --sysconfdir, --with-rundir, --with-vardir, --with-iologdir,
#   --with-plugindir                        FreeBSD: private paths only;
#       NetBSD: pkgsrc sudo's;
#   --enable-pie (hardening, SSP and RELRO are on by default)
if [ "$OS" = freebsd ]; then
	OS_ARGS="
--with-plugindir=$SUDO_PREFIX/libexec
--with-rundir=/var/run/sysmanage-agent-sudo
--with-vardir=/var/db/sysmanage-agent-sudo
--with-iologdir=/var/log/sysmanage-agent-sudo-io
--with-bsm-audit
--with-logpath=/var/log/sysmanage-agent-sudo.log
"
else
	OS_ARGS="
--with-plugindir=$SUDO_PREFIX/libexec/sudo
--with-rundir=/var/run/sudo
--with-vardir=/var/db/sudo
--with-iologdir=/var/log/sudo-io
--without-bsm-audit
--with-logpath=/var/log/sudo.log
"
fi
CONFIGURE_ARGS="
--host=$TRIPLE
--prefix=$SUDO_PREFIX
--sysconfdir=$SYSCONFDIR
$OS_ARGS
--disable-shared
--enable-static-sudoers
--disable-shared-libutil
--with-noexec=no
--disable-intercept
--without-pam
--with-logincap
--with-logfac=authpriv
--without-sendmail
--without-mail-if-no-user
--without-lecture
--without-insults
--with-secure-path=$SECURE_PATH
--with-nsswitch=no
--with-netsvc=no
--without-ldap
--without-sssd
--without-kerb5
--without-opie
--disable-sasl
--disable-python
--disable-openssl
--enable-zlib=no
--disable-log-server
--disable-log-client
--disable-nls
--enable-pie
"

say() { printf '\n==> %s\n' "$*"; }

say "Configuring sudo $SUDO_VERSION for $NAME $ARCH ($TRIPLE)"
cd "$SRC"
# shellcheck disable=SC2086  # CONFIGURE_ARGS is a word list without spaces
CC=$CC AR=$AR RANLIB=$RANLIB \
	CFLAGS="${CFLAGS:-} $BASELINE -O2" \
	./configure --build="${BUILD_TRIPLE:-$(sh ./scripts/config.guess)}" $CONFIGURE_ARGS \
	>"$WORK/configure-$NAME-$ARCH.log" 2>&1 || {
	tail -40 "$WORK/configure-$NAME-$ARCH.log" >&2
	exit 1
}

say "Building"
JOBS=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
make -j"$JOBS" >"$WORK/make-$NAME-$ARCH.log" 2>&1 || {
	tail -40 "$WORK/make-$NAME-$ARCH.log" >&2
	exit 1
}

# The programs shipped: FreeBSD's private sudo is sudo alone (the agent's
# rules are checked at package build time); NetBSD's stands in for pkgsrc's,
# so visudo too (the agent package's +INSTALL checks its rules with it).
PROGRAMS=src/sudo
[ "$OS" = netbsd ] && PROGRAMS="$PROGRAMS plugins/sudoers/visudo"

# The ISA gate: each binary must be for the target and, on riscv64, its
# arch attribute must name nothing beyond rv64gc (and the parts rv64gc
# implies), or FreeBSD 14.5 would die with SIGILL on the first vector or
# bit-manipulation instruction.
isa_gate() {
	MACHINE=$("$READELF" -h "$1" | sed -n 's/^ *Machine: *//p')
	case "$ARCH:$MACHINE" in
		riscv64:RISC-V | powerpc64le:PowerPC64) ;;
		*) echo "build-sudo.sh: $1 is for '$MACHINE', not $ARCH" >&2; exit 1 ;;
	esac
	[ "$ARCH" = riscv64 ] || return 0
	ISA=$("$READELF" -A "$1" | awk '/TagName: arch/ {getline; print $2; exit}')
	RV64GC=" m a f d c zicsr zifencei zmmul zaamo zalrsc zca zcd "
	EXTRA=""
	for ext in $(echo "$ISA" | tr '_' '\n' | sed '1s/^rv64i[0-9p]*$//; s/[0-9]*p[0-9]*$//'); do
		case "$RV64GC" in
			*" $ext "*) ;;
			*) EXTRA="$EXTRA $ext" ;;
		esac
	done
	if [ -z "$ISA" ] || [ -n "$EXTRA" ]; then
		echo "build-sudo.sh: $1 needs more than rv64gc (${ISA:-no arch attribute}):$EXTRA" >&2
		exit 1
	fi
	echo "ISA gate: $1 $ISA (rv64gc)"
}
for prog in $PROGRAMS; do isa_gate "$prog"; done

say "Staging"
STAGE=$WORK/stage-$NAME-$ARCH
rm -rf "$STAGE"
ROOT=$STAGE$SUDO_PREFIX
RECORD=$ROOT/SYSMANAGE-SUDO
if [ "$OS" = freebsd ]; then
	mkdir -p "$ROOT/bin" "$ROOT/etc"
	cp src/sudo "$ROOT/bin/sudo"
	cat >"$ROOT/etc/sudo.conf" <<'CONF'
# sudo.conf of the sudo the SysManage agent package carries (installed by
# the package; do not edit).  The sudoers policy is linked into this sudo,
# which loads no plugins, so there are no Plugin or Path lines.
Set disable_coredump true
Set developer_mode false
Set group_source static
CONF
	# NEVER @includedir a shared directory here: only the package's own
	# rules file, which security/sudo would read from
	# /usr/local/etc/sudoers.d too.
	cat >"$ROOT/etc/sudoers" <<SUDOERS
# sudoers of the sudo the SysManage agent package carries (installed by the
# package; do not edit).  It grants nothing itself: the agent's rules are in
# $RULES.
Defaults secure_path="$SECURE_PATH"
Defaults env_reset
@include $RULES
SUDOERS
	SUDOERS_FILE=$ROOT/etc/sudoers
	chmod 0644 "$ROOT/etc/sudo.conf"
else
	mkdir -p "$ROOT/bin" "$ROOT/sbin" "$ROOT/share/examples/sudo" "$ROOT/share/doc/sysmanage-sudo"
	cp src/sudo "$ROOT/bin/sudo"
	cp plugins/sudoers/visudo "$ROOT/sbin/visudo"
	RECORD=$ROOT/share/doc/sysmanage-sudo/SYSMANAGE-SUDO
	# The system's sudoers, as pkgsrc's sample has it in effect: root may
	# do anything, and every file in sudoers.d is read (the agent package
	# installs its rules there).  The package copies it to etc/sudoers
	# when there is none, and leaves an existing one alone.
	cat >"$ROOT/share/examples/sudo/sudoers" <<SUDOERS
# sudoers of sysmanage-sudo (sudo $SUDO_VERSION, cross-built by SysManage for
# NetBSD riscv64; same paths as pkgsrc's security/sudo).  Edit with visudo.
Defaults secure_path="$SECURE_PATH"
Defaults env_reset
root ALL=(ALL:ALL) ALL
@includedir $RULES_DIR
SUDOERS
	SUDOERS_FILE=$ROOT/share/examples/sudo/sudoers
fi
# NetBSD's run-time linker takes exactly two PT_LOAD segments, and its
# riscv one fails on a PLT slot of an undefined weak symbol (lib.sh,
# plt_weak.py); the kernel loads these programs, but the same rules hold.
find "$ROOT" -type f -perm -u+x | while read -r f; do
	"$LLVM_BIN/llvm-strip" "$f"
	if [ "$OS" = netbsd ]; then
		python3 -I "$HERE/elf_segments.py" "$f" || exit 1
	fi
done
if [ "$OS" = netbsd ]; then
	python3 -I "$HERE/plt_weak.py" --lib "$SYSROOT/lib" --lib "$SYSROOT/usr/lib" "$ROOT"
	python3 -I "$HERE/plt_weak.py" --check --lib "$SYSROOT/lib" --lib "$SYSROOT/usr/lib" "$ROOT"
fi

{
	echo "sudo $SUDO_VERSION for $NAME $ARCH ($TRIPLE), built $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "source $SUDO_URL"
	echo "sha256 $SUDO_SHA256"
	echo "sha512 $SUDO_SHA512"
	echo "cflags ${CFLAGS:-} $BASELINE -O2"
	echo "configure$(printf '%s' "$CONFIGURE_ARGS" | tr '\n' ' ')"
} >"$RECORD"

find "$STAGE" -type d -exec chmod 0755 {} +
chmod 0644 "$RECORD"
chmod 0440 "$SUDOERS_FILE"
chmod 4511 "$ROOT/bin/sudo"
[ "$OS" = netbsd ] && chmod 0555 "$ROOT/sbin/visudo"

ARCHIVE=$OUTDIR/sysmanage-sudo-$NAME-$ARCH.tar.gz
say "Packing $ARCHIVE"
cd "$STAGE"
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
	tar --owner=0 --group=0 --numeric-owner -czf "$ARCHIVE" usr
else
	tar --uid 0 --gid 0 --numeric-owner -czf "$ARCHIVE" usr
fi
tar -tvzf "$ARCHIVE"

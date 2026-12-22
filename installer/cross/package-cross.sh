#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Package a cross-built tree on Linux (no pkg create / pkg_create here) as
# the FreeBSD .pkg or NetBSD binary package the installers and the air-gap
# media use, with installer/cross/package_cross.py.
#
#   sh installer/cross/package-cross.sh COMPONENT NAME ARCH TREE VERSION OUTDIR
#
#   COMPONENT  nginx       sysmanage-nginx (build-nginx-cross.sh's tree;
#                          its files and scripts are package-bsd.sh's)
#              postgresql  sysmanage-postgresqlNN-server (build-
#                          postgresql.sh's tree): FreeBSD's postgres account
#                          (770) and rc script names, or pkgsrc's pgsql
#              sudo        sysmanage-sudo, NetBSD only (build-sudo.sh's
#                          tree, laid out as pkgsrc's security/sudo)
#   NAME ARCH  the leg (freebsd14 riscv64, netbsd11 riscv64, ...)
#   TREE       the .tar.gz the build wrote
#   VERSION    the package version: the release's for nginx, the upstream
#              one for PostgreSQL (18.7) and sudo (1.9.17p2)
#   OUTDIR     where the package is written, named
#                <name>-<version>-freebsd-<arch>.pkg (one for every FreeBSD
#                major: built on the oldest, arch FreeBSD:*:<arch>)
#                <name>-<version>-netbsd<major>-<arch>.tgz
#
# Each stands in for a package the OS repository has elsewhere.  NetBSD's
# declare the conflict (@pkgcfl); FreeBSD's pkg finds it from the files both
# install (a manifest's conflicts must name installed packages: pkg 2.9.4
# failed to register one naming a pattern, lab 2026-12-22).  www/nginx is
# not one: sysmanage-nginx lives beside it.
# Same file in sysmanage and sysmanage-agent.

set -eu

[ $# -eq 6 ] || { sed -n '5,28p' "$0" >&2; exit 2; }
COMPONENT=$1
NAME=$2
ARCH=$3
TREE=$(cd "$(dirname "$4")" && pwd)/$(basename "$4")
VERSION=$5
mkdir -p "$6"
OUTDIR=$(cd "$6" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
FILES=$HERE/files
[ -s "$TREE" ] || { echo "package-cross.sh: $TREE is missing or empty" >&2; exit 2; }
[ -n "$VERSION" ] || { echo "package-cross.sh: VERSION is empty" >&2; exit 2; }
case "$NAME" in
	freebsd*) OS=freebsd; RELEASE=""; SUFFIX="freebsd-$ARCH"; EXT=pkg ;;
	netbsd*)
		OS=netbsd
		RELEASE=$(python3 -I "$HERE/targets.py" shell "$NAME" "$ARCH" | sed -n "s/^CROSS_RELEASE=//p")
		[ -n "$RELEASE" ] || { echo "package-cross.sh: $NAME $ARCH is not a leg of installer/cross/targets" >&2; exit 2; }
		SUFFIX="$NAME-$ARCH"
		EXT=tgz ;;
	*) echo "package-cross.sh: $NAME is not a FreeBSD or NetBSD leg" >&2; exit 2 ;;
esac

WORK=$(mktemp -d "${TMPDIR:-/tmp}/package-cross.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
ROOT=$WORK/root
mkdir -p "$ROOT"
set --

case "$COMPONENT" in
nginx)
	PKG=sysmanage-nginx
	case "$OS" in freebsd) NGINX_OS=FreeBSD ;; netbsd) NGINX_OS=NetBSD ;; esac
	rmdir "$ROOT"
	NGINX_PKG_OS=$NGINX_OS NGINX_PKG_STAGE_ONLY=1 \
		sh "$HERE/../nginx-pq/package-bsd.sh" "$TREE" "$VERSION" "$WORK"
	COMMENT=$(cat "$WORK/comment")
	cp "$WORK/desc" "$WORK/desc.txt"
	if [ "$OS" = freebsd ]; then
		set -- --origin sysutils/sysmanage-nginx --category sysutils --category www \
			--license BSD2CLAUSE --license APACHE20 --license BSD3CLAUSE --license ZLIB \
			--script "post-install=$WORK/post-install" --script "pre-deinstall=$WORK/pre-deinstall"
		while read -r dir; do set -- "$@" --dir "$dir"; done < "$WORK/dirs"
	else
		set -- --install "$WORK/install" --deinstall "$WORK/deinstall"
	fi ;;
postgresql)
	MAJOR=${VERSION%%.*}
	PKG=sysmanage-postgresql$MAJOR-server
	tar -xzf "$TREE" -C "$ROOT"
	COMMENT="PostgreSQL $MAJOR server and client programs, cross-built for SysManage"
	cat > "$WORK/desc.txt" <<-EOF
	PostgreSQL $VERSION (server, client programs and libpq), with OpenSSL 3.5
	linked in, cross-built by SysManage for $NAME $ARCH, where the operating
	system's package repository cannot supply it.  The same paths, account
	and service name as the operating system's own postgresql$MAJOR-server,
	which it stands in for (and conflicts with).
	EOF
	if [ "$OS" = freebsd ]; then
		mkdir -p "$ROOT/usr/local/etc/rc.d"
		sed "s/@MAJOR@/$MAJOR/g" "$FILES/postgresql.freebsd.rc" > "$ROOT/usr/local/etc/rc.d/postgresql"
		chmod 0755 "$ROOT/usr/local/etc/rc.d/postgresql"
		# The port's account (databases/postgresql*-server: UID/GID 770,
		# home /var/db/postgres).
		cat > "$WORK/pre-install" <<-'EOF'
		#!/bin/sh
		pw groupshow postgres >/dev/null 2>&1 || pw groupadd postgres -g 770
		pw usershow postgres >/dev/null 2>&1 ||
			pw useradd postgres -u 770 -g postgres -d /var/db/postgres -s /bin/sh -c "PostgreSQL Daemon"
		install -d -o postgres -g postgres -m 0755 /var/db/postgres
		EOF
		printf '#!/bin/sh\n/usr/sbin/service ldconfig restart >/dev/null || true\n' > "$WORK/post-install"
		set -- --origin "databases/sysmanage-postgresql$MAJOR-server" --category databases \
			--license PostgreSQL --license APACHE20 \
			--script "pre-install=$WORK/pre-install" --script "post-install=$WORK/post-install" \
			--script "post-deinstall=$WORK/post-install"
	else
		mkdir -p "$ROOT/usr/pkg/share/examples/rc.d"
		sed "s/@MAJOR@/$MAJOR/g" "$FILES/pgsql.netbsd.rc" > "$ROOT/usr/pkg/share/examples/rc.d/pgsql"
		chmod 0755 "$ROOT/usr/pkg/share/examples/rc.d/pgsql"
		# pkgsrc's account (PGUSER pgsql, home PGHOME /usr/pkg/pgsql).
		cat > "$WORK/install" <<-'EOF'
		#!/bin/sh
		case "$2" in
		PRE-INSTALL)
			/usr/sbin/groupinfo -e pgsql || /usr/sbin/groupadd pgsql
			id pgsql >/dev/null 2>&1 ||
				/usr/sbin/useradd -g pgsql -d /usr/pkg/pgsql -s /bin/sh -c "PostgreSQL database administrator" pgsql
			install -d -o pgsql -g pgsql -m 0755 /usr/pkg/pgsql ;;
		esac
		exit 0
		EOF
		set -- --conflict 'postgresql[0-9]*-server-[0-9]*' --conflict 'postgresql[0-9]*-client-[0-9]*' \
			--install "$WORK/install"
	fi ;;
sudo)
	[ "$OS" = netbsd ] || { echo "package-cross.sh: FreeBSD's sudo is inside the agent package" >&2; exit 2; }
	PKG=sysmanage-sudo
	tar -xzf "$TREE" -C "$ROOT"
	# GNU tar as non-root drops the setuid bit; the package must carry it
	# (pkg_add sets each file's mode from the archive).
	chmod 4511 "$ROOT/usr/pkg/bin/sudo"
	COMMENT="sudo $VERSION, cross-built for SysManage (pkgsrc's paths)"
	cat > "$WORK/desc.txt" <<-EOF
	sudo $VERSION, cross-built by SysManage for $NAME $ARCH from the release
	signed by its maintainer, for the air-gap media, which cannot carry
	pkgsrc's binary package (pkgsrc publishes no checksums for it).  Laid
	out as pkgsrc's security/sudo, which it stands in for (and conflicts
	with): /usr/pkg/bin/sudo, /usr/pkg/sbin/visudo, /usr/pkg/etc/sudoers,
	rules in /usr/pkg/etc/sudoers.d.  No plugins, no PAM; see
	/usr/pkg/share/doc/sysmanage-sudo/SYSMANAGE-SUDO.
	EOF
	cat > "$WORK/install" <<-'EOF'
	#!/bin/sh
	case "$2" in
	POST-INSTALL)
		install -d -m 0750 /usr/pkg/etc/sudoers.d
		if [ ! -f /usr/pkg/etc/sudoers ]; then
			install -m 0440 /usr/pkg/share/examples/sudo/sudoers /usr/pkg/etc/sudoers
		fi ;;
	esac
	exit 0
	EOF
	cat > "$WORK/deinstall" <<-'EOF'
	#!/bin/sh
	case "$2" in
	POST-DEINSTALL)
		if cmp -s /usr/pkg/etc/sudoers /usr/pkg/share/examples/sudo/sudoers 2>/dev/null; then
			rm -f /usr/pkg/etc/sudoers
		fi ;;
	esac
	exit 0
	EOF
	set -- --conflict 'sudo-[0-9]*' --install "$WORK/install" --deinstall "$WORK/deinstall" ;;
*) echo "package-cross.sh: no component $COMPONENT (nginx, postgresql, sudo)" >&2; exit 2 ;;
esac

OUT=$OUTDIR/$PKG-$VERSION-$SUFFIX.$EXT
if [ "$OS" = freebsd ]; then
	python3 -I "$HERE/package_cross.py" freebsd "$ROOT" "$OUT" --name "$PKG" \
		--version "$VERSION" --arch "$ARCH" --comment "$COMMENT" --desc "$WORK/desc.txt" "$@"
else
	python3 -I "$HERE/package_cross.py" netbsd "$ROOT" "$OUT" --name "$PKG" \
		--version "$VERSION" --arch "$ARCH" --os-version "$RELEASE" \
		--comment "$COMMENT" --desc "$WORK/desc.txt" "$@"
fi
sha256sum "$OUT" | sed "s|$OUTDIR/||" > "$OUT.sha256"
ls -l "$OUT"

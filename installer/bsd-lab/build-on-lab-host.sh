#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Build one bsd-runtime leg on lab hardware instead of in CI (ROADMAP
# 28.25): for a FreeBSD / NetBSD processor whose CI leg failed (QEMU, or the
# agent's cross build), or one with no CI image at all.  From the repository
# root of this checkout, on a Linux machine that can ssh to the lab host:
#
#   sh installer/bsd-lab/build-on-lab-host.sh HOST NAME ARCH
#
#   HOST  ssh destination of a FreeBSD / NetBSD machine of the leg's release
#         and processor (a board, or a VM on beast), with sudo or as root
#   NAME  the leg's release name: freebsd14, freebsd15, netbsd10, netbsd11
#   ARCH  its processor as the package names it: aarch64, riscv64,
#         powerpc64le (FreeBSD), aarch64, riscv64 (NetBSD)
#
# It copies the recipe (installer/bsd-python, installer/bsd-lab, the
# product's hash-pinned locks and scripts/requirements_lock.py,
# which checks the downloads) to HOST:sysmanage-runtime-leg, runs
# installer/bsd-lab/runtime-leg.sh there with the same settings the CI leg
# uses (the matrix entry of job bsd-runtime), and brings bsd-runtime/ back.
# Then build the package here exactly as the CI package job does; the
# commands are printed at the end.  Same file in sysmanage and
# sysmanage-agent (it tells them apart by src/sysmanage_agent).

set -eu

[ $# -eq 3 ] || { sed -n '9,25p' "$0" >&2; exit 2; }
HOST=$1
NAME=$2
ARCH=$3

if [ -d src/sysmanage_agent ]; then
	PRODUCT=agent
else
	PRODUCT=server
fi
case "$PRODUCT:$NAME" in
	server:freebsd*) PREFIX=/usr/local/lib/sysmanage/python ;;
	server:netbsd*) PREFIX=/usr/pkg/lib/sysmanage/python ;;
	agent:freebsd*) PREFIX=/usr/local/lib/sysmanage-agent/python ;;
	agent:netbsd*) PREFIX=/usr/pkg/lib/sysmanage-agent/python ;;
	*) echo "NAME must be freebsd14, freebsd15, netbsd10 or netbsd11" >&2; exit 2 ;;
esac
case "$NAME:$ARCH" in
	freebsd1[45]:aarch64 | freebsd1[45]:riscv64 | freebsd1[45]:powerpc64le) ;;
	netbsd10:aarch64 | netbsd11:aarch64 | netbsd11:riscv64) ;;
	*) echo "$NAME has no $ARCH build (see build-targets.yaml)" >&2; exit 2 ;;
esac

[ -f requirements-lock.txt ] || {
	echo "requirements-lock.txt is missing: run this from the root of a sysmanage or sysmanage-agent checkout" >&2
	exit 1
}

SETTINGS=$(mktemp)
trap 'rm -f "$SETTINGS"' EXIT
if [ "$PRODUCT" = server ]; then
	ARCHIVE="sysmanage-server-python-$NAME-$ARCH.tar.gz"
	case "$NAME" in
		freebsd*)
			PKGS="postgresql18-client jpeg-turbo"
			LIBS="/usr/local/lib/libpq.so* /usr/local/lib/libjpeg.so* /usr/local/lib/libintl.so*" ;;
		netbsd*)
			PKGS="postgresql18-client jpeg libcares"
			LIBS="/usr/pkg/lib/libpq.so* /usr/pkg/lib/libjpeg.so* /usr/pkg/lib/libintl.so* /usr/pkg/lib/libcares.so* /usr/X11R7/lib/libfreetype.so*" ;;
	esac
	cat > "$SETTINGS" <<SETTINGS
PREFIX='$PREFIX'
NAME='$NAME'
ARCH='$ARCH'
ARCHIVE='$ARCHIVE'
MIN_PY='3.11'
FORCE_BUNDLE='$([ "$NAME" = netbsd11 ] && echo true)'
RUNTIME_PKGS='$PKGS'
RUNTIME_DEPENDS='$PKGS'
RUNTIME_LIBS='$LIBS'
RUNTIME_SKIP='python3-saml xmlsec lxml isodate'
RUNTIME_IMPORTS='fastapi uvicorn starlette sqlalchemy alembic psycopg psycopg_c PIL cryptography argon2 bcrypt pydantic pydantic_core ujson httptools watchfiles websockets yaml ldap3 jinja2 mako httpx requests grpc reportlab regex gevent'
SETTINGS
else
	ARCHIVE="sysmanage-python-$NAME-$ARCH.tar.gz"
	cat > "$SETTINGS" <<SETTINGS
PREFIX='$PREFIX'
NAME='$NAME'
ARCH='$ARCH'
ARCHIVE='$ARCHIVE'
MIN_PY='3.10'
FORCE_BUNDLE='$([ "$NAME" = netbsd11 ] && echo true)'
SETTINGS
fi

echo "== Copying the recipe to $HOST"
ssh "$HOST" 'rm -rf sysmanage-runtime-leg && mkdir -p sysmanage-runtime-leg/installer'
# The build locks too (installer/bsd-python/pinned-install.sh); only
# sysmanage has requirements-lock-psycopg-c-build.txt.
LOCKS=$(ls requirements-lock.txt requirements-lock-pip.txt requirements-lock-build.txt \
	requirements-lock-psycopg-c-build.txt 2>/dev/null)
# shellcheck disable=SC2086  # LOCKS is a word list
tar -cf - installer/bsd-python installer/bsd-lab $LOCKS scripts/requirements_lock.py |
	ssh "$HOST" 'cd sysmanage-runtime-leg && tar -xf -'
ssh "$HOST" 'cat > sysmanage-runtime-leg/leg-settings.sh' < "$SETTINGS"

echo "== Building on $HOST (an hour or more: CPython, OpenSSL and the Rust modules)"
ssh "$HOST" 'cd sysmanage-runtime-leg && sh installer/bsd-lab/runtime-leg.sh leg-settings.sh'

echo "== Fetching the result"
mkdir -p bsd-runtime
ssh "$HOST" 'cd sysmanage-runtime-leg && tar -cf - bsd-runtime' | tar -xf -
ls -l bsd-runtime/

cat <<NEXT

Built bsd-runtime/choice-$NAME-$ARCH$( [ -f "bsd-runtime/$ARCHIVE" ] && echo " and bsd-runtime/$ARCHIVE").
Next, here (Linux), the same steps as the CI package job for this leg:
  $PRODUCT, FreeBSD: FREEBSD_ABI_ARCH=$ARCH, then the build-freebsd(-pkg) job's commands
                     with the runtime above; file ...-$NAME-$ARCH.pkg
  $PRODUCT, NetBSD:  installer/netbsd/make_package.py --machine-arch $ARCH
                     (and --os-version 11.0 for netbsd11); file ...-$NAME-$ARCH.tgz
Then sha256sum the package into <file>.sha256 and upload both beside the
release's other packages (repo.sysmanage.org and the GitHub release); the
upload needs R2 and GitHub credentials, so it is yours to run.
NEXT

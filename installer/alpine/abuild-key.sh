#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# The throwaway key abuild signs a CI-built package with.
#
#   abuild-key.sh make DIR             on the runner (native): write
#                                      DIR/sysmanage-build.rsa(.pub)
#   abuild-key.sh install DIR [USER]   in the Alpine container: give USER
#                                      (default builder) that key, or make
#                                      one with abuild-keygen when DIR has
#                                      none (a local build)
#
# Why: under QEMU s390x emulation `abuild-keygen` (openssl genrsa) never
# finished -- every Alpine s390x leg and the sysmanage-nginx s390x leg hung
# there until the job timeout (v3.16.1.25, 2026-12-22).  The key is made
# once, natively, and only copied in.  Same file in sysmanage and
# sysmanage-agent.
#
# This key never reaches a host: the release job re-signs every .apk with
# the project's own key (secret ALPINE_SIGNING_KEY, name sysmanage-release;
# scripts/sign-release-packages.sh), so the build legs hold no secret.
set -eu

NAME=sysmanage-build.rsa

case "${1:-}" in
make)
	dir=$2
	mkdir -p "$dir"
	umask 077
	openssl genrsa -out "$dir/$NAME" 2048 2>/dev/null
	openssl rsa -in "$dir/$NAME" -pubout -out "$dir/$NAME.pub" 2>/dev/null
	chmod 644 "$dir/$NAME.pub"
	# The container's builder user (another uid) has to read it.
	chmod 644 "$dir/$NAME"
	;;
install)
	dir=$2
	user=${3:-builder}
	home=/home/$user
	if [ -f "$dir/$NAME" ] && [ -f "$dir/$NAME.pub" ]; then
		mkdir -p "$home/.abuild" /etc/apk/keys
		cp "$dir/$NAME" "$dir/$NAME.pub" "$home/.abuild/"
		echo "PACKAGER_PRIVKEY=\"$home/.abuild/$NAME\"" >"$home/.abuild/abuild.conf"
		cp "$dir/$NAME.pub" /etc/apk/keys/
		chown -R "$user" "$home/.abuild"
		chmod 600 "$home/.abuild/$NAME"
	elif [ ! -f "$home/.abuild/abuild.conf" ]; then
		sudo -u "$user" abuild-keygen -a -i -n
	fi
	;;
*)
	echo "usage: abuild-key.sh make DIR | install DIR [USER]" >&2
	exit 2
	;;
esac

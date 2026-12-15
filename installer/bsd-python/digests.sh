# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Every source download of the BSD builds is checked against TWO digests
# (decided 2026-12-15): the one its upstream publishes (SHA-256 for most;
# SHA-512 where that is what the upstream publishes, as NetBSD's sets) and
# our own pinned SHA-512 of the same verified bytes (or, where the upstream
# digest is the SHA-512, our own SHA-256).  A download must match both, or
# the build stops.  Each pin says where its upstream digest came from.
#
# Sourced by sh: installer/bsd-python/build-runtime.sh (natively, on FreeBSD
# and NetBSD), installer/cross/lib.sh, build-sudo.sh and build-pkg.sh (on
# Linux).  Plain POSIX sh: sha256sum / sha512sum where the system has them
# (Linux; FreeBSD 13 and later), else `openssl dgst`, which the FreeBSD and
# NetBSD base systems both carry.  Messages go to stderr: the cross scripts'
# stdout is sometimes evaluated by their caller.
# Same file in sysmanage and sysmanage-agent.

# digest_of sha256|sha512 FILE: the file's digest, in lowercase hex.  Read
# from stdin: given a name, GNU sha256sum escapes one holding a backslash
# and puts "\" before the digest (a Windows path, in the Windows CI leg).
digest_of() {
	if command -v "${1}sum" >/dev/null 2>&1; then
		"${1}sum" <"$2" | cut -d' ' -f1
	else
		openssl dgst "-$1" -r <"$2" | cut -d' ' -f1
	fi
}

# digests_match FILE SHA256 SHA512: whether FILE has both digests (silent;
# for a cached download).
digests_match() {
	[ -f "$1" ] && [ -n "$2" ] && [ -n "$3" ] &&
		[ "$(digest_of sha256 "$1")" = "$2" ] &&
		[ "$(digest_of sha512 "$1")" = "$3" ]
}

# digests_verify LABEL FILE SHA256 SHA512: a zero status only when FILE has
# both digests.  Prints the result of each, naming the one that failed.
digests_verify() {
	_dg_bad=0
	for _dg_alg in sha256 sha512; do
		if [ "$_dg_alg" = sha256 ]; then _dg_want=$3; else _dg_want=$4; fi
		_dg_name=$(echo "$_dg_alg" | sed 's/sha/SHA-/')
		_dg_got=$(digest_of "$_dg_alg" "$2")
		if [ -n "$_dg_want" ] && [ "$_dg_got" = "$_dg_want" ]; then
			echo "$1: $_dg_name OK ($_dg_got)" >&2
		else
			echo "$1: $_dg_name MISMATCH: the download has $_dg_got, the pin is ${_dg_want:-missing}" >&2
			_dg_bad=1
		fi
	done
	return "$_dg_bad"
}

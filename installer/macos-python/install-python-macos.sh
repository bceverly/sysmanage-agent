#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

# install-python-macos.sh -- find (or install) the Python the SysManage
# agent's virtual environment is built from on macOS, and print its path.
#
# The agent needs Python 3.11 or newer (the oldest its CI tests; its
# dependencies ship security fixes only for 3.10+).  A stock Mac's python3 is
# Apple's (Xcode Command Line Tools), Python 3.9.  So where the Mac's Python is
# too old, the agent brings its own: a pinned python-build-standalone build,
# installed under /opt/sysmanage-agent/python.  The same approach as the
# SysManage server's installer/python/install-python-linux.sh.
#
# Usage:
#   install-python-macos.sh [--prefix DIR] [--keep-archive DIR]
#   install-python-macos.sh --stage DIR
#
#   Prints the absolute path of the interpreter to use on stdout; everything
#   else goes to stderr.  Exits nonzero when no suitable Python can be had.
#
#   --stage DIR (the package build, ROADMAP 28.17): fetch the pinned archive
#   of BOTH architectures (sha256 checked), unpack each into
#   DIR/<triple>/python and stop.  `make installer` stages them into the
#   payload's /opt/sysmanage-agent/python-dist, where scripts/macos-sign.sh
#   signs every Mach-O with SysManage's Developer ID, the interpreter under
#   the fixed identifier org.sysmanage.agent.python.
#
# Order:
#   0. the signed build the .pkg carries for this architecture
#      ($SYSMANAGE_PYTHON_DIST/<triple>/python) -> moved to the prefix, and
#      used whatever else this Mac has: it is the program a Full Disk Access
#      grant names, and its requirement (identifier + Team ID) stays the same
#      across upgrades, so the grant does too
#   1. python3 (or python3.N) on PATH when it is 3.11 or newer and links
#      OpenSSL 3.5+ or LibreSSL 4.3+ (post-quantum key exchange) -> use it
#   2. a Python this script installed earlier, still the pinned build
#   3. the pinned archive from $SYSMANAGE_PYTHON_BUNDLE
#   4. the pinned archive downloaded from python-build-standalone's
#      GitHub release
#   An archive is installed only when its sha256 matches the value pinned
#   below, wherever it came from.  Never pipes a download into a shell.

PBS_TAG="20261201"
PBS_PYTHON="3.12.16"
PBS_URL="${SYSMANAGE_PYTHON_URL:-https://github.com/astral-sh/python-build-standalone/releases/download/${PBS_TAG}}"
MIN_MINOR=11

PREFIX="/opt/sysmanage-agent/python"
KEEP_DIR=""
STAGE_DIR=""
BUNDLE_DIR="${SYSMANAGE_PYTHON_BUNDLE:-/opt/sysmanage-agent/installer/python}"
DIST_DIR="${SYSMANAGE_PYTHON_DIST:-/opt/sysmanage-agent/python-dist}"

say() { printf '%s\n' "$*" >&2; }
warn() { printf '[!] %s\n' "$*" >&2; }

while [ $# -gt 0 ]; do
	case "$1" in
		--prefix) PREFIX="$2"; shift 2 ;;
		--keep-archive) KEEP_DIR="$2"; shift 2 ;;
		--stage) STAGE_DIR="$2"; shift 2 ;;
		-h|--help) say "usage: $0 [--prefix DIR] [--keep-archive DIR] | --stage DIR"; exit 0 ;;
		*) say "usage: $0 [--prefix DIR] [--keep-archive DIR] | --stage DIR"; exit 2 ;;
	esac
done

# pin_for MACHINE: the pinned archive's triple and sha256 for a machine
# (uname -m), from SHA256SUMS of release $PBS_TAG, in TRIPLE / SHA256.
pin_for() {
	case "$1" in
		arm64|aarch64)
			TRIPLE="aarch64-apple-darwin"
			SHA256="36a3944fac60849b70a557f7b3ae6bbe71ffd8776a903b836e9517067de83f65" ;;
		x86_64)
			TRIPLE="x86_64-apple-darwin"
			SHA256="67787e702e1deee0e5b718668371b122ae3df669298890c47a5a1b03874b1607" ;;
		*)
			TRIPLE=""
			SHA256="" ;;
	esac
}
archive_for() {
	echo "cpython-${PBS_PYTHON}+${PBS_TAG}-$1-install_only_stripped.tar.gz"
}

# This machine's.
pin_for "$(uname -m)"
ARCHIVE="$(archive_for "$TRIPLE")"
STAMP="$PREFIX/.sysmanage-agent-python"

sha256_of() {
	if command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | awk '{print $1}'
	elif command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 "$1" | awk '{print $NF}'
	else
		return 1
	fi
}

download() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 3 --connect-timeout 20 -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -T 20 -t 3 -O "$2" "$1"
	else
		warn "neither curl nor wget is installed; cannot download Python"
		return 1
	fi
}

# fetch_archive TRIPLE SHA256 DIR: the pinned archive of TRIPLE in DIR,
# from the air-gap bundle or the release download, refused unless its
# sha256 is SHA256.
fetch_archive() {
	f_archive="$(archive_for "$1")"
	f_sha="$2"
	if [ -f "$BUNDLE_DIR/$f_archive" ]; then
		say "Using the bundled Python $PBS_PYTHON for $1 ($BUNDLE_DIR)"
		cp "$BUNDLE_DIR/$f_archive" "$3/$f_archive" || return 1
	else
		say "Downloading Python $PBS_PYTHON for $1"
		if ! download "$PBS_URL/$f_archive" "$3/$f_archive"; then
			warn "could not download $PBS_URL/$f_archive"
			warn "On a Mac without internet access, use the air-gap bundle, or"
			warn "copy that file into $BUNDLE_DIR and reinstall the agent."
			return 1
		fi
	fi
	f_actual="$(sha256_of "$3/$f_archive")" || {
		warn "no sha256 tool (shasum, sha256sum or openssl) available; refusing to install Python unverified"
		return 1
	}
	if [ "$f_actual" != "$f_sha" ]; then
		warn "$f_archive has sha256 $f_actual, expected $f_sha; refusing to install it"
		return 1
	fi
}

# swap_in NEW: move the unpacked tree NEW (holding bin/python3) to the
# prefix, so a failure halfway never leaves a broken interpreter where a
# working one was.
swap_in() {
	rm -rf "$PREFIX.old"
	[ -e "$PREFIX" ] && mv "$PREFIX" "$PREFIX.old"
	if ! mv "$1" "$PREFIX"; then
		warn "could not install Python in $PREFIX"
		[ -e "$PREFIX.old" ] && mv "$PREFIX.old" "$PREFIX"
		return 1
	fi
	rm -rf "$PREFIX.old"
}

# --stage DIR: both architectures' trees for the package payload.
if [ -n "$STAGE_DIR" ]; then
	WORK="$(mktemp -d)" || exit 1
	trap 'rm -rf "$WORK"' EXIT
	for machine in arm64 x86_64; do
		pin_for "$machine"
		fetch_archive "$TRIPLE" "$SHA256" "$WORK" || exit 1
		rm -rf "${STAGE_DIR:?}/$TRIPLE"
		mkdir -p "$STAGE_DIR/$TRIPLE" || exit 1
		if ! tar -xzf "$WORK/$(archive_for "$TRIPLE")" -C "$STAGE_DIR/$TRIPLE" ||
			[ ! -e "$STAGE_DIR/$TRIPLE/python/bin/python3" ]; then
			warn "could not unpack $(archive_for "$TRIPLE")"
			exit 1
		fi
		archive_for "$TRIPLE" > "$STAGE_DIR/$TRIPLE/python/.sysmanage-agent-python"
		say "Staged Python $PBS_PYTHON for $TRIPLE in $STAGE_DIR/$TRIPLE/python"
	done
	exit 0
fi

# 0. The signed build the package carries for this architecture.
if [ -n "$TRIPLE" ] && [ -x "$DIST_DIR/$TRIPLE/python/bin/python3" ]; then
	mkdir -p "$(dirname "$PREFIX")" || exit 1
	if swap_in "$DIST_DIR/$TRIPLE/python"; then
		rm -rf "$DIST_DIR"
		say "Installed the signed Python $PBS_PYTHON the package carries in $PREFIX"
		printf '%s\n' "$PREFIX/bin/python3"
		exit 0
	fi
	exit 1
fi

# 1. A system Python new enough AND linked to a TLS library that can do
#    post-quantum key exchange (OpenSSL 3.5+ or LibreSSL 4.3+; ROADMAP 28.18):
#    the same rule as installer/python/pinned_python.py's decide.  Homebrew's
#    Python usually qualifies; python.org's (OpenSSL 3.0) and Apple's
#    (LibreSSL 3.x) do not, so those Macs get the pinned build.
CAPABLE='import re, ssl, sys
m = re.match(r"(OpenSSL|LibreSSL) (\d+)\.(\d+)", ssl.OPENSSL_VERSION)
floor = (3, 5) if m and m.group(1) == "OpenSSL" else (4, 3)
sys.exit(sys.version_info < (3, MINOR) or not m or (int(m.group(2)), int(m.group(3))) < floor)'
CAPABLE="$(printf '%s' "$CAPABLE" | sed "s/MINOR/$MIN_MINOR/")"
for candidate in python3 python3.14 python3.13 python3.12 python3.11; do
	path="$(command -v "$candidate" 2>/dev/null)" || continue
	if "$path" -I -c "$CAPABLE" 2>/dev/null; then
		printf '%s\n' "$path"
		exit 0
	fi
done

if [ -z "$TRIPLE" ]; then
	warn "no Python here is 3.$MIN_MINOR+ with OpenSSL 3.5+ (or LibreSSL 4.3+), and"
	warn "there is no bundled Python for the $(uname -m) architecture."
	warn "Install such a Python as python3, then reinstall the agent."
	exit 1
fi

# 2. Installed earlier, and still the pinned build.
if [ -x "$PREFIX/bin/python3" ] && [ "$(cat "$STAMP" 2>/dev/null)" = "$ARCHIVE" ]; then
	printf '%s\n' "$PREFIX/bin/python3"
	exit 0
fi

WORK="$(mktemp -d)" || exit 1
trap 'rm -rf "$WORK"' EXIT

# 3. The air-gap bundle's copy, else 4. the release download.
say "No Python here is 3.$MIN_MINOR+ with post-quantum TLS"
fetch_archive "$TRIPLE" "$SHA256" "$WORK" || exit 1

# Unpack beside the prefix, then swap it in, so a failure halfway never
# leaves a broken interpreter where a working one was.
parent="$(dirname "$PREFIX")"
mkdir -p "$parent" || exit 1
NEW="$(mktemp -d "$parent/.python-new.XXXXXX")" || exit 1
if ! tar -xzf "$WORK/$ARCHIVE" -C "$NEW" || [ ! -x "$NEW/python/bin/python3" ]; then
	warn "could not unpack $ARCHIVE"
	rm -rf "$NEW"
	exit 1
fi
printf '%s\n' "$ARCHIVE" > "$NEW/python/.sysmanage-agent-python"
if ! swap_in "$NEW/python"; then
	rm -rf "$NEW"
	exit 1
fi
rm -rf "$NEW"

if [ -n "$KEEP_DIR" ]; then
	mkdir -p "$KEEP_DIR" && cp "$WORK/$ARCHIVE" "$KEEP_DIR/" || exit 1
fi

say "Installed Python $PBS_PYTHON in $PREFIX"
printf '%s\n' "$PREFIX/bin/python3"

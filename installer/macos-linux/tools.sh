#!/usr/bin/env bash
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# The two tools the Linux build of the macOS .pkg needs, pinned by digest:
#
#   rcodesign (apple-codesign, MPL-2.0, Gregory Szorc): codesign of the
#     payload's Mach-O files, the Developer ID Installer signature of the
#     .pkg, notarization (App Store Connect API key) and stapling.  The
#     release binary (static, musl) of the version below; refused unless both
#     its SHA-256 (as published beside it) and its SHA-512 (recorded here)
#     match.
#   mkbom (bomutils, GPL-2.0, Joseph Coffland, Julian Devlin, Fabian
#     Renn): the package's Bom.  Built from the source of the commit below,
#     refused unless its SHA-256 matches.  A build tool only: nothing of it
#     ships in the package.
#
# Same file in sysmanage and sysmanage-agent (scripts/sync_cross_tooling.py
# in sysmanage keeps the copy equal).
#
# Usage: tools.sh [DIR]   (default ${MACPKG_TOOLS:-$HOME/.cache/macpkg-tools})
# Prints the bin folder to put on PATH.  Never pipes a download into a shell.

set -euo pipefail

RCODESIGN_VERSION="0.29.0"
RCODESIGN_SHA256_X86_64="dbe85cedd8ee4217b64e9a0e4c2aef92ab8bcaaa41f20bde99781ff02e600002"
RCODESIGN_SHA512_X86_64="b610b4e619af756e3c243c1999c37311bcfd9a383fd60734ddc20f134b8de111b2d36a084507fbd915eb780f9d79dc6c36fd9f38b15ba1423fbdfddf29937e95"
BOMUTILS_COMMIT="c247002e2f49878bab32dd0fcf805810ae0992cb"
BOMUTILS_SHA256="286e49560a3f84650b5a60ca0f22f775c0526aa4fb199db7a66f4d310378d4dd"

DIR="${1:-${MACPKG_TOOLS:-$HOME/.cache/macpkg-tools}}"
BIN="$DIR/bin"

die() { printf 'tools.sh: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Linux ] || die "this is the Linux build; on a Mac use Xcode's pkgbuild and codesign."
[ "$(uname -m)" = x86_64 ] || die "only the x86_64 rcodesign digest is pinned (add the aarch64 one to build there)."

fetch() {
    curl -fsSL --retry 3 --connect-timeout 20 -o "$2" "$1" || die "could not download $1"
}

check() {
    local file="$1" algo="$2" want="$3" got
    got="$("${algo}sum" "$file" | awk '{print $1}')"
    [ "$got" = "$want" ] || die "$(basename "$file") has $algo $got, expected $want: refusing it."
}

mkdir -p "$BIN"
WORK="$(mktemp -d "$DIR/.work.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

if [ "$("$BIN/rcodesign" --version 2>/dev/null)" != "apple-codesign $RCODESIGN_VERSION" ]; then
    name="apple-codesign-$RCODESIGN_VERSION-x86_64-unknown-linux-musl"
    fetch "https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign%2F$RCODESIGN_VERSION/$name.tar.gz" "$WORK/$name.tar.gz"
    check "$WORK/$name.tar.gz" sha256 "$RCODESIGN_SHA256_X86_64"
    check "$WORK/$name.tar.gz" sha512 "$RCODESIGN_SHA512_X86_64"
    tar -xzf "$WORK/$name.tar.gz" -C "$WORK"
    install -m 0755 "$WORK/$name/rcodesign" "$BIN/rcodesign"
fi

if [ ! -x "$BIN/mkbom" ] || [ "$(cat "$DIR/.bomutils" 2>/dev/null)" != "$BOMUTILS_COMMIT" ]; then
    fetch "https://github.com/hogliux/bomutils/archive/$BOMUTILS_COMMIT.tar.gz" "$WORK/bomutils.tar.gz"
    check "$WORK/bomutils.tar.gz" sha256 "$BOMUTILS_SHA256"
    mkdir "$WORK/bomutils"
    tar -xzf "$WORK/bomutils.tar.gz" -C "$WORK/bomutils" --strip-components=1
    make -C "$WORK/bomutils" -j2 build/bin/mkbom >/dev/null
    install -m 0755 "$WORK/bomutils/build/bin/mkbom" "$BIN/mkbom"
    printf '%s\n' "$BOMUTILS_COMMIT" > "$DIR/.bomutils"
fi

printf '%s\n' "$BIN"

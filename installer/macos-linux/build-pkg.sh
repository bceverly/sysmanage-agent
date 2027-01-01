#!/usr/bin/env bash
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Build the agent's macOS .pkg on Linux: `make installer-pkg`, unchanged,
# with installer/macos-linux/bin (pkgbuild and productbuild implemented by
# flatpkg.py) first on PATH, then, optionally, Developer ID signing and
# notarization with rcodesign (sign-linux.sh).
#
#   build-pkg.sh VERSION [--sign] [--notarize]
#
#   --sign      codesign every Mach-O of the payload before pkgbuild, then
#               sign the .pkg (Developer ID Installer), then check both.
#   --notarize  also submit to Apple's notary service and staple (needs --sign).
#
# The payload holds no code compiled for the Mac by this build: the agent is
# Python, its wheels are installed on the Mac by the postinstall from the
# hash-pinned lock, and the only Mach-O files are the pinned
# python-build-standalone interpreters (one tree per architecture, as
# published) that installer/macos-python/install-python-macos.sh --stage
# fetches and checks.  So no Apple SDK or Xcode is involved.
#
# The release builds the package with this on every tag and ships it only
# when no Mac-built package settled in time (build-and-release.yml
# build-macos-linux): a Mac-built package always wins until a Linux-built,
# signed and notarized one has passed pkgutil, spctl and installer on a real
# Mac.  The server's twin is sysmanage/installer/macos-linux/build-pkg.sh;
# everything else in this folder is the same file in both repositories
# (sysmanage/scripts/sync_cross_tooling.py).

set -euo pipefail
umask 022

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
VERSION="${1:?usage: build-pkg.sh VERSION [--sign] [--notarize]}"
shift
SIGN=false
NOTARIZE=false
for arg in "$@"; do
    case "$arg" in
        --sign) SIGN=true ;;
        --notarize) NOTARIZE=true ;;
        *) echo "build-pkg.sh: unknown option $arg" >&2; exit 2 ;;
    esac
done
if $NOTARIZE && ! $SIGN; then echo "build-pkg.sh: --notarize needs --sign" >&2; exit 2; fi

# rcodesign and mkbom: pinned by digest in tools.sh (bundled-components.yaml
# build_tools rcodesign, bomutils); `bash tools.sh DIR` prints the folder to
# pass as MACPKG_TOOLS_BIN.  Otherwise they must already be on PATH.
export PATH="$HERE/bin:${MACPKG_TOOLS_BIN:+$MACPKG_TOOLS_BIN:}$PATH"
command -v mkbom >/dev/null || { echo "build-pkg.sh: mkbom (bomutils) is not on PATH (set MACPKG_TOOLS_BIN)" >&2; exit 1; }
if $SIGN; then command -v rcodesign >/dev/null || { echo "build-pkg.sh: rcodesign is not on PATH (set MACPKG_TOOLS_BIN)" >&2; exit 1; }; fi
export VERSION
# Reproducible timestamps: the caller's SOURCE_DATE_EPOCH (CI: the commit
# time), else now.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(date +%s)}"
# scripts/macos-sign.sh payload (called by the Makefile) must only list.
unset MACOS_CODESIGN_IDENTITY
if $SIGN; then
    # flatpkg.py then runs sign-linux.sh payload (beside it) on the payload.
    export FLATPKG_SIGN_PAYLOAD=1
else
    unset FLATPKG_SIGN_PAYLOAD
fi

SECRETS="APPLE_DEVID_APP_P12 APPLE_DEVID_INSTALLER_P12 APPLE_P12_PASSWORD APPLE_NOTARY_KEY_P8 APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID"
KEYS=""
cleanup() { [ -z "$KEYS" ] || rm -rf "$KEYS"; }
trap cleanup EXIT
if $SIGN && [ -z "${MACPKG_APP_P12:-}" ]; then
    # The identities go to a mode-700 folder (deleted on exit) BEFORE the
    # build, so `make installer-pkg` and everything it runs (pip, rsync, the
    # Python download) never see a secret in its environment.
    KEYS="$(umask 077; mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/macpkg-keys.XXXXXX")"
    for name in APPLE_DEVID_APP_P12 APPLE_DEVID_INSTALLER_P12 APPLE_P12_PASSWORD; do
        [ -n "${!name:-}" ] || { echo "build-pkg.sh: $name is not set" >&2; exit 1; }
    done
    b64() { python3 -I -c 'import base64, sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))'; }
    (umask 077
     printf '%s' "$APPLE_DEVID_APP_P12" | b64 > "$KEYS/app.p12"
     printf '%s' "$APPLE_DEVID_INSTALLER_P12" | b64 > "$KEYS/installer.p12"
     printf '%s' "$APPLE_P12_PASSWORD" > "$KEYS/p12.pass")
    export MACPKG_APP_P12="$KEYS/app.p12" MACPKG_INSTALLER_P12="$KEYS/installer.p12" MACPKG_P12_PASSWORD_FILE="$KEYS/p12.pass"
fi

cd "$ROOT"
unset_args=()
for name in $SECRETS; do unset_args+=(-u "$name"); done
env "${unset_args[@]}" make installer-pkg
PKG="installer/dist/sysmanage-agent-$VERSION-macos.pkg"
[ -f "$PKG" ] || { echo "build-pkg.sh: $PKG was not built" >&2; exit 1; }

if $SIGN; then
    bash "$HERE/sign-linux.sh" pkg "$PKG"
    # Check every signature BEFORE Apple sees the package: the first CI run
    # with the real certificates (3.16.1.53, 2026-12-27) came back from the
    # notary as "signature invalid, no secure timestamp" on all 22 Mach-O
    # files, a verdict that names no cause.  This check names the file and
    # what is wrong with it, without the notary round trip.
    bash "$HERE/sign-linux.sh" check "$PKG"
fi
if $NOTARIZE; then
    bash "$HERE/sign-linux.sh" notarize "$PKG"
fi
if $SIGN; then
    bash "$HERE/sign-linux.sh" check "$PKG"
fi
(cd installer/dist && sha256sum "$(basename "$PKG")" > "$(basename "$PKG").sha256")
echo "Built $PKG"

#!/usr/bin/env bash
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Sign a release's Alpine, OpenBSD, FreeBSD and NetBSD packages with the project's
# own keys, in the release job (the one place that holds them, behind the
# `release` environment).
#
# THE CANONICAL COPY.  Synced to sysmanage by scripts/sync_repo_tooling.py --
# do not hand-edit the copy.
#
#   * Alpine: every *.apk is re-signed as "sysmanage-release" (the build legs
#     sign with a throwaway key, installer/alpine/abuild-key.sh).  Hosts trust
#     /etc/apk/keys/sysmanage-release.rsa.pub and install without
#     --allow-untrusted.
#   * OpenBSD: every *-openbsd*.tgz gets a signify signature in its gzip
#     header (signify -zS, what pkg_sign writes).  pkg_add checks it against
#     /etc/signify/sysmanage-pkg.pub and needs no "-D unsigned".
#   * FreeBSD: the *.pkg files go into a pkg repository per ABI
#     (freebsd/repo/<ABI>/All/), its catalog signed (signature_type "pubkey",
#     the key at freebsd/sysmanage-freebsd.pub).  pkg checks no signature on
#     a file installed with `pkg add`, so only the repository is verifiable.
#   * NetBSD: every sysmanage NetBSD package (sysmanage-agent-*.tgz,
#     sysmanage-<v>-netbsd*.tgz, and the companions sysmanage-nginx-*,
#     sysmanage-sudo-* and sysmanage-postgresqlNN-server-*) is wrapped in
#     pkg_install's own X.509
#     signature (what pkg_admin x509-sign-package writes; NetBSD's base
#     pkg_add checks it with no extra package).  A host trusts
#     /etc/sysmanage-pkg.crt for our packages only, through a config file it
#     hands pkg_add with -C (VERIFIED_INSTALLATION=always,
#     CERTIFICATE_ANCHOR_PKGS); its other packages are untouched.  Hosts
#     without it install the signed file as before.  The companions use the
#     same certificate: the air-gap media's bsd-deps.sh requires it for them
#     where the host trusts it.
#     NOT REQUIRED by RELEASE_SIGN_REQUIRED, on purpose: agents older than
#     the one that reads signed NetBSD packages (as_declared) cannot
#     self-upgrade to one, so NETBSD_PKG_SIGNING_KEY is created only once
#     that agent is out (NETBSD_SIGN_REQUIRED=1 then makes it required).
#
# Re-signing changes a file's bytes, so its .sha256 / .sha512 are rewritten.
#
#   ALPINE_SIGNING_KEY       PEM RSA private key (openssl genrsa 4096)
#   OPENBSD_SIGNIFY_KEY      signify secret key, no passphrase
#                            (signify -G -n ... -s sysmanage-pkg.sec)
#   FREEBSD_PKG_SIGNING_KEY  PEM RSA private key (openssl genrsa 4096)
#   NETBSD_PKG_SIGNING_KEY   PEM RSA private key (openssl genrsa 4096); the
#                            certificate is made from it (same bytes each run)
#   NETBSD_SIGN_REQUIRED=1   fail when NETBSD_PKG_SIGNING_KEY is missing
#   RELEASE_SIGN_REQUIRED=1  fail when a key is missing (a release); else
#                            warn and leave those packages as they are.
#
# Usage:  scripts/sign-release-packages.sh <release-files dir> <out dir>
# <out dir> receives alpine/, openbsd/, freebsd/ and netbsd/ (public keys and the
# FreeBSD repositories), to be copied over repo/agent or repo/server.

set -euo pipefail

RF="${1:?usage: $0 <release-files dir> <out dir>}"
OUT="${2:?usage: $0 <release-files dir> <out dir>}"
HERE="$(cd "$(dirname "$0")" && pwd)"
REQUIRED="${RELEASE_SIGN_REQUIRED:-0}"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
mkdir -p "$OUT"

missing_key() {
    if [ "$REQUIRED" = "1" ]; then
        echo "::error::$1 is not set: refusing to publish $2 packages unsigned." \
            "Create the repository secret $1 (see docs/security/key-inventory.md)."
        exit 1
    fi
    echo "::warning::$1 is not set: $2 packages keep their build signature"
}

# GNU "<hex>  <name>" for $2 with SHA-$1; NetBSD and OpenBSD (the agent's
# BSD CI legs run this script) have no sha256sum/sha512sum.
gnu_sum() {
    if command -v "sha$1sum" >/dev/null 2>&1; then
        "sha$1sum" "$2"
    else
        python3 -c 'import hashlib, sys
with open(sys.argv[2], "rb") as f:
    print(hashlib.new("sha" + sys.argv[1], f.read()).hexdigest() + "  " + sys.argv[2])' "$1" "$2"
    fi
}

rehash() {
    local f="$1" dir base
    dir="$(dirname "$f")"; base="$(basename "$f")"
    [ ! -f "$f.sha256" ] || (cd "$dir" && gnu_sum 256 "$base" > "$base.sha256")
    [ ! -f "$f.sha512" ] || (cd "$dir" && gnu_sum 512 "$base" > "$base.sha512")
}

key_file() {
    # $1 = the secret's value, $2 = file name.  Never echoed.
    umask 077
    printf '%s\n' "$1" > "$WORKDIR/$2"
    echo "$WORKDIR/$2"
}

# --- Alpine -----------------------------------------------------------------
mapfile -t APKS < <(find "$RF" -maxdepth 1 -name '*.apk' -type f | sort)
if [ "${#APKS[@]}" -gt 0 ]; then
    if [ -n "${ALPINE_SIGNING_KEY:-}" ]; then
        KEY="$(key_file "$ALPINE_SIGNING_KEY" alpine.pem)"
        python3 -I "$HERE/release_signing.py" apk-sign "$KEY" sysmanage-release "${APKS[@]}"
        for f in "${APKS[@]}"; do rehash "$f"; done
        mkdir -p "$OUT/alpine"
        python3 -I "$HERE/release_signing.py" public "$KEY" "$OUT/alpine/sysmanage-release.rsa.pub"
        echo "Alpine: ${#APKS[@]} package(s) signed as sysmanage-release"
    else
        missing_key ALPINE_SIGNING_KEY Alpine
    fi
fi

# --- OpenBSD ----------------------------------------------------------------
mapfile -t OBSD < <(find "$RF" -maxdepth 1 -name '*-openbsd*.tgz' -type f | sort)
if [ "${#OBSD[@]}" -gt 0 ]; then
    if [ -n "${OPENBSD_SIGNIFY_KEY:-}" ]; then
        # The secret key's file name is what the signature tells pkg_add to
        # verify with ("verify with sysmanage-pkg.pub"), and pkg_add only
        # trusts keys named *-pkg.pub.
        KEY="$(key_file "$OPENBSD_SIGNIFY_KEY" sysmanage-pkg.sec)"
        SIGNIFY="$(command -v signify-openbsd || command -v signify)"
        # The same bytes every time (agent 3.16.1.73, 2026-12-31).  A signify
        # -z signature carries the signing time and the key path (date=,
        # key=), so the release-late pass, signing again, published new bytes
        # under the first pass's .sha256/.sha512, and every OpenBSD agent then
        # refused the upgrade ("does not match its published checksum").  So
        # the clock is frozen at the commit's time (faketime) and the key is
        # named relative to its folder: key=sysmanage-pkg.sec, as pkg_add
        # wants.  Ed25519 itself is deterministic.
        command -v faketime >/dev/null || {
            echo "::error::faketime is not installed: without it each signing of an OpenBSD package gives different bytes"
            exit 1
        }
        EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$HERE" log -1 --format=%ct)}"
        FROZEN="$(date -u -d "@$EPOCH" '+%Y-%m-%d %H:%M:%S')"
        for f in "${OBSD[@]}"; do
            abs="$(cd "$(dirname "$f")" && pwd)/$(basename "$f")"
            (cd "$(dirname "$KEY")" && TZ=UTC faketime "$FROZEN" \
                "$SIGNIFY" -S -z -s "$(basename "$KEY")" -m "$abs" -x "$abs.signed")
            mv "$f.signed" "$f"
            rehash "$f"
        done
        mkdir -p "$OUT/openbsd"
        PUB="$(sed -n '1p' "$KEY" | sed 's/secret key/public key/')"
        # The public half: signify keeps it beside the secret only when it
        # made the pair, so it comes from the secret's own public part.
        python3 -I - "$KEY" "$OUT/openbsd/sysmanage-pkg.pub" "$PUB" <<'PY'
import base64, sys
lines = open(sys.argv[1], encoding="ascii").read().splitlines()
raw = base64.b64decode(lines[1])
# signify secret key: pkalg(2) kdfalg(2) kdfrounds(4) salt(16) checksum(8)
# keynum(8) seckey(64); the Ed25519 public key is the seckey's last 32 bytes.
if raw[:2] != b"Ed" or int.from_bytes(raw[4:8], "big") != 0:
    sys.exit("OPENBSD_SIGNIFY_KEY must be a signify secret key made with -n")
public = b"Ed" + raw[32:40] + raw[40 + 32 : 40 + 64]
with open(sys.argv[2], "w", encoding="ascii") as out:
    out.write(sys.argv[3] + "\n" + base64.b64encode(public).decode() + "\n")
PY
        for f in "${OBSD[@]}"; do
            "$SIGNIFY" -V -z -p "$OUT/openbsd/sysmanage-pkg.pub" -x "$f" -m /dev/null >/dev/null
        done
        echo "OpenBSD: ${#OBSD[@]} package(s) signed (verify with sysmanage-pkg.pub)"
    else
        missing_key OPENBSD_SIGNIFY_KEY OpenBSD
    fi
fi

# --- FreeBSD ----------------------------------------------------------------
# Every .pkg but pkg(8) itself and the macOS installer; release_signing.py
# reads each one's manifest and skips what is not a FreeBSD package.
mapfile -t FBSD < <(find "$RF" -maxdepth 1 -name '*.pkg' ! -name 'pkg-*' ! -name '*macos*' -type f | sort)
if [ "${#FBSD[@]}" -gt 0 ]; then
    if [ -n "${FREEBSD_PKG_SIGNING_KEY:-}" ]; then
        KEY="$(key_file "$FREEBSD_PKG_SIGNING_KEY" freebsd.pem)"
        mkdir -p "$OUT/freebsd/repo"
        python3 -I "$HERE/release_signing.py" pkg-repo "$KEY" "$OUT/freebsd/repo" "${FBSD[@]}"
        python3 -I "$HERE/release_signing.py" public "$KEY" "$OUT/freebsd/sysmanage-freebsd.pub"
    else
        missing_key FREEBSD_PKG_SIGNING_KEY FreeBSD
    fi
fi

# --- NetBSD -----------------------------------------------------------------
# Every .tgz but OpenBSD's; release_signing.py reads each one's +BUILD_INFO
# and signs only sysmanage's own NetBSD packages.  Deterministic (RSA
# PKCS#1 v1.5, no signing time, fixed ar headers), so the release-late pass
# publishes the same bytes, and a file signed before is signed again from
# the package inside it.
mapfile -t NBSD < <(find "$RF" -maxdepth 1 -name '*.tgz' ! -name '*-openbsd*' -type f | sort)
if [ "${#NBSD[@]}" -gt 0 ]; then
    if [ -n "${NETBSD_PKG_SIGNING_KEY:-}" ]; then
        KEY="$(key_file "$NETBSD_PKG_SIGNING_KEY" netbsd.pem)"
        mkdir -p "$OUT/netbsd"
        python3 -I "$HERE/release_signing.py" netbsd-sign "$KEY" "$OUT/netbsd/sysmanage-pkg.crt" "${NBSD[@]}"
        for f in "${NBSD[@]}"; do rehash "$f"; done
    elif [ "${NETBSD_SIGN_REQUIRED:-0}" = "1" ]; then
        REQUIRED=1 missing_key NETBSD_PKG_SIGNING_KEY NetBSD
    else
        echo "::warning::NETBSD_PKG_SIGNING_KEY is not set: NetBSD packages stay unsigned"
    fi
fi

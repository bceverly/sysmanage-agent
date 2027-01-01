#!/usr/bin/env bash
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Developer ID signing and notarization of the macOS .pkg ON LINUX, with
# rcodesign (pinned release binary; see build-pkg.sh) instead of Xcode's codesign,
# productsign, notarytool and stapler.  The Linux counterpart of
# scripts/macos-sign.sh's payload / pkg / notarize steps, with the same
# rules: every Mach-O signed inside-out with the hardened runtime and a
# secure timestamp, the agent's Python under the fixed identifier
# org.sysmanage.agent.python with installer/macos-signing/python.entitlements,
# the .pkg signed with the Developer ID Installer certificate, then
# notarized and stapled.  Same file in sysmanage and sysmanage-agent
# (scripts/sync_cross_tooling.py in sysmanage keeps the copy equal); the
# server's two packages (server and canary) hold no Mach-O file today, so
# `payload` signs nothing there and `check` counts none.
#
#   payload <dir>      codesign every Mach-O under <dir> (FLATPKG_SIGN_PAYLOAD=1)
#   pkg <pkg>...       the Developer ID Installer signature, in place
#   notarize <pkg>...  submit, wait, staple (App Store Connect API key)
#   check <pkg>...     what Linux can check: every Mach-O in the payload
#                      signed (identifier, runtime, timestamp, Team ID) and
#                      the .pkg carrying an installer signature.  Gatekeeper's
#                      verdict needs a Mac (pkgutil, spctl).
#
# Identities: the same secrets as scripts/macos-sign.sh (APPLE_DEVID_APP_P12,
# APPLE_DEVID_INSTALLER_P12 as base64, APPLE_P12_PASSWORD, APPLE_TEAM_ID,
# APPLE_NOTARY_KEY_P8/_KEY_ID/_ISSUER_ID), or, for a test with a throwaway
# certificate, the files MACPKG_APP_P12, MACPKG_INSTALLER_P12 and
# MACPKG_P12_PASSWORD_FILE.  Key material only ever goes to a mode-700
# temporary folder, deleted on exit; nothing is echoed.

set -euo pipefail
export LC_ALL=C

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
ENTITLEMENTS="${MACOS_SIGNING_DIR:-$ROOT/installer/macos-signing}/python.entitlements"
AGENT_PYTHON_ID="org.sysmanage.agent.python"
PYTHON="${PYTHON:-python3}"
FLATPKG="$HERE/flatpkg.py"

die() { printf 'sign-linux.sh: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

command -v rcodesign >/dev/null || die "rcodesign is not on PATH (set MACPKG_TOOLS_BIN, see build-pkg.sh)."

SECRET_DIR="$(umask 077; mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/macpkg-sign.XXXXXX")"
trap 'rm -rf "$SECRET_DIR"' EXIT

b64decode() { "$PYTHON" -I -c 'import base64, sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))'; }

# p12 KIND (app | installer): the path of that identity's .p12.
p12() {
    local kind="$1" var file
    if [ "$kind" = app ]; then var=APPLE_DEVID_APP_P12; file="${MACPKG_APP_P12:-}"; else var=APPLE_DEVID_INSTALLER_P12; file="${MACPKG_INSTALLER_P12:-}"; fi
    if [ -z "$file" ]; then
        [ -n "${!var:-}" ] || die "$var is not set (or MACPKG_${kind^^}_P12 for a test certificate)."
        (umask 077; printf '%s' "${!var}" | b64decode > "$SECRET_DIR/$kind-full.p12") || die "$var is not valid base64."
        file="$SECRET_DIR/$kind-full.p12"
    fi
    leaf_only_p12 "$file" "$SECRET_DIR/$kind.p12" || die "$var: no private key with its own certificate inside."
    printf '%s' "$SECRET_DIR/$kind.p12"
}

# leaf_only_p12 IN OUT: OUT holds IN's private key and only the certificate
# of that key.  A Keychain export also carries the Developer ID G2 CA, and
# rcodesign 0.29 then signs with the CA certificate: v3.16.1.64/.67's pkgs
# had no BCE Associates certificate in them at all (2026-12-29).  OUT is
# 3DES/SHA-1, the PKCS#12 encryption rcodesign can open.
leaf_only_p12() {
    local in="$1" out="$2" pass dir legacy=()
    pass="$(password_file)"
    dir="$(mktemp -d "$SECRET_DIR/leaf.XXXXXX")"
    openssl pkcs12 -in "$in" -passin "file:$pass" -nokeys -noout >/dev/null 2>&1 || legacy=(-legacy)
    (umask 077
     openssl pkcs12 "${legacy[@]}" -in "$in" -passin "file:$pass" -nocerts -nodes -out "$dir/key.pem" 2>/dev/null &&
     openssl pkcs12 "${legacy[@]}" -in "$in" -passin "file:$pass" -nokeys -out "$dir/all.pem" 2>/dev/null) ||
        { rm -rf "$dir"; return 1; }
    # The one certificate whose public key is the private key's.
    local want n=0 cert
    want="$(openssl pkey -in "$dir/key.pem" -pubout 2>/dev/null)"
    awk -v d="$dir" '/-----BEGIN CERTIFICATE-----/ { n++; f = d "/c" n ".pem" } f { print > f } /-----END CERTIFICATE-----/ { f = "" }' "$dir/all.pem"
    for cert in "$dir"/c*.pem; do
        [ -f "$cert" ] || continue
        if [ -n "$want" ] && [ "$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null)" = "$want" ]; then
            mv "$cert" "$dir/leaf.pem"; n=1; break
        fi
    done
    [ "$n" = 1 ] || { rm -rf "$dir"; return 1; }
    (umask 077; openssl pkcs12 -export -inkey "$dir/key.pem" -in "$dir/leaf.pem" -passout "file:$pass" \
        -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 -out "$out" 2>/dev/null) ||
        { rm -rf "$dir"; return 1; }
    rm -rf "$dir"
}

password_file() {
    if [ -n "${MACPKG_P12_PASSWORD_FILE:-}" ]; then printf '%s' "$MACPKG_P12_PASSWORD_FILE"; return; fi
    [ -n "${APPLE_P12_PASSWORD:-}" ] || die "APPLE_P12_PASSWORD is not set."
    (umask 077; printf '%s' "$APPLE_P12_PASSWORD" > "$SECRET_DIR/p12.pass")
    printf '%s' "$SECRET_DIR/p12.pass"
}

# Mach-O by its first bytes (as scripts/macos-sign.sh is_macho).
is_macho() {
    local head magic count
    head="$(od -An -tx1 -N8 "$1" 2>/dev/null | tr -d ' \n')"
    magic="${head:0:8}"
    case "$magic" in
        feedface | feedfacf | cefaedfe | cffaedfe) return 0 ;;
        cafebabe | cafebabf)
            [ "${#head}" -eq 16 ] || return 1
            count=$((16#${head:8:8}))
            [ "$count" -gt 0 ] && [ "$count" -lt 30 ] ;;
        *) return 1 ;;
    esac
}

# Every Mach-O file under $1, deepest first.  (The agent payload has no
# .app/.framework bundles; refuse one rather than sign it wrongly.)
list_code() {
    local root="$1" path
    if find "$root" -type d \( -name '*.app' -o -name '*.framework' -o -name '*.bundle' -o -name '*.xpc' \) | grep -q .; then
        die "$root holds a code bundle: sign-linux.sh signs plain Mach-O files only; extend it first."
    fi
    find "$root" -type f -print | while IFS= read -r path; do
        if is_macho "$path"; then printf '%s %s\n' "$(printf '%s' "$path" | tr -cd '/' | wc -c)" "$path"; fi
    done | sort -k1,1nr -k2 | cut -d' ' -f2-
}

is_agent_python() {
    case "$1" in
        */sysmanage-agent/python-dist/*/python/bin/python3*) return 0 ;;
        *) return 1 ;;
    esac
}

cmd_payload() {
    local root="${1:?payload: give the payload folder}" key pass path count=0
    key="$(p12 app)"
    pass="$(password_file)"
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        local args=(--p12-file "$key" --p12-password-file "$pass" --code-signature-flags runtime)
        if is_agent_python "$path"; then
            [ -f "$ENTITLEMENTS" ] || die "$ENTITLEMENTS is missing"
            args+=(--binary-identifier "$AGENT_PYTHON_ID" -e "$ENTITLEMENTS")
        else
            # codesign's default identifier: the file name less its last
            # extension (rcodesign's own default stops at the first dot).
            local base
            base="$(basename "$path")"
            case "$base" in *.dylib | *.so) base="${base%.*}" ;; esac
            args+=(--binary-identifier "$base")
        fi
        # rcodesign's own words are kept and shown when it fails: hidden,
        # a failed timestamp request left nothing to go on.
        if ! rcodesign sign "${args[@]}" "$path" >"$SECRET_DIR/rcodesign.log" 2>&1; then
            cat "$SECRET_DIR/rcodesign.log" >&2
            die "rcodesign could not sign $path"
        fi
        grep -iE 'warn|timestamp' "$SECRET_DIR/rcodesign.log" | sed "s|^|  $(basename "$path"): |" >&2 || true
        count=$((count + 1))
    done < <(list_code "$root")
    say "Codesigned $count Mach-O file(s) in $root (hardened runtime, Apple timestamp)."
}

cmd_pkg() {
    local key pass pkg
    [ "$#" -gt 0 ] || die "pkg: give the packages"
    key="$(p12 installer)"
    pass="$(password_file)"
    for pkg in "$@"; do
        [ -f "$pkg" ] || die "pkg: $pkg was not built"
        rcodesign sign --p12-file "$key" --p12-password-file "$pass" "$pkg" >/dev/null 2>&1 ||
            die "rcodesign could not sign $pkg"
        say "Signed $pkg with the Developer ID Installer certificate."
    done
}

cmd_notarize() {
    local name pkg p8="$SECRET_DIR/AuthKey.p8"
    for name in APPLE_NOTARY_KEY_P8 APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID; do
        [ -n "${!name:-}" ] || die "$name is not set for notarization."
    done
    case "$APPLE_NOTARY_KEY_P8" in
        *"-----BEGIN PRIVATE KEY-----"*) (umask 077; printf '%s\n' "$APPLE_NOTARY_KEY_P8" > "$p8") ;;
        *) (umask 077; printf '%s' "$APPLE_NOTARY_KEY_P8" | b64decode > "$p8") || die "APPLE_NOTARY_KEY_P8 is neither the .p8 text nor its base64." ;;
    esac
    (umask 077; rcodesign encode-app-store-connect-api-key -o "$SECRET_DIR/api-key.json" \
        "$APPLE_NOTARY_ISSUER_ID" "$APPLE_NOTARY_KEY_ID" "$p8" >/dev/null)
    for pkg in "$@"; do
        say "Submitting $pkg to the Apple notary service (waiting, then stapling)"
        rcodesign notary-submit --api-key-file "$SECRET_DIR/api-key.json" --max-wait-seconds 2700 \
            --staple "$pkg" || die "Apple did not notarize $pkg (the log above says why)."
    done
}

# check_macho PATH TEAM WANT_ID: signed with the runtime flag, a timestamp,
# by TEAM (and under WANT_ID when given).
check_macho() {
    local info
    local out
    out="$(rcodesign verify "$1" 2>&1)" || { printf '%s\n' "$out" >&2; die "$1: the code signature does not verify"; }
    info="$(rcodesign print-signature-info "$1" 2>/dev/null)" || die "$1: no readable signature"
    grep -q 'flags: CodeSignatureFlags(.*RUNTIME' <<<"$info" || die "$1 is signed without the hardened runtime"
    grep -q 'time_stamp_token:' <<<"$info" || die "$1 has no secure timestamp"
    grep -q "apple_team_id: $2\$" <<<"$info" || die "$1 is not signed by Team ID $2"
    if [ -n "$3" ]; then grep -q "identifier: $3\$" <<<"$info" || die "$1 is not signed as $3"; fi
}

# check_pkg PKG TEAM: RSA and CMS installer signatures that verify, by the
# Developer ID Installer certificate of TEAM, with an Apple timestamp.
check_pkg() {
    local info
    info="$(rcodesign print-signature-info "$1" 2>/dev/null)" || die "$1: no readable package signature"
    # Apple's own certificates lead with UID=<team>, before CN= (a throwaway
    # test certificate starts at CN=), and the name may hold a comma
    # ("BCE Associates, Inc."): match CN= anywhere, tied to the team twice.
    if ! grep -q "subject: .*CN=Developer ID Installer: .*($2), OU=$2," <<<"$info"; then
        # Say what signed it instead (certificate subjects are public), and
        # how long the expected Team ID is: GitHub masks the ID itself, and
        # a stray space or a wrong .p12 looked the same (2026-12-29).
        printf 'sign-linux.sh: expected Team ID is %s characters; the package is signed by:\n' "${#2}" >&2
        local signers
        signers="$(grep -E '^ *- subject: ' <<<"$info" | grep -v 'CN=Timestamp\|CN=Apple Timestamp' | sort -u | sed 's/^ */  /')" || true
        printf '%s\n' "${signers:-  (no certificate at all: the package is unsigned)}" >&2
        die "$1 carries no Developer ID Installer signature of Team ID $2"
    fi
    grep -q 'rsa_signature_verifies: true' <<<"$info" || die "$1: the RSA signature does not verify"
    grep -q 'cms_signature_verifies: true' <<<"$info" || die "$1: the CMS signature does not verify"
    grep -q 'checksum_verifies: true' <<<"$info" || die "$1: the table of contents checksum does not verify"
    grep -q 'time_stamp_token:' <<<"$info" || die "$1: the package signature has no timestamp"
}

cmd_check() {
    local pkg team="${MACOS_TEAM_ID:-${APPLE_TEAM_ID:-}}" dir path n
    [ -n "$team" ] || die "check: set APPLE_TEAM_ID (or MACOS_TEAM_ID)"
    for pkg in "$@"; do
        dir="$(mktemp -d "${TMPDIR:-/tmp}/macpkg-check.XXXXXX")"
        check_pkg "$pkg" "$team"
        "$PYTHON" -I "$FLATPKG" extract "$pkg" "$dir/pkg"
        mkdir "$dir/root"
        (cd "$dir/root" && find "$dir/pkg" -name Payload -exec sh -c 'gzip -dc "$1" | cpio -idm --quiet --no-absolute-filenames' _ {} \;)
        n=0
        while IFS= read -r path; do
            [ -n "$path" ] || continue
            if is_agent_python "$path"; then check_macho "$path" "$team" "$AGENT_PYTHON_ID"; else check_macho "$path" "$team" ""; fi
            n=$((n + 1))
        done < <(list_code "$dir/root")
        rm -rf "$dir"
        say "$pkg: installer signature of Team ID $team; $n Mach-O file(s), each signed (runtime, timestamp)."
    done
}

main() {
    local cmd="${1:-}"
    [ "$#" -gt 0 ] && shift
    case "$cmd" in
        payload) cmd_payload "$@" ;;
        pkg) cmd_pkg "$@" ;;
        notarize) cmd_notarize "$@" ;;
        check) cmd_check "$@" ;;
        *) die "usage: $0 payload <dir> | pkg <pkg>... | notarize <pkg>... | check <pkg>..." ;;
    esac
}

main "$@"

#!/usr/bin/env bash
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Sign and notarize the macOS .pkg installers with SysManage's Apple
# Developer ID (BCE Associates, Inc., Team ID M2M9W5M6KG).
#
# THE CANONICAL COPY.  Synced to sysmanage by scripts/sync_repo_tooling.py --
# do not hand-edit the copy.
#
# The macOS package jobs of both build-and-release.yml files call it:
#
#   check-secrets        all seven secrets set: sign=true; none set: sign=false
#                        (the package is built unsigned, as before, and the
#                        log and the release notes say so); some but not all:
#                        fail, because a half-configured release would
#                        otherwise ship unsigned without anyone noticing.
#   keychain             import the two Developer ID certificates into a
#                        temporary keychain of this run; exports
#                        MACOS_CODESIGN_IDENTITY / MACOS_INSTALLER_IDENTITY
#                        (certificate SHA-1s, not secrets) to $GITHUB_ENV.
#   payload <dir>        codesign every Mach-O file and bundle under <dir>,
#                        deepest first (inside-out), with the hardened runtime
#                        and a secure timestamp.  The Makefiles run it on each
#                        payload before pkgbuild.  Without
#                        MACOS_CODESIGN_IDENTITY it only lists what it finds.
#   pkg <pkg>...         productsign each package in place.
#   notarize <pkg>...    xcrun notarytool submit --wait, then stapler staple.
#   verify <pkg>...      pkgutil --check-signature, stapler validate,
#                        spctl --assess, and codesign of every Mach-O inside.
#   notes <signed|unsigned> <pkg>...
#                        the release-notes paragraph, on stdout.
#   profile <in> <out>   sign a configuration profile (.mobileconfig) with the
#                        Developer ID Application certificate (security cms),
#                        and check the result decodes to the same profile.
#   cleanup              delete the temporary keychain (always runs).
#
# The agent's bundled Python (ROADMAP 28.17) is signed under the fixed
# identifier org.sysmanage.agent.python with installer/macos-signing/
# python.entitlements, so a Full Disk Access grant (identifier + Team ID)
# survives every upgrade that replaces the interpreter.
#
# Secrets (GitHub `release` environment), passed only to the steps that use
# them, never echoed:
#   APPLE_TEAM_ID              10 characters, M2M9W5M6KG (public, in every
#                              signature, but kept with the others)
#   APPLE_DEVID_APP_P12        base64 of the Developer ID Application .p12
#   APPLE_DEVID_INSTALLER_P12  base64 of the Developer ID Installer .p12
#   APPLE_P12_PASSWORD         the password both .p12 files were exported with
#   APPLE_NOTARY_KEY_P8        the App Store Connect API key (.p8), as text or
#                              base64
#   APPLE_NOTARY_KEY_ID        its Key ID
#   APPLE_NOTARY_ISSUER_ID     its Issuer ID
#
# Every failure exits non-zero, so a release with the secrets set never ships
# a package that is signed only in part.  Bash 3.2 compatible (macOS /bin/bash).

set -euo pipefail
export LC_ALL=C

SECRETS="APPLE_TEAM_ID APPLE_DEVID_APP_P12 APPLE_DEVID_INSTALLER_P12 APPLE_P12_PASSWORD APPLE_NOTARY_KEY_P8 APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID"
TEAM_NAME="BCE Associates, Inc."
WORK="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
KEYCHAIN="${MACOS_SIGNING_KEYCHAIN:-$WORK/sysmanage-signing.keychain-db}"
PYTHON="${PYTHON:-python3}"
SIGNING_DIR="${MACOS_SIGNING_DIR:-$(cd "$(dirname "$0")/.." && pwd)/installer/macos-signing}"
AGENT_PYTHON_ID="org.sysmanage.agent.python"

say() { printf '%s\n' "$*"; }
err() {
    if [ -n "${GITHUB_ACTIONS:-}" ]; then say "::error::$*" >&2; else say "ERROR: $*" >&2; fi
}
warn() {
    if [ -n "${GITHUB_ACTIONS:-}" ]; then say "::warning::$*"; else say "WARNING: $*"; fi
}
die() { err "$*"; exit 1; }

# Append NAME=VALUE to a GitHub file ($GITHUB_ENV / $GITHUB_OUTPUT) when set.
gh_file() {
    local file="$1" line="$2"
    if [ -n "$file" ]; then printf '%s\n' "$line" >> "$file"; fi
}

team() {
    local t="${MACOS_TEAM_ID:-${APPLE_TEAM_ID:-}}"
    [ -n "$t" ] || die "No Team ID: set APPLE_TEAM_ID (the signing step) or MACOS_TEAM_ID."
    printf '%s' "$t"
}

b64decode() {
    "$PYTHON" -I -c 'import base64, sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))'
}

cmd_check_secrets() {
    local name set_names="" unset_names="" n_set=0 n_unset=0
    for name in $SECRETS; do
        if [ -n "${!name:-}" ]; then
            set_names="$set_names $name"; n_set=$((n_set + 1))
        else
            unset_names="$unset_names $name"; n_unset=$((n_unset + 1))
        fi
    done
    if [ "$n_set" -eq 0 ]; then
        warn "The macOS package is NOT signed or notarized: none of the Apple signing secrets is set in the release environment. The package is built unsigned, as before, and the release notes say so."
        gh_file "${GITHUB_OUTPUT:-}" "sign=false"
        return 0
    fi
    if [ "$n_unset" -gt 0 ]; then
        err "Only some of the Apple signing secrets are set (missing:$unset_names; set:$set_names)."
        err "This is a settings problem, not a code problem. To fix it:"
        err "  1. In this repository: Settings > Environments > release > Environment secrets."
        err "  2. Add each missing secret (the checklist is in the ROADMAP, Apple code signing), or delete all seven to build unsigned."
        err "  3. Re-run this workflow."
        exit 1
    fi
    if ! printf '%s' "$APPLE_TEAM_ID" | grep -Eq '^[A-Z0-9]{10}$'; then
        die "APPLE_TEAM_ID is not a 10-character Team ID (it should be M2M9W5M6KG): fix the secret in Settings > Environments > release."
    fi
    say "All seven Apple signing secrets are set: the macOS package will be signed, notarized and verified."
    gh_file "${GITHUB_OUTPUT:-}" "sign=true"
}

# The SHA-1 of the one identity in the keychain whose name starts with $1
# and carries the Team ID.
find_identity() {
    local kind="$1" policy="$2" t
    t="$(team)"
    # shellcheck disable=SC2086 # $policy is empty or "-p codesigning"
    security find-identity -v $policy "$KEYCHAIN" |
        awk -v want="\"$kind: " -v t="($t)\"" 'index($0, want) && index($0, t) { print $2; exit }'
}

cmd_keychain() {
    local name pass dir app inst
    for name in APPLE_TEAM_ID APPLE_DEVID_APP_P12 APPLE_DEVID_INSTALLER_P12 APPLE_P12_PASSWORD; do
        [ -n "${!name:-}" ] || die "$name is not set for the keychain step."
    done
    pass="$(openssl rand -hex 24)"
    if [ -n "${GITHUB_ACTIONS:-}" ]; then say "::add-mask::$pass"; fi
    security list-keychains -d user | sed -e 's/^[[:space:]]*"//' -e 's/"[[:space:]]*$//' > "$WORK/sysmanage-keychains.orig"
    security create-keychain -p "$pass" "$KEYCHAIN"
    security set-keychain-settings -lut 21600 "$KEYCHAIN"
    security unlock-keychain -p "$pass" "$KEYCHAIN"
    dir="$(umask 077; mktemp -d "$WORK/sysmanage-p12.XXXXXX")"
    # shellcheck disable=SC2064 # expand $dir now
    trap "rm -rf '$dir'" EXIT
    printf '%s' "$APPLE_DEVID_APP_P12" | b64decode > "$dir/app.p12" ||
        die "APPLE_DEVID_APP_P12 is not valid base64 (base64 -i DeveloperIDApplication.p12)."
    printf '%s' "$APPLE_DEVID_INSTALLER_P12" | b64decode > "$dir/installer.p12" ||
        die "APPLE_DEVID_INSTALLER_P12 is not valid base64 (base64 -i DeveloperIDInstaller.p12)."
    security import "$dir/app.p12" -k "$KEYCHAIN" -f pkcs12 -P "$APPLE_P12_PASSWORD" \
        -T /usr/bin/codesign -T /usr/bin/productsign >/dev/null ||
        die "Could not import the Developer ID Application .p12 (wrong APPLE_P12_PASSWORD, or not a .p12 with its private key)."
    security import "$dir/installer.p12" -k "$KEYCHAIN" -f pkcs12 -P "$APPLE_P12_PASSWORD" \
        -T /usr/bin/codesign -T /usr/bin/productsign >/dev/null ||
        die "Could not import the Developer ID Installer .p12 (wrong APPLE_P12_PASSWORD, or not a .p12 with its private key)."
    rm -rf "$dir"
    security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pass" "$KEYCHAIN" >/dev/null
    # shellcheck disable=SC2046 # one keychain path per line, none with spaces
    security list-keychains -d user -s "$KEYCHAIN" $(cat "$WORK/sysmanage-keychains.orig")
    app="$(find_identity "Developer ID Application" "-p codesigning")"
    inst="$(find_identity "Developer ID Installer" "")"
    [ -n "$app" ] || die "No \"Developer ID Application: ... ($(team))\" identity in APPLE_DEVID_APP_P12: export that certificate with its private key."
    [ -n "$inst" ] || die "No \"Developer ID Installer: ... ($(team))\" identity in APPLE_DEVID_INSTALLER_P12: export that certificate with its private key."
    say "Developer ID Application identity: $app"
    say "Developer ID Installer identity:   $inst"
    gh_file "${GITHUB_ENV:-}" "MACOS_CODESIGN_IDENTITY=$app"
    gh_file "${GITHUB_ENV:-}" "MACOS_INSTALLER_IDENTITY=$inst"
    gh_file "${GITHUB_ENV:-}" "MACOS_SIGNING_KEYCHAIN=$KEYCHAIN"
    gh_file "${GITHUB_ENV:-}" "MACOS_TEAM_ID=$APPLE_TEAM_ID"
}

# Mach-O by its first bytes: thin 32/64-bit in either byte order, or a fat
# (universal) header.  0xcafebabe is also a Java class file; a fat header's
# next word is its small architecture count, a class file's its version (45+).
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

# "<depth> <path>" for every Mach-O file and code bundle under $1, deepest
# first, so each bundle is signed after everything inside it.
list_code() {
    local root="$1" path depth
    {
        find "$root" -type f -print | while IFS= read -r path; do
            if is_macho "$path"; then printf '%s\n' "$path"; fi
        done
        find "$root" -type d \( -name '*.app' -o -name '*.framework' -o -name '*.bundle' \
            -o -name '*.xpc' -o -name '*.appex' -o -name '*.plugin' \) -print
    } | while IFS= read -r path; do
        depth="$(printf '%s' "$path" | tr -cd '/' | wc -c | tr -d ' ')"
        printf '%s %s\n' "$depth" "$path"
    done | sort -k1,1nr -k2
}

# The agent's bundled interpreter (the real file; python3 is a link to it),
# in the payload (python-dist/<triple>/python) or where the postinstall puts
# it (/opt/sysmanage-agent/python).
is_agent_python() {
    case "$1" in
        */sysmanage-agent/python-dist/*/python/bin/python3* | */sysmanage-agent/python/bin/python3*) return 0 ;;
        *) return 1 ;;
    esac
}

# A fixed signing identifier where a Full Disk Access grant must name the
# program across releases; empty: codesign's default (the file name).
identifier_for() {
    if is_agent_python "$1"; then printf '%s' "$AGENT_PYTHON_ID"; else printf ''; fi
}

# Entitlements, only where a program needs one: the agent's Python loads the
# wheels pip installed on the Mac (python.entitlements says why).
entitlements_for() {
    if is_agent_python "$1"; then printf '%s' "$SIGNING_DIR/python.entitlements"; else printf ''; fi
}

check_signed_code() {
    local path="$1" t="$2" want_id="${3:-}" info
    codesign --verify --strict --verbose=2 "$path" >/dev/null 2>&1 ||
        die "codesign --verify failed for $path"
    info="$(codesign -dvv "$path" 2>&1)"
    grep -q "^TeamIdentifier=$t\$" <<<"$info" ||
        die "$path is not signed by Team ID $t"
    if [ -n "$want_id" ]; then
        grep -q "^Identifier=$want_id\$" <<<"$info" ||
            die "$path is not signed under the identifier $want_id"
    fi
    grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"$info" ||
        die "$path is signed without the hardened runtime"
    grep -q '^Timestamp=' <<<"$info" ||
        die "$path has no secure timestamp"
}

cmd_payload() {
    local root="${1:?payload: give the payload directory}" list count path ent id t args
    [ -d "$root" ] || die "payload: $root is not a directory"
    list="$(list_code "$root" | cut -d' ' -f2-)"
    count=0
    if [ -n "$list" ]; then count="$(printf '%s\n' "$list" | wc -l | tr -d ' ')"; fi
    if [ -z "${MACOS_CODESIGN_IDENTITY:-}" ]; then
        if [ "$count" -eq 0 ]; then
            say "No Mach-O files in $root: nothing to codesign."
        else
            say "$count Mach-O file(s) in $root left unsigned (no MACOS_CODESIGN_IDENTITY):"
            printf '%s\n' "$list" | sed 's/^/  /'
        fi
        return 0
    fi
    t="$(team)"
    say "Codesigning $count Mach-O file(s) in $root, inside-out:"
    [ "$count" -gt 0 ] || return 0
    printf '%s\n' "$list" | while IFS= read -r path; do
        # Bash 3.2 (macOS): an empty array is "unbound" under set -u, hence
        # the ${args[@]+...} form below.
        args=()
        ent="$(entitlements_for "$path")"
        id="$(identifier_for "$path")"
        if [ -n "$ent" ]; then
            [ -f "$ent" ] || die "$path needs the entitlements $ent, which is missing"
            args+=(--entitlements "$ent")
        fi
        [ -z "$id" ] || args+=(--identifier "$id")
        say "  $path${id:+ (as $id)}"
        codesign --force --options runtime --timestamp --keychain "$KEYCHAIN" \
            ${args[@]+"${args[@]}"} --sign "$MACOS_CODESIGN_IDENTITY" "$path"
        check_signed_code "$path" "$t" "$id"
    done
}

check_pkg_signature() {
    local pkg="$1" t="$2" out
    out="$(pkgutil --check-signature "$pkg" 2>&1)" || die "pkgutil --check-signature failed for $pkg: $out"
    grep -q 'Status: signed by a developer certificate issued by Apple for distribution' <<<"$out" ||
        die "$pkg is not signed with a Developer ID certificate: $out"
    grep -q "Developer ID Installer: .*($t)" <<<"$out" ||
        die "$pkg is not signed by the Developer ID Installer certificate of Team ID $t: $out"
    grep -q 'Signed with a trusted timestamp' <<<"$out" ||
        die "$pkg has no trusted timestamp: $out"
}

cmd_pkg() {
    local pkg t signed
    [ -n "${MACOS_INSTALLER_IDENTITY:-}" ] || die "pkg: MACOS_INSTALLER_IDENTITY is not set (run the keychain step first)."
    [ "$#" -gt 0 ] || die "pkg: give the packages to sign"
    t="$(team)"
    for pkg in "$@"; do
        [ -f "$pkg" ] || die "pkg: $pkg was not built"
        signed="$WORK/sysmanage-signed-$$.pkg"
        rm -f "$signed"
        say "productsign $pkg"
        productsign --sign "$MACOS_INSTALLER_IDENTITY" --timestamp --keychain "$KEYCHAIN" "$pkg" "$signed"
        mv -f "$signed" "$pkg"
        check_pkg_signature "$pkg" "$t"
    done
}

notary_key_file() {
    local dir="$1" key="$1/AuthKey_${APPLE_NOTARY_KEY_ID}.p8"
    case "$APPLE_NOTARY_KEY_P8" in
        *"-----BEGIN PRIVATE KEY-----"*) printf '%s\n' "$APPLE_NOTARY_KEY_P8" > "$key" ;;
        *) printf '%s' "$APPLE_NOTARY_KEY_P8" | b64decode > "$key" ||
            die "APPLE_NOTARY_KEY_P8 is neither the .p8 text nor its base64." ;;
    esac
    grep -q -- "-----BEGIN PRIVATE KEY-----" "$key" ||
        die "APPLE_NOTARY_KEY_P8 does not hold a private key (paste the AuthKey_<id>.p8 file, or its base64)."
    printf '%s' "$key"
}

json_field() {
    "$PYTHON" -I -c 'import json, sys; print(json.loads(sys.stdin.read() or "{}").get(sys.argv[1], ""))' "$1"
}

notarize_one() {
    local pkg="$1" key="$2" out status id
    say "Submitting $pkg to the Apple notary service (waiting for the result)"
    out="$(xcrun notarytool submit "$pkg" --key "$key" --key-id "$APPLE_NOTARY_KEY_ID" \
        --issuer "$APPLE_NOTARY_ISSUER_ID" --wait --timeout 45m --output-format json)" || true
    status="$(printf '%s' "$out" | json_field status)" || status=""
    id="$(printf '%s' "$out" | json_field id)" || id=""
    say "Notary submission ${id:-<none>}: ${status:-<no status>}"
    if [ "$status" != "Accepted" ]; then
        if [ -n "$id" ]; then
            xcrun notarytool log "$id" --key "$key" --key-id "$APPLE_NOTARY_KEY_ID" \
                --issuer "$APPLE_NOTARY_ISSUER_ID" || true
        else
            say "$out"
        fi
        die "Apple did not notarize $pkg (status: ${status:-none}); the log above says why."
    fi
    xcrun stapler staple "$pkg"
    xcrun stapler validate "$pkg"
}

cmd_notarize() {
    local name dir key pkg
    for name in APPLE_NOTARY_KEY_P8 APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID; do
        [ -n "${!name:-}" ] || die "$name is not set for the notarization step."
    done
    [ "$#" -gt 0 ] || die "notarize: give the packages"
    dir="$(umask 077; mktemp -d "$WORK/sysmanage-notary.XXXXXX")"
    # shellcheck disable=SC2064 # expand $dir now
    trap "rm -rf '$dir'" EXIT
    key="$(umask 077; notary_key_file "$dir")"
    for pkg in "$@"; do
        [ -f "$pkg" ] || die "notarize: $pkg was not built"
        notarize_one "$pkg" "$key"
    done
    rm -rf "$dir"
}

cmd_verify() {
    local pkg t out dir list path
    [ "$#" -gt 0 ] || die "verify: give the packages"
    t="$(team)"
    for pkg in "$@"; do
        [ -f "$pkg" ] || die "verify: $pkg was not built"
        say "Verifying $pkg"
        check_pkg_signature "$pkg" "$t"
        xcrun stapler validate "$pkg" || die "$pkg carries no stapled notarization ticket"
        out="$(spctl --assess --type install --verbose=4 "$pkg" 2>&1)" || die "Gatekeeper rejects $pkg: $out"
        grep -q 'source=Notarized Developer ID' <<<"$out" ||
            die "Gatekeeper does not see $pkg as notarized: $out"
        dir="$WORK/sysmanage-verify-$$"
        rm -rf "$dir"
        pkgutil --expand-full "$pkg" "$dir" >/dev/null
        list="$(list_code "$dir" | cut -d' ' -f2-)"
        if [ -n "$list" ]; then
            printf '%s\n' "$list" | while IFS= read -r path; do
                check_signed_code "$path" "$t" "$(identifier_for "$path")"
            done
        fi
        rm -rf "$dir"
        say "  pkgutil, stapler, spctl and every Mach-O inside: OK"
    done
}

cmd_notes() {
    local mode="${1:?notes: signed or unsigned}" t pkg
    shift
    say "### macOS package signature"
    say ""
    case "$mode" in
        signed)
            t="$(team)"
            for pkg in "$@"; do
                say "- \`$(basename "$pkg")\` is signed with the Developer ID of $TEAM_NAME (Team ID \`$t\`) and notarized by Apple."
            done
            say ""
            say "Check a download with \`pkgutil --check-signature <file>\` (it names \"Developer ID Installer: $TEAM_NAME ($t)\") and \`spctl --assess --type install -vv <file>\` (\"source=Notarized Developer ID\")."
            ;;
        unsigned)
            for pkg in "$@"; do
                say "- **\`$(basename "$pkg")\` is not signed or notarized by Apple.** This release was built without the Apple signing secrets; check the package against its \`.sha512\` before installing."
            done
            ;;
        *) die "notes: say signed or unsigned, not $mode" ;;
    esac
}

# The Developer ID Application certificate's name, as security cms -N
# looks it up in the keychain.
application_name() {
    printf 'Developer ID Application: %s (%s)' "$TEAM_NAME" "$(team)"
}

cmd_profile() {
    local in="${1:?profile: give the unsigned profile}" out="${2:?profile: give the signed file to write}" decoded
    [ -f "$in" ] || die "profile: $in does not exist"
    [ -n "${MACOS_CODESIGN_IDENTITY:-}" ] || die "profile: MACOS_CODESIGN_IDENTITY is not set (run the keychain step first)."
    say "Signing the configuration profile $in"
    security cms -S -G -H SHA256 -N "$(application_name)" -k "$KEYCHAIN" -i "$in" -o "$out" ||
        die "security cms could not sign $in with \"$(application_name)\""
    decoded="$WORK/sysmanage-profile-$$.plist"
    security cms -D -i "$out" -o "$decoded" || die "the signed profile $out does not decode"
    cmp -s "$in" "$decoded" || die "the signed profile $out does not hold $in"
    rm -f "$decoded"
    say "  signed: $out"
}

cmd_cleanup() {
    if [ -f "$WORK/sysmanage-keychains.orig" ]; then
        # shellcheck disable=SC2046 # one keychain path per line, none with spaces
        security list-keychains -d user -s $(cat "$WORK/sysmanage-keychains.orig") || true
        rm -f "$WORK/sysmanage-keychains.orig"
    fi
    if [ -e "$KEYCHAIN" ]; then
        security delete-keychain "$KEYCHAIN" || rm -f "$KEYCHAIN"
        say "Deleted the temporary signing keychain."
    else
        say "No temporary signing keychain to delete."
    fi
}

main() {
    local cmd="${1:-}"
    [ "$#" -gt 0 ] && shift
    case "$cmd" in
        check-secrets) cmd_check_secrets ;;
        keychain) cmd_keychain ;;
        payload) cmd_payload "$@" ;;
        pkg) cmd_pkg "$@" ;;
        notarize) cmd_notarize "$@" ;;
        verify) cmd_verify "$@" ;;
        notes) cmd_notes "$@" ;;
        profile) cmd_profile "$@" ;;
        cleanup) cmd_cleanup ;;
        *) die "usage: $0 check-secrets|keychain|payload <dir>|pkg|notarize|verify <pkg>...|notes <signed|unsigned> <pkg>...|profile <in> <out>|cleanup" ;;
    esac
}

main "$@"

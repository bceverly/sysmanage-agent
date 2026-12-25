#!/usr/bin/env bash
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

# An ML-DSA-87 signature on each release's checksum list (ROADMAP 28.18,
# Bryan 2026-12-25), beside the classical signature it already has: the
# release's Sigstore build-provenance attestation, which covers every release
# file and so the list and this signature too.
#
# THE CANONICAL COPY lives in sysmanage-agent; scripts/sync_repo_tooling.py
# copies it to sysmanage and sysmanage-professional-plus.  Do not hand-edit
# the copies.
#
# FORMAT: the format of the engine bundles' MANIFEST.pq.sig -- one line of
# base64, the ML-DSA-87 signature (FIPS 204, empty context) over the exact
# bytes of the signed file -- in FILE.pq.sig beside FILE.  OpenSSL 3.5 or
# later signs and checks it (`openssl pkeyutl -rawin`), so the release
# runner needs no Python package, and a user checks it with the same tool.
#
# THE KEY: an ML-DSA-87 private key, PKCS#8 PEM, unencrypted, in the GitHub
# secret RELEASE_PQ_SIGNING_KEY of each repository's `release` environment
# (one key for the three repositories).  Make it with `keygen` on a trusted
# machine.  Its public half is published on sysmanage.org and pinned in
# release-pq-public-key.pem beside this script: once that file exists, `sign`
# refuses any other key, so a release cannot ship a signature nobody trusts.
#
# Usage:
#   release-pq-sign.sh list DIR OUT
#       write OUT, the SHA-512 list ("<hex>  <name>", what sha512sum -c reads)
#       of every file directly in DIR except checksum files, signatures and
#       OUT itself, sorted by name.
#   release-pq-sign.sh sign FILE
#       write FILE.pq.sig with the key in $RELEASE_PQ_SIGNING_KEY (the PEM
#       text) and check it.  Without the key: a warning and no signature
#       (the classical attestation still covers the release), or a failure
#       when RELEASE_PQ_SIGN_REQUIRED=1.
#   release-pq-sign.sh verify FILE PUBLIC.pem [--require]
#       check FILE.pq.sig.  0: it verifies, or (without --require) there is
#       none, which the transition still accepts.  1: it is present but does
#       not verify (a bad signature is never accepted), or missing with
#       --require.
#   release-pq-sign.sh keygen DIR
#       make DIR/release-pq-signing-key.pem (mode 0600, the secret's value)
#       and DIR/release-pq-public-key.pem.  Never inside a repository.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PINNED="$HERE/release-pq-public-key.pem"

die() {
    echo "release-pq-sign: $*" >&2
    exit 1
}

usage() {
    sed -n '/^# Usage:/,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2
    exit 2
}

need_mldsa() {
    command -v openssl >/dev/null 2>&1 || die "openssl is not installed"
    local algorithms
    algorithms="$(openssl list -signature-algorithms 2>/dev/null || true)"
    printf '%s\n' "$algorithms" | grep -i 'ML-DSA-87' >/dev/null ||
        die "this openssl ($(openssl version)) has no ML-DSA-87: OpenSSL 3.5 or later is needed"
}

sha512_line() {
    if command -v sha512sum >/dev/null 2>&1; then
        (cd "$1" && sha512sum -- "$2")
    else
        printf '%s  %s\n' "$(openssl dgst -sha512 -r "$1/$2" | cut -d' ' -f1)" "$2"
    fi
}

cmd_list() {
    local dir="$1" out="$2" outname name
    [ -d "$dir" ] || die "$dir is not a directory"
    outname="$(basename "$out")"
    local tmp
    tmp="$(mktemp)"
    while IFS= read -r name; do
        case "$name" in
            *.sha256 | *.sha512 | *.pq.sig | "$outname" | SHA256SUMS* | SHA512SUMS*) continue ;;
        esac
        sha512_line "$dir" "$name" >>"$tmp"
    done < <(find "$dir" -maxdepth 1 -type f -exec basename {} \; | LC_ALL=C sort)
    mv "$tmp" "$out"
    echo "release-pq-sign: $(wc -l <"$out" | tr -d ' ') file(s) listed in $out"
}

# The DER of a public key PEM, for comparing two keys whatever the line breaks.
key_der() {
    openssl pkey -pubin -in "$1" -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1
}

cmd_sign() {
    local file="$1"
    [ -f "$file" ] || die "$file does not exist"
    if [ -z "${RELEASE_PQ_SIGNING_KEY:-}" ]; then
        if [ "${RELEASE_PQ_SIGN_REQUIRED:-0}" = "1" ]; then
            die "RELEASE_PQ_SIGNING_KEY is not set: refusing to publish the checksum list without its ML-DSA-87 signature"
        fi
        echo "::warning::RELEASE_PQ_SIGNING_KEY is not set: $(basename "$file") has no ML-DSA-87 signature (the Sigstore attestation still covers it)"
        return 0
    fi
    need_mldsa
    local work
    work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/release-pq.XXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$work'" EXIT
    (
        umask 077
        printf '%s\n' "$RELEASE_PQ_SIGNING_KEY" >"$work/key.pem"
    )
    openssl pkey -in "$work/key.pem" -pubout -out "$work/public.pem" 2>/dev/null ||
        die "RELEASE_PQ_SIGNING_KEY is not a private key openssl can read"
    # Whole output first: grep -q stopping early would SIGPIPE openssl, and
    # pipefail would then call a good key bad.
    local described
    described="$(openssl pkey -pubin -in "$work/public.pem" -text_pub -noout 2>/dev/null || true)"
    case "$described" in
        *ML-DSA-87* | *ml-dsa-87*) ;;
        *) die "RELEASE_PQ_SIGNING_KEY is not an ML-DSA-87 key" ;;
    esac
    if [ -f "$PINNED" ]; then
        [ "$(key_der "$work/public.pem")" = "$(key_der "$PINNED")" ] ||
            die "RELEASE_PQ_SIGNING_KEY is not the key pinned in $PINNED: nobody would trust this signature"
    else
        echo "::warning::no public key is pinned in $(basename "$PINNED") yet: the signature is made, but not checked against the published key"
    fi
    openssl pkeyutl -sign -inkey "$work/key.pem" -rawin -in "$file" -out "$work/sig.bin"
    openssl pkeyutl -verify -pubin -inkey "$work/public.pem" -rawin -in "$file" \
        -sigfile "$work/sig.bin" >/dev/null || die "the new signature does not verify"
    openssl base64 -A -in "$work/sig.bin" >"$file.pq.sig"
    printf '\n' >>"$file.pq.sig"
    rm -rf "$work"
    trap - EXIT
    echo "release-pq-sign: signed $(basename "$file") with ML-DSA-87 -> $(basename "$file").pq.sig"
}

cmd_verify() {
    local file="$1" public="$2" require="${3:-}"
    [ -f "$file" ] || die "$file does not exist"
    [ -f "$public" ] || die "$public does not exist"
    if [ ! -f "$file.pq.sig" ]; then
        if [ "$require" = "--require" ]; then
            die "$(basename "$file") has no ML-DSA-87 signature ($(basename "$file").pq.sig)"
        fi
        echo "release-pq-sign: $(basename "$file") has no ML-DSA-87 signature: accepted on its classical signature only (transition)"
        return 0
    fi
    need_mldsa
    local work rc=0
    work="$(mktemp -d)"
    if ! openssl base64 -d -A -in "$file.pq.sig" -out "$work/sig.bin" 2>/dev/null ||
        ! [ -s "$work/sig.bin" ]; then
        rm -rf "$work"
        die "$(basename "$file").pq.sig is not base64"
    fi
    openssl pkeyutl -verify -pubin -inkey "$public" -rawin -in "$file" \
        -sigfile "$work/sig.bin" >/dev/null 2>&1 || rc=$?
    rm -rf "$work"
    [ "$rc" -eq 0 ] || die "BAD ML-DSA-87 signature on $(basename "$file"): do not use these files"
    echo "release-pq-sign: ML-DSA-87 signature on $(basename "$file") verified"
}

cmd_keygen() {
    local dir="$1"
    need_mldsa
    mkdir -p "$dir"
    [ ! -e "$dir/release-pq-signing-key.pem" ] || die "$dir/release-pq-signing-key.pem exists: not overwriting it"
    (
        umask 077
        openssl genpkey -algorithm ML-DSA-87 -out "$dir/release-pq-signing-key.pem"
    )
    openssl pkey -in "$dir/release-pq-signing-key.pem" -pubout -out "$dir/release-pq-public-key.pem"
    echo "Private key (the secret's value): $dir/release-pq-signing-key.pem"
    echo "Public key (publish and pin it):  $dir/release-pq-public-key.pem"
}

[ "$#" -ge 1 ] || usage
case "$1" in
    list) [ "$#" -eq 3 ] || usage; cmd_list "$2" "$3" ;;
    sign) [ "$#" -eq 2 ] || usage; cmd_sign "$2" ;;
    verify) [ "$#" -ge 3 ] && [ "$#" -le 4 ] || usage; cmd_verify "$2" "$3" "${4:-}" ;;
    keygen) [ "$#" -eq 2 ] || usage; cmd_keygen "$2" ;;
    *) usage ;;
esac

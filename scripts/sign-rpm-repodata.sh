#!/usr/bin/env bash
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Sign every rpm repository's repodata/repomd.xml under the given roots.
#
# THE CANONICAL COPY.  Synced to sysmanage-docs and sysmanage by
# scripts/sync_repo_tooling.py -- do not hand-edit the copies.
#
# The packages were signed (rpmsign) but repomd.xml was not, so dnf could only
# be run with repo_gpgcheck=0: whoever could change the metadata could hold a
# host back on an old, vulnerable version (a freeze or rollback attack) or
# hide an update, and dnf would not notice.  A detached, armored signature
# next to it (repodata/repomd.xml.asc) is what dnf (repo_gpgcheck=1) and
# zypper (their default) check against the repository's gpgkey.
#
# Two publishers regenerate this metadata, and both must call this script
# right after createrepo_c:
#   * sysmanage-agent's release workflow  -> repo/agent/rpm
#   * sysmanage-docs' prune job           -> runs LAST and mirrors back, so an
#     unsigned regeneration there would un-sign the repository minutes after
#     every release.
#
#   APT_SIGNING_KEY_ID   key to sign with (a trailing "!" selects that exact
#                        subkey, as for the apt Release).
#   APT_GPG_EXTRA        extra gpg arguments (loopback pinentry + passphrase
#                        file in CI).
#   APT_SIGN_REQUIRED=1  fail rather than leave a repository unsigned.
#
# Without a key (a local run) any stale repomd.xml.asc is removed: a signature
# over an older repomd.xml would make dnf report tampering instead of a
# missing signature.
#
# Usage:  scripts/sign-rpm-repodata.sh <dir>...

set -euo pipefail

if [ "$#" -eq 0 ]; then
    echo "ERROR: usage: $0 <dir>..." >&2
    exit 2
fi

SIGN_KEY="${APT_SIGNING_KEY_ID:-}"
SIGN_REQUIRED="${APT_SIGN_REQUIRED:-0}"

if [ -z "$SIGN_KEY" ] && [ "$SIGN_REQUIRED" = "1" ]; then
    echo "ERROR: APT_SIGN_REQUIRED=1 but APT_SIGNING_KEY_ID is not set." >&2
    echo "       Refusing to publish rpm metadata dnf cannot verify." >&2
    exit 1
fi

count=0
while IFS= read -r repomd; do
    [ -n "$repomd" ] || continue
    sig="$repomd.asc"
    rm -f "$sig"
    if [ -z "$SIGN_KEY" ]; then
        echo "  [WARN] NOT SIGNED: $repomd"
        continue
    fi
    # APT_GPG_EXTRA is a list of arguments, not one argument.
    # shellcheck disable=SC2086
    gpg --batch --yes ${APT_GPG_EXTRA:-} --local-user "$SIGN_KEY" \
        --detach-sign --armor -o "$sig" "$repomd"
    # Verify what was written rather than trusting gpg's exit code.
    gpg --batch --verify "$sig" "$repomd" >/dev/null 2>&1 || {
        echo "ERROR: $sig failed verification immediately after signing" >&2
        exit 1
    }
    count=$((count + 1))
    echo "  signed: $repomd"
done < <(find "$@" -path '*/repodata/repomd.xml' -type f | sort)

if [ -n "$SIGN_KEY" ]; then
    echo "  signed $count repomd.xml file(s) with $SIGN_KEY"
fi

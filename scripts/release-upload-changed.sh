#!/usr/bin/env bash
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# The late pass's upload (release-late in build-and-release.yml): put DIR's
# files on the existing GitHub release TAG, but only those that are new or
# whose bytes changed, and prove each one landed by its SHA-256 digest.
#
#   release-upload-changed.sh TAG DIR NOTES
#       GITHUB_REPOSITORY and GH_TOKEN come from the job.  NOTES becomes the
#       release body, and the release is marked latest.
#
# WHY (2026-12-31): the late pass ran action-gh-release over every file again
# with overwrite on, which deletes and re-uploads all ~300 assets.  One of
# those deletes came back unconfirmed and the action failed the job
# ("unresolved replacement of original asset IDs ... delete unconfirmed"),
# for sysmanage v3.16.1.71 and the agent v3.16.1.73, though every file had
# landed.  The package signatures are deterministic, so almost every file is
# byte-identical to what the first pass published: skipping those leaves only
# the new packages and the checksum lists to send, and each upload is checked
# by digest and retried instead of trusting one request.
set -euo pipefail

TAG=${1:?usage: release-upload-changed.sh TAG DIR NOTES}
DIR=${2:?usage: release-upload-changed.sh TAG DIR NOTES}
NOTES=${3:?usage: release-upload-changed.sh TAG DIR NOTES}
REPO=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}
ATTEMPTS=${UPLOAD_ATTEMPTS:-4}

release_id=$(gh api "repos/$REPO/releases/tags/$TAG" --jq .id)

# name<TAB>digest of every asset on the release (digest "" when GitHub has none)
inventory() {
    gh api --paginate "repos/$REPO/releases/$release_id/assets?per_page=100" \
        --jq '.[] | [.name, (.digest // "")] | @tsv'
}

remote_digest() {  # name -> digest or nothing
    awk -F'\t' -v n="$1" '$1 == n {print $2; exit}' "$INV"
}

INV=$(mktemp)
trap 'rm -f "$INV"' EXIT
inventory > "$INV"

same=0 sent=0 failed=0
for f in "$DIR"/*; do
    [ -f "$f" ] || continue
    name=$(basename "$f")
    want="sha256:$(sha256sum "$f" | cut -d' ' -f1)"
    have=$(remote_digest "$name")
    if [ "$have" = "$want" ]; then
        same=$((same + 1))
        continue
    fi
    ok=0
    for attempt in $(seq 1 "$ATTEMPTS"); do
        if [ -n "$have" ]; then
            gh release upload "$TAG" "$f" --clobber --repo "$REPO" || true
        else
            gh release upload "$TAG" "$f" --repo "$REPO" || true
        fi
        inventory > "$INV"
        have=$(remote_digest "$name")
        if [ "$have" = "$want" ]; then
            ok=1
            break
        fi
        echo "::warning::$name: attempt $attempt did not land (release has '${have:-nothing}', want $want); retrying"
        sleep $((attempt * 10))
    done
    if [ "$ok" = 1 ]; then
        sent=$((sent + 1))
        echo "uploaded $name"
    else
        failed=$((failed + 1))
        echo "::error::$name: not on release $TAG with the right bytes after $ATTEMPTS attempts"
    fi
done

gh release edit "$TAG" --notes-file "$NOTES" --latest --repo "$REPO"
echo "release $TAG: $same already there with the same bytes, $sent uploaded, $failed failed"
[ "$failed" = 0 ]

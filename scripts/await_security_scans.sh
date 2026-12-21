#!/usr/bin/env bash
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# await_security_scans.sh: the release's security-gate job (ROADMAP 28.6,
# 2026-12-20).  A release waits for security.yml's dependency scans (safety,
# pip-audit, npm audit) on its commit the way it waits for ci.yml: it reuses
# the push run on main for the same commit (or a manual run of security.yml
# on it) and never runs the scans a second time (ci-run-once).
#
# Environment: GH_TOKEN, REPO (owner/name), SHA, REQUIRED_JOBS (job names
# separated by "|"), WAIT_MINUTES (default 120).
#
# Exits 0 only when every REQUIRED_JOBS job of that run concluded "success".
# No run, a run still going after WAIT_MINUTES, or a required job that failed,
# was skipped or is missing all fail the release, with what to do next.
# Same file in sysmanage and sysmanage-agent.
set -euo pipefail

: "${GH_TOKEN:?}" "${REPO:?}" "${SHA:?}" "${REQUIRED_JOBS:?}"
WAIT_MINUTES=${WAIT_MINUTES:-120}
NO_RUN_MINUTES=${NO_RUN_MINUTES:-15}
api="repos/$REPO/actions/workflows/security.yml/runs?head_sha=$SHA&per_page=30"
# A push run counts only on main; a manual (workflow_dispatch) run of the
# same commit counts from any ref.  Pull-request runs test a merge commit,
# not this one, and never count.
pick='[.workflow_runs[] | select((.event == "push" and .head_branch == "main") or .event == "workflow_dispatch")] | sort_by(.created_at) | last | select(. != null) | "\(.id) \(.status) \(.conclusion // "none") \(.html_url)"'

start=$(date +%s)
while :; do
	elapsed=$(($(date +%s) - start))
	latest=$(gh api "$api" --jq "$pick" 2>/dev/null || true)
	if [ -z "$latest" ]; then
		if [ "$elapsed" -ge $((NO_RUN_MINUTES * 60)) ]; then
			echo "::error::No Security Scanning (security.yml) run on main for $SHA."
			echo "::error::1. In Actions, run 'Security Scanning' (Run workflow) on main at $SHA."
			echo "::error::2. When it passes, re-run this release's failed jobs."
			exit 1
		fi
		sleep 20
		continue
	fi
	read -r run_id status conclusion url <<<"$latest"
	if [ "$status" = completed ]; then
		break
	fi
	if [ "$elapsed" -ge $((WAIT_MINUTES * 60)) ]; then
		echo "::error::Security Scanning for $SHA is still '$status' after $WAIT_MINUTES minutes ($url)."
		echo "::error::Re-run this release's failed jobs once it has finished."
		exit 1
	fi
	echo "Security Scanning for $SHA is '$status' ($url); waiting."
	sleep 60
done

echo "Security Scanning for $SHA ended '$conclusion' ($url); checking the dependency scans."
results=$(gh api "repos/$REPO/actions/runs/$run_id/jobs?per_page=100" \
	--jq '.jobs[] | "\(.conclusion // "none")\t\(.name)"')
failed=0
IFS='|' read -r -a required <<<"$REQUIRED_JOBS"
for name in "${required[@]}"; do
	got=$(printf '%s\n' "$results" | awk -F '\t' -v n="$name" '$2 == n { print $1; exit }')
	if [ "$got" = success ]; then
		echo "  $name: success"
	else
		echo "::error::Security Scanning job '$name' is '${got:-missing}' for $SHA ($url)."
		failed=1
	fi
done
if [ "$failed" -ne 0 ]; then
	echo "::error::The release is not published while a dependency scan fails."
	echo "::error::1. Open $url and fix (or record a reviewed, dated exception for) what it found."
	echo "::error::2. Push the fix to main, tag that commit, and release it."
	exit 1
fi
echo "Every dependency scan passed for $SHA: not running them again."

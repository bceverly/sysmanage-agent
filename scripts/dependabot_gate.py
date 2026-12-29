#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Dependabot pull requests: which may merge themselves, and what needs Bryan.

Bryan wants mail from Dependabot only when something failed or needs a
person (2026-12-29).  Two workflows run this file:

  classify   .github/workflows/dependabot-auto-merge.yml: reads the pull
             request's commits (JSON on stdin, ``[{"login": ..., "message":
             ...}]``) and prints ONE word:
               merge    every update is semver-minor or semver-patch
               major    at least one update is semver-major
               review   anything else (no update type found, a commit that
                        is not Dependabot's): a person decides
             Dependabot writes each update into its commit message
             ("update-type: version-update:semver-minor"), which is what
             dependabot/fetch-metadata reads; reading it here needs no
             third-party action.

  watch      .github/workflows/dependabot-watch.yml: keeps ONE open issue,
             "Dependabot needs you", assigned to Bryan, listing every open
             Dependabot pull request whose checks failed, that waits for a
             review, or that has been open more than a week, and every open
             Dependabot alert with no patched version.  The body is
             rewritten in place (an edit sends no mail); a comment is added
             only when the list gained an item; the issue is closed when the
             list is empty.  Talks to the REST API with GH_TOKEN (issues,
             pull requests, checks) and ALERTS_TOKEN (the SysManage GitHub
             App's, for the alerts GITHUB_TOKEN cannot read).

The issue is internal GitHub text, not product UI: no i18n.  Stdlib only.
Same file in all four repositories (scripts/sync_supply_chain_tooling.py).
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

DEPENDABOT = "dependabot[bot]"
TITLE = "Dependabot needs you"
API = "https://api.github.com"
STALE_DAYS = 7
# A check run with one of these conclusions failed.  "cancelled" is left out:
# a newer push cancels the older run (ci.yml's concurrency group), and the
# newer run reports for the new head.
FAILED = {"failure", "timed_out", "action_required", "startup_failure"}
UPDATE_TYPE = re.compile(r"update-type:\s*version-update:semver-(major|minor|patch)\b")
KEYS_MARK = re.compile(r"<!-- dependabot-watch-keys: ([^>]*) -->")
SECTIONS = (
    ("failed", "Checks failed"),
    ("review", "Waiting for your review (will not merge itself)"),
    ("stale", f"Open more than {STALE_DAYS} days"),
    ("alert", "Dependabot alerts with no patched version"),
)


# --- classify -----------------------------------------------------------------


def classify(commits):
    """("merge" | "major" | "review", reason) for a pull request's commits."""
    if not commits:
        return "review", "the pull request has no commits"
    foreign = sorted({c.get("login") or "?" for c in commits} - {DEPENDABOT})
    if foreign:
        return "review", f"commits by {', '.join(foreign)}, not only Dependabot"
    kinds = [
        kind for c in commits for kind in UPDATE_TYPE.findall(c.get("message", ""))
    ]
    if not kinds:
        return "review", "no update type in Dependabot's commit message"
    if "major" in kinds:
        return "major", f"{kinds.count('major')} major update(s)"
    return "merge", f"{len(kinds)} minor or patch update(s)"


def _classify_main():
    verdict, reason = classify(json.load(sys.stdin))
    print(verdict)
    print(f"dependabot_gate: {verdict}: {reason}", file=sys.stderr)
    return 0


# --- the REST API -------------------------------------------------------------


class ApiError(Exception):
    """A REST call that did not succeed."""

    def __init__(self, status, message):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


class Api:
    """The few REST calls the watcher makes (urllib; no third-party client)."""

    def __init__(self, token, base=API):
        self.token = token
        self.base = base

    def call(self, method, path, body=None):
        """(decoded JSON or None, the next page's URL or None)."""
        url = path if path.startswith(self.base + "/") else self.base + path
        if not url.startswith(self.base + "/"):
            raise ApiError(0, f"not a GitHub API URL: {url}")
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Accept", "application/vnd.github+json")
        request.add_header("X-GitHub-Api-Version", "2022-11-28")
        request.add_header("User-Agent", "dependabot-watch")
        if self.token:
            request.add_header("Authorization", f"Bearer {self.token}")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            raw, link = _open(request)
        except urllib.error.HTTPError as error:
            raise ApiError(error.code, error.reason) from error
        return (json.loads(raw) if raw else None), _next_link(link)

    def get(self, path):
        return self.call("GET", path)[0]

    def pages(self, path, key=None):
        """Every item of a paginated list (``key``: the list inside an object)."""
        items, url = [], path
        while url:
            page, url = self.call("GET", url)
            items.extend(page[key] if key else page)
        return items


def _open(request):
    """(body, Link header) of one request to api.github.com (checked by
    Api.call: the URL is never anything else)."""
    with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected  # fmt: skip
        return response.read(), response.headers.get("Link", "")


def _next_link(header):
    for part in header.split(","):
        match = re.search(r'<([^>]+)>;\s*rel="next"', part)
        if match:
            return match.group(1)
    return None


# --- what needs Bryan ---------------------------------------------------------


def _pr_ref(pr):
    return f"[#{pr['number']}]({pr['html_url']}) {pr['title']}"


def _failed_item(api, repo, pr):
    """A "checks failed" item, or None.  Only once every check of the head
    commit finished: a run still going (the lock refresh, CI) may fix it."""
    sha = pr["head"]["sha"]
    runs = api.pages(
        f"/repos/{repo}/commits/{sha}/check-runs?per_page=100", "check_runs"
    )
    if not runs or any(run.get("status") != "completed" for run in runs):
        return None
    failing = sorted({run["name"] for run in runs if run.get("conclusion") in FAILED})
    if not failing:
        return None
    return (
        f"pr{pr['number']}-failed-{sha[:12]}",
        "failed",
        f"{_pr_ref(pr)}: {', '.join(failing)}",
    )


def _review_item(api, repo, pr):
    """A "waiting for review" item when auto-merge is not on, or None."""
    if pr.get("auto_merge"):
        return None
    commits = [
        {
            "login": (c.get("author") or {}).get("login", ""),
            "message": c["commit"]["message"],
        }
        for c in api.pages(f"/repos/{repo}/pulls/{pr['number']}/commits?per_page=100")
    ]
    verdict, reason = classify(commits)
    why = {
        "major": f"a major update ({reason})",
        "merge": "minor/patch, but auto-merge is not on (no required CI check"
        " on main here, or the auto-merge workflow failed)",
    }.get(verdict, reason)
    return f"pr{pr['number']}-review", "review", f"{_pr_ref(pr)}: {why}"


def _stale_item(pr, now):
    opened = datetime.fromisoformat(pr["created_at"].replace("Z", "+00:00"))
    days = (now - opened).days
    if now - opened <= timedelta(days=STALE_DAYS):
        return None
    return f"pr{pr['number']}-stale", "stale", f"{_pr_ref(pr)}: open {days} days"


def pull_request_items(api, repo, now):
    """Items for every open Dependabot pull request."""
    items = []
    for pr in api.pages(f"/repos/{repo}/pulls?state=open&per_page=100"):
        if (pr.get("user") or {}).get("login") != DEPENDABOT:
            continue
        for item in (
            _failed_item(api, repo, pr),
            _review_item(api, repo, pr),
            _stale_item(pr, now),
        ):
            if item:
                items.append(item)
    return items


def alert_items(alerts_api, repo):
    """(items, warnings) for open Dependabot alerts that no release fixes."""
    if alerts_api is None:
        return [], [
            "Dependabot alerts were not checked: no token from the SysManage"
            " GitHub App (is it installed on this repository, and are"
            " SYSMANAGE_APP_CLIENT_ID / SYSMANAGE_APP_PRIVATE_KEY set?)."
        ]
    try:
        alerts = alerts_api.pages(
            f"/repos/{repo}/dependabot/alerts?state=open&per_page=100"
        )
    except ApiError as error:
        return [], [
            f"Dependabot alerts were not checked ({error}): give the SysManage"
            ' GitHub App "Dependabot alerts: Read" on this repository.'
        ]
    items = []
    for alert in alerts:
        vulnerability = alert.get("security_vulnerability") or {}
        if vulnerability.get("first_patched_version"):
            continue
        package = (vulnerability.get("package") or {}).get("name", "?")
        advisory = alert.get("security_advisory") or {}
        severity = advisory.get("severity") or vulnerability.get("severity") or "?"
        items.append(
            (
                f"alert{alert['number']}",
                "alert",
                f"[alert #{alert['number']}]({alert['html_url']}) {package}"
                f" ({severity}): {advisory.get('summary', '')}; no patched version yet",
            )
        )
    return items, []


# --- the issue ----------------------------------------------------------------


def render(items, warnings):
    """The issue body: one section per kind, then the item keys (hidden)."""
    lines = [
        "Dependabot pull requests and alerts that need a person.  This list is"
        " kept current by .github/workflows/dependabot-watch.yml: it is"
        " rewritten in place, a comment is added only when something new"
        " appears, and the issue closes itself when the list is empty.",
    ]
    for kind, heading in SECTIONS:
        entries = [text for _, k, text in items if k == kind]
        if entries:
            lines += ["", f"## {heading}", ""] + [f"- {text}" for text in entries]
    if warnings:
        lines += ["", "## Not checked", ""] + [f"- {text}" for text in warnings]
    keys = ",".join(sorted(key for key, _, _ in items))
    lines += ["", f"<!-- dependabot-watch-keys: {keys} -->"]
    return "\n".join(lines) + "\n"


def recorded_keys(body):
    match = KEYS_MARK.search(body or "")
    return {key for key in (match.group(1).split(",") if match else []) if key}


def _find_issue(api, repo):
    for issue in api.pages(f"/repos/{repo}/issues?state=open&per_page=100"):
        if issue.get("title") == TITLE and "pull_request" not in issue:
            return issue
    return None


def sync_issue(api, repo, items, warnings, assignee):
    """Open, update, comment on or close the one issue; returns what it did."""
    issue = _find_issue(api, repo)
    if not items:
        if issue:
            api.call(
                "PATCH",
                f"/repos/{repo}/issues/{issue['number']}",
                {"state": "closed", "state_reason": "completed"},
            )
            return f"closed #{issue['number']}"
        return "nothing to report"
    body = render(items, warnings)
    if not issue:
        created, _ = api.call(
            "POST",
            f"/repos/{repo}/issues",
            {"title": TITLE, "body": body, "assignees": [assignee]},
        )
        return f"opened #{created['number']}"
    number = issue["number"]
    new = [item for item in items if item[0] not in recorded_keys(issue.get("body"))]
    if body != issue.get("body"):
        api.call("PATCH", f"/repos/{repo}/issues/{number}", {"body": body})
    if new:
        comment = "New since the last check:\n\n" + "\n".join(
            f"- {t}" for _, _, t in new
        )
        api.call("POST", f"/repos/{repo}/issues/{number}/comments", {"body": comment})
        return f"updated #{number}, {len(new)} new item(s)"
    return f"updated #{number}, nothing new"


def watch(api, alerts_api, repo, assignee, now=None):
    """Collect every item and sync the issue; returns (summary, warnings)."""
    now = now or datetime.now(timezone.utc)
    items = pull_request_items(api, repo, now)
    found, warnings = alert_items(alerts_api, repo)
    items += found
    return sync_issue(api, repo, items, warnings, assignee), warnings


def _watch_main():
    repo = os.environ["REPO"]
    alerts_token = os.environ.get("ALERTS_TOKEN", "")
    alerts_api = Api(alerts_token) if alerts_token else None
    summary, warnings = watch(
        Api(os.environ["GH_TOKEN"]),
        alerts_api,
        repo,
        os.environ.get("ASSIGNEE", "bceverly"),
    )
    for text in warnings:
        print(f"::warning::{text}")
    print(f"dependabot_gate watch: {summary}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("command", choices=("classify", "watch"))
    args = parser.parse_args(argv)
    return _classify_main() if args.command == "classify" else _watch_main()


if __name__ == "__main__":
    sys.exit(main())

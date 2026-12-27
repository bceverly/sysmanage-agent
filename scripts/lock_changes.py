# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
What a re-locked requirements-lock.txt changes, each change rated.

    lock_changes.py OLD NEW [--offline]

Prints a Markdown table for the pull request .github/workflows/python-lock.yml
opens (ROADMAP 28.28: "one reviewed pull request per update with each
package's change rated like the other pins").  A project is rated:

  security  the old version has an advisory in OSV (https://osv.dev) that
            the new version does not: the IDs are listed
  major / minor / patch   by the first part of the version that moved
  added / removed         a new dependency, or one no longer needed

The table puts security first.  --offline (or OSV not answering) rates by
version only and says so; the exit status is 0 either way, because the rating
informs the review and never blocks it.  Same file in sysmanage and
sysmanage-agent (scripts/sync_cross_tooling.py).
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# pylint: disable-next=wrong-import-position
from requirements_lock import parse  # noqa: E402

OSV_URL = "https://api.osv.dev/v1/querybatch"
ORDER = {"security": 0, "major": 1, "added": 2, "removed": 3, "minor": 4, "patch": 5}


def versions(text: str) -> dict:
    """{name: sorted versions} of a lock (a universal lock may pin several)."""
    found = {}
    for name, version in parse(text):
        found.setdefault(name, set()).add(version)
    return {name: sorted(pins, key=_release) for name, pins in found.items()}


def _release(version: str) -> tuple:
    """The numeric release parts of a version, for ordering and rating."""
    parts = []
    for piece in version.split("."):
        digits = re.match(r"\d+", piece)
        if not digits:
            break
        parts.append(int(digits.group()))
    return tuple(parts)


def kind(old: list, new: list) -> str:
    """added, removed, major, minor or patch: by the first part that moved."""
    if not old:
        return "added"
    if not new:
        return "removed"
    before, after = _release(old[-1]), _release(new[-1])
    width = max(len(before), len(after), 3)
    before += (0,) * (width - len(before))
    after += (0,) * (width - len(after))
    if before[0] != after[0]:
        return "major"
    if before[1] != after[1]:
        return "minor"
    return "patch"


def changes(old_text: str, new_text: str) -> list:
    """[(name, old versions, new versions)] for every project that moved."""
    old, new = versions(old_text), versions(new_text)
    return [
        (name, old.get(name, []), new.get(name, []))
        for name in sorted(set(old) | set(new))
        if old.get(name) != new.get(name)
    ]


def _osv_post(queries: list) -> list:
    body = json.dumps({"queries": queries}).encode()
    request = urllib.request.Request(  # noqa: S310 - fixed https URL
        OSV_URL, data=body, headers={"Content-Type": "application/json"}
    )
    # Fixed https OSV_URL, never caller input.
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
        return json.load(response)["results"]


def advisories(pins: list, post=_osv_post) -> dict:
    """{(name, version): set of OSV IDs} for each (name, version) pin."""
    if not pins:
        return {}
    queries = [
        {"package": {"ecosystem": "PyPI", "name": name}, "version": version}
        for name, version in pins
    ]
    results = post(queries)
    return {
        pin: {vuln["id"] for vuln in result.get("vulns", [])}
        for pin, result in zip(pins, results)
    }


def rate(moved: list, found=None) -> list:
    """[(rating, name, old, new, fixed IDs)], security first.  ``found`` is
    advisories() over every old and new pin, or None (rated by version)."""
    rated = []
    for name, old, new in moved:
        fixed = set()
        if found is not None and old and new:
            before = set().union(*(found.get((name, v), set()) for v in old))
            after = set().union(*(found.get((name, v), set()) for v in new))
            fixed = before - after
        rating = "security" if fixed else kind(old, new)
        rated.append((rating, name, old, new, sorted(fixed)))
    return sorted(rated, key=lambda row: (ORDER[row[0]], row[1]))


def table(rated: list, osv_ok: bool) -> str:
    """The Markdown the pull request carries."""
    if not rated:
        return "No locked project changed.\n"
    lines = [
        "| Rating | Project | From | To | Fixes |",
        "| --- | --- | --- | --- | --- |",
    ]
    for rating, name, old, new, fixed in rated:
        lines.append(
            f"| {rating} | {name} | {', '.join(old) or '-'} "
            f"| {', '.join(new) or '-'} | {', '.join(fixed) or '-'} |"
        )
    counts = {}
    for row in rated:
        counts[row[0]] = counts.get(row[0], 0) + 1
    summary = ", ".join(f"{counts[key]} {key}" for key in ORDER if key in counts)
    note = (
        "Advisories from OSV (osv.dev)."
        if osv_ok
        else "OSV was not asked or did not answer: rated by version only."
    )
    return (
        "\n".join([f"{len(rated)} projects moved: {summary}. {note}", ""] + lines)
        + "\n"
    )


def report(old_text: str, new_text: str, offline: bool = False, post=_osv_post) -> str:
    """The rated table for OLD -> NEW."""
    moved = changes(old_text, new_text)
    found = None
    if not offline:
        pins = sorted(
            {(name, v) for name, old, new in moved for v in old + new if old and new}
        )
        try:
            found = advisories(pins, post)
        except (urllib.error.URLError, OSError, ValueError, KeyError) as error:
            print(
                f"[WARN] OSV not reachable ({error}); rating by version only",
                file=sys.stderr,
            )
    return table(rate(moved, found), found is not None)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("--offline", action="store_true", help="do not ask OSV")
    args = parser.parse_args(argv)
    old = args.old.read_text(encoding="utf-8")
    new = args.new.read_text(encoding="utf-8")
    sys.stdout.write(report(old, new, args.offline))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The behavior-diff release gate (ROADMAP 28.28, decided 2026-12-23).

WHY
---
Chainguard's malcontent compares this release's packages and source with the
previous release's and lists every file whose capabilities got riskier.  A
backdoor slipped into a release (xz 2024 hid in test files and the build) is
a file that suddenly opens a reverse shell, downloads and runs code, hides
itself or persists.  Until 2026-12-26 the diff was an advisory note after
publishing; now a new HIGH or CRITICAL capability stops the release before
anything is published, unless a committed file explains it.

``behavior-explained.txt`` (repository root) holds the explanations, one per
line::

    <path glob> <behavior id glob> <reason>

The path is malcontent's, relative to the new side: ``source/<file in the
repository>`` for the source, ``<package name with VERSION> T /<path in the
package>`` for a package, where T is malcontent's separator, the "therefore"
sign U+2234 (a ``*`` in the glob matches it).  The behavior id is malcontent's (for example
``exec/shell/bash_dev_tcp``).  Every line needs a reason; ``#`` starts a
comment.

  behavior_gate.py REPORT.json [--explained FILE] [--root /mal/new]
                   [--min-risk high] [--advisory medium]

REPORT.json is ``malcontent --format json diff --file-risk-increase OLD
NEW``.  Exit 0 when every new capability at --min-risk or above is
explained, 1 when one is not (each listed, with how to fix it), 2 when the
report or the explanations cannot be read.  --advisory LEVEL also lists the
new capabilities from LEVEL up to below --min-risk, as a note that never
fails: the release runs malcontent once, at the advisory level, and this one
report is both the gate and the advisory read of the same files (ROADMAP
28.38, "One behavior comparison").  Standard library only.  Same file in
sysmanage and sysmanage-agent.
"""

import argparse
import fnmatch
import json
import sys
from pathlib import Path

LEVELS = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
EXPLAINED = Path("behavior-explained.txt")


class GateError(Exception):
    """The report or the explanations cannot be read."""


def read_explained(path):
    """[(path glob, id glob, reason)] from the explanations file."""
    if not path.is_file():
        return []
    entries = []
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[2].strip():
            raise GateError(
                f"{path}:{number}: needs '<path glob> <behavior id glob> <reason>'"
            )
        entries.append((parts[0], parts[1], parts[2].strip()))
    return entries


def _relative(path, root):
    prefix = root.rstrip("/") + "/"
    return path[len(prefix) :] if path.startswith(prefix) else path


def _new_behaviors(section, entry, minimum):
    """The behaviors at ``minimum`` or above that this entry adds."""
    found = []
    for behavior in entry.get("Behaviors") or []:
        level = LEVELS.get(str(behavior.get("RiskLevel", "")).upper(), 0)
        if level < minimum:
            continue
        if section == "Added" or behavior.get("DiffAdded"):
            found.append(behavior)
    return found


def findings(report, root="/mal/new", minimum=LEVELS["HIGH"]):
    """[(relative path, behavior id, level, description)] of the new risky
    capabilities in a malcontent diff report, sorted."""
    diff = report.get("Diff")
    if not isinstance(diff, dict):
        raise GateError("not a malcontent diff report (no 'Diff' object)")
    out = set()
    for section in ("Added", "Modified"):
        for entry in (diff.get(section) or {}).values():
            path = _relative(str(entry.get("Path", "")), root)
            for behavior in _new_behaviors(section, entry, minimum):
                out.add(
                    (
                        path,
                        str(behavior.get("ID", "")),
                        str(behavior.get("RiskLevel", "")).upper(),
                        str(behavior.get("Description", "")),
                    )
                )
    return sorted(out)


def explained_by(finding, entries):
    """The reason of the first entry that explains ``finding``, or None."""
    path, rule = finding[0], finding[1]
    for path_glob, rule_glob, reason in entries:
        if fnmatch.fnmatchcase(path, path_glob) and fnmatch.fnmatchcase(
            rule, rule_glob
        ):
            return reason
    return None


def _arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("report", type=Path)
    parser.add_argument("--explained", type=Path, default=EXPLAINED)
    parser.add_argument("--root", default="/mal/new")
    choices = [name.lower() for name in LEVELS]
    parser.add_argument("--min-risk", default="high", choices=choices)
    parser.add_argument(
        "--advisory",
        choices=choices,
        help="also list new capabilities from this level up, without failing",
    )
    return parser.parse_args(argv)


def _print_advisory(advisory, level):
    """The new capabilities below the gate's level: a note, never a failure."""
    if not advisory:
        print(f"[advisory] no new capability at {level} below the gate's level")
        return
    print(
        f"[advisory] {len(advisory)} new capabilit"
        f"{'y' if len(advisory) == 1 else 'ies'} at {level} and up, below the"
        " gate's level (read them; they do not stop the release):"
    )
    for path, rule, risk, description in advisory:
        print(f"  {risk:8} {rule}  {path}\n           {description}")


def _print_fix(unexplained, explained_path):
    print(
        "[FAIL] this release adds capabilities riskier than the previous"
        " release had, and nothing explains them:"
    )
    for path, rule, level, description in unexplained:
        print(f"  {level:8} {rule}  {path}\n           {description}")
    print(
        "\nThis stops the release before anything is published.  It is a"
        " problem in the\nrelease's content, not in this check.  To fix it:\n"
        "  1. Read each file listed: is the new behavior one you meant to add?\n"
        "  2. If not, remove it (a planted change looks exactly like this).\n"
        f"  3. If it is, add a line to {explained_path} for each:\n"
        "       <path glob> <behavior id> <why this release needs it>\n"
        "     commit it, and tag the release again."
    )


def main(argv=None):
    """Entry point; returns the process exit status."""
    args = _arguments(argv)
    minimum = LEVELS[args.min_risk.upper()]
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        entries = read_explained(args.explained)
        found = findings(report, args.root, minimum)
        if args.advisory and LEVELS[args.advisory.upper()] < minimum:
            low = findings(report, args.root, LEVELS[args.advisory.upper()])
            _print_advisory(
                [item for item in low if LEVELS.get(item[2], 0) < minimum],
                args.advisory,
            )
    except (OSError, ValueError, GateError) as error:
        print(f"behavior_gate.py: {error}", file=sys.stderr)
        return 2
    unexplained = [item for item in found if explained_by(item, entries) is None]
    for item in found:
        reason = explained_by(item, entries)
        if reason is not None:
            print(f"[explained] {item[2]} {item[1]} {item[0]}: {reason}")
    if unexplained:
        _print_fix(unexplained, args.explained)
        return 1
    print(
        f"[OK] no unexplained capability at {args.min_risk} or above"
        f" ({len(found)} new, all explained)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

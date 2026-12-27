#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every GitHub-hosted Linux job starts with Harden-Runner (ROADMAP 28.28).

WHY
---
tj-actions/changed-files (2025) and the Ultralytics release (2024) were
compromised in CI: a poisoned action or build step sent secrets or a payload
to a host nobody expected.  StepSecurity's Harden-Runner records every
outbound connection, process and file write of a job, so such a call shows
up (audit), and later is refused unless the host is on the job's allowlist
(block).  It must be the FIRST step of a job, before checkout, or what runs
earlier is not watched.

Scope: jobs whose ``runs-on`` is a literal GitHub-hosted Ubuntu x64 label
(``ubuntu-latest``, ``ubuntu-24.04``, ...) and that run no job ``container:``
(Harden-Runner cannot watch inside one and says so).  Self-hosted runners
(beast), macOS, Windows, ARM, ``ubuntu-slim`` and matrix-chosen runners are
outside the community tier or this check.  A job or a whole repository can
be exempted in ``supply-chain-harden-runner-skip.txt``, one
``<workflow file>:<job id>`` or ``*`` per line followed by the reason.

The check accepts any commit-pinned version and ``egress-policy`` of audit or
block; ``--fix`` inserts the pinned step below into the jobs missing it.  A
job in block mode must list ``allowed-endpoints``, and the list must name
every endpoint in GITHUB_BASE: without them the runner cannot fetch its
actions, upload logs or move artifacts, and the job fails in ways that look
unrelated (block mode since 2026-12-26 for the jobs whose egress the audit
runs showed in full).
Stdlib only: the CI gate runs it on a bare Python.

Usage:
  python3 scripts/check_harden_runner.py          # exit 1 on a missing step
  python3 scripts/check_harden_runner.py --fix    # insert it where missing

This file is identical in all four repositories except for its license
header; the master copy is ``sysmanage/scripts/check_harden_runner.py``.
"""

import argparse
import re
import sys
from pathlib import Path

ACTION = "step-security/harden-runner"
PIN = "2729a7c62761011636927c1fdd6ae297c79cf96c # v2.24.1"
STEP_LINES = (
    "- name: Harden the runner (audit outbound calls)",
    f"  uses: {ACTION}@{PIN}",
    "  with:",
    "    egress-policy: audit",
)
SKIP_FILE = Path("supply-chain-harden-runner-skip.txt")
WORKFLOWS = Path(".github/workflows")

JOB_KEY = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?\Z")
TOP_KEY = re.compile(r"^\S")
RUNS_ON = re.compile(r"^    runs-on:\s*(?P<value>[^#\n]*)")
CONTAINER = re.compile(r"^    container:")
STEPS = re.compile(r"^    steps:\s*(?P<value>[^#\n]*)")
STEP_ITEM = re.compile(r"^(?P<indent> {4,})- ")
HOSTED = re.compile(r"^ubuntu-(?:latest|\d+\.\d+)\Z")
_PINNED_USE = r"uses:\s*" + re.escape(ACTION) + r"@[0-9a-f]{40}\b"
_POLICY = r".*?egress-policy:\s*(?:audit|block)\b"
FIRST_STEP_OK = re.compile(_PINNED_USE + _POLICY, re.DOTALL)
BLOCK = re.compile(r"egress-policy:\s*block\b")
# What every job needs in block mode: the Actions service (checkout, the
# REST API, log and artifact uploads to productionresultssa*.blob..., the
# hosted-compute *.githubapp.com hosts) and Harden-Runner's own API.  Seen
# in every audited job (2026-12-24 to 2026-12-26 runs).
GITHUB_BASE = (
    "github.com:443",
    "api.github.com:443",
    "*.actions.githubusercontent.com:443",
    "*.blob.core.windows.net:443",
    "*.githubapp.com:443",
    "prod.app-api.stepsecurity.io:443",
)
_ENDPOINT = re.compile(r"[A-Za-z0-9*][A-Za-z0-9.*-]*:\d+")


class Job:  # pylint: disable=too-few-public-methods
    """One job's facts, read from the workflow text."""

    def __init__(self, name, start):
        self.name = name
        self.start = start
        self.runs_on = None
        self.container = False
        self.steps_line = None
        self.steps_value = ""
        self.lacks = []


def parse_jobs(lines):
    """[Job] of the workflow's ``jobs:`` mapping (2-space job keys)."""
    jobs, current, in_jobs = [], None, False
    for index, line in enumerate(lines):
        if TOP_KEY.match(line):
            in_jobs = line.rstrip() == "jobs:"
            current = None
            continue
        if not in_jobs:
            continue
        key = JOB_KEY.match(line)
        if key:
            current = Job(key.group(1), index)
            jobs.append(current)
            continue
        if current is not None:
            _read_job_line(current, line, index)
    return jobs


def _read_job_line(job, line, index):
    """Record a job-level key of interest."""
    match = RUNS_ON.match(line)
    if match:
        job.runs_on = match.group("value").strip().strip("'\"")
    elif CONTAINER.match(line):
        job.container = True
    else:
        match = STEPS.match(line)
        if match:
            job.steps_line = index
            job.steps_value = match.group("value").strip()


def _is_comment_or_blank(line):
    return not line.strip() or line.lstrip().startswith("#")


def first_step(lines, steps_line):
    """(line index of the first step item, its text) after ``steps:``."""
    index = steps_line + 1
    while index < len(lines) and _is_comment_or_blank(lines[index]):
        index += 1
    item = STEP_ITEM.match(lines[index]) if index < len(lines) else None
    if item is None:
        return None, ""
    body = item.group("indent") + "  "
    start, index = index, index + 1
    while index < len(lines):
        line = lines[index]
        if not _is_comment_or_blank(line) and not line.startswith(body):
            break
        index += 1
    return start, "".join(lines[start:index])


def step_indent(lines, steps_line):
    """Indentation of the job's step items (six spaces when it has none)."""
    start, _text = first_step(lines, steps_line)
    if start is None:
        return " " * 6
    return STEP_ITEM.match(lines[start]).group("indent")


def step_text(indent):
    """The pinned Harden-Runner step at ``indent``, then a blank line."""
    return "".join(indent + line + "\n" for line in STEP_LINES) + "\n"


def in_scope(job):
    """A GitHub-hosted Ubuntu x64 job that runs its own steps."""
    return (
        job.runs_on is not None
        and bool(HOSTED.match(job.runs_on))
        and not job.container
        and job.steps_line is not None
    )


def read_skips(path=SKIP_FILE):
    """{'file:job' or '*'} from the skip file; every entry needs a reason."""
    skips = set()
    if not path.is_file():
        return skips
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entry, _, reason = line.partition(" ")
        if not reason.strip():
            raise SystemExit(f"{path}:{number}: '{entry}' needs a reason after it")
        skips.add(entry)
    return skips


def problems_in(path, skips):
    """[(job, steps line index)] of in-scope jobs missing the step."""
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    jobs = parse_jobs(lines)
    anchors = {}
    for job in jobs:
        if job.steps_line is not None and job.steps_value.startswith("&"):
            anchors[job.steps_value[1:]] = first_step(lines, job.steps_line)[1]
    missing = []
    for job in jobs:
        if not in_scope(job) or {"*", f"{path.name}:{job.name}"} & skips:
            continue
        if job.steps_value.startswith("*"):
            text = anchors.get(job.steps_value[1:], "")
        else:
            text = first_step(lines, job.steps_line)[1]
        if not FIRST_STEP_OK.search(text):
            missing.append((job, job.steps_line))
        elif block_problems(text):
            job.lacks = block_problems(text)
            missing.append((job, None))
    return lines, missing


def allowed_endpoints(text):
    """The endpoints of a step's ``allowed-endpoints`` (any YAML layout)."""
    _before, found, rest = text.partition("allowed-endpoints:")
    if not found:
        return set()
    block = []
    for line in rest.splitlines():
        if block and re.match(r"^\s*[A-Za-z_-]+:\s", line):
            break
        block.append(line)
    return set(_ENDPOINT.findall(" ".join(block)))


def block_problems(text):
    """What a block-mode first step lacks of GITHUB_BASE (sorted)."""
    if not BLOCK.search(text):
        return []
    return sorted(set(GITHUB_BASE) - allowed_endpoints(text))


def fix(path, lines, missing):
    """Insert the step at the top of each job's own step list."""
    for job, steps_line in sorted(
        (item for item in missing if item[1] is not None), key=lambda item: -item[1]
    ):
        if job.steps_value.startswith("*"):
            continue  # fixed through its anchor
        lines.insert(steps_line + 1, step_text(step_indent(lines, steps_line)))
    path.write_text("".join(lines), encoding="utf-8")


def workflow_paths(root):
    """Every workflow file under .github/workflows."""
    folder = root / WORKFLOWS
    return sorted(p for p in folder.glob("*.y*ml") if p.suffix in (".yml", ".yaml"))


def _report_line(path, job):
    line = f"  {path.as_posix()}: job '{job.name}'"
    if job.lacks:
        line += " blocks egress but does not allow " + ", ".join(job.lacks)
    return line


def main(argv=None):
    """Entry point; returns the process exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--fix", action="store_true", help="insert the missing steps")
    parser.add_argument("--root", type=Path, default=Path("."))
    args = parser.parse_args(argv)
    skips = read_skips(args.root / SKIP_FILE)
    report = []
    for path in workflow_paths(args.root):
        lines, missing = problems_in(path, skips)
        if missing and args.fix:
            fix(path, lines, missing)
            lines, missing = problems_in(path, skips)
        report += [_report_line(path, job) for job, _ in missing]
    if report:
        print(
            "[FAIL] these GitHub-hosted jobs do not start with Harden-Runner"
            " (or block without the GitHub endpoints):"
        )
        print("\n".join(report))
        print(
            "\nThis is a problem in the workflow: an unwatched job is where a"
            " compromised action\nwould send what it steals.  To fix it:\n"
            "  1. Run: python3 scripts/check_harden_runner.py --fix\n"
            "     (it adds the pinned step as each job's first step).  A job\n"
            "     in block mode: add the endpoints listed to its allowed-endpoints.\n"
            f"  2. Or, only if the job cannot run it, list it in {SKIP_FILE}\n"
            "     as '<workflow file>:<job id> <reason>'.\n"
            "  3. Re-run: make lint-harden-runner"
        )
        return 1
    print("[OK] every GitHub-hosted Linux job starts with Harden-Runner")
    return 0


if __name__ == "__main__":
    sys.exit(main())

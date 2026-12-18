#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Run this codebase's own Semgrep rules (``.semgrep/codebase.yml``).

ROADMAP 28.7: a command field reaching a program or a path unvalidated, root
reached around elevate(), and an API route with no authentication.  The files
are listed the way ``run_backdoor_rules.py`` lists them (the tree walked with
the ``.gitignore`` rules, no git, ``.semgrepignore`` not applied: test
directories are left out by the rules' own ``paths``), under the paths in
``.semgrep/scan-paths.txt``.

    run_codebase_rules.py [--semgrep PATH] [--json FILE]

Exit status: 0 no finding, 1 findings, 2 semgrep missing.  A finding is fixed,
or suppressed with its reason on the line semgrep reports or the line
directly above it: ``# nosemgrep: <rule-id> -- <why this is safe>``.  Part of
``make lint`` and of CI (supply-chain.yml) in all three repositories.

This file is identical in sysmanage, sysmanage-agent and
sysmanage-professional-plus except for its license header; the master copy is
``sysmanage/scripts/run_codebase_rules.py``.
"""

import argparse
import os
import shutil
import subprocess  # nosec B404  # fixed argv: the semgrep binary and file names
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import run_backdoor_rules as backdoor  # noqa: E402

RULES = ".semgrep/codebase.yml"
SCAN_PATHS = ".semgrep/scan-paths.txt"


def scan_roots(root):
    """The top-level paths this repository scans (``.semgrep/scan-paths.txt``)."""
    listed = Path(root) / SCAN_PATHS
    if not listed.exists():
        return None
    roots = []
    for line in listed.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line and not line.startswith("!"):
            roots.append(line.rstrip("/"))
    return roots


def python_targets(root):
    """Repo-relative .py files under the scanned paths."""
    roots = scan_roots(root)
    files = [rel for rel in backdoor.targets(root) if rel.endswith(".py")]
    if roots is None:
        return files
    return [
        rel for rel in files if any(rel == r or rel.startswith(r + "/") for r in roots)
    ]


def run(semgrep, files, json_out):
    """Run semgrep over ``files``; returns its exit status."""
    argv = [
        semgrep,
        "scan",
        "--config",
        RULES,
        "--metrics=off",
        "--error",
        "--novcs",
        "--no-git-ignore",
        "--disable-version-check",
    ]
    if json_out:
        argv += ["--json", "--output", json_out]
    env = dict(os.environ, SEMGREP_SEND_METRICS="off")
    resolved = shutil.which(semgrep) or semgrep
    if os.sep in resolved:
        env["PATH"] = (
            str(Path(resolved).resolve().parent) + os.pathsep + env.get("PATH", "")
        )
    return subprocess.run(argv + files, check=False, env=env).returncode  # nosec B603


def main(argv=None):
    """Entry point; returns the process exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--semgrep", help="semgrep binary to use")
    parser.add_argument("--json", help="also write the findings as JSON to this file")
    args = parser.parse_args(argv)
    semgrep = backdoor.find_semgrep(args.semgrep)
    if not semgrep:
        print(
            "[FAIL] semgrep is not installed.\n"
            "Fix: 1) make install-semgrep (or pip install -r requirements-semgrep.txt\n"
            "        into .venv-semgrep);\n"
            "     2) run make lint-codebase-rules again.",
            file=sys.stderr,
        )
        return 2
    files = python_targets(".")
    if not files:
        print("[OK] no Python files to scan")
        return 0
    status = run(semgrep, files, args.json)
    if status == 0:
        print(f"[OK] {len(files)} file(s): no finding from {RULES}")
    return status


if __name__ == "__main__":
    sys.exit(main())

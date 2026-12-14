#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Run the backdoor Semgrep rules (``.semgrep/backdoor.yml``) over the repo.

WHY A WRAPPER
-------------
``semgrep scan .`` picks its own file list: it asks git, and it drops
everything ``.semgrepignore`` lists.  Both are wrong for these rules.  The
gates must run without git (``supply_chain_tree.py`` explains), and
``.semgrepignore`` exists to silence the registry packs' false positives in
whole directories -- alembic migrations, start scripts, some tests -- which
are exactly where a backdoor would be put if they were known to be skipped.
So this wrapper lists the files itself (the tree walked with the
``.gitignore`` rules) and hands semgrep that list; files named explicitly
are scanned whatever ``.semgrepignore`` says.

Suppress a false positive where it occurs, with a reason, on the line above
the finding: ``# nosemgrep: backdoor-<rule> -- <why>``.

This file is identical in all four repositories except for its license
header; the master copy is ``sysmanage/scripts/run_backdoor_rules.py``.

Usage:
  python3 scripts/run_backdoor_rules.py [--semgrep PATH] [--sarif FILE]
"""

import argparse
import os
import shutil
import subprocess  # nosec B404  # fixed argv: the semgrep binary and file names
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# pylint: disable=wrong-import-position
import supply_chain_tree as tree  # noqa: E402

RULES = ".semgrep/backdoor.yml"
MAX_BYTES = 2 * 1024 * 1024
# Data, not code: none of the rules look at these, and the locale catalogs
# alone are hundreds of megabytes.
SKIP_SUFFIXES = {
    ".json",
    ".po",
    ".pot",
    ".mo",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".svg",
    ".gz",
    ".bz2",
    ".zip",
    ".pdf",
    ".pptx",
    ".woff",
    ".woff2",
    ".ttf",
    ".exe",
}


def targets(root):
    """Repo-relative files worth handing to semgrep."""
    out = []
    for rel in tree.walk_files(root):
        # The rules file quotes every pattern it looks for.
        if rel.startswith(".semgrep/") or Path(rel).suffix.lower() in SKIP_SUFFIXES:
            continue
        try:
            if (Path(root) / rel).stat().st_size > MAX_BYTES:
                continue
        except OSError:
            continue
        out.append(rel)
    return out


def find_semgrep(explicit):
    """Path to the semgrep binary, or None."""
    if explicit:
        return explicit if Path(explicit).exists() or shutil.which(explicit) else None
    for candidate in (".venv-semgrep/bin/semgrep", ".venv/bin/semgrep"):
        if Path(candidate).exists():
            return candidate
    return shutil.which("semgrep")


def run(semgrep, files, sarif):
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
    if sarif:
        argv += ["--sarif", "--output", sarif]
    env = dict(os.environ, SEMGREP_SEND_METRICS="off")
    # semgrep re-executes ``pysemgrep`` by name and only APPENDS its own
    # directory to PATH, so without this a pipx semgrep in ~/.local/bin
    # answered instead of the pinned venv copy (ROADMAP 28.31).
    resolved = shutil.which(semgrep) or semgrep
    if os.sep in resolved:
        bindir = str(Path(resolved).resolve().parent)
        env["PATH"] = bindir + os.pathsep + env.get("PATH", "")
    result = subprocess.run(argv + files, check=False, env=env)  # nosec B603
    return result.returncode


def main(argv=None):
    """Entry point; returns the process exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--semgrep", help="semgrep binary to use")
    parser.add_argument("--sarif", help="also write SARIF to this file")
    args = parser.parse_args(argv)
    if not Path(RULES).is_file():
        print(f"ERROR: {RULES} not found; run this from the repo root.")
        return 2
    semgrep = find_semgrep(args.semgrep)
    if not semgrep:
        print(
            "semgrep is not installed here, so the backdoor rules did not run.\n"
            "To fix it:\n"
            "  1. Run: make security-semgrep   (builds the semgrep tool venv)\n"
            "  2. Re-run: make lint-backdoor\n"
            "(semgrep has no wheel for the BSDs or Windows; CI runs these rules"
            " on Linux.)"
        )
        return 0
    files = targets(".")
    print(f"Backdoor rules: scanning {len(files)} files with {RULES}")
    status = run(semgrep, files, args.sarif)
    if status == 1:
        print(
            "\nBACKDOOR PATTERN: semgrep found code shaped like a backdoor"
            " (listed above).\nTo fix it:\n"
            "  1. Read each finding.  If you did not write that code, find out"
            " who did before\n     changing anything -- a real hit is a"
            " security incident, not a lint error.\n"
            "  2. If it is a real problem, fix it (fail closed, remove the"
            " hard-coded value,\n     download to a file and verify it).\n"
            "  3. If it is a false positive, put on the line above it:\n"
            "         # nosemgrep: <rule-id> -- <why this is not a backdoor>\n"
            "  4. Re-run: make lint-backdoor",
            file=sys.stderr,
        )
    return status


if __name__ == "__main__":
    sys.exit(main())

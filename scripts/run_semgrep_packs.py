#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Run the Semgrep registry packs over this repository's own code: GATING.

ROADMAP 28.31: the four repositories ran different pack lists (10, 7, and 7
without p/trailofbits), over different scopes (the server skipped its
frontend), and only locally -- in CI the scan was advisory everywhere.  This
script is the one definition, identical in every repository (synced by
``sysmanage/scripts/sync_supply_chain_tooling.py``).  ``make security`` and
CI both run it, so a finding that fails one fails the other.

What is scanned: the files under the paths in ``.semgrep/scan-paths.txt``
(one per line; that file is per repository), minus what ``.gitignore`` and
``.semgrepignore`` exclude.  The list is built here, without git, and handed
to semgrep file by file (``--novcs --no-git-ignore``), so a local run and a
CI checkout scan the same files.

Why a logged-out settings file: CI runs these packs without a Semgrep login,
which serves the community rules only.  A developer logged in locally
(``semgrep login``) would get the Pro rules too -- a different, slower
finding set.  The run points SEMGREP_SETTINGS_FILE at an empty one, so the
local gate and the CI gate see the same rules.  The logged-in cloud scan
(``semgrep ci``) stays available as advisory enrichment.

Why the semgrep directory goes first on PATH: semgrep's ``semgrep`` command
re-executes ``pysemgrep`` by name and only APPENDS its own directory to
PATH, so a venv semgrep run from make picked up whatever ``pysemgrep`` came
first on PATH -- a pipx install in ``~/.local/bin`` with a different version.

A finding is fixed, or suppressed on its line with the rule and the reason::

    # nosemgrep: <rule-id> -- <why this is safe>

Usage:
  python3 scripts/run_semgrep_packs.py [--semgrep PATH] [--sarif FILE] [--list]
"""

import argparse
import os
import shutil
import subprocess  # nosec B404  # fixed argv: the semgrep binary and file names
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# pylint: disable=wrong-import-position
import supply_chain_tree as tree  # noqa: E402

# The one pack list.  A pack for a language a repository does not have
# matches nothing there; it costs a download, not a finding.
PACKS = (
    "p/default",
    "p/security-audit",
    "p/trailofbits",
    "p/owasp-top-ten",
    "p/python",
    "p/django",
    "p/flask",
    "p/javascript",
    "p/typescript",
    "p/react",
)
SCAN_PATHS = ".semgrep/scan-paths.txt"
IGNORE_FILE = ".semgrepignore"
MAX_BYTES = 2 * 1024 * 1024
# Data and prose, not code.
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
    ".woff",
    ".woff2",
    ".ttf",
    ".exe",
    ".lock",
    ".map",
    ".md",
    ".txt",
    ".rst",
}


def scan_paths(root):
    """``(paths, excludes)`` from ``.semgrep/scan-paths.txt``.

    A plain line is a repo-relative path to scan.  A ``!glob`` line leaves
    matching files out of this gating scan only (``semgrep ci`` still sees
    them); each must carry the reason it is not scanned yet.
    """
    path = Path(root) / SCAN_PATHS
    if not path.is_file():
        return [], tree.IgnoreSet()
    paths = []
    excludes = tree.IgnoreSet()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("!"):
            rule = tree.parse_ignore_line(line[1:], "")
            if rule is not None:
                excludes.rules.append(rule)
        elif line:
            paths.append(line.rstrip("/"))
    return paths, excludes


def under(rel, paths):
    """True when ``rel`` is one of ``paths`` or inside one of them."""
    return any(rel == p or rel.startswith(p + "/") for p in paths)


def semgrepignored(root):
    """An IgnoreSet holding the rules of ``.semgrepignore`` (may be empty)."""
    ignores = tree.IgnoreSet()
    path = Path(root) / IGNORE_FILE
    if path.is_file():
        ignores.load(path, "")
    return ignores


def _ignored(ignores, rel):
    """True when ``rel`` or one of its parent directories is ignored."""
    parts = rel.split("/")
    for depth in range(1, len(parts)):
        if ignores.ignored("/".join(parts[:depth]), True):
            return True
    return ignores.ignored(rel, False)


def targets(root):
    """Repo-relative files to scan, sorted."""
    paths, excludes = scan_paths(root)
    ignores = semgrepignored(root)
    out = []
    for rel in tree.walk_files(root):
        if not under(rel, paths) or Path(rel).suffix.lower() in SKIP_SUFFIXES:
            continue
        if _ignored(ignores, rel) or _ignored(excludes, rel):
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


# A settings file with no api_token: the community rules, as in CI.
LOGGED_OUT_SETTINGS = (
    "has_shown_metrics_notification: true\n"
    "anonymous_user_id: 00000000-0000-0000-0000-000000000000\n"
)


def semgrep_env(semgrep):
    """The environment for semgrep: its own directory first on PATH."""
    env = dict(os.environ, SEMGREP_SEND_METRICS="off")
    resolved = shutil.which(semgrep) or semgrep
    bindir = str(Path(resolved).resolve().parent) if os.sep in resolved else ""
    if bindir:
        env["PATH"] = bindir + os.pathsep + env.get("PATH", "")
    return env


def run(semgrep, files, sarif):
    """Run the packs over ``files``; returns semgrep's exit status."""
    argv = [semgrep, "scan"]
    for pack in PACKS:
        argv += ["--config", pack]
    argv += [
        "--metrics=off",
        "--error",
        "--novcs",
        "--no-git-ignore",
        "--disable-version-check",
    ]
    if sarif:
        argv += ["--sarif-output", sarif]
    env = semgrep_env(semgrep)
    with tempfile.TemporaryDirectory(prefix="semgrep-packs-") as tmp:
        settings = Path(tmp) / "settings.yml"
        settings.write_text(LOGGED_OUT_SETTINGS, encoding="utf-8")
        env["SEMGREP_SETTINGS_FILE"] = str(settings)
        env.pop("SEMGREP_APP_TOKEN", None)
        result = subprocess.run(  # nosec B603  # fixed argv, no shell
            argv + files, check=False, env=env
        )
    return result.returncode


def _missing(required):
    """Message and status when semgrep is not installed."""
    print(
        "semgrep is not installed here, so the registry packs did not run.\n"
        "To fix it:\n"
        "  1. Run: make security   (it builds the semgrep tool venv)\n"
        "  2. If it still says this, check that requirements-semgrep.txt"
        " installed\n"
        "(semgrep has no wheel for the BSDs or Windows; CI runs these packs"
        " on Linux.)",
        file=sys.stderr,
    )
    return 1 if required else 0


def main(argv=None):
    """Entry point; returns the process exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--semgrep", help="semgrep binary to use")
    parser.add_argument("--sarif", help="also write SARIF to this file")
    parser.add_argument("--list", action="store_true", help="print the files")
    args = parser.parse_args(argv)
    if not scan_paths(".")[0]:
        print(f"ERROR: {SCAN_PATHS} is missing or empty; run this from the repo root.")
        return 2
    files = targets(".")
    if args.list:
        print("\n".join(files))
        return 0
    semgrep = find_semgrep(args.semgrep)
    if not semgrep:
        return _missing(bool(os.environ.get("SUPPLY_CHAIN_REQUIRED")))
    print(f"Semgrep packs: scanning {len(files)} files with {len(PACKS)} packs")
    status = run(semgrep, files, args.sarif)
    if status == 1:
        print(
            "\nSEMGREP FINDING: the registry packs found the problems listed"
            " above.\nTo fix it:\n"
            "  1. Fix the code where the finding is real.\n"
            "  2. For a false positive, put on that line (or the line above):\n"
            "         # nosemgrep: <rule-id> -- <why this is safe>\n"
            "  3. Re-run: make security",
            file=sys.stderr,
        )
    return status


if __name__ == "__main__":
    sys.exit(main())

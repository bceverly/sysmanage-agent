#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Remake the files a Dependabot update leaves stale (2026-12-29).

Dependabot edits requirements.txt and frontend/package*.json but cannot run
the lock tool, so every pip pull request failed lint-requirements-lock and
waited for Bryan to run `make lock-requirements` on its branch.
.github/workflows/dependabot-lock-refresh.yml now does it with this file:

  paths       the pull request's changed files on stdin, one per line.
              Fails (exit 1) when any is not a dependency file: the refresh
              never runs on a pull request that changes anything else.
              Prints "pip=yes|no" and "npm=yes|no" for $GITHUB_OUTPUT.
  derive      requirements-lock-test.txt's derive line must list every line
              of requirements.txt (tests/test_requirements_lock_test.py):
              each --require that was an old version of a requirements.txt
              or requirements-dev.txt line becomes the new line.  Offline;
              `make lock-requirements` then remakes the lock from it.
  pkgjsons    the FreeBSD port's copies of package.json / package-lock.json
              (files/packagejsons/, checked byte for byte by
              scripts/check_freebsd_port.py) become the files they copy.
  generated   the refresh's own changed files on stdin: fails when any is
              not a file the refresh may write (the locks, requirements-
              prod.txt, the port's package copies).  The job that pushes
              checks the patch with it again before it commits.
  semgrep     warns (exit 0) about .semgrep-accepted.json entries whose
              locked version moved: a person re-reads the finding, so it is
              not rewritten here (tests/test_filter_semgrep_sarif.py fails
              and the Dependabot watcher reports it).

Stdlib only.  Same file in sysmanage, sysmanage-agent and
sysmanage-professional-plus (scripts/sync_supply_chain_tooling.py).
"""

import argparse
import fnmatch
import json
import re
import shlex
import shutil
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
TEST_LOCK = "requirements-lock-test.txt"
DERIVE_LINE = "# derive: "
# Files a Dependabot pip or npm update may change (any directory).
DEPENDENCY_FILES = (
    "requirements*.txt",
    "requirements*.in",
    "constraints*.txt",
    "pyproject.toml",
    "package.json",
    "package-lock.json",
)
# The inputs of the hash-pinned locks: a change re-locks.
LOCK_INPUTS = ("requirements.txt", "requirements-dev.txt")
# Files the refresh may write.
GENERATED = (
    "requirements-lock*.txt",
    "*/requirements-lock*.txt",
    "requirements-prod.txt",
)
PKGJSONS = "files/packagejsons/"
_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)")


class RefreshError(ValueError):
    """Something the refresh will not do on its own."""


# --- paths ----------------------------------------------------------------------


def _clean(names):
    return [n.strip() for n in names if n.strip()]


def is_dependency_file(name):
    path = PurePosixPath(name)
    if path.parts and path.parts[0] == ".github":
        return False
    return any(fnmatch.fnmatchcase(path.name, glob) for glob in DEPENDENCY_FILES)


def check_paths(names):
    """(pip, npm) for a pull request touching only dependency files."""
    names = _clean(names)
    if not names:
        raise RefreshError("the pull request changes no file")
    others = [n for n in names if not is_dependency_file(n)]
    if others:
        raise RefreshError(
            "the pull request changes files that are not dependency files: "
            + ", ".join(others)
        )
    pip = any(PurePosixPath(n).as_posix() in LOCK_INPUTS for n in names)
    npm = any(PurePosixPath(n).name.startswith("package") for n in names)
    return pip, npm


def is_generated(name):
    path = PurePosixPath(name)
    if any(fnmatch.fnmatchcase(path.as_posix(), glob) for glob in GENERATED):
        return True
    return (
        path.as_posix().startswith("packaging/freebsd-ports/")
        and PKGJSONS in path.as_posix()
        and path.name in ("package.json", "package-lock.json")
    )


def check_generated(names):
    names = _clean(names)
    others = [n for n in names if not is_generated(n)]
    if others:
        raise RefreshError(
            "the refresh changed files it must never write: " + ", ".join(others)
        )
    return names


# --- derive ---------------------------------------------------------------------


def source_lines(text):
    """A requirements file's entries as tests/test_requirements_lock_test.py
    reads them: no comments, runs of white space as one space."""
    found = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            found.append(re.sub(r"\s+", " ", line))
    return found


def _key(requirement):
    """(project, marker): two lines with the same key are versions of one."""
    match = _NAME.match(requirement)
    name = re.sub(r"[-_.]+", "-", match.group(1)).lower() if match else requirement
    marker = requirement.partition(";")[2]
    return name, re.sub(r"\s+", "", marker)


def _candidates(requires, line, current):
    return [
        index
        for index, have in enumerate(requires)
        if _key(have) == _key(line) and have not in current
    ]


def update_requires(requires, wanted, others, fixed=()):
    """The derive line's requirements with every stale version replaced.

    ``wanted``: lines that must be present (requirements.txt), appended
    when no older version is there.  ``others``: lines of the other
    sources (requirements-dev.txt), replaced only when an older version is
    there.  ``fixed``: entries never replaced (constraints-test.txt's pins,
    which Dependabot leaves alone).  An entry is stale when it matches no
    current line of any source but has the key of one."""
    requires = list(requires)
    current = set(wanted) | set(others) | set(fixed)
    for line, append in [(w, True) for w in wanted] + [(o, False) for o in others]:
        if line in requires:
            continue
        found = _candidates(requires, line, current)
        if len(found) > 1:
            raise RefreshError(f"several derive-line entries could be {line!r}")
        if found:
            requires[found[0]] = line
        elif append:
            last = max((i for i, r in enumerate(requires) if r in wanted), default=-1)
            requires.insert(last + 1, line)
    return requires


def _spec_line(text):
    for line in text.splitlines():
        if line.startswith(DERIVE_LINE):
            return line
    raise RefreshError(f"{TEST_LOCK} has no derive line")


def rewrite_derive(lock_text, wanted, others, fixed=()):
    """lock_text with its derive line's requirements brought up to date."""
    old = _spec_line(lock_text)
    words = shlex.split(old[len(DERIVE_LINE) :])
    flag = "--require"
    requires = [words[i + 1] for i, w in enumerate(words) if w == flag]
    rest = [
        w for i, w in enumerate(words) if w != flag and (i == 0 or words[i - 1] != flag)
    ]
    new = update_requires(requires, wanted, others, fixed)
    parts = [f"--require {shlex.quote(r)}" for r in new] + [
        shlex.quote(w) for w in rest
    ]
    return lock_text.replace(old, DERIVE_LINE + " ".join(parts), 1)


def lines_of(root, name):
    path = root / name
    return source_lines(path.read_text(encoding="utf-8")) if path.is_file() else []


def constraint_pins(root):
    """constraints-test.txt's pins without their markers, as the derive
    line carries them."""
    return [
        line.partition(";")[0].strip()
        for line in lines_of(root, "constraints-test.txt")
    ]


def derive(root=ROOT):
    """Bring requirements-lock-test.txt's derive line up to date (if any)."""
    lock = root / TEST_LOCK
    if not lock.is_file():
        return False
    wanted = source_lines((root / "requirements.txt").read_text(encoding="utf-8"))
    text = lock.read_text(encoding="utf-8")
    new = rewrite_derive(
        text, wanted, lines_of(root, "requirements-dev.txt"), constraint_pins(root)
    )
    if new != text:
        lock.write_text(new, encoding="utf-8")
    return new != text


# --- pkgjsons -------------------------------------------------------------------


def copy_pkgjsons(root=ROOT):
    """Copy every package*.json the port mirrors from its origin; returns
    the copies rewritten."""
    written = []
    for jsons in sorted(root.glob("packaging/freebsd-ports/*/*/files/packagejsons")):
        for copy in sorted(jsons.rglob("package*.json")):
            origin = root / copy.relative_to(jsons)
            if origin.is_file() and origin.read_bytes() != copy.read_bytes():
                shutil.copyfile(origin, copy)
                written.append(copy.relative_to(root).as_posix())
    return written


# --- semgrep --------------------------------------------------------------------


def stale_accepted(root=ROOT):
    """.semgrep-accepted.json entries whose locked version moved."""
    accepted = root / ".semgrep-accepted.json"
    if not accepted.is_file():
        return []
    stale = []
    for entry in json.loads(accepted.read_text(encoding="utf-8")).get("accepted", []):
        for rel in entry.get("paths", []):
            path = root / rel
            if not path.is_file() or not rel.endswith("package-lock.json"):
                continue
            packages = json.loads(path.read_text(encoding="utf-8")).get("packages", {})
            locked = (packages.get(f"node_modules/{entry['package']}") or {}).get(
                "version"
            )
            if locked != entry.get("version"):
                stale.append(
                    f"{entry['package']}: accepted at {entry.get('version')},"
                    f" {rel} locks {locked}"
                )
    return stale


# --- command line ---------------------------------------------------------------


def _run(command):
    if command == "paths":
        pip, npm = check_paths(sys.stdin.read().splitlines())
        print(f"pip={'yes' if pip else 'no'}")
        print(f"npm={'yes' if npm else 'no'}")
    elif command == "generated":
        names = check_generated(sys.stdin.read().splitlines())
        print(f"[OK] {len(names)} generated file(s)", file=sys.stderr)
    elif command == "derive":
        print(f"[OK] {TEST_LOCK}: derive line {'updated' if derive() else 'current'}")
    elif command == "pkgjsons":
        for rel in copy_pkgjsons():
            print(f"[OK] copied {rel}")
    else:
        for text in stale_accepted():
            print(
                "::warning title=.semgrep-accepted.json::"
                f"{text}: re-read the finding and update the entry by hand"
            )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument(
        "command", choices=("paths", "generated", "derive", "pkgjsons", "semgrep")
    )
    args = parser.parse_args(argv)
    try:
        _run(args.command)
    except (RefreshError, OSError, ValueError) as error:
        print(f"::error::dependabot_refresh.py {args.command}: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

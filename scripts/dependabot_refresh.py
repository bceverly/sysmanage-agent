#!/usr/bin/env python3
# Copyright (c) 2024-2027 Bryan Everly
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
  keep-locked FILE   with UV_EXCLUDE_NEWER set (the 7-day cooldown),
              writes uv settings to FILE that exempt every version the
              locks already pin from that cutoff, so the re-lock never
              DOWNGRADES a project the base branch already ships.  Without
              it a version under 7 days old on main was resolved away (#688,
              2026-12-29: psycopg 3.3.11 -> 3.3.10 while the BSD psycopg-c
              pin stayed 3.3.11).  Asks PyPI each pinned version's upload
              time; the workflow points UV_CONFIG_FILE at FILE.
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
import os
import re
import shlex
import shutil
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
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


# --- keep-locked -----------------------------------------------------------------

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==([^\s;\\]+)", re.M)


def locked_pins(root=ROOT):
    """{(name, version)} every hash-pinned lock in the repository pins."""
    pins = set()
    for pattern in ("requirements-lock*.txt", "*/requirements-lock*.txt"):
        for path in sorted(root.glob(pattern)):
            pins.update(_PIN.findall(path.read_text(encoding="utf-8")))
    return pins


def pypi_upload_time(name, version):
    """The newest upload time of ``name`` ``version``'s files on PyPI."""
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    # The URL is always https://pypi.org (name and version come from our own lock).
    with urllib.request.urlopen(url, timeout=30) as reply:  # nosec B310  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected  # fmt: skip
        files = json.load(reply).get("urls") or []
    times = [f["upload_time_iso_8601"] for f in files if f.get("upload_time_iso_8601")]
    if not times:
        raise RefreshError(f"PyPI lists no files for {name}=={version}")
    return _when(max(times))


def _when(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def keep_locked(out, cutoff, root=ROOT, upload_time=pypi_upload_time):
    """Write uv settings exempting each locked version newer than ``cutoff``
    (up to its own upload time, so nothing newer slips in); the projects."""
    limit = _when(cutoff)
    pins = sorted(locked_pins(root))
    with ThreadPoolExecutor(max_workers=16) as pool:
        times = list(pool.map(lambda pin: upload_time(*pin), pins))
    kept = {}
    for (name, _version), when in zip(pins, times):
        if when > limit:
            stamp = (when + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            kept[name.lower()] = max(stamp, kept.get(name.lower(), stamp))
    body = ", ".join(f'"{name}" = "{stamp}"' for name, stamp in sorted(kept.items()))
    Path(out).write_text(
        f"[pip]\nexclude-newer-package = {{ {body} }}\n", encoding="utf-8"
    )
    return sorted(kept)


# --- command line ---------------------------------------------------------------


def _cmd_keep_locked(out):
    cutoff = os.environ.get("UV_EXCLUDE_NEWER")
    if not cutoff or not out:
        raise RefreshError("keep-locked needs UV_EXCLUDE_NEWER and a FILE")
    kept = keep_locked(out, cutoff)
    print(
        f"[OK] {len(kept)} locked version(s) newer than the cutoff kept: {' '.join(kept)}"
    )


def _cmd_paths(_out):
    pip, npm = check_paths(sys.stdin.read().splitlines())
    print(f"pip={'yes' if pip else 'no'}")
    print(f"npm={'yes' if npm else 'no'}")


def _cmd_generated(_out):
    names = check_generated(sys.stdin.read().splitlines())
    print(f"[OK] {len(names)} generated file(s)", file=sys.stderr)


def _cmd_derive(_out):
    print(f"[OK] {TEST_LOCK}: derive line {'updated' if derive() else 'current'}")


def _cmd_pkgjsons(_out):
    for rel in copy_pkgjsons():
        print(f"[OK] copied {rel}")


def _cmd_semgrep(_out):
    for text in stale_accepted():
        print(
            "::warning title=.semgrep-accepted.json::"
            f"{text}: re-read the finding and update the entry by hand"
        )


COMMANDS = {
    "paths": _cmd_paths,
    "generated": _cmd_generated,
    "derive": _cmd_derive,
    "pkgjsons": _cmd_pkgjsons,
    "keep-locked": _cmd_keep_locked,
    "semgrep": _cmd_semgrep,
}


def _run(command, out=None):
    COMMANDS[command](out)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument(
        "command",
        choices=tuple(COMMANDS),
    )
    parser.add_argument("file", nargs="?", help="keep-locked: the uv settings file")
    args = parser.parse_args(argv)
    try:
        _run(args.command, args.file)
    except (RefreshError, OSError, ValueError) as error:
        print(f"::error::dependabot_refresh.py {args.command}: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

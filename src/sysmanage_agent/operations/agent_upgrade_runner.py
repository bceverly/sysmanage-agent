# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Runs an agent upgrade's install steps after the agent has let go.

Started by ``agent_self_upgrade.start_runner`` in a session of its own, so
the installer stopping the agent does not stop this.  It waits a moment for
the agent to send its answer, then runs each step in order and stops at the
first that fails; its output goes to ``upgrade.log`` beside the plan.

    python -m src.sysmanage_agent.operations.agent_upgrade_runner PLAN.json
"""

import glob
import json
import os
import subprocess  # nosec B404  # argv lists from the agent's own plan
import sys
import tempfile
import time
from typing import List, Optional, Tuple

SETTLE_SECONDS = 5
STEP_TIMEOUT = 1800
# ``agent_self_upgrade._workdir`` makes ``<tmp>/<WORKDIR_PREFIX>XXXX/``; the
# plan is ``PLAN_NAME`` in it, and only such a plan is run.
WORKDIR_PREFIX = "sysmanage-agent-upgrade-"
PLAN_NAME = "plan.json"


def _inside(root: str, path: str) -> bool:
    """True when ``path`` (resolved) is ``root`` or below it."""
    return path == root or path.startswith(root + os.sep)


def plan_path(given: str, temp_root: Optional[str] = None) -> Optional[str]:
    """``given`` resolved, when it is ``PLAN_NAME`` in an upgrade workdir
    directly under the temporary directory; else None."""
    root = os.path.realpath(temp_root or tempfile.gettempdir())
    path = os.path.realpath(given)
    if not path.startswith(os.path.join(root, WORKDIR_PREFIX)):
        return None
    workdir = os.path.dirname(path)
    if (
        os.path.basename(path) != PLAN_NAME
        or os.path.dirname(workdir) != root
        or not os.path.basename(workdir).startswith(WORKDIR_PREFIX)
        or not _private(workdir)
    ):
        return None
    return path


def _private(workdir: str) -> bool:
    """True when ``workdir`` is this account's own and no one else can
    write in it (as ``tempfile.mkdtemp`` makes it), so no other local
    account can have planted the plan.  Not checked where there are no
    POSIX owners (Windows)."""
    getuid = getattr(os, "getuid", None)
    if getuid is None:
        return True
    try:
        info = os.lstat(workdir)
    except OSError:
        return False
    return info.st_uid == getuid() and not info.st_mode & 0o022


def plan_cwd(plan: dict, workdir: str) -> Optional[str]:
    """The plan's ``cwd`` resolved (``workdir`` when it names none); None
    when it is anywhere but the workdir or below it."""
    cwd = plan.get("cwd", workdir)
    if not isinstance(cwd, str):
        return None
    resolved = os.path.realpath(cwd)
    return resolved if _inside(workdir, resolved) else None


def _within(root: str, path: str) -> bool:
    """True when ``path`` is ``root`` or below it (False across drives)."""
    try:
        return os.path.commonpath([root, path]) == root
    except ValueError:
        return False


def _contained(root: str, pattern: str) -> str:
    """The one file ``pattern`` matches, resolved; it must lie inside
    ``root`` (the step's folder).  A relative pattern is taken from
    ``root``; one with a ``..`` part, one aimed elsewhere, or a match whose
    real path leaves ``root`` is refused, so a plan cannot point a step
    anywhere else."""
    if ".." in pattern.replace("\\", "/").split("/"):
        raise OSError(f"{pattern} is outside {root}")
    # Resolved before the glob, and checked with the prefix test, so the
    # pattern itself can never reach outside root (a symlinked folder in it
    # included); the match is checked again below.
    joined = os.path.realpath(os.path.join(root, pattern))
    if not joined.startswith(root + os.sep):
        raise OSError(f"{pattern} is outside {root}")
    found = sorted(glob.glob(joined))
    if len(found) != 1:
        raise OSError(f"{pattern} matched {len(found)} files, not one")
    path = os.path.realpath(found[0])
    if not path.startswith(root + os.sep) or not _within(root, path):
        raise OSError(f"{pattern} is outside {root}")
    return path


def _expand(argv: List[str], cwd: Optional[str]) -> List[str]:
    """``glob:PATTERN`` -> the one file it matches inside ``cwd`` (a
    build's output, whose name is known only once it is built); anything
    else as it is.  With no ``cwd`` there is nowhere to look."""
    out = []
    for arg in argv:
        if arg.startswith("glob:"):
            if not cwd:
                raise OSError(f"{arg[5:]}: no folder to look in")
            arg = _contained(os.path.realpath(cwd), arg[len("glob:") :])
        out.append(arg)
    return out


# A step whose first word is ``stdin:NAME`` runs the rest with the file NAME
# (in the step's folder) on its standard input: the root helper's
# package_install request, the server's signed checksum inside (ROADMAP 28.3).
STDIN_PREFIX = "stdin:"


def _stdin_of(argv: List[str], cwd: Optional[str]) -> Tuple[List[str], Optional[str]]:
    """``(argv to run, its standard input)`` for a step."""
    if not argv or not argv[0].startswith(STDIN_PREFIX):
        return argv, None
    if not cwd:
        raise OSError(f"{argv[0]}: no folder to look in")
    path = _contained(os.path.realpath(cwd), argv[0][len(STDIN_PREFIX) :])
    with open(path, encoding="utf-8") as handle:
        return argv[1:], handle.read(1 << 24)


def run_steps(steps: List[List[str]], run=subprocess.run, out=sys.stdout,
              cwd=None) -> int:  # fmt: skip
    """Each step in order; the first failure's exit code, else 0."""
    for argv in steps:
        print("$ " + " ".join(argv), file=out, flush=True)
        try:
            argv, given = _stdin_of(argv, cwd)
            argv = _expand(argv, cwd)
            done = run(argv, capture_output=True, text=True, timeout=STEP_TIMEOUT,
                       check=False, cwd=cwd, input=given)  # fmt: skip  # nosec B603
        except (OSError, subprocess.SubprocessError) as error:
            print(f"failed: {error}", file=out, flush=True)
            return 1
        print((done.stdout or "") + (done.stderr or ""), file=out, flush=True)
        if done.returncode != 0:
            print(f"exit {done.returncode}; stopping", file=out, flush=True)
            return done.returncode
    print("upgrade steps finished", file=out, flush=True)
    return 0


def _readable(plan) -> bool:
    steps = plan.get("steps") if isinstance(plan, dict) else None
    return isinstance(steps, list) and all(
        isinstance(s, list) and all(isinstance(a, str) for a in s) for s in steps
    )


def main(argv: List[str]) -> int:
    """Read the plan named on the command line and run it: only a plan in
    an upgrade workdir (``plan_path``), working nowhere outside it."""
    path = plan_path(argv[1]) if len(argv) == 2 else None
    if path is None:
        print("usage: agent_upgrade_runner PLAN.json", file=sys.stderr)
        return 2
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    cwd = plan_cwd(plan, os.path.dirname(path)) if _readable(plan) else None
    if cwd is None:
        print("unreadable plan", file=sys.stderr)
        return 2
    time.sleep(SETTLE_SECONDS)
    return run_steps(plan["steps"], cwd=cwd)


if __name__ == "__main__":
    sys.exit(main(sys.argv))

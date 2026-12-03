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
import subprocess  # nosec B404 - argv lists from the agent's own plan
import sys
import tempfile
import time
from typing import List, Optional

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
    workdir = os.path.dirname(path)
    if (
        os.path.basename(path) != PLAN_NAME
        or os.path.dirname(workdir) != root
        or not os.path.basename(workdir).startswith(WORKDIR_PREFIX)
    ):
        return None
    return path


def plan_cwd(plan: dict, workdir: str) -> Optional[str]:
    """The plan's ``cwd`` resolved (``workdir`` when it names none); None
    when it is anywhere but the workdir or below it."""
    cwd = plan.get("cwd", workdir)
    if not isinstance(cwd, str):
        return None
    resolved = os.path.realpath(cwd)
    return resolved if _inside(workdir, resolved) else None


def _expand(argv: List[str]) -> List[str]:
    """``glob:PATTERN`` -> the one file it matches (a build's output, whose
    name is known only once it is built); anything else as it is."""
    out = []
    for arg in argv:
        if arg.startswith("glob:"):
            found = sorted(glob.glob(arg[len("glob:") :]))
            if len(found) != 1:
                raise OSError(f"{arg[5:]} matched {len(found)} files, not one")
            arg = found[0]
        out.append(arg)
    return out


def run_steps(steps: List[List[str]], run=subprocess.run, out=sys.stdout,
              cwd=None) -> int:  # fmt: skip
    """Each step in order; the first failure's exit code, else 0."""
    for argv in steps:
        print("$ " + " ".join(argv), file=out, flush=True)
        try:
            argv = _expand(argv)
            done = run(argv, capture_output=True, text=True, timeout=STEP_TIMEOUT,
                       check=False, cwd=cwd)  # fmt: skip  # nosec B603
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

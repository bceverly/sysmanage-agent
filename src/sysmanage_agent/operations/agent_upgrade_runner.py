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
import subprocess  # nosec B404 - argv lists from the agent's own plan
import sys
import time
from typing import List

SETTLE_SECONDS = 5
STEP_TIMEOUT = 1800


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


def main(argv: List[str]) -> int:
    """Read the plan named on the command line and run it."""
    if len(argv) != 2:
        print("usage: agent_upgrade_runner PLAN.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as handle:
        plan = json.load(handle)
    steps = plan.get("steps") or []
    cwd = plan.get("cwd") if isinstance(plan.get("cwd"), str) else None
    if not all(
        isinstance(s, list) and all(isinstance(a, str) for a in s) for s in steps
    ):
        print("unreadable plan", file=sys.stderr)
        return 2
    time.sleep(SETTLE_SECONDS)
    return run_steps(steps, cwd=cwd)


if __name__ == "__main__":
    sys.exit(main(sys.argv))

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A deployment plan's ``rm`` as root, through the root helper (server
ROADMAP 28.24).

The open-source server's plans and the Pro+ engines' remove root-owned files
with ``rm`` steps marked ``sudo: true`` (or written ``["sudo", "rm", ...]``):
a VM's disk and seed, an exporter's configuration, a mirror's saved copy.
The sudoers files no longer grant ``rm``, which let the agent's account
delete any file as root.  An agent that elevates through sudo hands such a
step to its root helper with the server's signed plan; the helper runs it
only if that plan holds exactly this ``rm`` (options -f / -r / -R, absolute
paths, never a protected one), and only once per plan.  A root agent, and a
step without root, runs as before.
"""

import os
from typing import Any, Dict, List, Optional

from src.sysmanage_agent.core import root_files
from src.sysmanage_agent.core.agent_privileges import is_root


def _program(argv: List[str]) -> Optional[str]:
    words = list(argv)
    if words[:1] == ["sudo"]:
        words = words[2:] if words[1:2] == ["-n"] else words[1:]
    return os.path.basename(str(words[0])) if words else None


def through_helper(argv: List[str], spec: Dict[str, Any]) -> bool:
    """This step is an ``rm`` run as root, and the helper is the way."""
    as_root = spec.get("sudo") is True or list(argv[:1]) == ["sudo"]
    return (
        as_root and _program(argv) == "rm" and not is_root() and root_files.use_helper()
    )


async def run(
    argv: List[str], description: str, ignore_errors: bool, extras: Dict[str, Any]
) -> tuple:
    """``(result, error message or None, hard failure)`` as the plan runner
    reports a command."""
    answer = await root_files.plan_remove(argv)
    stderr = str(answer.get("stderr") or "")
    if not answer.get("ok") and not stderr:
        stderr = str(answer.get("detail") or answer.get("code") or "")
    code = int(answer.get("exit_code") or (0 if answer.get("ok") else 1))
    result = {
        "argv": argv,
        "description": description,
        "returncode": code,
        "stdout": "",
        "stderr": stderr[-2000:],
        "success": bool(answer.get("ok")),
        **extras,
    }
    if answer.get("ok"):
        return result, None, False
    return (
        result,
        f"Command '{description}' exited {code}: {stderr[:300]}",
        not ignore_errors,
    )

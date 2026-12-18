# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``add-apt-repository`` as root through the agent's root helper (28.2).

The Debian/Ubuntu sudoers file used to grant ``add-apt-repository *`` (and
the same through ``nsenter``), so the agent's account could add
``deb [trusted=yes] http://host/ ./`` -- an unsigned source, as root --
without the check in ``repository_input.apt_repository_problem``.  The rule
is gone; an agent that elevates through sudo asks its root helper (op
``apt_repository``), which repeats that check as root and runs
``add-apt-repository [--remove] -y -- REPOSITORY`` as an argv, in the host's
mount namespace.  A root agent keeps its direct argv.

Answers come in ``elevated_argv.run_elevated``'s shape, so callers read the
outcome unchanged.
"""

from typing import Any, Dict

from src.sysmanage_agent.core import root_helper

OP = "apt_repository"
TIMEOUT_SECONDS = 600


def payload(repository: str, remove: bool = False) -> Dict[str, Any]:
    """The helper request for one repository."""
    return {
        "op": OP,
        "action": "remove" if remove else "add",
        "repository": repository,
    }


def as_result(answer: Dict[str, Any]) -> Dict[str, Any]:
    """The helper's answer in ``run_elevated``'s result shape."""
    succeeded = bool(answer.get("ok"))
    code = answer.get("exit_code")
    if not isinstance(code, int):
        code = 0 if succeeded else 1
    stderr = str(answer.get("stderr") or "")
    if not succeeded and not stderr:
        stderr = root_helper.reason(answer)
    return {
        "success": succeeded,
        "result": {
            "stdout": str(answer.get("stdout") or ""),
            "stderr": stderr,
            "exit_code": code,
        },
        "exit_code": code,
    }


async def through_helper(repository: str, remove: bool = False) -> Dict[str, Any]:
    """Add (or remove) ``repository`` through the root helper."""
    answer = await root_helper.request(payload(repository, remove), TIMEOUT_SECONDS)
    return as_result(answer)

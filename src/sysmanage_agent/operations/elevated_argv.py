# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Run one root command as an argv, never through /bin/sh (ROADMAP 28.2).

Handlers that took a value from the server used to build a shell line and
hand it to ``execute_shell_command``; ``pro attach --no-auto-enable {token}``
then ran whatever followed a ``;`` in the token, as root.  ``run_elevated``
takes the argv, elevates it the way every other privileged call does
(``agent_privileges.elevate``) and answers in ``execute_shell_command``'s
result shape, so the callers read the outcome unchanged.
"""

import asyncio
from typing import Any, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.core.agent_privileges import elevate
from src.sysmanage_agent.core.async_utils import run_command_async


def _result(code: int, stdout: str, stderr: str) -> Dict[str, Any]:
    return {
        "success": code == 0,
        "result": {"stdout": stdout, "stderr": stderr, "exit_code": code},
        "exit_code": code,
    }


async def run_elevated(
    argv: List[str],
    timeout: Optional[float] = 300,  # NOSONAR S7497 - the run kills the child on expiry
) -> Dict[str, Any]:
    """``argv`` as root (``sudo -n``/``doas -n`` when the agent needs it)."""
    try:
        done = await run_command_async(elevate(argv), timeout=timeout)
    except asyncio.TimeoutError:
        stderr = _("Command timed out after %d seconds") % (timeout or 0)
        return dict(_result(-1, "", stderr), success=False, error=stderr)
    except OSError as error:
        # The program is missing or cannot run: the same answer a shell
        # gives (127), not an exception.
        return _result(127, "", str(error))
    return _result(done.returncode, done.stdout or "", done.stderr or "")

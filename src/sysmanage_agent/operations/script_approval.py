# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's own switches for server-supplied code.

``script_execution.enabled`` (default false) is the host owner's switch for
code the server sends to run here: the ``execute_script`` command, a deploy
plan marked ``"kind": "script"``, the ``execute_shell`` command, the shell
and wait-condition steps of ``execute_command_sequence``, and custom metric
scripts.  With it off the agent refuses every one of them (ROADMAP 28.2);
the server is told the setting too, but the agent does not trust the
server to honor it.

Approval: scripts on a host that requires approval for them.

``script_execution.security.require_approval: true`` in the agent's
configuration makes the host run only scripts the server approved: the
agent reports the setting (``script_approval_required``), the server sends
that host's scripts only through the Professional+ approval workflow, and
here the agent refuses any script that does not carry the approval's id.

A script reaches the agent two ways: the legacy ``execute_script`` command
(its ``approval_id`` parameter) and a deploy plan the server marks
``"kind": "script"`` (its ``approval_id`` key).  Every other deploy plan --
package installs, configuration files, services -- is not a script and is
never held here.
"""

import logging
from typing import Any, Dict, Optional

from src.i18n import _

SCRIPT_PLAN_KIND = "script"

_LOGGER = logging.getLogger(__name__)


def _is_yes(value: Any) -> bool:
    """True only for a real yes: ``true`` in the YAML, or a quoted "true"."""
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "on", "1")
    return value is True


def _required(agent) -> bool:
    """Whether this host requires approval for scripts."""
    try:
        value = agent.config.is_script_approval_required()
    except AttributeError:
        return False  # no configuration (a stub agent): nothing to enforce
    return _is_yes(value)


def scripts_enabled(agent) -> bool:
    """Whether this host's agent configuration allows server-supplied code.

    Fails closed: no configuration, or anything but a real yes, is off."""
    try:
        value = agent.config.is_script_execution_enabled()
    except AttributeError:
        return False
    return _is_yes(value)


def scripts_off_refusal(what: str) -> Dict[str, Any]:
    """The fixed refusal for server-supplied code on a host whose agent has
    script execution turned off, logged; ``what`` names the command in the
    log only."""
    _LOGGER.warning(
        _(
            "Refused %s: script execution is turned off in this host's agent "
            "configuration"
        ),
        what,
    )
    return {"success": False, "error": scripts_off_message()}


def scripts_off_message() -> str:
    """The error text the server sees for a refused script."""
    return _(
        "Script execution is turned off in this host's agent configuration "
        "(script_execution.enabled)."
    )


def check_enabled(agent, what: str) -> Optional[Dict[str, Any]]:
    """The refusal when script execution is off, or None to go on."""
    if scripts_enabled(agent):
        return None
    return scripts_off_refusal(what)


def _refused() -> Dict[str, Any]:
    _LOGGER.warning(_("Refused a script that was not approved"))
    return {
        "success": False,
        "error": _(
            "This host requires approval for scripts, and this script was not "
            "approved. Run it from a saved script that goes through approval."
        ),
    }


def check_script(
    agent, parameters: Dict[str, Any], what: str = "execute_script"
) -> Optional[Dict[str, Any]]:
    """The refusal for an ``execute_script`` (or ``execute_shell``) command,
    or None to run it.  An ad-hoc shell command is operator-written code
    like a script, so a host that requires approval holds it the same way."""
    if not scripts_enabled(agent):
        return scripts_off_refusal(what)
    if _required(agent) and not parameters.get("approval_id"):
        return _refused()
    return None


def check_metrics(agent) -> Optional[Dict[str, Any]]:
    """The refusal for custom metric scripts, or None to store and run them.

    A metric is operator-written code the agent runs on a cadence.  No
    approval workflow covers metrics (the server sends no approval id for
    them), so a host that requires approval for scripts runs none."""
    if not scripts_enabled(agent):
        return scripts_off_refusal("sync_custom_metrics")
    if _required(agent):
        _LOGGER.warning(
            _(
                "Refused custom metric scripts: this host requires "
                "approval for scripts"
            )
        )
        return {
            "success": False,
            "error": _(
                "This host requires approval for scripts, and custom metric "
                "scripts cannot be approved, so they do not run here."
            ),
        }
    return None


def check_plan(agent, parameters: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The refusal for a deploy plan, or None to run it.  Only a plan marked
    as a script is held; an unmarked plan is never a script.  A script plan
    is refused outright when script execution is off."""
    plan = parameters.get("plan") or parameters
    if not isinstance(plan, dict) or plan.get("kind") != SCRIPT_PLAN_KIND:
        return None
    if not scripts_enabled(agent):
        return scripts_off_refusal("a script deploy plan")
    if _required(agent) and not (
        plan.get("approval_id") or parameters.get("approval_id")
    ):
        return _refused()
    return None

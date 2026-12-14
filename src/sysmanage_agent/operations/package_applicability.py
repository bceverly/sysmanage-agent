# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Package, repository and self-upgrade commands that cannot apply here.

Reason locators for ``core/capability_probes`` (ROADMAP 28.16): each takes
``(lookup, system)`` and returns a reason code or None, and reads nothing
but the environment (design rule 3: no subprocess).

* OpenBSD has no third-party package repositories -- packages come from the
  one mirror in ``/etc/installurl`` -- so the repository commands do not
  apply there.
* Homebrew taps can be added and removed but not disabled, so enable /
  disable do not apply on macOS.
* The strict snap (``sysmanage-agent-strict``) is refreshed by snapd; it has
  no snapd-control plug, so ``update_agent`` cannot run inside it (E-13).
* The Flatpak cannot update itself either (no access to the host's flatpak).
  Its systemd user unit from ``installer/flatpak/sysmanage-service-install.sh``
  runs ``flatpak update`` before every start and tells the agent so
  (``--env=SYSMANAGE_FLATPAK_UPDATER=1``); there ``update_agent`` restarts
  the agent into that update.  Started any other way, it does not apply.
"""

import os
from typing import Callable, Dict, Optional

REASON_WRONG_PLATFORM = "wrong_platform"
# Updated by the store that confines it (the strict snap): nothing to run.
REASON_SANDBOXED = "sandboxed"

_REPOSITORY_COMMANDS = (
    "list_third_party_repositories",
    "add_third_party_repository",
    "delete_third_party_repositories",
    "enable_third_party_repositories",
    "disable_third_party_repositories",
)
_TOGGLE_COMMANDS = (
    "enable_third_party_repositories",
    "disable_third_party_repositories",
)


def _repository_reason(command: str) -> Callable[..., Optional[str]]:
    def reason(_lookup, system: Optional[str]) -> Optional[str]:
        if system == "OpenBSD":
            return REASON_WRONG_PLATFORM
        if system == "Darwin" and command in _TOGGLE_COMMANDS:
            return REASON_WRONG_PLATFORM
        return None

    return reason


# Set by the Flatpak's user unit, whose ExecStartPre updates the app.
FLATPAK_UPDATER_ENV = "SYSMANAGE_FLATPAK_UPDATER"


def flatpak_updater(environ=None) -> bool:
    """Inside the Flatpak, started by the unit that updates it."""
    environ = os.environ if environ is None else environ
    return environ.get(FLATPAK_UPDATER_ENV) == "1"


def agent_update_reason(_lookup, system: Optional[str], environ=None) -> Optional[str]:
    """``sandboxed`` inside the strict snap, and inside a Flatpak that no
    updating unit started."""
    environ = os.environ if environ is None else environ
    if system != "Linux":
        return None
    if environ.get("SNAP_NAME") == "sysmanage-agent-strict":
        return REASON_SANDBOXED
    if environ.get("FLATPAK_ID") and not flatpak_updater(environ):
        return REASON_SANDBOXED
    return None


# command -> reason locator, merged into capability_probes._REASONED_LOCATORS.
LOCATORS: Dict[str, Callable[..., Optional[str]]] = {
    **{command: _repository_reason(command) for command in _REPOSITORY_COMMANDS},
    "update_agent": agent_update_reason,
}

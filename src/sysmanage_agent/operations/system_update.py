# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``update_system``: bring every installed package up to date (ROADMAP 28.16).

The handler called ``UpdateDetector().update_system()``, which no platform
detector defines, so the command failed on every OS (GAP-A2).  "Update the
system" is now exactly what an administrator would do by hand in the UI:
take this host's own update scan and apply every update in it through the
one apply path ``apply_updates`` uses -- the same per-manager commands, disk
preflight, own-package-last ordering and result report, on every platform
that path serves.

Left out on purpose, because none of them is a routine update:

* held packages (the administrator held them back, ROADMAP 26.1);
* release / OS version upgrades (``is_release_upgrade`` or a ``*-release`` /
  ``*-upgrade`` manager) -- those go through ``os_release_upgrade``;
* firmware (fwupd), which reboots into a flash and is applied one device at
  a time from the UI.

On an Apple Silicon Mac a macOS point release (``mac_app_store``) installs
only with a volume owner's password.  The server puts it in the command,
still encrypted to this host (``operations/macos_volume_owner``), whenever
it holds one; it is handed on to ``apply_updates`` -- which opens, uses and
wipes it -- only when the batch has a macOS update, and dropped otherwise.
"""

import asyncio
import logging
from typing import Any, Callable, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.operations import macos_volume_owner, update_scan_check

logger = logging.getLogger(__name__)

# Managers whose entries are not ordinary package updates.
_NOT_ROUTINE = frozenset({"fwupd"})
_UPGRADE_SUFFIXES = ("-release", "_release", "-upgrade", "_upgrade")
# The managers whose updates install macOS itself (and so need the volume
# owner password on Apple Silicon); the same set apply_updates opens it for.
_MACOS_MANAGERS = frozenset({"mac_app_store"})


def routine(update: Dict[str, Any]) -> bool:
    """Whether a scanned update belongs in "update the system"."""
    manager = str(update.get("package_manager") or "")
    if not update.get("package_name") or not manager:
        return False
    if update.get("held") or update.get("is_release_upgrade"):
        return False
    if manager in _NOT_ROUTINE or manager.endswith(_UPGRADE_SUFFIXES):
        return False
    return True


def selected(updates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The scan's routine updates as ``apply_updates`` packages."""
    packages = []
    for update in updates:
        if not routine(update):
            continue
        package = {
            "package_name": update["package_name"],
            "package_manager": update["package_manager"],
        }
        for key in ("bundle_id", "device_id"):
            if update.get(key):
                package[key] = update[key]
        packages.append(package)
    return packages


def apply_request(
    packages: List[Dict[str, Any]], parameters: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    """The ``apply_updates`` parameters for ``packages``: with the encrypted
    volume owner password only when one of them installs macOS."""
    request: Dict[str, Any] = {"packages": packages}
    envelope = (parameters or {}).get(macos_volume_owner.PARAMETER)
    if envelope is not None and any(
        p.get("package_manager") in _MACOS_MANAGERS for p in packages
    ):
        request[macos_volume_owner.PARAMETER] = envelope
    return request


async def update_system(
    agent_instance,
    scan: Callable[[], Dict[str, Any]],
    parameters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Scan, then apply every routine update in the background.

    ``scan`` is ``UpdateDetector().get_available_updates`` (passed in so the
    caller's patch target stays where it was); it shells out to the package
    managers, so it runs in a thread.  ``parameters`` is the command's own
    (see ``apply_request``)."""
    info = await asyncio.to_thread(scan)
    # apply_updates checks each name against this scan (update_scan_check).
    update_scan_check.remember(info)
    if info.get("error"):
        return {"success": False, "error": str(info["error"])}
    packages = selected(info.get("available_updates") or [])
    if not packages:
        return {"success": True, "result": _("The system is already up to date")}
    logger.info("update_system: applying %d updates", len(packages))
    outcome = await agent_instance.apply_updates(apply_request(packages, parameters))
    if not outcome.get("success"):
        return outcome
    return {
        "success": True,
        "result": _("Applying updates in the background: %d") % len(packages),
        "packages": [p["package_name"] for p in packages],
    }

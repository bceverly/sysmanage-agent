# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Scoop updates and Windows feature updates (ROADMAP 28.16 A20, A21).

The update scan listed both, and applying either failed: Scoop had no branch
in the apply path ("Unsupported package manager: scoop"), and a feature
update ran ``Install-WindowsUpdate`` from PSWindowsUpdate, a module nothing
installs.

* **Scoop** is per account: an app lives in the scoop directory of the
  account that installed it, or in the global one (%ProgramData%\\scoop) for
  ``--global`` installs.  The scan runs ``scoop status`` as the agent's own
  account (LocalSystem, whose scoop SysManage installs when asked to enable
  it), so every row it reports belongs to that account or is global -- and
  the update runs as that same owner: ``scoop update <app>``, with
  ``--global`` for a global app.  Scoop is a PowerShell script reached
  through its ``scoop.cmd`` shim, so the shim's path is resolved first.
* **Feature updates** go through the Windows Update agent's own COM API, the
  script the release upgrade uses (operations/release_upgrade_platforms),
  limited to exactly the update title the scan reported; the reboot is left
  to the operator (``requires_reboot``) instead of being scheduled.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess  # nosec B404
from typing import Any, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.core.bounded_subprocess import run_bounded
from src.sysmanage_agent.operations import release_upgrade_platforms as platforms

logger = logging.getLogger(__name__)

SCOOP = "scoop"
SCOOP_SECONDS = 1800
FEATURE_UPDATE_SECONDS = 7200
FEATURE_MANAGER = "windows-upgrade"
NOT_OFFERED = 3  # windows_script: Windows Update offers no such update
_LEGACY_STATUS = re.compile(r"^\s*(\S+?):\s+(\S+)\s+->\s+(\S+)")


def scoop_command() -> Optional[str]:
    """The scoop shim this account runs, or None when scoop is absent."""
    found = shutil.which(SCOOP)
    if found:
        return found
    for base in (os.environ.get("USERPROFILE"), os.environ.get("ProgramData")):
        if base:
            shim = os.path.join(base, SCOOP, "shims", "scoop.cmd")
            if os.path.exists(shim):
                return shim
    return None


def _columns(rule: str) -> List[int]:
    """Start offsets of the ``scoop status`` table's columns, from the dashes
    under its header (the headers themselves are one space apart)."""
    return [match.start() for match in re.finditer(r"-+", rule)]


def _table_rows(lines: List[str], rule: str) -> List[Dict[str, str]]:
    """The rows of current scoop's status table, ``lines`` being everything
    under the dashes of its header ``rule``."""
    starts = _columns(rule)
    found: List[Dict[str, str]] = []
    for row in lines:
        if not row.strip():
            continue
        cells = [row[a:b].strip() for a, b in zip(starts, starts[1:] + [None])]
        if len(cells) >= 3 and cells[0] and cells[2]:
            found.append({"name": cells[0], "installed": cells[1], "latest": cells[2]})
    return found


def parse_scoop_status(text: str) -> List[Dict[str, str]]:
    """``[{"name", "installed", "latest"}]`` from ``scoop status``: the table
    of current scoop (``Name  Installed Version  Latest Version ...``) or the
    older ``app: 1.0 -> 1.1`` lines."""
    lines = (text or "").splitlines()
    found: List[Dict[str, str]] = []
    for index, line in enumerate(lines):
        rule = lines[index + 1] if index + 1 < len(lines) else ""
        if line.lstrip().startswith("Name") and rule.strip().startswith("-"):
            return found + _table_rows(lines[index + 2 :], rule)
        legacy = _LEGACY_STATUS.match(line)
        if legacy:
            found.append({"name": legacy.group(1), "installed": legacy.group(2),
                          "latest": legacy.group(3)})  # fmt: skip
    return found


def _is_global(app: str) -> bool:
    data = os.environ.get("ProgramData")
    return bool(data) and os.path.isdir(os.path.join(data, SCOOP, "apps", app))


class WindowsExtraUpdatesMixin:
    """Detect and apply Scoop updates; apply Windows feature updates."""

    available_updates: List[Dict[str, Any]]

    def _detect_scoop_updates(self):
        """Detect updates from Scoop (``scoop status``)."""
        scoop = scoop_command()
        if scoop is None:
            return
        try:
            result = run_bounded(  # nosec B603
                [scoop, "status"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except Exception as error:  # pylint: disable=broad-except
            logger.exception(_("Failed to detect Scoop updates: %s"), str(error))
            return
        if result.returncode != 0:
            return
        for app in parse_scoop_status(result.stdout or ""):
            self.available_updates.append(
                {
                    "package_name": app["name"],
                    "current_version": app["installed"],
                    "available_version": app["latest"],
                    "package_manager": SCOOP,
                    "is_security_update": False,
                    "is_system_update": False,
                }
            )

    def _apply_scoop_updates(self, packages: List[Dict], results: Dict):
        """``scoop update <app>`` (``--global`` for a global app), as the
        account that owns the app -- the agent's own (see the docstring)."""
        scoop = scoop_command()
        for package in packages:
            name = package["package_name"]
            error = _("Scoop is not installed for this account") if not scoop else None
            if scoop:
                error = self._run_scoop_update(scoop, name)
            if error:
                results["failed_packages"].append(
                    {"package_name": name, "package_manager": SCOOP, "error": error}
                )
                continue
            results["updated_packages"].append(
                {
                    "package_name": name,
                    "old_version": package.get("current_version"),
                    "new_version": package.get("available_version"),
                    "package_manager": SCOOP,
                }
            )

    @staticmethod
    def _run_scoop_update(scoop: str, name: str) -> Optional[str]:
        """An error text, or None once the app is updated."""
        argv = [scoop, "update", name] + (["--global"] if _is_global(name) else [])
        try:
            done = run_bounded(  # nosec B603
                argv, capture_output=True, text=True, timeout=SCOOP_SECONDS,
                check=False,
            )  # fmt: skip
        except subprocess.TimeoutExpired:
            return _("scoop update timed out")
        except Exception as error:  # pylint: disable=broad-except
            return str(error)
        output = ((done.stdout or "") + (done.stderr or "")).strip()
        if done.returncode != 0 or "ERROR" in output:
            return output[-2000:] or _("scoop update failed")
        return None

    def _apply_windows_upgrade_updates(self, packages: List[Dict], results: Dict):
        """Install the feature update each row names, through the Windows
        Update COM API (no PSWindowsUpdate)."""
        for package in packages:
            package_name = package.get("package_name")
            title = package.get("available_version")
            error = self._install_feature_update(title)
            if error:
                results["failed_packages"].append(
                    {
                        "package_name": package_name,
                        "package_manager": FEATURE_MANAGER,
                        "error": error,
                    }
                )
                continue
            results["updated_packages"].append(
                {
                    "package_name": package_name,
                    "old_version": package.get("current_version"),
                    "new_version": title,
                    "package_manager": FEATURE_MANAGER,
                }
            )
            results["requires_reboot"] = True

    @staticmethod
    def _install_feature_update(title: Optional[str]) -> Optional[str]:
        """An error text, or None once the update is installed."""
        logger.info("Applying Windows feature update: %s", title)
        script = platforms.windows_script(None, title=title, reboot=False)
        argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                "Bypass", "-EncodedCommand", platforms.windows_encoded(script)]  # fmt: skip
        try:
            done = subprocess.run(  # nosec B603
                argv,
                capture_output=True,
                text=True,
                timeout=FEATURE_UPDATE_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return _("Windows upgrade timed out after 2 hours")
        except Exception as error:  # pylint: disable=broad-except
            return str(error)
        if done.returncode == 0:
            return None
        if done.returncode == NOT_OFFERED:
            return _("Windows Update no longer offers this feature update")
        return (done.stderr or done.stdout or "").strip()[-2000:] or _(
            "Windows upgrade failed"
        )

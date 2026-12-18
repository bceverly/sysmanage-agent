# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Removing packages with every package manager the install path knows.

``uninstall_packages`` (and every deployment-plan removal step, which goes
through it) worked only with apt: any other manager failed each package with
"Uninstall not implemented" (ROADMAP 28.16, GAP-A1).  This module builds the
removal command for each manager the install path installs with and runs it
through the privileged runner -- ``sudo -n`` on the unprivileged builds,
whose sudoers files already grant these forms, nothing on the root builds.

apt keeps its own async path in package_operations (it needs the
non-interactive environment); everything else comes here.
"""

import logging
import platform
import shlex
import subprocess  # nosec B404
from typing import Any, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.core.agent_privileges import elevate

logger = logging.getLogger(__name__)

_TIMEOUT = 600

# Names a plan or the UI may use for the same manager.
_ALIASES = {"chocolatey": "choco", "homebrew": "brew", "pkg_delete": "pkg_add"}


def _bsd_command(manager: str, names: List[str], system: str) -> Optional[List[str]]:
    """pkg / pkg_add / pkgin by what the OS actually has."""
    if system == "OpenBSD" and manager in ("pkg", "pkg_add"):
        return ["pkg_delete", *names]
    if system == "NetBSD":
        if manager in ("pkg", "pkgin"):
            return ["pkgin", "-y", "remove", *names]
        if manager == "pkg_add":
            return ["pkg_delete", *names]
        return None
    if system == "FreeBSD" and manager == "pkg":
        return ["pkg", "delete", "-y", "--", *names]
    return None


def _brew_command(names: List[str]) -> Optional[List[str]]:
    """``brew uninstall``, as the Homebrew owner when the agent is root."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations.bsd_macos_repository_operations import (
        brew_command,
    )

    brew = brew_command()
    if brew is None:
        return None
    return [*shlex.split(brew), "uninstall", *names]


# manager -> argv builder for the whole batch (Linux and Windows).
_BATCH = {
    "dnf": lambda names: ["dnf", "remove", "-y", "--", *names],
    "yum": lambda names: ["yum", "remove", "-y", "--", *names],
    "zypper": lambda names: ["zypper", "--non-interactive", "remove", "--", *names],
    "apk": lambda names: ["apk", "del", "--", *names],
    "pacman": lambda names: ["pacman", "-R", "--noconfirm", "--", *names],
    "snap": lambda names: ["snap", "remove", *names],
    "flatpak": lambda names: ["flatpak", "uninstall", "-y", *names],
    "choco": lambda names: ["choco", "uninstall", *names, "-y"],
}


def removal_commands(
    manager: str, names: List[str], system: Optional[str] = None
) -> Optional[List[List[str]]]:
    """The argv(s) that remove ``names`` with ``manager`` (unelevated), or
    None when this host cannot remove packages with that manager.

    One argv for the batch, except winget, which removes one id at a time."""
    system = system or platform.system()
    manager = _ALIASES.get(manager, manager)
    if manager == "winget":
        return [
            ["winget", "uninstall", "--id", name, "--exact", "--silent",
             "--accept-source-agreements", "--disable-interactivity"]
            for name in names
        ]  # fmt: skip
    if manager == "brew":
        command = _brew_command(names)
        return [command] if command else None
    if manager in _BATCH:
        return [_BATCH[manager](names)]
    command = _bsd_command(manager, names, system)
    return [command] if command else None


def _run(argv: List[str], system: str) -> subprocess.CompletedProcess:
    # brew's command already carries its own ``sudo -u owner`` when needed.
    command = argv if argv[0] == "sudo" else elevate(argv, system)
    return subprocess.run(  # nosec B603 # fixed argv, names checked by the caller
        command, capture_output=True, text=True, timeout=_TIMEOUT, check=False
    )


def uninstall(
    manager: str, names: List[str], system: Optional[str] = None
) -> Dict[str, Any]:
    """Remove ``names`` with ``manager``.  ``{"success", "output"|"error"}``.

    Blocking (a package manager can take minutes): call it in a thread."""
    system = system or platform.system()
    commands = removal_commands(manager, names, system)
    if not commands:
        return {
            "success": False,
            "error": _("Cannot remove packages with %s on this host") % manager,
        }
    outputs = []
    for argv in commands:
        try:
            done = _run(argv, system)
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": _("Package removal timed out after %d seconds") % _TIMEOUT,
            }
        except OSError as error:
            return {"success": False, "error": str(error)}
        text = (done.stdout or "") + (done.stderr or "")
        if done.returncode != 0:
            logger.warning("%s exited %d: %s", argv[0], done.returncode, text[-500:])
            return {
                "success": False,
                "error": _("%s failed: %s") % (manager, text.strip()[-2000:]),
                "output": "\n".join(outputs + [text]),
            }
        outputs.append(text)
    return {"success": True, "output": "\n".join(outputs)}

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Whether this host waits for a restart, outside Linux, and why.

Until 2026-12-13 only Linux said so.  Windows reported "reboot required"
when it had any available update -- read from a detector that had collected
none, so never -- macOS the same way, and the BSDs never: x13s showed no
restart while dozens of file replacements waited for one.  Each platform's
own signal is read here instead:

* Windows: the markers Windows itself keeps -- Component Based Servicing's
  ``RebootPending``, Windows Update's ``RebootRequired``, and files queued
  for replacement at boot (``PendingFileRenameOperations``).
* macOS: an update that needs a restart has been DOWNLOADED and staged
  (``/Library/Updates/index.plist`` names products to install), and the last
  ``softwareupdate --list`` this agent read still lists one (remembered here
  by the macOS detector; a check of its own would take a minute and the
  network).  An update that is only offered is not a pending restart, and a
  major upgrade (a new macOS) never is: macbookair showed "reboot required"
  after installing 15.8.4 and restarting, because macOS 27.3 was on offer
  (2026-12-20).
* FreeBSD: the installed kernel (``freebsd-version -k``) is not the running
  one (``uname -r``).
* OpenBSD: ``sysupgrade`` staged ``/bsd.upgrade``, or a ``syspatch`` was
  installed after the last boot.
* NetBSD: ``/netbsd`` was replaced after the last boot.

``pending_reason()`` is the localized reason, or None when no restart waits.
"""

import logging
import os
import platform
import plistlib
import re
import subprocess  # nosec B404
from typing import Callable, Dict, List, Optional

from src.i18n import _

logger = logging.getLogger(__name__)

_macos_restart_titles: List[str] = []
BSD_UPGRADE = "/bsd.upgrade"
SYSPATCH_DIR = "/var/syspatch"
NETBSD_KERNEL = "/netbsd"
MACOS_STAGED_INDEX = "/Library/Updates/index.plist"


def remember_macos_restarts(updates: List[Dict]) -> None:
    """Called by the macOS detector with what ``softwareupdate`` listed."""
    _macos_restart_titles[:] = [
        u.get("package_name") or ""
        for u in updates
        if (u.get("requires_reboot") or u.get("requires_restart"))
        and not u.get("is_major_upgrade")
        and u.get("package_manager") != "macos-upgrade"
    ]


def _run(argv: List[str]) -> str:
    try:
        done = subprocess.run(  # nosec B603
            argv, capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def boot_time() -> Optional[float]:
    """When this BSD booted (``sysctl -n kern.boottime``), as epoch seconds."""
    text = _run(["/sbin/sysctl", "-n", "kern.boottime"])
    # FreeBSD: "{ sec = 1765632000, usec = 0 } ..."; OpenBSD and NetBSD: epoch.
    match = re.search(r"sec\s*=\s*(\d+)", text) or re.match(r"(\d+)", text)
    return float(match.group(1)) if match else None


def _changed_since_boot(path: str, booted: Optional[float]) -> bool:
    try:
        return booted is not None and os.path.getmtime(path) > booted + 60
    except OSError:
        return False


def _windows() -> Optional[str]:
    import winreg  # pylint: disable=import-outside-toplevel,import-error

    machine = winreg.HKEY_LOCAL_MACHINE
    current = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
    for key in (
        current + r"\Component Based Servicing\RebootPending",
        current + r"\WindowsUpdate\Auto Update\RebootRequired",
    ):
        try:
            winreg.CloseKey(winreg.OpenKey(machine, key))
            return _("Installed Windows updates are waiting for a restart")
        except OSError:
            pass
    try:
        with winreg.OpenKey(
            machine, r"SYSTEM\CurrentControlSet\Control\Session Manager"
        ) as session:
            renames, _kind = winreg.QueryValueEx(session, "PendingFileRenameOperations")
        if renames and any(renames):
            return _("Files are waiting to be replaced at the next restart")
    except OSError:
        # No pending renames value (the usual case): nothing waits for a restart.
        return None
    return None


def _macos_staged() -> bool:
    """Whether macOS has an update downloaded and staged for the restart."""
    try:
        with open(MACOS_STAGED_INDEX, "rb") as handle:
            index = plistlib.load(handle)
    # plistlib.InvalidFileException is a ValueError.
    except (OSError, ValueError):
        return False
    if not isinstance(index, dict):
        return False
    return bool(index.get("ProductPaths") or index.get("InstallAtLogout"))


def _macos() -> Optional[str]:
    if not _macos_restart_titles or not _macos_staged():
        return None
    return _("An update that needs a restart is waiting: %s") % ", ".join(
        _macos_restart_titles
    )


def _freebsd() -> Optional[str]:
    installed = _run(["/bin/freebsd-version", "-k"])
    running = platform.release()
    if installed and running and installed != running:
        return _("Kernel %(installed)s is installed; %(running)s is running") % {
            "installed": installed,
            "running": running,
        }
    return None


def _openbsd() -> Optional[str]:
    if os.path.exists(BSD_UPGRADE):
        return _("An upgrade is waiting for a restart")
    booted = boot_time()
    try:
        patches = [os.path.join(SYSPATCH_DIR, n) for n in os.listdir(SYSPATCH_DIR)]
    except OSError:
        patches = []
    if any(_changed_since_boot(p, booted) for p in patches):
        return _("A system patch was installed after the last restart")
    return None


def _netbsd() -> Optional[str]:
    if _changed_since_boot(NETBSD_KERNEL, boot_time()):
        return _("A new kernel was installed after the last restart")
    return None


_CHECKS: Dict[str, Callable[[], Optional[str]]] = {
    "windows": _windows,
    "darwin": _macos,
    "freebsd": _freebsd,
    "openbsd": _openbsd,
    "netbsd": _netbsd,
}


def pending_reason(system: Optional[str] = None) -> Optional[str]:
    """Why this host waits for a restart, or None; never raises."""
    check = _CHECKS.get((system or platform.system()).lower())
    if check is None:
        return None
    try:
        reason = check()
    except Exception:  # pylint: disable=broad-exception-caught
        logger.debug("Could not tell whether a restart is pending", exc_info=True)
        return None
    return reason[:255] if reason else None

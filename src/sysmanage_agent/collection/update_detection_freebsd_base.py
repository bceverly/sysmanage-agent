# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""FreeBSD base-system patches (``freebsd-update``), ROADMAP 28.16 A23.

OpenBSD's base patches were always found (syspatch); FreeBSD's were not: a
host on 14.3-RELEASE-p2 with p4 published looked fully patched, because only
``pkg`` was asked.  Now the update check and the update scan run, through the
privileged runner (``sudo -n`` on the unprivileged package, whose sudoers
grants ``/usr/sbin/freebsd-update *``):

* ``freebsd-update --not-running-from-cron fetch`` -- downloads the patches
  for the running release into /var/db/freebsd-update, exactly what the
  nightly ``freebsd-update cron`` does.  ``--not-running-from-cron`` lets it
  run without a terminal, and ``PAGER=cat`` (kept through sudo by the
  package's ``env_keep``) keeps the file list from waiting on a pager.  A
  patch-level fetch never merges configuration files (only ``upgrade``
  does), so nothing can stop for an editor.
* ``freebsd-update updatesready`` -- exit 0 when fetched patches wait to be
  installed, 2 when there are none: the answer the row is built on.

One row per host (``freebsd-base``): freebsd-update installs a patch level
all or nothing.  Applying it runs ``fetch`` again (so the staged set is
current) and ``install``; a reboot is needed when the installed kernel is no
longer the running one.

Nothing runs while a release upgrade waits for its reboot
(operations/release_upgrade_resume's marker): that upgrade's staged files
live in the same work directory, and a patch fetch would replace them.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess  # nosec B404
from typing import Any, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.core.agent_privileges import run_privileged

logger = logging.getLogger(__name__)

MANAGER = "freebsd-update"
ROW_NAME = "freebsd-base"
FETCH_SECONDS = 1800
INSTALL_SECONDS = 3600
READY = 0
NOTHING_TO_INSTALL = "No updates are available to install"
_TARGET = re.compile(r"updating to\s+(\S+?):", re.IGNORECASE)
_UP_TO_DATE = re.compile(r"No updates needed to update system to\s+(\S+?)\.?\s*$",
                         re.IGNORECASE | re.MULTILINE)  # fmt: skip


def parse_fetch(text: str) -> Dict[str, Any]:
    """``{"target", "files", "kernel"}`` from ``freebsd-update fetch``.

    ``target``: the patch level the fetched files update to (``14.3-RELEASE-
    p4``), or None; ``files``: the paths listed; ``kernel``: whether any of
    them is under /boot (the new patch level needs a reboot)."""
    match = _TARGET.search(text or "")
    files = [line.strip() for line in (text or "").splitlines()
             if line.strip().startswith("/")]  # fmt: skip
    return {
        "target": match.group(1) if match else None,
        "files": files,
        "kernel": any(path.startswith("/boot/") for path in files),
    }


def _env() -> Dict[str, str]:
    return dict(os.environ, PAGER="cat", EDITOR="true", VISUAL="true")


def _run_update(words: List[str], timeout: int) -> subprocess.CompletedProcess:
    return run_privileged(
        [MANAGER, *words],
        "FreeBSD",
        capture_output=True,
        text=True,
        timeout=timeout,
        env=_env(),
    )


def _version(flag: str) -> str:
    """``freebsd-version -u`` (userland) or ``-k`` (installed kernel)."""
    try:
        done = subprocess.run(  # nosec B603 B607
            ["freebsd-version", flag],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return (done.stdout or "").strip() if done.returncode == 0 else ""


def upgrade_pending() -> bool:
    """A release upgrade waits for its reboot (its marker is on disk)."""
    try:
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.operations import release_upgrade_resume as resume

        return os.path.exists(
            resume._path(resume.MARKER_NAME, None)
        )  # pylint: disable=protected-access
    except Exception:  # pylint: disable=broad-except
        return False


class FreeBSDBaseUpdateMixin:
    """Detect and apply FreeBSD base-system patches (``freebsd-update``)."""

    available_updates: List[Dict[str, Any]]

    def _fetch_base_patches(self) -> Optional[Dict[str, Any]]:
        """Run ``fetch``; the parsed listing, or None when it failed."""
        fetched = _run_update(["--not-running-from-cron", "fetch"], FETCH_SECONDS)
        output = (fetched.stdout or "") + (fetched.stderr or "")
        if fetched.returncode != 0:
            logger.warning(
                _("Command failed (%s): %s"),
                "freebsd-update fetch",
                output.strip()[-300:],
            )
            return None
        return parse_fetch(output)

    def _detect_freebsd_base_updates(self) -> None:
        """Add a ``freebsd-base`` row when base-system patches are waiting."""
        if upgrade_pending():
            logger.info("A release upgrade awaits its reboot; base patches not checked")
            return
        try:
            listing = self._fetch_base_patches()
            if listing is None:
                return
            ready = _run_update(["updatesready"], 60)
        except (OSError, subprocess.SubprocessError) as error:
            logger.warning(_("FreeBSD base-system patch check failed: %s"), error)
            return
        if ready.returncode != READY:
            logger.debug("No FreeBSD base-system patches waiting")
            return
        self.available_updates.append(
            {
                "package_name": ROW_NAME,
                "current_version": _version("-u") or "unknown",
                "available_version": listing["target"] or _("pending patches"),
                "package_manager": MANAGER,
                # freebsd-update mixes security advisories and errata notices
                # and names neither; the server classifies, as for syspatch.
                "is_security_update": False,
                "is_system_update": True,
                "requires_reboot": listing["kernel"],
                "update_size_bytes": None,
                "source": "FreeBSD base system",
                "repository": MANAGER,
            }
        )

    def _apply_freebsd_base_updates(self, packages: List[Dict], results: Dict) -> None:
        """``fetch`` then ``install``; every requested row shares the outcome."""
        error = self._install_base_patches()
        for package in packages:
            name = package.get("package_name") or package.get("name") or ROW_NAME
            if error:
                results["failed_packages"].append(
                    {"package_name": name, "package_manager": MANAGER, "error": error}
                )
                continue
            results["updated_packages"].append(
                {
                    "package_name": name,
                    "old_version": package.get("current_version"),
                    "new_version": package.get("available_version"),
                    "package_manager": MANAGER,
                }
            )
        if not error and _version("-k") != _running_release():
            results["requires_reboot"] = True

    def _install_base_patches(self) -> Optional[str]:
        """An error text, or None once the patches are installed."""
        if upgrade_pending():
            return _(
                "A release upgrade is waiting for its reboot; "
                "base-system patches are installed after it finishes"
            )
        try:
            if self._fetch_base_patches() is None:
                return _("freebsd-update could not fetch the base-system patches")
            done = _run_update(["--not-running-from-cron", "install"], INSTALL_SECONDS)
        except subprocess.TimeoutExpired:
            return _("freebsd-update timed out")
        except (OSError, subprocess.SubprocessError) as error:
            return str(error)
        output = ((done.stdout or "") + (done.stderr or "")).strip()
        if done.returncode == 0 or NOTHING_TO_INSTALL in output:
            return None
        return output[-2000:] or _("freebsd-update install failed")


def _running_release() -> str:
    """The running kernel's release (``freebsd-version -r``)."""
    return _version("-r")

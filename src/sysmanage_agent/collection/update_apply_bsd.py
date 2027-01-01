#!/usr/bin/env python3
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Applying BSD updates for the SysManage agent: FreeBSD ``pkg`` in batches,
FreeBSD and OpenBSD release upgrades, OpenBSD syspatch, and installing
single packages with pkg, pkg_add and pkgin.  Split from
update_detection_bsd.py (detection stays there), 2026-12-31.
"""

from __future__ import annotations

import logging
import os
import platform
import shutil
import subprocess  # nosec B404
from typing import Any, Dict, List

from src.i18n import _
from src.sysmanage_agent.core.agent_privileges import elevate, run_privileged

from . import release_targets

logger = logging.getLogger(__name__)

# FreeBSD updates go PKG_BATCH packages to a ``pkg upgrade``, each with up to
# PKG_BATCH_TIMEOUT seconds (a batch that pulls in a compiler or a browser
# can take many minutes on a slow mirror).
PKG_BATCH = 25
PKG_BATCH_TIMEOUT = 30 * 60

# A release upgrade runs for hours (system_control.RELEASE_UPGRADE_TIMEOUT).
FREEBSD_UPGRADE_TIMEOUT = 6 * 60 * 60


class BSDUpdateApplyMixin:
    """Applies and installs BSD updates; mixed into BSDUpdateDetector."""

    def _apply_pkg_updates(self, packages: List[Dict], results: Dict):
        """Apply pkg updates (FreeBSD), PKG_BATCH packages per ``pkg upgrade``.

        One command for the whole selection (326 packages on the lab's
        FreeBSD desktop, 2026-12-31) ran into its 300-second limit and was
        killed part-way, leaving the host half upgraded and every package
        reported failed.  In batches each command is short, a batch that fails
        or times out costs only its own packages, and the rest still go on."""
        for start in range(0, len(packages), PKG_BATCH):
            self._apply_pkg_batch(packages[start : start + PKG_BATCH], results)

    def _apply_pkg_batch(self, packages: List[Dict], results: Dict):
        """One ``pkg upgrade`` of ``packages``; each recorded by its result."""
        package_names = [p["package_name"] for p in packages]

        try:
            result = run_privileged(
                ["pkg", "upgrade", "-y"] + package_names,
                "FreeBSD",
                capture_output=True,
                text=True,
                timeout=PKG_BATCH_TIMEOUT,
                check=False,
            )

            if result.returncode == 0:
                for package in packages:
                    results["updated_packages"].append(
                        {
                            "package_name": package["package_name"],
                            "old_version": package.get("current_version"),
                            "new_version": package.get("available_version"),
                            "package_manager": "pkg",
                        }
                    )
            else:
                for package in packages:
                    results["failed_packages"].append(
                        {
                            "package_name": package["package_name"],
                            "package_manager": "pkg",
                            "error": result.stderr,
                        }
                    )

        except Exception as error:
            logger.exception(_("Failed to apply pkg updates: %s"), str(error))
            for package in packages:
                results["failed_packages"].append(
                    {
                        "package_name": package["package_name"],
                        "package_manager": "pkg",
                        "error": str(error),
                    }
                )

    def _apply_openbsd_upgrade_updates(self, packages: List[Dict], results: Dict):
        """Apply OpenBSD version upgrades using sysupgrade."""
        for package in packages:
            package_name = package.get("package_name")
            logger.info("Applying OpenBSD upgrade: %s", package_name)

            try:
                # Run sysupgrade
                upgrade_cmd = ["sysupgrade"]
                logger.info(
                    "Running OpenBSD sysupgrade command: %s", " ".join(upgrade_cmd)
                )

                result = subprocess.run(  # nosec B603, B607
                    upgrade_cmd,
                    capture_output=True,
                    text=True,
                    timeout=1800,  # 30 minutes timeout
                    check=False,
                )

                if result.returncode == 0:
                    logger.info(
                        "Successfully applied OpenBSD upgrade: %s", package_name
                    )
                    results["updated_packages"].append(
                        {
                            "package_name": package_name,
                            "old_version": package.get("current_version"),
                            "new_version": package.get("available_version"),
                            "package_manager": "openbsd-upgrade",
                        }
                    )
                    results["requires_reboot"] = True
                else:
                    error_msg = (
                        result.stderr.strip()
                        if result.stderr
                        else _("OpenBSD upgrade failed")
                    )
                    results["failed_packages"].append(
                        {
                            "package_name": package_name,
                            "package_manager": "openbsd-upgrade",
                            "error": error_msg,
                        }
                    )

            except subprocess.TimeoutExpired:
                results["failed_packages"].append(
                    {
                        "package_name": package_name,
                        "package_manager": "openbsd-upgrade",
                        "error": _("OpenBSD upgrade timed out after 30 minutes"),
                    }
                )
            except Exception as error:
                results["failed_packages"].append(
                    {
                        "package_name": package_name,
                        "package_manager": "openbsd-upgrade",
                        "error": str(error),
                    }
                )

    def _run_freebsd_upgrade_command(
        self, package: Dict
    ) -> subprocess.CompletedProcess:
        """Run the release upgrade a ``freebsd-upgrade`` row names, the way
        ``os_release_upgrade`` runs it (operations/release_upgrade): patch,
        ``-r <target>-RELEASE upgrade`` answered without a terminal, the
        kernel installed and a reboot, with the userland finished after it
        (the marker written here says so).  It used to run ``freebsd-update
        upgrade -r RELEASE`` -- the literal word -- unprivileged and waiting
        on a prompt (GAP-A8)."""
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.operations import release_upgrade
        from src.sysmanage_agent.operations import release_upgrade_resume

        target = release_targets.target_of(package.get("available_version"))
        ident = {"system": "FreeBSD", "family": "", "id": "", "id_like": "",
                 "codename": "", "version": ""}  # fmt: skip
        _method, command, error = release_upgrade.command_for(
            release_upgrade.FREEBSD, target, ident
        )
        if command is None:
            return subprocess.CompletedProcess([], 1, "", error or "")
        logger.info("Running FreeBSD release upgrade to %s", target)
        release_upgrade_resume.write_marker(
            release_upgrade.freebsd_release(target or ""), None
        )
        done = subprocess.run(  # nosec B602 # built from a validated version
            command,
            shell=True,  # nosemgrep: python.lang.security.audit.subprocess-shell-true.subprocess-shell-true -- release_upgrade.command_for builds it from a validated version, no user text
            capture_output=True,
            text=True,
            timeout=FREEBSD_UPGRADE_TIMEOUT,
            check=False,
        )
        if done.returncode != 0:
            release_upgrade_resume.clear_marker()
        return done

    def _record_freebsd_upgrade_success(
        self, package: Dict, package_name: str, results: Dict
    ):
        """Record a successful FreeBSD upgrade.

        Args:
            package: The package dict with version info.
            package_name: Name of the package.
            results: Results dict to update.
        """
        logger.info("Successfully applied FreeBSD upgrade: %s", package_name)
        results["updated_packages"].append(
            {
                "package_name": package_name,
                "old_version": package.get("current_version"),
                "new_version": package.get("available_version"),
                "package_manager": "freebsd-upgrade",
            }
        )
        results["requires_reboot"] = True

    def _record_freebsd_upgrade_failure(
        self, package_name: str, error_msg: str, results: Dict
    ):
        """Record a failed FreeBSD upgrade.

        Args:
            package_name: Name of the package.
            error_msg: Error message to record.
            results: Results dict to update.
        """
        results["failed_packages"].append(
            {
                "package_name": package_name,
                "package_manager": "freebsd-upgrade",
                "error": error_msg,
            }
        )

    def _apply_single_freebsd_upgrade(self, package: Dict, results: Dict):
        """Apply a single FreeBSD release-upgrade row.

        Args:
            package: Package dict with upgrade info.
            results: Results dict to populate.
        """
        package_name = str(package.get("package_name") or "")
        logger.info("Applying FreeBSD upgrade: %s", package_name)

        try:
            result = self._run_freebsd_upgrade_command(package)
            if result.returncode == 0:
                self._record_freebsd_upgrade_success(package, package_name, results)
                return
            error_msg = (result.stderr or "").strip()[-2000:] or _(
                "FreeBSD upgrade failed"
            )
            self._record_freebsd_upgrade_failure(package_name, error_msg, results)

        except subprocess.TimeoutExpired:
            self._record_freebsd_upgrade_failure(
                package_name, _("FreeBSD upgrade timed out"), results
            )
        except Exception as error:
            self._record_freebsd_upgrade_failure(package_name, str(error), results)

    def _apply_freebsd_upgrade_updates(self, packages: List[Dict], results: Dict):
        """Apply FreeBSD version upgrades using freebsd-update."""
        for package in packages:
            self._apply_single_freebsd_upgrade(package, results)

    # OS-Level System Update Detection Methods

    def _install_with_pkg(self, package_name: str) -> Dict[str, Any]:
        """Install package using pkg package manager (BSD systems)."""
        if platform.system() == "NetBSD":
            # NetBSD has no FreeBSD pkg (GAP-A4): pkgin, else pkg_add.
            return self._install_with_pkg_add(package_name)
        try:
            # OpenBSD uses pkg_add, FreeBSD uses pkg
            if platform.system() == "OpenBSD" and self._openbsd_pkg_installed(
                package_name
            ):
                # "pkg_add <name>" on an installed package is an UPGRADE, and
                # one whose libraries the rest of the system does not have yet
                # fails ("Can't install clamav-1.5.4 because of libraries",
                # t480, 2026-09-30).  Installing means "make sure it is there";
                # upgrading the system is not this call's business.
                return {
                    "success": True,
                    "version": "unknown",
                    "output": f"{package_name} is already installed",
                }
            if platform.system() == "OpenBSD":
                cmd = elevate(["pkg_add", package_name], "OpenBSD")  # doas -n
            else:
                cmd = elevate(["pkg", "install", "-y", "--", package_name], "FreeBSD")

            result = subprocess.run(  # nosec B603, B607
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
                check=True,
            )

            return {"success": True, "version": "unknown", "output": result.stdout}

        except subprocess.CalledProcessError as error:
            return {
                "success": False,
                "error": f"Failed to install {package_name}: {error.stderr or error.stdout}",
            }

    def _install_with_pkg_add(self, package_name: str) -> Dict[str, Any]:
        """``pkg_add``: OpenBSD's installer; on NetBSD pkgin when it is
        installed (it resolves dependencies from the configured repository),
        otherwise pkg_add with PKG_PATH as the host has it set."""
        if platform.system() != "NetBSD":
            return self._install_with_pkg(package_name)
        if shutil.which("pkgin") or os.path.exists("/usr/pkg/bin/pkgin"):
            return self._install_with_pkgin(package_name)
        try:
            result = subprocess.run(  # nosec B603, B607
                elevate(["pkg_add", package_name], "NetBSD"),
                capture_output=True,
                text=True,
                timeout=300,
                check=True,
            )
            return {"success": True, "version": "unknown", "output": result.stdout}
        except subprocess.CalledProcessError as error:
            return {
                "success": False,
                "error": f"Failed to install {package_name}: {error.stderr or error.stdout}",
            }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": f"Installation of {package_name} timed out after 300 seconds",
            }

    @staticmethod
    def _openbsd_pkg_installed(package_name: str) -> bool:
        """Whether any version of ``package_name`` is installed (pkg_info -e)."""
        try:
            result = subprocess.run(  # nosec B603, B607
                ["pkg_info", "-e", f"{package_name}-*"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0

    def _install_with_pkgin(self, package_name: str) -> Dict[str, Any]:
        """Install package using pkgin package manager (NetBSD)."""
        try:
            cmd = elevate(["pkgin", "-y", "install", package_name], "NetBSD")

            result = subprocess.run(  # nosec B603, B607
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
                check=True,
            )

            return {"success": True, "version": "unknown", "output": result.stdout}

        except subprocess.CalledProcessError as error:
            return {
                "success": False,
                "error": f"Failed to install {package_name}: {error.stderr or error.stdout}",
            }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": f"Installation of {package_name} timed out after 300 seconds",
            }

    def _apply_syspatch_updates(self, packages: List[Dict], results: Dict):
        """Apply OpenBSD syspatch updates."""
        logger.info("Applying OpenBSD syspatch updates")

        try:
            # syspatch applies all available patches when run without arguments
            # We can't selectively apply individual patches
            result = subprocess.run(  # nosec B603, B607
                ["syspatch"],
                capture_output=True,
                text=True,
                timeout=600,  # 10 minutes timeout
                check=False,
            )

            if result.returncode == 0:
                logger.info("Successfully applied syspatch updates")
                # Mark all requested patches as updated
                for package in packages:
                    results["updated_packages"].append(
                        {
                            "package_name": package["package_name"],
                            "old_version": package.get("current_version"),
                            "new_version": package.get("available_version"),
                            "package_manager": "syspatch",
                        }
                    )
                results["requires_reboot"] = True
            else:
                error_msg = (
                    result.stderr.strip()
                    if result.stderr
                    else _("syspatch command failed")
                )
                logger.error(_("Failed to apply syspatch updates: %s"), error_msg)
                for package in packages:
                    results["failed_packages"].append(
                        {
                            "package_name": package["package_name"],
                            "package_manager": "syspatch",
                            "error": error_msg,
                        }
                    )

        except subprocess.TimeoutExpired:
            logger.exception(_("syspatch command timed out"))
            for package in packages:
                results["failed_packages"].append(
                    {
                        "package_name": package["package_name"],
                        "package_manager": "syspatch",
                        "error": _("syspatch timed out after 10 minutes"),
                    }
                )
        except Exception as error:
            logger.exception(_("Failed to apply syspatch updates: %s"), str(error))
            for package in packages:
                results["failed_packages"].append(
                    {
                        "package_name": package["package_name"],
                        "package_manager": "syspatch",
                        "error": str(error),
                    }
                )

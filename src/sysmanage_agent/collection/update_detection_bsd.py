#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Update Detection Module for SysManage Agent

This module provides comprehensive update detection across multiple platforms:

OS-Level System Updates:
- Linux: System/kernel updates via distribution-specific mechanisms
- macOS: System updates via Software Update (softwareupdate)
- Windows: Windows Updates via PowerShell/WU API (all updates from Windows Update)
- OpenBSD: System patches via syspatch
- FreeBSD: Base-system patches via freebsd-update

Package Manager Updates:
- Linux: apt, snap, flatpak, yum/dnf, pacman, zypper
- macOS: Mac App Store, Homebrew, MacPorts
- Windows: Microsoft Store, winget, Chocolatey
- BSD: pkg, ports

Detects available updates for both system components and installed packages,
providing detailed metadata including current version, available version,
security status, and update size.
"""

from __future__ import annotations

import logging
import platform
import re
import subprocess  # nosec B404
import urllib.request
from typing import Any, Dict, List

# Platform-specific imports
try:
    import pwd  # Unix/macOS only  # pylint: disable=unused-import  # pwd used in other platform modules
except ImportError:
    pwd = None  # Windows

from src.i18n import _
from src.sysmanage_agent.core.agent_privileges import run_privileged

logger = logging.getLogger(__name__)

from . import package_holds  # pylint: disable=wrong-import-position
from . import release_targets  # pylint: disable=wrong-import-position
from .update_apply_bsd import (  # pylint: disable=wrong-import-position
    BSDUpdateApplyMixin,
)
from .update_detection_base import (  # pylint: disable=wrong-import-position
    UpdateDetectorBase,
)
from .update_detection_freebsd_base import (  # pylint: disable=wrong-import-position
    FreeBSDBaseUpdateMixin,
)
from .update_detection_openbsd_pkg import (  # pylint: disable=wrong-import-position
    OpenBSDPackageUpdateMixin,
)
from .update_detection_pkgin import (  # pylint: disable=wrong-import-position
    PkginUpdateMixin,
)

logger = logging.getLogger(__name__)


def _release_tuple(version: str) -> tuple:
    """``"8.0"`` -> ``(8, 0)``; anything unparseable sorts lowest."""
    try:
        return tuple(int(part) for part in version.split("."))
    except ValueError:
        return ()


class BSDUpdateDetector(
    BSDUpdateApplyMixin,
    PkginUpdateMixin,
    OpenBSDPackageUpdateMixin,
    FreeBSDBaseUpdateMixin,
    UpdateDetectorBase,
):
    """BSD-specific update detection methods."""

    @staticmethod
    def _refresh_pkg_catalog():
        """``pkg update -q``; a failure or a timeout keeps the last catalog.

        A refresh timeout used to end detection (the same defect pkgin had on
        production netbsd, 2026-12-18), and that report said the repository
        offered nothing -- which the vulnerability scan now reads as "no fix
        is installable yet"."""
        try:
            refresh = run_privileged(
                ["pkg", "update", "-q"],
                "FreeBSD",
                capture_output=True,
                text=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired as error:
            logger.warning(_("Command failed (%s): %s"), "pkg update -q", str(error))
            return
        if refresh.returncode != 0:
            logger.warning(
                _("Command failed (%s): %s"),
                "pkg update -q",
                (refresh.stderr or "").strip()[-300:],
            )

    def _detect_pkg_updates(self):
        """Detect updates from FreeBSD/OpenBSD pkg."""
        try:
            logger.debug("Detecting pkg updates")

            # Refresh the catalog as root (sudo -n on the unprivileged
            # package): unprivileged it could not write /var/db/pkg/repos, the
            # failure was ignored and every scan compared against a stale
            # catalog (ROADMAP 28.16, A6).
            self._refresh_pkg_catalog()

            # ``-R`` compares against the REMOTE repository catalog that
            # ``pkg update`` just refreshed. Without it, pkg compares against
            # the ports INDEX instead -- and on a host with no ports tree it
            # fetches that index over the network. Measured on FreeBSD 14.4 on
            # 2026-09-21: over 400 SECONDS without -R, 6 seconds with it.
            #
            # The 30s timeout below therefore fired every single time, the
            # exception was logged, and the host reported ZERO available
            # updates while 28 packages were actually out of date. Silently
            # up-to-date is the worst possible wrong answer for an update
            # detector.
            #
            # That -R was the intent all along is provable from the parser
            # underneath: it matches "remote has X", which ONLY the -R form
            # emits. The INDEX form says "index has X", so even a run that
            # completed would have matched nothing.
            result = subprocess.run(  # nosec B603, B607
                ["pkg", "version", "-vRl", "<"],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )

            if result.returncode == 0 and result.stdout.strip():
                locked = package_holds.pkg_locked()
                for line in result.stdout.strip().split("\n"):
                    # Parse format: package-version < needs updating (remote has version)
                    match = re.match(
                        r"^([^-]+(?:-\D[^-]*)*)-([^\s]+)\s+<\s+.*remote has ([^\)]+)",  # NOSONAR
                        line,
                    )
                    if match:
                        update = {
                            "package_name": match.group(1),
                            "current_version": match.group(2),
                            "available_version": match.group(3),
                            "package_manager": "pkg",
                            "is_security_update": False,
                            "is_system_update": False,
                            "held": package_holds.is_held(match.group(1), locked),
                        }
                        self.available_updates.append(update)

        except Exception as error:
            logger.exception(_("Failed to detect pkg updates: %s"), str(error))

    # Helper methods

    def _detect_openbsd_system_updates(self):
        """Detect OpenBSD system updates using syspatch."""
        try:
            logger.debug("Detecting OpenBSD system updates")

            # Check available syspatches
            result = subprocess.run(  # nosec B603, B607
                ["syspatch", "-c"],  # -c for check only
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )

            if result.returncode == 0:
                patches = [
                    p.strip() for p in result.stdout.strip().split("\n") if p.strip()
                ]

                if patches:
                    # Report ONE update per erratum, keyed by the syspatch patch id
                    # (e.g. "001_xmss").  syspatch still applies them all-or-nothing,
                    # but per-erratum rows let the advisory engine (Phase 14.1a) map
                    # each pending patch to its OpenBSD errata advisory.
                    for patch in patches:
                        self.available_updates.append(
                            {
                                "package_name": patch,
                                "current_version": "not installed",
                                "available_version": patch,
                                "package_manager": "syspatch",
                                # NOT a security claim: `syspatch -c` lists ids
                                # only, and about half of OpenBSD errata are
                                # reliability fixes. The server classifies each
                                # from the errata catalog (2026-09-24).
                                "is_security_update": False,
                                "is_system_update": True,  # base-system patches
                                "requires_reboot": True,  # most syspatches require reboot
                                "update_size_bytes": None,  # not available from syspatch -c
                                "source": "OpenBSD base system",
                                "repository": "syspatch",
                            }
                        )

                    logger.debug(
                        "Found %d OpenBSD system patches (one update each)",
                        len(patches),
                    )

            elif result.returncode == 1:
                # syspatch returns 1 when no patches are available
                logger.debug("No OpenBSD system patches available")
            else:
                logger.warning(
                    _("syspatch command failed with exit code %d"), result.returncode
                )
                if result.stderr:
                    logger.warning(_("syspatch stderr: %s"), result.stderr)

        except subprocess.TimeoutExpired:
            logger.warning(_("OpenBSD system update detection timed out"))
        except FileNotFoundError:
            logger.debug("syspatch not available on this system")
        except Exception as error:
            logger.exception(
                _("Failed to detect OpenBSD system updates: %s"), str(error)
            )

    def _detect_openbsd_version_upgrades(self):
        """Detect OpenBSD version upgrades by checking openbsd.org."""
        logger.info("=== Starting OpenBSD version upgrade detection ===")
        try:
            # Get current version
            logger.debug("Getting current OpenBSD version with uname -r")
            version_result = subprocess.run(  # nosec B603, B607
                ["uname", "-r"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if version_result.returncode != 0:
                logger.warning(_("Failed to get current OpenBSD version"))
                return

            current_version = version_result.stdout.strip()
            logger.info("Current OpenBSD version: %s", current_version)

            # Fetch the OpenBSD homepage to find the current release
            try:
                logger.debug("Fetching https://www.openbsd.org/ to check for updates")
                # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
                with urllib.request.urlopen(
                    "https://www.openbsd.org/", timeout=10
                ) as response:  # nosec B310 # hardcoded HTTPS URL to openbsd.org
                    html_content = response.read().decode("utf-8")

                logger.debug("Successfully fetched OpenBSD website, parsing version")
                # The page says "The current release is <a ...>OpenBSD 8.0</a>";
                # fall back to its first "OpenBSD X.Y" if that wording changes.
                match = re.search(
                    r"current release is\s*(?:<[^>]*>\s*)*OpenBSD\s+(\d+\.\d+)",
                    html_content,
                    re.IGNORECASE,
                ) or re.search(r"OpenBSD\s+(\d+\.\d+)", html_content)
                if match:
                    latest_version = match.group(1)
                    logger.info(
                        "Latest OpenBSD version from website: %s", latest_version
                    )

                    # Only ever offer a NEWER release: a page that mentions an
                    # older one first must not suggest a "downgrade".
                    newer = _release_tuple(latest_version) > _release_tuple(
                        current_version
                    )
                    release_targets.save({
                        "method": release_targets.OPENBSD, "current": current_version,
                        "targets": [latest_version] if newer else [],
                    })  # fmt: skip
                    if newer:
                        logger.info(
                            "OpenBSD upgrade available: %s -> %s",
                            current_version,
                            latest_version,
                        )
                        self.available_updates.append(
                            {
                                "package_name": "OpenBSD Release Upgrade",
                                "current_version": current_version,
                                "available_version": latest_version,
                                "package_manager": "openbsd-upgrade",
                                "is_security_update": True,  # Always security for OS upgrades
                                "is_system_update": True,
                                "update_size": 500000000,  # ~500MB estimate
                                "repository": "openbsd-release",
                                "requires_reboot": True,
                            }
                        )
                        logger.info("Added OpenBSD upgrade to available_updates list")
                    else:
                        logger.info("OpenBSD is up to date: %s", current_version)
                else:
                    logger.warning(_("Could not parse OpenBSD version from website"))

            except Exception as fetch_error:
                logger.warning(
                    _("Failed to check OpenBSD website for updates: %s"),
                    str(fetch_error),
                )

        except Exception as error:
            logger.exception(
                _("Failed to detect OpenBSD version upgrades: %s"), str(error)
            )

        logger.info("=== Finished OpenBSD version upgrade detection ===")

    def _detect_freebsd_version_upgrades(self):
        """Detect FreeBSD release upgrades from the release index.

        It once ran ``freebsd-update upgrade -r RELEASE`` here -- a literal
        placeholder, interactive, and not a query (it stages a whole release
        in /var/db/freebsd-update), so a detector must never run it.  The
        newer ``N.M-RELEASE`` directories on download.freebsd.org are read
        instead (collection/release_targets): no command runs on the host,
        and the newest becomes a ``freebsd-upgrade`` row while every newer
        release fills the server's target picker.
        """
        self.available_updates.extend(release_targets.refresh("FreeBSD"))

    def _detect_netbsd_version_upgrades(self):
        """NetBSD's newer releases (cdn.netbsd.org), for the target picker;
        the server has no row name for a NetBSD release upgrade yet."""
        self.available_updates.extend(release_targets.refresh("NetBSD"))

    def detect_updates(self):
        """Detect all updates from BSD sources."""
        logger.info("=== BSD detect_updates called ===")

        # OpenBSD-specific detection
        if platform.system() == "OpenBSD":
            logger.info("Calling _detect_openbsd_system_updates")
            self._detect_openbsd_system_updates()

            logger.info("Calling _detect_openbsd_version_upgrades")
            self._detect_openbsd_version_upgrades()
            self._detect_openbsd_pkg_updates()

        # FreeBSD-specific detection
        if platform.system() == "FreeBSD":
            logger.info("Calling _detect_freebsd_version_upgrades")
            self._detect_freebsd_version_upgrades()
            self._detect_freebsd_base_updates()
        if platform.system() == "NetBSD":
            self._detect_netbsd_version_upgrades()

        # Package managers
        logger.info("Detecting package managers")
        managers = self._detect_package_managers()
        if "pkg" in managers:
            self._detect_pkg_updates()
        if "pkgin" in managers:
            self._detect_pkgin_updates()

        logger.info(
            "=== BSD detect_updates finished, total updates: %d ===",
            len(self.available_updates),
        )

    def _collect_packages_to_update(
        self,
        package_names: List[str] = None,
        package_managers: List[str] = None,
        packages: List[Dict] = None,
    ) -> List[Dict]:
        """Normalize package input from old or new calling conventions.

        Args:
            package_names: (deprecated) List of package names to update.
            package_managers: (deprecated) List of package managers for each package.
            packages: List of package dicts with 'name' and 'package_manager'.

        Returns:
            List of normalized package dicts, or empty list if no input provided.
        """
        if packages:
            logger.info(
                "Applying updates for %d packages: %s",
                len(packages),
                ", ".join([pkg.get("name", "unknown") for pkg in packages]),
            )
            return packages

        if package_names:
            logger.info(
                "Applying updates for %d packages: %s",
                len(package_names),
                ", ".join(package_names),
            )
            packages_to_update = []
            for i, package_name in enumerate(package_names):
                pkg_manager = (
                    package_managers[i]
                    if package_managers and i < len(package_managers)
                    else "unknown"
                )
                packages_to_update.append(
                    {
                        "name": package_name,
                        "package_manager": pkg_manager,
                    }
                )
            return packages_to_update

        return []

    def _find_matching_update(self, package_name: str, pkg_manager: str) -> Dict | None:
        """Find a matching update from available_updates.

        Args:
            package_name: Name of the package to find.
            pkg_manager: Package manager to match.

        Returns:
            The matching update dict, or None if not found.
        """
        for update in self.available_updates:
            if (
                update.get("package_name") == package_name
                and update.get("package_manager") == pkg_manager
            ):
                return update
        return None

    def _enrich_package_info(self, pkg: Dict) -> Dict:
        """Enrich a package dict with available update info.

        Args:
            pkg: Package dict with name and package_manager.

        Returns:
            Enriched package dict with merged update info.
        """
        package_info = pkg.copy()
        package_name = pkg.get("name")
        pkg_manager = pkg.get("package_manager", "unknown")

        matching_update = self._find_matching_update(package_name, pkg_manager)
        if matching_update:
            for key, value in matching_update.items():
                if key not in package_info:
                    package_info[key] = value

        if "package_name" not in package_info and "name" in package_info:
            package_info["package_name"] = package_info["name"]

        return package_info

    def _collect_packages_by_manager(
        self, packages_to_update: List[Dict]
    ) -> Dict[str, List[Dict]]:
        """Group packages by their package manager and merge with available update info.

        Args:
            packages_to_update: List of normalized package dicts.

        Returns:
            Dict mapping package manager names to lists of enriched package dicts.
        """
        packages_by_manager: Dict[str, List[Dict]] = {}

        for pkg in packages_to_update:
            pkg_manager = pkg.get("package_manager", "unknown")
            if pkg_manager not in packages_by_manager:
                packages_by_manager[pkg_manager] = []

            package_info = self._enrich_package_info(pkg)
            packages_by_manager[pkg_manager].append(package_info)

        return packages_by_manager

    def _process_bsd_manager_updates(
        self, pkg_manager: str, pkg_list: List[Dict], results: Dict
    ):
        """Dispatch update application to the correct BSD package manager handler.

        Args:
            pkg_manager: The name of the package manager.
            pkg_list: List of packages to update via this manager.
            results: The results dict to populate with outcomes.
        """
        if pkg_manager == "pkg":
            self._apply_pkg_updates(pkg_list, results)
        elif pkg_manager == "syspatch":
            self._apply_syspatch_updates(pkg_list, results)
        elif pkg_manager == "pkgin":
            self._apply_pkgin_updates(pkg_list, results)
        elif pkg_manager == "pkg_add":
            self._apply_pkg_add_updates(pkg_list, results)
        elif pkg_manager == "openbsd-upgrade":
            self._apply_openbsd_upgrade_updates(pkg_list, results)
        elif pkg_manager == "freebsd-upgrade":
            self._apply_freebsd_upgrade_updates(pkg_list, results)
        elif pkg_manager == "freebsd-update":
            self._apply_freebsd_base_updates(pkg_list, results)
        else:
            logger.warning(_("Unsupported package manager: %s"), pkg_manager)
            for package in pkg_list:
                results["failed_packages"].append(
                    {
                        "package_name": package["package_name"],
                        "package_manager": pkg_manager,
                        "error": f"Unsupported package manager: {pkg_manager}",
                    }
                )

    def apply_updates(
        self,
        package_names: List[str] = None,
        package_managers: List[str] = None,
        packages: List[Dict] = None,
    ) -> Dict[str, Any]:
        """
        Apply updates for specified packages.

        Args:
            package_names: (deprecated) List of package names to update
            package_managers: (deprecated) List of package managers corresponding to each package
            packages: List of package dicts with 'name', 'package_manager', and optional 'bundle_id'

        Returns:
            Dict containing update results with updated and failed packages
        """
        results = {
            "updated_packages": [],
            "failed_packages": [],
            "requires_reboot": False,
            "timestamp": "",
        }

        try:
            packages_to_update = self._collect_packages_to_update(
                package_names, package_managers, packages
            )
            if not packages_to_update:
                return results

            packages_by_manager = self._collect_packages_by_manager(packages_to_update)

            for pkg_manager, pkg_list in packages_by_manager.items():
                logger.info("Applying %d updates using %s", len(pkg_list), pkg_manager)
                self._process_bsd_manager_updates(pkg_manager, pkg_list, results)

            logger.info(
                "Update process completed: %d updated, %d failed",
                len(results["updated_packages"]),
                len(results["failed_packages"]),
            )

            return results

        except Exception as error:
            logger.exception(_("Failed to apply updates: %s"), str(error))
            results["failed_packages"].append(
                {
                    "package_name": "all",
                    "package_manager": "unknown",
                    "error": str(error),
                }
            )
            return results

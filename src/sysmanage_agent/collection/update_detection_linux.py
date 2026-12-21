#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Linux Update Detection Module

This module coordinates Linux update detection across package managers and system updates.
Implementation details are delegated to specialized helper modules.
"""

import logging
import subprocess  # nosec B404
from typing import Any, Dict, List, Optional

from src.sysmanage_agent.core import root_helper
from src.sysmanage_agent.core.agent_privileges import elevate
from src.i18n import _

from . import distro_family, package_holds, release_targets
from .linux_system_update_detectors import LinuxSystemUpdateDetector
from .linux_update_applicators import LinuxUpdateApplicator
from .linux_update_detectors import LinuxUpdateDetector as LinuxPkgDetector
from .update_detection_base import UpdateDetectorBase

# The root helper's own limit for one snap install is 1800 seconds.
SNAP_TIMEOUT = 1860

logger = logging.getLogger(__name__)


class LinuxUpdateDetector(UpdateDetectorBase):
    """Linux-specific update detection with delegation to specialized helpers."""

    def __init__(self):
        super().__init__()
        # Initialize helper classes
        self.pkg_detector = LinuxPkgDetector(self._is_system_package_linux)
        self.sys_detector = LinuxSystemUpdateDetector()
        self.applicator = LinuxUpdateApplicator()

    # ========== Package Manager Update Detection (Delegated) ==========

    def _detect_apt_updates(self):
        """Detect updates from apt/dpkg (Debian/Ubuntu)."""
        updates = self.pkg_detector.detect_apt_updates()
        package_holds.mark(updates, package_holds.apt_held())
        # Enhance with APT-specific metadata
        for update in updates:
            update["is_security_update"] = self._is_apt_security_update(
                update["package_name"]
            )
            update["update_size"] = self._get_apt_update_size(update["package_name"])
        self.available_updates.extend(updates)

    def _detect_snap_updates(self):
        """Detect updates from Snap."""
        self.available_updates.extend(self.pkg_detector.detect_snap_updates())

    def _detect_flatpak_updates(self):
        """Detect updates from Flatpak."""
        self.available_updates.extend(self.pkg_detector.detect_flatpak_updates())

    def _detect_dnf_updates(self):
        """Detect updates from DNF."""
        updates = self.pkg_detector.detect_dnf_updates()
        # Enhance with DNF-specific metadata
        for update in updates:
            update["is_security_update"] = self._is_dnf_security_update(
                update["package_name"]
            )
        self.available_updates.extend(updates)

    def _detect_zypper_updates(self):
        """Detect updates from Zypper (openSUSE)."""
        updates = self.pkg_detector.detect_zypper_updates()
        package_holds.mark(updates, package_holds.zypper_locked())
        self.available_updates.extend(updates)

    def _detect_pacman_updates(self):
        """Detect updates from Pacman (Arch Linux); IgnorePkg / IgnoreGroup
        marked held."""
        updates = self.pkg_detector.detect_pacman_updates()
        package_holds.mark(updates, package_holds.pacman_ignored())
        self.available_updates.extend(updates)

    def _detect_fwupd_updates(self):
        """Detect firmware updates from fwupd."""
        self.available_updates.extend(self.pkg_detector.detect_fwupd_updates())

    def _check_fwupd_daemon(self) -> bool:
        """Check if fwupd daemon is running and accessible."""
        return self.pkg_detector.check_fwupd_daemon()

    # ========== YUM Detection (Not Delegated - Simple Wrapper) ==========

    def _detect_yum_updates(self):
        """Detect updates from YUM (older Red Hat systems)."""
        # YUM uses same format as DNF
        self._detect_dnf_updates()

    # ========== APT-Specific Helper Methods ==========

    def _is_apt_security_update(self, package_name: str) -> bool:
        """Check if an APT package is a security update."""
        try:
            result = subprocess.run(  # nosec B603, B607
                ["apt-cache", "policy", package_name],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

            if result.returncode == 0:
                return (
                    "-security" in result.stdout or "security" in result.stdout.lower()
                )

            return False
        except Exception:
            return False

    def _get_apt_update_size(self, package_name: str) -> Optional[int]:
        """Get the download size for an APT package update."""
        try:
            result = subprocess.run(  # nosec B603, B607
                ["apt-cache", "show", package_name],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

            if result.returncode == 0:
                for line in result.stdout.split("\n"):
                    if line.startswith("Size:"):
                        return int(line.split(":")[1].strip())

            return None
        except Exception:
            return None

    # ========== DNF-Specific Helper Methods ==========

    def _is_dnf_security_update(self, package_name: str) -> bool:
        """Check if a DNF package is a security update."""
        try:
            result = subprocess.run(  # nosec B603, B607
                ["dnf", "updateinfo", "list", package_name],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

            if result.returncode == 0:
                return "security" in result.stdout.lower()

            return False
        except Exception:
            return False

    # ========== System Package Detection ==========

    def _is_system_package_linux(self, package_name: str) -> bool:
        """Determine if a Linux package is a system package."""
        system_prefixes = [
            "lib",
            "python3",
            "linux-",
            "systemd",
            "base-",
            "core",
            "essential",
            "kernel",
            "firmware",
            "driver",
        ]

        if "firmware" in package_name.lower():
            return True

        return any(package_name.startswith(prefix) for prefix in system_prefixes)

    # ========== System Update Detection (Delegated) ==========

    def _detect_debian_system_updates(self):
        """Detect Debian/Ubuntu system updates."""
        self.available_updates.extend(self.sys_detector.detect_debian_system_updates())

    def _detect_redhat_system_updates(self):
        """Detect Red Hat/Fedora system updates."""
        self.available_updates.extend(self.sys_detector.detect_redhat_system_updates())

    def _detect_arch_system_updates(self):
        """Detect Arch Linux system updates."""
        self.available_updates.extend(self.sys_detector.detect_arch_system_updates())

    def _detect_suse_system_updates(self):
        """Detect SUSE system updates."""
        self.available_updates.extend(self.sys_detector.detect_suse_system_updates())

    def _detect_ubuntu_release_upgrades(self):
        """Ubuntu's next release: ``do-release-upgrade -c``, and Ubuntu's
        meta-release file (collection/release_targets), which also feeds
        the capability report's target and stands in when the tool says
        nothing usable (production 2026-12-20)."""
        rows = self.sys_detector.detect_ubuntu_release_upgrades()
        meta = release_targets.refresh("Linux")
        self.available_updates.extend(rows or meta)

    def _detect_fedora_version_upgrades(self):
        """Fedora's newer releases from fedoraproject.org/releases.json
        (collection/release_targets).  ``dnf system-upgrade list`` (the old
        check) lists upgrades already DOWNLOADED, so it found nothing."""
        self.available_updates.extend(release_targets.refresh("Linux"))

    def _detect_alpine_version_upgrades(self):
        """Alpine's newer stable branch, for the server's target picker (no
        update-scan row: the server has no row name for it yet)."""
        self.available_updates.extend(release_targets.refresh("Linux"))

    def _detect_opensuse_version_upgrades(self):
        """Detect available openSUSE version upgrades."""
        self.available_updates.extend(
            self.sys_detector.detect_opensuse_version_upgrades()
        )

    def _detect_linux_system_updates(self):
        """Detect Linux distribution-specific system updates.

        By os-release ID and ID_LIKE (collection/distro_family): matching ID
        alone left Amazon Linux (``amzn``) and SLES (``sles``) unclassified
        (GAP-A32)."""
        try:
            handler = {
                distro_family.DEBIAN: self._detect_debian_system_updates,
                distro_family.RHEL: self._detect_redhat_system_updates,
                distro_family.ARCH: self._detect_arch_system_updates,
                distro_family.SUSE: self._detect_suse_system_updates,
            }.get(distro_family.family())
            if handler is not None:
                handler()

        except Exception as error:
            logger.exception(_("Failed to detect Linux system updates: %s"), str(error))

    def _detect_linux_version_upgrades(self):
        """Detect available Linux distribution version upgrades."""
        try:
            # Detect distribution
            distro = None
            try:
                with open("/etc/os-release", "r", encoding="utf-8") as file_handle:
                    for line in file_handle:
                        if line.startswith("ID="):
                            distro = line.split("=")[1].strip().strip('"').lower()
                            break
            except Exception:  # nosec B110
                pass

            # Call appropriate version upgrade detection
            if distro == "ubuntu":
                self._detect_ubuntu_release_upgrades()
            elif distro == "fedora":
                self._detect_fedora_version_upgrades()
            elif distro in ["opensuse", "opensuse-leap", "opensuse-tumbleweed"]:
                self._detect_opensuse_version_upgrades()
            elif distro == "alpine":
                self._detect_alpine_version_upgrades()

        except Exception as error:
            logger.exception(
                _("Failed to detect Linux version upgrades: %s"), str(error)
            )

    # ========== Update Application (Delegated) ==========

    # ========== Apply Updates Dispatcher ==========

    def apply_updates(
        self,
        package_names: List[str] = None,  # pylint: disable=unused-argument
        package_managers: List[str] = None,  # pylint: disable=unused-argument
        packages: List[Dict] = None,
    ) -> Dict[str, Any]:
        """Apply updates for the requested packages.

        Groups packages by package manager and dispatches to the
        appropriate per-manager `_apply_*_updates` handler so that, e.g.,
        three snap packages become a single `snap refresh a b c` rather
        than three separate calls.

        Args:
            packages: List of package dicts. Each must include
                ``package_name`` and ``package_manager``; ``bundle_id``
                is optional.
            package_names, package_managers: Accepted for signature
                symmetry with the BSD/Windows detectors. The server
                dispatcher only ever passes ``packages``; these kwargs
                are ignored.

        Returns:
            Dict with ``updated_packages``, ``failed_packages``,
            ``requires_reboot``, and ``timestamp`` keys, matching the
            shape produced by the BSD and Windows detectors.
        """
        # `package_names` / `package_managers` exist purely for cross-
        # platform signature symmetry -- see docstring.  Discard them
        # explicitly so static analysers don't flag them as unused.
        del package_names, package_managers

        results: Dict[str, Any] = {
            "updated_packages": [],
            "failed_packages": [],
            "requires_reboot": False,
            "timestamp": "",
        }

        if not packages:
            return results

        packages_by_manager: Dict[str, List[Dict]] = {}
        for pkg in packages:
            # Normalize the dict so applicators can rely on "package_name".
            # The server-side validator emits {"name": ..., "package_manager": ...}
            # while every Linux applicator reads pkg["package_name"]. Adding the
            # alias here (mirroring the BSD detector's _enrich_package_info)
            # avoids touching the validator or every applicator.
            if "package_name" not in pkg and "name" in pkg:
                pkg = {**pkg, "package_name": pkg["name"]}
            mgr = pkg.get("package_manager", "unknown")
            packages_by_manager.setdefault(mgr, []).append(pkg)

        for pkg_manager, pkg_list in packages_by_manager.items():
            logger.info("Applying %d updates using %s", len(pkg_list), pkg_manager)
            try:
                self._process_linux_manager_updates(pkg_manager, pkg_list, results)
            except Exception as error:  # pragma: no cover - defensive
                logger.exception(
                    _("Failed to apply %s updates: %s"), pkg_manager, str(error)
                )
                for pkg in pkg_list:
                    results["failed_packages"].append(
                        {
                            "package_name": pkg.get("package_name"),
                            "package_manager": pkg_manager,
                            "error": str(error),
                        }
                    )

        try:
            results["requires_reboot"] = self._detect_linux_reboot_required()
        except Exception as exc:  # pragma: no cover - defensive
            # Don't fail the whole apply just because the reboot probe broke;
            # log at debug so it's recoverable from logs without being noisy.
            logger.debug(
                "Reboot-required detection failed after applying updates: %s", exc
            )

        logger.info(
            "Update process completed: %d updated, %d failed",
            len(results["updated_packages"]),
            len(results["failed_packages"]),
        )
        return results

    def _process_linux_manager_updates(
        self, pkg_manager: str, pkg_list: List[Dict], results: Dict
    ) -> None:
        """Route a per-manager apply call to the right `_apply_*` method."""
        dispatch = {
            "apt": self._apply_apt_updates,
            "snap": self._apply_snap_updates,
            "flatpak": self._apply_flatpak_updates,
            "dnf": self._apply_dnf_updates,
            "yum": self._apply_dnf_updates,
            "fwupd": self._apply_fwupd_updates,
            # Detection names these with a hyphen and the dispatch knew only
            # the underscore, so a detected release upgrade could never be
            # applied (GAP-A7): both spellings.
            "ubuntu_release": self._apply_ubuntu_release_updates,
            "ubuntu-release": self._apply_ubuntu_release_updates,
            "fedora_release": self._apply_fedora_release_updates,
            "fedora-release": self._apply_fedora_release_updates,
            "opensuse_release": self._apply_opensuse_release_updates,
            "opensuse-release": self._apply_opensuse_release_updates,
            "zypper": self.applicator.apply_zypper_updates,
            "pacman": self.applicator.apply_pacman_updates,
            "apk": self.applicator.apply_apk_updates,
        }
        handler = dispatch.get(pkg_manager)
        if handler is None:
            logger.warning(_("Unsupported package manager for apply: %s"), pkg_manager)
            for pkg in pkg_list:
                results["failed_packages"].append(
                    {
                        "package_name": pkg.get("package_name"),
                        "package_manager": pkg_manager,
                        "error": f"Unsupported package manager: {pkg_manager}",
                    }
                )
            return
        handler(pkg_list, results)

    def _apply_apt_updates(self, packages: List[Dict], results: Dict):
        """Apply APT updates."""
        self.applicator.apply_apt_updates(packages, results)

    def _apply_snap_updates(self, packages: List[Dict], results: Dict):
        """Apply Snap updates."""
        self.applicator.apply_snap_updates(packages, results)

    def _apply_flatpak_updates(self, packages: List[Dict], results: Dict):
        """Apply Flatpak updates."""
        self.applicator.apply_flatpak_updates(packages, results)

    def _apply_dnf_updates(self, packages: List[Dict], results: Dict):
        """Apply DNF/YUM updates."""
        self.applicator.apply_dnf_updates(packages, results)

    def _apply_fwupd_updates(self, packages: List[Dict], results: Dict):
        """Apply firmware updates via fwupd."""
        self.applicator.apply_fwupd_updates(packages, results)

    def _apply_ubuntu_release_updates(self, packages: List[Dict], results: Dict):
        """Apply Ubuntu release upgrades."""
        self.applicator.apply_ubuntu_release_updates(packages, results)

    def _apply_fedora_release_updates(self, packages: List[Dict], results: Dict):
        """Apply Fedora release upgrades."""
        self.applicator.apply_fedora_release_updates(packages, results)

    def _apply_opensuse_release_updates(self, packages: List[Dict], results: Dict):
        """Apply openSUSE release upgrades."""
        self.applicator.apply_opensuse_release_updates(packages, results)

    # ========== Package Installation Methods ==========

    def _install_with_apt(self, package_name: str) -> Dict[str, Any]:
        """Install package using apt package manager."""
        try:
            subprocess.run(  # nosec B603, B607
                elevate(["apt", "update"]), capture_output=True, check=True, timeout=120
            )

            result = subprocess.run(  # nosec B603, B607
                elevate(["apt", "install", "-y", "--", package_name]),
                capture_output=True,
                text=True,
                timeout=300,
                check=True,
            )

            version_result = subprocess.run(  # nosec B603, B607
                ["dpkg", "-s", package_name],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

            version = "unknown"
            if version_result.returncode == 0:
                for line in version_result.stdout.split("\n"):
                    if line.startswith("Version:"):
                        version = line.split(":", 1)[1].strip()
                        break

            return {"success": True, "version": version, "output": result.stdout}

        except subprocess.CalledProcessError as error:
            return {
                "success": False,
                "error": f"Failed to install {package_name}: {error.stderr or error.stdout}",
            }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": f"Installation of {package_name} timed out",
            }

    def _install_with_yum(self, package_name: str) -> Dict[str, Any]:
        """Install package using yum package manager."""
        try:
            result = subprocess.run(  # nosec B603, B607
                elevate(["yum", "install", "-y", "--", package_name]),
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

    def _install_with_dnf(self, package_name: str) -> Dict[str, Any]:
        """Install package using dnf package manager."""
        try:
            result = subprocess.run(  # nosec B603, B607
                elevate(["dnf", "install", "-y", "--", package_name]),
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

    def _install_with_pacman(self, package_name: str) -> Dict[str, Any]:
        """Install package using pacman package manager."""
        try:
            result = subprocess.run(  # nosec B603, B607
                elevate(["pacman", "-S", "--noconfirm", "--", package_name]),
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

    def _install_with_zypper(self, package_name: str) -> Dict[str, Any]:
        """Install package using zypper package manager."""
        try:
            result = subprocess.run(  # nosec B603, B607
                elevate(["zypper", "install", "-y", "--", package_name]),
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

    def _install_with_apk(self, package_name: str) -> Dict[str, Any]:
        """Install package using apk (Alpine; the agent runs as root there).

        Alpine had no installer at all, so "auto" ran apt-get (GAP-A3)."""
        try:
            result = subprocess.run(  # nosec B603, B607
                elevate(["apk", "add", "--", package_name]),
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
                "error": f"Installation of {package_name} timed out",
            }

    def _install_with_snap(self, package_name: str) -> Dict[str, Any]:
        """Install package using the snap package manager (Phase 17.1).

        Snaps that use classic confinement must be installed with ``--classic``;
        snapd reports that as an install error, so retry once with ``--classic``
        when the first attempt asks for it.  An agent that elevates through
        sudo asks its root helper (op ``snap_install``): sudoers grants no
        ``snap install *`` since 28.24.
        """
        if root_helper.available():
            return self._install_snap_through_helper(package_name)
        try:
            result = subprocess.run(  # nosec B603, B607
                elevate(["snap", "install", package_name]),
                capture_output=True,
                text=True,
                timeout=300,
                check=True,
            )
            return {"success": True, "version": "unknown", "output": result.stdout}

        except subprocess.CalledProcessError as error:
            stderr = error.stderr or ""
            if "--classic" in stderr or "classic" in stderr.lower():
                try:
                    result = subprocess.run(  # nosec B603, B607
                        elevate(["snap", "install", "--classic", package_name]),
                        capture_output=True,
                        text=True,
                        timeout=300,
                        check=True,
                    )
                    return {
                        "success": True,
                        "version": "unknown",
                        "output": result.stdout,
                    }
                except subprocess.CalledProcessError as retry_error:
                    return {
                        "success": False,
                        "error": f"Failed to install {package_name}: "
                        f"{retry_error.stderr or retry_error.stdout}",
                    }
            return {
                "success": False,
                "error": f"Failed to install {package_name}: {error.stderr or error.stdout}",
            }

    @staticmethod
    def _install_snap_through_helper(package_name: str) -> Dict[str, Any]:
        """``snap install`` (and once more with ``--classic`` when snapd asks
        for it) through the root helper, which builds the argv itself."""
        payload = {"op": "snap_install", "name": package_name, "classic": False}
        answer = root_helper.request_sync(payload, timeout=SNAP_TIMEOUT)
        stderr = str(answer.get("stderr") or "")
        if not answer.get("ok") and "classic" in stderr.lower():
            payload["classic"] = True
            answer = root_helper.request_sync(payload, timeout=SNAP_TIMEOUT)
        if answer.get("ok"):
            return {"success": True, "version": "unknown",
                    "output": answer.get("stdout", "")}  # fmt: skip
        detail = (
            answer.get("stderr") or answer.get("stdout") or root_helper.reason(answer)
        )
        return {
            "success": False,
            "error": f"Failed to install {package_name}: {detail}",
        }

    # ========== Update Orchestration ==========

    def detect_updates(self):
        """Detect all updates from Linux package managers and system updates."""
        # First detect OS-level system updates
        self._detect_linux_system_updates()

        # Detect OS version upgrades
        self._detect_linux_version_upgrades()

        # Then detect package manager updates
        managers = self._detect_package_managers()

        if "apt" in managers:
            self._detect_apt_updates()
        if "snap" in managers:
            self._detect_snap_updates()
        if "flatpak" in managers:
            self._detect_flatpak_updates()
        if "dnf" in managers:
            self._detect_dnf_updates()
        elif "yum" in managers:
            self._detect_yum_updates()
        if "pacman" in managers:
            self._detect_pacman_updates()
        if "zypper" in managers:
            self._detect_zypper_updates()
        if "apk" in managers:
            updates = self.pkg_detector.detect_apk_updates()
            package_holds.mark(updates, package_holds.apk_pinned())
            self.available_updates.extend(updates)
        if "fwupd" in managers:
            self._detect_fwupd_updates()

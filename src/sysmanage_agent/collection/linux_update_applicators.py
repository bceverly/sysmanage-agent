#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Linux Update Application Helper Module

This module contains methods for applying updates on Linux systems
across different package managers.
"""

import logging
import subprocess  # nosec B404
from typing import Dict, List

from src.sysmanage_agent.backup import reboot_hold
from src.sysmanage_agent.core.agent_privileges import elevate
from src.i18n import _

from .update_apply_batch import run_batch

logger = logging.getLogger(__name__)


def _sudo_prefix(tool: str = "apt-get") -> List[str]:
    """The privilege-escalation prefix for a package-manager call.

    The package managers below need root to take the dpkg/rpm/zypper
    transaction lock.  Kept as a prefix for these call sites; the decision is
    the privileged runner's (``elevate``): nothing as root (Alpine's OpenRC
    unit, where sudo may not even be installed), ``sudo -n`` for the
    unprivileged packaged agent (through the root helper's ``run`` for a
    package manager, 28.3).  Every tool here is on the allowlist.
    """
    return elevate([tool])[:-1]


# A release upgrade installs a whole distribution; a timeout kills it part-way.
_RELEASE_TIMEOUT = 6 * 60 * 60


def _fedora_target(package: Dict) -> str:
    """The Fedora release to upgrade to: the scan's ``Fedora <n>``, or the
    next release after this one when the apply request carries no version
    (the server sends only the name and manager)."""
    target = str(package.get("available_version") or "").replace("Fedora ", "").strip()
    if target:
        return target
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection import distro_family

    current = distro_family.read_os_release().get("VERSION_ID", "")
    return str(int(current) + 1) if current.isdigit() else ""


def _record_release(results: Dict, package: Dict, error) -> None:
    """A release upgrade in the shape the server reads (updated_packages /
    failed_packages); the legacy lists above are kept for older readers."""
    name = package.get("package_name") or package.get("name")
    manager = package.get("package_manager")
    if error is None:
        results.setdefault("updated_packages", []).append(
            {
                "package_name": name,
                "old_version": package.get("current_version"),
                "new_version": package.get("available_version"),
                "package_manager": manager,
            }
        )
        return
    results.setdefault("failed_packages", []).append(
        {"package_name": name, "package_manager": manager, "error": str(error)[-2000:]}
    )


class LinuxUpdateApplicator:
    """Helper class for applying Linux updates across different package managers."""

    @staticmethod
    def apply_apt_updates(packages: List[Dict], results: Dict):
        """Apply APT updates."""
        try:
            package_names = [pkg["package_name"] for pkg in packages]

            result = subprocess.run(  # nosec B603, B607
                [
                    *_sudo_prefix("apt-get"),
                    "apt-get",
                    "install",
                    "--only-upgrade",
                    "-y",
                    *package_names,
                ],
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )

            if result.returncode == 0:
                for package in packages:
                    results.setdefault("updated_packages", []).append(
                        {
                            "package_name": package["package_name"],
                            "old_version": package.get("current_version"),
                            "new_version": package.get("available_version"),
                            "package_manager": "apt",
                        }
                    )
            else:
                for package in packages:
                    results.setdefault("failed_packages", []).append(
                        {
                            "package_name": package["package_name"],
                            "package_manager": "apt",
                            "error": result.stderr,
                        }
                    )

        except Exception as error:
            logger.exception(_("Failed to apply APT updates: %s"), str(error))
            for package in packages:
                results.setdefault("failed_packages", []).append(
                    {
                        "package_name": package["package_name"],
                        "package_manager": "apt",
                        "error": str(error),
                    }
                )

    @staticmethod
    def apply_snap_updates(packages: List[Dict], results: Dict):
        """Apply Snap updates."""
        for package in packages:
            try:
                # Channel-aware refresh (ROADMAP 17.1): when the server targets a
                # specific channel, pass it through so `snap refresh` can also
                # switch tracks; otherwise refresh the currently-tracked channel.
                argv = [
                    *_sudo_prefix("snap"),
                    "snap",
                    "refresh",
                    package["package_name"],
                ]
                channel = package.get("channel")
                if channel:
                    argv.append(f"--channel={channel}")
                result = subprocess.run(  # nosec B603, B607
                    argv,
                    capture_output=True,
                    text=True,
                    timeout=300,
                    check=False,
                )

                if result.returncode == 0:
                    results.setdefault("updated_packages", []).append(
                        {
                            "package_name": package["package_name"],
                            "old_version": package.get("current_version"),
                            "new_version": package.get("available_version"),
                            "package_manager": "snap",
                        }
                    )
                else:
                    results.setdefault("failed_packages", []).append(
                        {
                            "package_name": package["package_name"],
                            "package_manager": "snap",
                            "error": result.stderr,
                        }
                    )

            except Exception as error:
                results.setdefault("failed_packages", []).append(
                    {
                        "package_name": package["package_name"],
                        "package_manager": "snap",
                        "error": str(error),
                    }
                )

    @staticmethod
    def apply_flatpak_updates(packages: List[Dict], results: Dict):
        """Apply Flatpak updates."""
        for package in packages:
            try:
                bundle_id = package.get("bundle_id", package["package_name"])
                result = subprocess.run(  # nosec B603, B607
                    [*_sudo_prefix("flatpak"), "flatpak", "update", "-y", bundle_id],
                    capture_output=True,
                    text=True,
                    timeout=300,
                    check=False,
                )

                if result.returncode == 0:
                    results.setdefault("updated_packages", []).append(
                        {
                            "package_name": package["package_name"],
                            "old_version": package.get("current_version"),
                            "new_version": package.get("available_version"),
                            "package_manager": "flatpak",
                        }
                    )
                else:
                    results.setdefault("failed_packages", []).append(
                        {
                            "package_name": package["package_name"],
                            "package_manager": "flatpak",
                            "error": result.stderr,
                        }
                    )

            except Exception as error:
                results.setdefault("failed_packages", []).append(
                    {
                        "package_name": package["package_name"],
                        "package_manager": "flatpak",
                        "error": str(error),
                    }
                )

    @staticmethod
    def apply_dnf_updates(packages: List[Dict], results: Dict):
        """Apply DNF/YUM updates."""
        try:
            package_names = [pkg["package_name"] for pkg in packages]

            result = subprocess.run(  # nosec B603, B607
                [*_sudo_prefix("dnf"), "dnf", "upgrade", "-y", *package_names],
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )

            if result.returncode == 0:
                for package in packages:
                    results.setdefault("updated_packages", []).append(
                        {
                            "package_name": package["package_name"],
                            "old_version": package.get("current_version"),
                            "new_version": package.get("available_version"),
                            "package_manager": "dnf",
                        }
                    )
            else:
                for package in packages:
                    results.setdefault("failed_packages", []).append(
                        {
                            "package_name": package["package_name"],
                            "package_manager": "dnf",
                            "error": result.stderr,
                        }
                    )

        except Exception as error:
            logger.exception(_("Failed to apply DNF updates: %s"), str(error))
            for package in packages:
                results.setdefault("failed_packages", []).append(
                    {
                        "package_name": package["package_name"],
                        "package_manager": "dnf",
                        "error": str(error),
                    }
                )

    @staticmethod
    def apply_fwupd_updates(packages: List[Dict], results: Dict):
        """Apply firmware updates via fwupd."""
        for package in packages:
            # The server echoes the device id back as bundle_id.
            device_id = package.get("device_id") or package.get("bundle_id") or ""
            package_name = package["package_name"]

            if not device_id:
                logger.error(
                    _("No device ID found for firmware package: %s"), package_name
                )
                results.setdefault("failed_packages", []).append(
                    {
                        "package_name": package_name,
                        "package_manager": "fwupd",
                        "error": _("No device ID available for firmware update"),
                    }
                )
                continue

            try:
                logger.info("Applying firmware update for device: %s", device_id)

                result = subprocess.run(  # nosec B603, B607
                    [
                        *_sudo_prefix("fwupdmgr"),
                        "fwupdmgr",
                        "update",
                        device_id,
                        "--assume-yes",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=600,
                    check=False,
                )

                if result.returncode == 0:
                    logger.info("Successfully updated firmware for: %s", package_name)
                    results.setdefault("updated_packages", []).append(
                        {
                            "package_name": package_name,
                            "old_version": package.get("current_version"),
                            "new_version": package.get("available_version"),
                            "package_manager": "fwupd",
                            "device_id": device_id,
                            "requires_reboot": True,
                        }
                    )
                else:
                    error_msg = (
                        result.stderr.strip()
                        if result.stderr
                        else _("Firmware update failed")
                    )
                    logger.error(
                        _("Failed to update firmware for %s: %s"),
                        package_name,
                        error_msg,
                    )
                    results.setdefault("failed_packages", []).append(
                        {
                            "package_name": package_name,
                            "package_manager": "fwupd",
                            "error": error_msg,
                        }
                    )

            except Exception as error:
                logger.exception(
                    _("Exception during firmware update for %s: %s"),
                    package_name,
                    str(error),
                )
                results.setdefault("failed_packages", []).append(
                    {
                        "package_name": package_name,
                        "package_manager": "fwupd",
                        "error": str(error),
                    }
                )

    @staticmethod
    def apply_ubuntu_release_updates(packages: List[Dict], results: Dict):
        """Apply Ubuntu release upgrades."""
        try:
            for package in packages:
                logger.info(
                    "Applying Ubuntu release upgrade to: %s",
                    package.get("available_version"),
                )

                result = subprocess.run(  # nosec B603, B607
                    [
                        *_sudo_prefix("do-release-upgrade"),
                        "do-release-upgrade",
                        "-f",
                        "DistUpgradeViewNonInteractive",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=_RELEASE_TIMEOUT,
                    check=False,
                )

                if result.returncode == 0:
                    results.setdefault("successful_updates", []).append(
                        "Ubuntu Release Upgrade"
                    )
                    _record_release(results, package, None)
                else:
                    results.setdefault("failed_updates", []).append(
                        "Ubuntu Release Upgrade"
                    )
                    results.setdefault("errors", []).append(
                        f"Ubuntu release upgrade failed: {result.stderr}"
                    )
                    _record_release(results, package, result.stderr or result.stdout)

        except Exception as error:
            logger.exception(
                _("Failed to apply Ubuntu release upgrade: %s"), str(error)
            )
            results.setdefault("errors", []).append(
                f"Ubuntu release upgrade error: {str(error)}"
            )

    @staticmethod
    def apply_fedora_release_updates(packages: List[Dict], results: Dict):
        """Apply Fedora release upgrades."""
        try:
            for package in packages:
                target_version = _fedora_target(package)
                logger.info("Applying Fedora release upgrade to: %s", target_version)

                result = subprocess.run(  # nosec B603, B607
                    [
                        *_sudo_prefix("dnf"),
                        "dnf",
                        "system-upgrade",
                        "download",
                        f"--releasever={target_version}",
                        "-y",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=_RELEASE_TIMEOUT,
                    check=False,
                )

                if result.returncode == 0:
                    # Start the upgrade (requires reboot) -- not under a
                    # running backup job (backup/reboot_hold).
                    reboot_hold.wait_until_idle_sync(reboot_hold.OS_UPGRADE)
                    subprocess.run(  # nosec B603, B607
                        [*_sudo_prefix("dnf"), "dnf", "system-upgrade", "reboot"],
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    results.setdefault("successful_updates", []).append(
                        "Fedora Release Upgrade"
                    )
                    _record_release(results, package, None)
                else:
                    results.setdefault("failed_updates", []).append(
                        "Fedora Release Upgrade"
                    )
                    results.setdefault("errors", []).append(
                        f"Fedora release upgrade failed: {result.stderr}"
                    )
                    _record_release(results, package, result.stderr or result.stdout)

        except Exception as error:
            logger.exception(
                _("Failed to apply Fedora release upgrade: %s"), str(error)
            )
            results.setdefault("errors", []).append(
                f"Fedora release upgrade error: {str(error)}"
            )

    @staticmethod
    def apply_opensuse_release_updates(packages: List[Dict], results: Dict):
        """Apply openSUSE release upgrades."""
        try:
            for package in packages:
                logger.info(
                    "Applying openSUSE release upgrade to: %s",
                    package.get("available_version"),
                )

                result = subprocess.run(  # nosec B603, B607
                    [*_sudo_prefix("zypper"), "zypper", "dup", "-y", "--no-recommends"],
                    capture_output=True,
                    text=True,
                    timeout=_RELEASE_TIMEOUT,
                    check=False,
                )

                if result.returncode == 0:
                    results.setdefault("successful_updates", []).append(
                        "openSUSE Release Upgrade"
                    )
                    _record_release(results, package, None)
                else:
                    results.setdefault("failed_updates", []).append(
                        "openSUSE Release Upgrade"
                    )
                    results.setdefault("errors", []).append(
                        f"openSUSE release upgrade failed: {result.stderr}"
                    )
                    _record_release(results, package, result.stderr or result.stdout)

        except Exception as error:
            logger.exception(
                _("Failed to apply openSUSE release upgrade: %s"), str(error)
            )
            results.setdefault("errors", []).append(
                f"openSUSE release upgrade error: {str(error)}"
            )

    # zypper, pacman and apk (2026-11-23, Bryan: "updates are applied on the
    # Debian, Ubuntu, RHEL and Fedora families" was all the docs could say --
    # openSUSE and Arch updates were detected and never applied, and Alpine's
    # were not even detected).

    @staticmethod
    def _run_batch(manager, steps, packages, results, timeout=1800, note=None):
        """See ``update_apply_batch.run_batch``."""
        run_batch(manager, steps, packages, results, timeout=timeout, note=note)

    @staticmethod
    def apply_zypper_updates(packages: List[Dict], results: Dict):
        """Apply zypper updates (openSUSE / SLE): only the packages asked for."""
        names = [pkg["package_name"] for pkg in packages]
        LinuxUpdateApplicator._run_batch(
            "zypper",
            [[*_sudo_prefix("zypper"), "zypper", "--non-interactive", "update",
              "--auto-agree-with-licenses", *names]],
            packages, results,
        )  # fmt: skip

    @staticmethod
    def apply_pacman_updates(packages: List[Dict], results: Dict):
        """Apply pacman updates (Arch).  Arch does not support partial
        upgrades -- upgrading some packages against a newer sync database
        can break the rest -- so this is the whole system, and the result
        says so.  The keyring goes first, as the Arch wiki says: a host not
        updated for months does not trust the newer packagers' signatures,
        and a plain ``-Syu`` fails on them (lab, 2026-11-23: 109 pending,
        "signature ... is unknown trust"; keyring then ``-Su``: 0 pending)."""
        LinuxUpdateApplicator._run_batch(
            "pacman",
            [[*_sudo_prefix("pacman"), "pacman", "-Sy", "--noconfirm", "--needed",
              "archlinux-keyring"],
             [*_sudo_prefix("pacman"), "pacman", "-Su", "--noconfirm"]],
            packages, results,
            note="Arch upgrades the whole system together (partial upgrades are unsupported)",
        )  # fmt: skip

    @staticmethod
    def apply_apk_updates(packages: List[Dict], results: Dict):
        """Apply apk updates (Alpine): only the packages asked for."""
        names = [pkg["package_name"] for pkg in packages]
        LinuxUpdateApplicator._run_batch(
            "apk", [[*_sudo_prefix("apk"), "apk", "add", "--upgrade", *names]],
            packages, results,
        )  # fmt: skip

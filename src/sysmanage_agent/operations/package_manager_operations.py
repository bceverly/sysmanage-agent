# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Package manager operations for SysManage Agent.
Manages enabling additional package managers on remote hosts.
"""

import asyncio
import logging
import os
import platform
import shutil
import tempfile
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from src.sysmanage_agent.core.agent_privileges import elevate
from src.sysmanage_agent.core.agent_utils import is_running_privileged
from src.sysmanage_agent.operations import homebrew_install
from src.i18n import N_, _

# Constants for repeated error messages
_INSTALLATION_FAILED = N_("Installation failed")
_INSTALLATION_TIMEOUT = N_("Installation timed out after 5 minutes")


async def _run_package_install(
    package_manager_path: str, package_name: str, install_args: List[str]
) -> Tuple[int, str, str]:
    """
    Execute a package installation command with the given package manager.

    Args:
        package_manager_path: Full path to the package manager executable
        install_args: Additional arguments for the install command
        package_name: Name of the package to install

    Returns:
        Tuple of (return_code, stdout_text, stderr_text)
    """
    process = await asyncio.create_subprocess_exec(  # nosec B603 B607
        *elevate([package_manager_path, *install_args, package_name]),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=300)
    stdout_text = stdout.decode() if stdout else ""
    stderr_text = stderr.decode() if stderr else ""
    return process.returncode, stdout_text, stderr_text


def _get_linux_package_manager() -> Optional[Tuple[str, List[str]]]:
    """
    Detect available Linux package manager and return its path with install args.

    Returns:
        Tuple of (package_manager_path, install_args) or None if not found
    """
    apt_path = shutil.which("apt")
    if apt_path:
        return apt_path, ["install", "-y"]

    dnf_path = shutil.which("dnf")
    if dnf_path:
        return dnf_path, ["install", "-y"]

    zypper_path = shutil.which("zypper")
    if zypper_path:
        return zypper_path, ["install", "-y"]

    # Arch and Alpine (GAP-A16): enabling Flatpak there failed with "No
    # supported package manager found".
    pacman_path = shutil.which("pacman")
    if pacman_path:
        return pacman_path, ["-S", "--noconfirm", "--needed"]

    apk_path = shutil.which("apk")
    if apk_path:
        return apk_path, ["add"]

    return None


# Windows package managers' own installer scripts.  Downloaded by the agent
# over HTTPS and run with -File -- never a one-line "fetch the script and
# evaluate it in place": that pattern is what malware does, and Microsoft
# Defender flagged the agent's installer in winget validation (2026-10-28).
_CHOCOLATEY_INSTALLER = "https://community.chocolatey.org/install.ps1"
_SCOOP_INSTALLER = "https://get.scoop.sh"
_INSTALLER_MAX_BYTES = 4 * 1024 * 1024


class PackageManagerOperations:
    """Manages package manager operations across different operating systems."""

    def __init__(self, agent, logger: Optional[logging.Logger] = None):
        """Initialize the package manager operations handler."""
        self.agent = agent
        self.logger = logger or logging.getLogger(__name__)
        self.system = platform.system()

    async def enable_package_manager(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Enable an additional package manager on this host.

        Args:
            parameters: Dict containing:
                - package_manager: Name of the package manager to enable (e.g., "flatpak", "snap")
                - os_name: Operating system name (e.g., "Ubuntu", "Debian")

        Returns:
            Dict with success status and message
        """
        package_manager = parameters.get("package_manager", "").lower()
        os_name = parameters.get("os_name", "")

        if not package_manager:
            return {
                "success": False,
                "error": _("Package manager name is required"),
            }

        self.logger.info(
            "Enabling package manager '%s' for OS '%s'", package_manager, os_name
        )

        # Check if running privileged
        if not is_running_privileged():
            return {
                "success": False,
                "error": _("Enabling package managers requires privileged mode"),
            }

        # Dispatch to appropriate handler based on package manager
        handlers = {
            "flatpak": self._enable_flatpak,
            "snap": self._enable_snap,
            "homebrew": self._enable_homebrew,
            "chocolatey": self._enable_chocolatey,
            "scoop": self._enable_scoop,
        }

        handler = handlers.get(package_manager)
        if not handler:
            return {
                "success": False,
                "error": _("Unknown package manager: %s") % package_manager,
            }

        try:
            return await handler()
        except Exception as err:
            self.logger.error(
                _("Error enabling package manager '%s': %s"), package_manager, err
            )
            return {
                "success": False,
                "error": str(err),
            }

    async def _enable_flatpak(self) -> Dict[str, Any]:
        """Enable Flatpak package manager on Linux systems."""
        if self.system != "Linux":
            return {
                "success": False,
                "error": _("Flatpak is only supported on Linux systems"),
            }

        # Check if flatpak is already installed
        flatpak_path = shutil.which("flatpak")
        if flatpak_path:
            self.logger.info("Flatpak is already installed")
            await self._add_flathub_repo()
            return {
                "success": True,
                "message": _("Flatpak is already installed"),
                "already_installed": True,
            }

        return await self._install_linux_package(
            "flatpak", "Flatpak", self._add_flathub_repo
        )

    async def _install_linux_package(
        self,
        package_name: str,
        display_name: str,
        post_install_hook=None,
    ) -> Dict[str, Any]:
        """
        Install a package using the detected Linux package manager.

        Args:
            package_name: Name of the package to install
            display_name: Human-readable name for messages
            post_install_hook: Optional async function to call after successful install

        Returns:
            Dict with success status and message
        """
        pkg_manager = _get_linux_package_manager()
        if not pkg_manager:
            return {
                "success": False,
                "error": _("No supported package manager found to install %s")
                % package_name,
            }

        pkg_path, install_args = pkg_manager

        try:
            returncode, stdout_text, stderr_text = await _run_package_install(
                pkg_path, package_name, install_args
            )

            if returncode != 0:
                return {
                    "success": False,
                    "error": stderr_text or stdout_text or _(_INSTALLATION_FAILED),
                }

            if post_install_hook:
                await post_install_hook()

            self.logger.info("%s installed successfully", display_name)
            return {
                "success": True,
                "message": _("%s installed successfully") % display_name,
            }

        except asyncio.TimeoutError:
            return {
                "success": False,
                "error": _(_INSTALLATION_TIMEOUT),
            }
        except Exception as err:
            return {
                "success": False,
                "error": str(err),
            }

    async def _add_flathub_repo(self) -> None:  # NOSONAR
        """Add Flathub repository to Flatpak."""
        flatpak_path = shutil.which("flatpak")
        if not flatpak_path:
            return

        try:
            process = await asyncio.create_subprocess_exec(  # nosec B603 B607
                *elevate(
                    [
                        flatpak_path,
                        "remote-add",
                        "--if-not-exists",
                        "flathub",
                        "https://flathub.org/repo/flathub.flatpakrepo",
                    ]
                ),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(process.communicate(), timeout=60)
            self.logger.info("Flathub repository added")
        except Exception as err:
            self.logger.warning(_("Could not add Flathub repository: %s"), err)

    async def _enable_snap(self) -> Dict[str, Any]:
        """Enable Snap package manager on Linux systems."""
        if self.system != "Linux":
            return {
                "success": False,
                "error": _("Snap is only supported on Linux systems"),
            }

        # Check if snapd is already installed
        snap_path = shutil.which("snap")
        if snap_path:
            self.logger.info("Snap is already installed")
            return {
                "success": True,
                "message": _("Snap is already installed"),
                "already_installed": True,
            }

        return await self._install_linux_package(
            "snapd", "Snap", self._enable_snapd_service
        )

    async def _enable_snapd_service(self) -> None:
        """Enable and start the snapd service."""
        systemctl_path = shutil.which("systemctl")
        if not systemctl_path:
            return

        try:
            process = await asyncio.create_subprocess_exec(  # nosec B603 B607
                *elevate([systemctl_path, "enable", "--now", "snapd.socket"]),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(process.communicate(), timeout=30)
        except Exception as err:
            self.logger.warning(_("Could not enable snapd service: %s"), err)

    async def _enable_homebrew(self) -> Dict[str, Any]:  # NOSONAR
        """Enable Homebrew package manager on macOS or Linux."""
        # Root's PATH has no Homebrew bin directory: look there too.
        if homebrew_install.installed_brew():
            self.logger.info("Homebrew is already installed")
            return {
                "success": True,
                "message": _("Homebrew is already installed"),
                "already_installed": True,
            }

        if self.system == "Darwin":
            # For the person at the screen, unattended (28.16 A16).
            return await homebrew_install.install()
        # Linux: Homebrew there is a per-user add-on; return guidance.
        return {
            "success": False,
            "error": _(
                "Homebrew installation requires manual intervention. "
                # Text shown to the operator (Homebrew's documented installer), never run.
                # nosemgrep: backdoor-shell-fetch-or-decode-into-interpreter
                'Please install using: /bin/bash -c "$(curl -fsSL '
                'https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"'
            ),
            "requires_manual_install": True,
        }

    @staticmethod
    def _download_installer(url: str) -> str:
        """Fetch a package manager's installer script over HTTPS into a
        private temporary directory; the script's path."""
        # Only the fixed https:// installer URLs in this module, never one sent.
        if not url.startswith("https://"):
            raise ValueError(f"{url} is not an https:// URL")  # a programming error
        request = urllib.request.Request(url, headers={"User-Agent": "sysmanage-agent"})
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
            data = response.read(_INSTALLER_MAX_BYTES + 1)
        if len(data) > _INSTALLER_MAX_BYTES:
            raise ValueError(_("The installer script is unexpectedly large"))
        folder = tempfile.mkdtemp(prefix="sysmanage-pm-")
        path = os.path.join(folder, "install.ps1")
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    async def _start_installer(self, url: str, *args: str):
        """Download ``url`` and start it with PowerShell ``-File``; the
        process.  The script's directory is removed once it has run."""
        loop = asyncio.get_running_loop()
        path = await loop.run_in_executor(None, self._download_installer, url)
        try:
            return await asyncio.create_subprocess_exec(  # nosec B603 B607
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                path,
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        finally:
            # -File has the script open once the process is running; Windows
            # keeps the file until PowerShell closes it, so removing the
            # directory late is fine and leaves nothing behind.
            loop.call_later(600, shutil.rmtree, os.path.dirname(path), True)

    async def _enable_chocolatey(self) -> Dict[str, Any]:  # NOSONAR
        """Enable Chocolatey package manager on Windows."""
        if self.system != "Windows":
            return {
                "success": False,
                "error": _("Chocolatey is only supported on Windows systems"),
            }

        # Check if chocolatey is already installed
        choco_path = shutil.which("choco")
        if choco_path:
            self.logger.info("Chocolatey is already installed")
            return {
                "success": True,
                "message": _("Chocolatey is already installed"),
                "already_installed": True,
            }

        try:
            # Chocolatey's own install.ps1 (it sets TLS 1.2 itself).
            process = await self._start_installer(_CHOCOLATEY_INSTALLER)
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=300)
            stdout_text = stdout.decode() if stdout else ""
            stderr_text = stderr.decode() if stderr else ""

            if process.returncode != 0:
                return {
                    "success": False,
                    "error": stderr_text or stdout_text or _(_INSTALLATION_FAILED),
                }

            self.logger.info("Chocolatey installed successfully")
            return {
                "success": True,
                "message": _("Chocolatey installed successfully"),
            }

        except asyncio.TimeoutError:
            return {
                "success": False,
                "error": _(_INSTALLATION_TIMEOUT),
            }
        except Exception as err:
            return {
                "success": False,
                "error": str(err),
            }

    async def _enable_scoop(self) -> Dict[str, Any]:  # NOSONAR
        """Enable Scoop package manager on Windows."""
        if self.system != "Windows":
            return {
                "success": False,
                "error": _("Scoop is only supported on Windows systems"),
            }

        # Check if scoop is already installed
        scoop_path = shutil.which("scoop")
        if scoop_path:
            self.logger.info("Scoop is already installed")
            return {
                "success": True,
                "message": _("Scoop is already installed"),
                "already_installed": True,
            }

        try:
            # Scoop's installer refuses to run elevated unless told to, and
            # the agent runs as SYSTEM.
            process = await self._start_installer(_SCOOP_INSTALLER, "-RunAsAdmin")
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=300)
            stdout_text = stdout.decode() if stdout else ""
            stderr_text = stderr.decode() if stderr else ""

            if process.returncode != 0:
                return {
                    "success": False,
                    "error": stderr_text or stdout_text or _(_INSTALLATION_FAILED),
                }

            self.logger.info("Scoop installed successfully")
            return {
                "success": True,
                "message": _("Scoop installed successfully"),
            }

        except asyncio.TimeoutError:
            return {
                "success": False,
                "error": _(_INSTALLATION_TIMEOUT),
            }
        except Exception as err:
            return {
                "success": False,
                "error": str(err),
            }

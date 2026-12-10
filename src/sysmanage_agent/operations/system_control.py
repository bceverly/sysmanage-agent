# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
System control operations module for SysManage agent.
Handles system control commands like shell execution, reboot, shutdown, and system updates.
"""

import asyncio
import functools
import logging
import os
import platform
import shlex
import socket
from typing import Any, Dict, List, Optional, Union

from src.sysmanage_agent.collection.antivirus_collection import AntivirusCollector
from src.i18n import _
from src.sysmanage_agent.collection.commercial_antivirus_collection import (
    CommercialAntivirusCollector,
    status_message as commercial_status_message,
)
from src.sysmanage_agent.collection.update_detection import UpdateDetector

# Flatpak: exit after answering; systemd restarts the unit (Restart=on-failure)
# and its ExecStartPre updates the app first (2026-12-01).
FLATPAK_APP = "org.sysmanage.Agent"
FLATPAK_EXIT_CODE = 75  # EX_TEMPFAIL
FLATPAK_EXIT_DELAY = 5.0


def _shutdown_command(flag: str) -> str:
    """``shutdown <flag> +1`` as this host can run it.

    Was ``sudo shutdown`` everywhere: OpenBSD has no sudo (t480, 2026-12-01:
    "/bin/sh: sudo: not found" when rebooted from the UI), an agent running
    as root needs nothing, and a non-root BSD PATH has no /sbin.  The BSDs'
    doas / sudoers rules grant /sbin/shutdown by that path."""
    system = platform.system()
    binary = "shutdown" if system == "Linux" else "/sbin/shutdown"
    command = f"{binary} {flag} +1"
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        return command
    return ("doas -n " if system == "OpenBSD" else "sudo ") + command


class SystemControl:
    """Handles system control operations for the agent."""

    def __init__(self, agent_instance):
        """Initialize system control with agent instance."""
        self.agent_instance = agent_instance
        self.logger = logging.getLogger(__name__)

    async def execute_shell_command(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a shell command with optional timeout."""
        command = parameters.get("command")
        working_dir = parameters.get("working_directory")
        timeout = parameters.get("timeout", 300)  # Default 5 minute timeout

        if not command:
            return {"success": False, "error": _("No command specified")}

        try:
            process = await asyncio.create_subprocess_shell(
                command,
                cwd=working_dir,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(), timeout=timeout
                )
            except asyncio.TimeoutError:
                # Kill the hung process
                try:
                    process.kill()
                    await process.wait()
                except ProcessLookupError:
                    pass
                return {
                    "success": False,
                    "error": _("Command timed out after %d seconds: %s")
                    % (timeout, command),
                    "result": {
                        "stdout": "",
                        "stderr": _("Command timed out after %d seconds") % timeout,
                        "exit_code": -1,
                    },
                    "exit_code": -1,
                }

            return {
                "success": process.returncode == 0,
                "result": {
                    "stdout": stdout.decode(),
                    "stderr": stderr.decode(),
                    "exit_code": process.returncode,
                },
                "exit_code": process.returncode,
            }
        except Exception as error:
            return {"success": False, "error": str(error)}

    async def fips_change(
        self, parameters: Dict[str, Any], enable: bool
    ) -> Dict[str, Any]:
        """Enable or disable FIPS mode on this host (Phase 14.4).

        The server's ``compliance_engine`` inferred the method (``ubuntu-pro`` /
        ``rhel`` / ``windows``) from the host OS.  FIPS changes require a reboot
        to fully take effect, so we run the switch command, resend the (current)
        posture, and flag ``reboot_required``; the post-reboot check-in reports
        the settled state.
        """
        params = parameters or {}
        method = params.get("method") or params.get("vendor")
        action = "enable" if enable else "disable"

        if method in ("ubuntu-pro", "ubuntu_pro"):
            command = f"sudo pro {action} fips --assume-yes"
        elif method in ("rhel", "rhel-fips", "fips-mode-setup"):
            command = f"sudo fips-mode-setup --{action}"
        elif method == "windows":
            value = "1" if enable else "0"
            command = (
                r'reg add "HKLM\System\CurrentControlSet\Control\Lsa'
                r'\FipsAlgorithmPolicy" /v Enabled /t REG_DWORD /d '
                f"{value} /f"
            )
        else:
            return {
                "success": False,
                "error": _("Unsupported FIPS method: %s") % method,
            }

        self.logger.info("Applying FIPS %s via: %s", action, command)
        result = await self.execute_shell_command({"command": command, "timeout": 600})
        result["fips_action"] = action
        result["reboot_required"] = bool(result.get("success"))

        # Resend the posture so the server reflects the change promptly (the
        # settled value lands after the reboot's check-in).
        try:
            fips_info = self.agent_instance.registration.get_fips_mode_info()
            message = self.agent_instance.create_message(
                "fips_compliance_update", fips_info
            )
            await self.agent_instance.send_message(message)
        except Exception as error:  # pylint: disable=broad-exception-caught
            self.logger.debug("Post-FIPS status resend failed: %s", error)

        return result

    async def get_detailed_system_info(self) -> Dict[str, Any]:
        """
        Get detailed system information and send all data to server.
        This triggers collection and sending of OS version, hardware, storage,
        network, users, groups, software, Ubuntu Pro info, and antivirus status.
        """
        try:
            # Trigger all the standard data collection and sending
            await self.agent_instance.update_os_version()
            await self.agent_instance.update_hardware()

            # Collect and send antivirus status (open source)
            try:
                antivirus_collector = AntivirusCollector()
                antivirus_status = antivirus_collector.collect_antivirus_status()
                await self._send_antivirus_status_update(antivirus_status)
            except Exception as error:
                self.logger.warning(
                    _("Failed to collect/send antivirus status: %s"), str(error)
                )

            # Collect and send commercial antivirus status: every product,
            # and an empty report too (it clears a product uninstalled).
            try:
                commercial_antivirus_collector = CommercialAntivirusCollector()
                commercial_antivirus_products = await asyncio.to_thread(
                    commercial_antivirus_collector.collect_commercial_antivirus_products
                )
                await self._send_commercial_antivirus_status_update(
                    commercial_antivirus_products
                )
            except Exception as error:
                self.logger.warning(
                    _("Failed to collect/send commercial antivirus status: %s"),
                    str(error),
                )

            # Collect and send Graylog attachment status
            try:
                await self.agent_instance.data_collector._send_graylog_status_update()  # pylint: disable=protected-access
            except Exception as error:
                self.logger.warning(
                    _("Failed to collect/send Graylog status: %s"), str(error)
                )

            # A heartbeat now: it carries restate's and restate-proxy's
            # versions, so Request Host Data refreshes the Backups pages.
            try:
                handler = self.agent_instance.message_handler
                await handler.send_message(handler.create_heartbeat_message())
            except Exception as error:  # pylint: disable=broad-except
                # The regular heartbeat follows within a minute.
                self.logger.debug(
                    "Heartbeat after Request Host Data not sent: %s", error
                )

            return {"success": True, "result": "System info refresh initiated"}
        except Exception as error:
            return {"success": False, "error": str(error)}

    async def update_system(
        self,
    ) -> Dict[str, Any]:  # NOSONAR - async required by interface
        """Update the system using the default package manager."""
        await asyncio.sleep(0)  # Yield to event loop for interface consistency
        try:
            update_detector = UpdateDetector()
            result = update_detector.update_system()
            return {"success": True, "result": result}
        except Exception as error:
            self.logger.error(_("Failed to update system: %s"), error)
            return {"success": False, "error": str(error)}

    async def restart_service(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Restart a system service."""
        service_name = parameters.get("service_name")

        if not service_name:
            return {"success": False, "error": _("No service name specified")}

        try:
            # Try systemctl first (most common)
            command = f"sudo systemctl restart {service_name}"
            result = await self.execute_shell_command({"command": command})
            return result
        except Exception as error:
            self.logger.error(
                _("Failed to restart service %s: %s"), service_name, error
            )
            return {"success": False, "error": str(error)}

    async def _ready_to_reboot(self) -> Dict[str, Any]:
        """collection/boot_safety.prepare_for_reboot, off the event loop: no
        package manager running, anything left part-way finished, and the
        host able to boot (2026-11-19)."""
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.collection import boot_safety

        return await asyncio.get_running_loop().run_in_executor(
            None, boot_safety.prepare_for_reboot
        )

    async def reboot_system(self) -> Dict[str, Any]:
        """Reboot the system -- unless it would not come back."""
        try:
            if platform.system().lower() != "windows":
                ready = await self._ready_to_reboot()
                if not ready["ok"]:
                    self.logger.warning("Reboot refused: %s", ready["reason"])
                    return {
                        "success": False,
                        "error": ready["reason"],
                        "reboot_refused": True,
                        "repaired": ready["repaired"],
                        "output": ready["output"],
                    }
            # Schedule reboot to allow response to be sent
            if platform.system().lower() == "windows":
                # Windows: shutdown /r /t 60 (reboot in 60 seconds)
                # The agent runs as SYSTEM so no elevation needed
                command = 'shutdown /r /t 60 /c "Reboot initiated by SysManage"'
            else:
                # Unix: shutdown -r +1 (reboot in 1 minute)
                command = _shutdown_command("-r")

            result = await self.execute_shell_command({"command": command})

            if result["success"]:
                return {
                    "success": True,
                    "result": _("System reboot scheduled in 1 minute"),
                }
            return result
        except Exception as error:
            self.logger.error(_("Failed to reboot system: %s"), error)
            return {"success": False, "error": str(error)}

    async def shutdown_system(self) -> Dict[str, Any]:
        """Shutdown the system."""
        try:
            # Schedule shutdown to allow response to be sent
            if platform.system().lower() == "windows":
                # Windows: shutdown /s /t 60 (shutdown in 60 seconds)
                # The agent runs as SYSTEM so no elevation needed
                command = 'shutdown /s /t 60 /c "Shutdown initiated by SysManage"'
            else:
                # Unix: shutdown -h +1 (halt in 1 minute)
                command = _shutdown_command("-h")

            result = await self.execute_shell_command({"command": command})

            if result["success"]:
                return {
                    "success": True,
                    "result": _("System shutdown scheduled in 1 minute"),
                }
            return result
        except Exception as error:
            self.logger.error(_("Failed to shutdown system: %s"), error)
            return {"success": False, "error": str(error)}

    async def release_upgrade(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Perform a distro release-upgrade (Phase 14.3).

        The server's ``lifecycle_engine`` has already inferred the upgrade
        method and target version and recorded a ``ReleaseUpgradeJob``; here the
        agent runs the matching non-interactive upgrade command.  These are
        long-running and usually reboot the host, so the agent kicks the upgrade
        off and reports the launch result -- job status is finalized on the next
        check-in.
        """
        method = parameters.get("method")
        to_version = parameters.get("to_version")
        job_id = parameters.get("job_id")

        # Static (version-independent) upgrade commands.
        command = {
            "do-release-upgrade": (
                # The variable goes BEFORE sudo and crosses it by the sudoers
                # env_keep line; ``sudo VAR=value`` is refused without SETENV.
                "DEBIAN_FRONTEND=noninteractive sudo "
                "do-release-upgrade -f DistUpgradeViewNonInteractive"
            ),
            "zypper-dup": "sudo zypper --non-interactive --gpg-auto-import-keys dup",
        }.get(method)

        # Version-dependent methods.
        if command is None and method == "dnf-system-upgrade":
            if not to_version:
                return {
                    "success": False,
                    "error": _("dnf-system-upgrade requires a target version"),
                }
            rel = shlex.quote(str(to_version))
            command = (
                "sudo dnf -y install dnf-plugin-system-upgrade && "
                f"sudo dnf -y system-upgrade download --releasever={rel} "
                "--allowerasing && "
                "sudo dnf -y system-upgrade reboot"
            )
        elif command is None and method == "freebsd-update":
            if not to_version:
                return {
                    "success": False,
                    "error": _("freebsd-update requires a target version"),
                }
            rel = shlex.quote(str(to_version))
            command = (
                f"sudo PAGER=cat freebsd-update -r {rel} upgrade && "
                "sudo PAGER=cat freebsd-update install"
            )

        if command is None:
            return {
                "success": False,
                "error": _("Unknown release-upgrade method: %s") % method,
            }

        self.logger.info(
            "Starting release-upgrade (job %s): %s -> %s",
            job_id,
            method,
            to_version,
        )
        return await self.execute_shell_command({"command": command})

    async def update_agent(self, parameters=None) -> Dict[str, Any]:
        """Update the sysmanage-agent package to the latest version."""
        try:
            system = platform.system().lower()
            if system == "linux":
                return await self._update_agent_linux()
            if system.startswith("freebsd"):
                return await self._update_agent_freebsd()
            # Windows, macOS, OpenBSD, NetBSD: from the agent repository
            # (they refused outright until 2026-12-01).
            return await self._update_agent_from_repository(parameters)
        except Exception as error:
            self.logger.error(_("Failed to update agent: %s"), error)
            return {"success": False, "error": str(error)}

    @staticmethod
    def _detect_linux_distro() -> tuple:
        """Detect Linux distribution ID and ID_LIKE values."""
        # platform.freedesktop_os_release() is Python 3.10+; fall through
        # to the file parser on older interpreters rather than crashing.
        if hasattr(platform, "freedesktop_os_release"):
            try:
                os_release = platform.freedesktop_os_release()
                return (
                    os_release.get("ID", "").lower(),
                    os_release.get("ID_LIKE", "").lower(),
                )
            except OSError:
                pass

        try:
            distro_id = ""
            distro_id_like = ""
            with open("/etc/os-release", encoding="utf-8") as os_release_file:
                for line in os_release_file:
                    if line.startswith("ID="):
                        distro_id = line.strip().split("=", 1)[1].strip('"').lower()
                    elif line.startswith("ID_LIKE="):
                        distro_id_like = (
                            line.strip().split("=", 1)[1].strip('"').lower()
                        )
            return distro_id, distro_id_like
        except FileNotFoundError:
            return None, None

    async def _update_agent_linux(self) -> Dict[str, Any]:
        """Update agent on Linux using the appropriate package manager."""
        if os.environ.get("FLATPAK_ID") == FLATPAK_APP:
            # The sandbox cannot update itself; its user unit runs
            # ``flatpak update`` before every start (installer/flatpak), so
            # the agent answers, then exits for systemd to restart it.
            asyncio.get_running_loop().call_later(
                FLATPAK_EXIT_DELAY, os._exit, FLATPAK_EXIT_CODE
            )
            return {
                "success": True,
                "result": _(
                    "The agent restarts now; Flatpak updates it before it starts again"
                ),
            }
        snap = os.environ.get("SNAP_NAME", "")
        if snap.startswith("sysmanage-agent"):
            # snapd does the refresh (and the restart); --no-wait returns
            # before it stops this agent.
            return await self._agent_update_command(
                f"snap refresh --no-wait {shlex.quote(snap)}"
            )
        distro_id, distro_id_like = self._detect_linux_distro()
        if distro_id is None:
            return {
                "success": False,
                "error": _("Cannot detect Linux distribution"),
            }

        combined = f"{distro_id} {distro_id_like}"

        if "debian" in combined or "ubuntu" in combined:
            command = (
                "sudo apt-get update "
                "&& sudo apt-get install --only-upgrade -y sysmanage-agent"
            )
        elif "fedora" in combined or "rhel" in combined:
            command = "sudo dnf upgrade -y sysmanage-agent"
        elif "suse" in combined:
            command = "sudo zypper --non-interactive update sysmanage-agent"
        elif distro_id == "alpine":
            # No apk repository carries the agent: the published .apk, from
            # the agent repository like the BSDs (2026-12-09).
            return await self._update_agent_from_repository(None, system="alpine")
        elif distro_id == "arch" or "arch" in distro_id_like.split():
            # The AUR has no binary repository: built here (2026-12-01).
            return await self._update_agent_from_repository(None, aur=True)
        else:
            return {
                "success": False,
                "error": _("Unsupported Linux distribution: %s") % distro_id,
            }

        return await self._agent_update_command(command)

    async def _agent_update_command(self, command: str) -> Dict[str, Any]:
        result = await self.execute_shell_command({"command": command})
        if result["success"]:
            return {
                "success": True,
                "result": _("Agent updated successfully"),
            }
        return result

    async def _update_agent_from_repository(
        self, parameters, aur: bool = False, system: Optional[str] = None
    ) -> Dict[str, Any]:
        """Download, verify and start installing the newest agent package;
        the new agent reports its version when it is back up."""
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.core.version import get_agent_version
        from src.sysmanage_agent.operations import agent_self_upgrade as upgrade

        current = get_agent_version()
        if current.endswith("-dev"):
            # A package would not replace the checkout that is running.
            return {
                "success": False,
                "error": _("This agent runs from a source checkout; update it there"),
            }
        # The mirror comes from this host's own config, never the command: a
        # server that could name the URL could have every agent install its
        # package as root (ROADMAP 28.6).  ``parameters`` is not read.
        del parameters
        config = getattr(self.agent_instance, "config", None)
        local = {"repository_url": config.get("agent_upgrade.repository_url")}
        try:
            if aur:
                job = functools.partial(upgrade.upgrade_from_aur, current)
            else:
                job = functools.partial(upgrade.upgrade, local, current, system=system)
            outcome = await asyncio.get_running_loop().run_in_executor(None, job)
        except (upgrade.UpgradeError, OSError) as error:
            self.logger.error(_("Agent upgrade failed: %s"), error)
            return {"success": False, "error": _("Agent upgrade failed: %s") % error}
        if not outcome["started"]:
            return {
                "success": True,
                "result": _("The agent is already at the latest version (%s)")
                % outcome["version"],
            }
        self.logger.info("Agent upgrade to %s started (%s)", outcome["version"],
                         outcome["log"])  # fmt: skip
        return {
            "success": True,
            "result": _("Agent upgrade to %s started; the agent restarts when it "
                        "is installed") % outcome["version"],
        }  # fmt: skip

    async def _update_agent_freebsd(self) -> Dict[str, Any]:
        """Update agent on FreeBSD: with pkg where a repository carries it,
        otherwise from the agent repository like the other BSDs (an agent
        installed from a file is in no pkg repository, so ``pkg upgrade``
        found nothing -- freebsd lab, 2026-12-10)."""
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.collection import agent_release_updates

        loop = asyncio.get_running_loop()
        if not await loop.run_in_executor(
            None, agent_release_updates.freebsd_from_repository
        ):
            return await self._update_agent_from_repository(None, system="freebsd")
        return await self._agent_update_command(
            "sudo pkg update && sudo pkg upgrade -y sysmanage-agent"
        )

    async def _send_antivirus_status_update(self, antivirus_status: Dict[str, Any]):
        """Send antivirus status update to server."""
        try:
            system_info = self.agent_instance.registration.get_system_info()
            message = self.agent_instance.create_message(
                "antivirus_status_update",
                {
                    "hostname": system_info.get("hostname") or socket.gethostname(),
                    "software_name": antivirus_status.get("software_name"),
                    "install_path": antivirus_status.get("install_path"),
                    "version": antivirus_status.get("version"),
                    "enabled": antivirus_status.get("enabled"),
                },
            )
            await self.agent_instance.send_message(message)
            self.logger.info("Sent antivirus status update to server")
        except Exception as error:
            self.logger.error(_("Failed to send antivirus status update: %s"), error)

    async def _send_commercial_antivirus_status_update(
        self, commercial_antivirus_products: Union[List[Dict[str, Any]], Dict[str, Any]]
    ):
        """Send every commercial antivirus product to the server (one
        product's dict is still accepted)."""
        try:
            products = commercial_antivirus_products
            if isinstance(products, dict):
                products = [products] if products.get("product_name") else []
            system_info = self.agent_instance.registration.get_system_info()
            message = self.agent_instance.create_message(
                "commercial_antivirus_status_update",
                commercial_status_message(
                    products, system_info.get("hostname") or socket.gethostname()
                ),
            )
            await self.agent_instance.send_message(message)
            self.logger.info("Sent commercial antivirus status update to server")
        except Exception as error:
            self.logger.error(
                _("Failed to send commercial antivirus status update: %s"), error
            )

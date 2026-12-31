# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
System control operations module for SysManage agent.
Handles system control commands like shell execution, reboot, shutdown, and system updates.
"""

import asyncio
import contextlib
import functools
import inspect
import logging
import os
import platform
import shlex
import shutil
import socket
from typing import Any, Dict, List, Optional, Union

from src.sysmanage_agent.collection.antivirus_collection import AntivirusCollector
from src.i18n import _
from src.sysmanage_agent.core.agent_privileges import (
    elevate_shell,
    escalate_service_cmd,
)
from src.sysmanage_agent.collection.commercial_antivirus_collection import (
    CommercialAntivirusCollector,
    status_message as commercial_status_message,
)
from src.sysmanage_agent.collection.update_detection import UpdateDetector
from src.sysmanage_agent.backup import reboot_hold
from src.sysmanage_agent.core import service_manager
from src.sysmanage_agent.core.async_utils import run_command_async
from src.sysmanage_agent.operations import agent_update_source
from src.sysmanage_agent.operations import fips_switch
from src.sysmanage_agent.operations import package_applicability
from src.sysmanage_agent.operations import shell_bounds

# Flatpak: exit after answering; systemd restarts the unit (Restart=on-failure)
# and its ExecStartPre updates the app first (2026-12-01).
FLATPAK_APP = "org.sysmanage.Agent"
FLATPAK_EXIT_CODE = 75  # EX_TEMPFAIL
FLATPAK_EXIT_DELAY = 5.0
# A release upgrade downloads and installs a whole distribution.
RELEASE_UPGRADE_TIMEOUT = 6 * 60 * 60


def _shutdown_command(flag: str) -> str:
    """``shutdown <flag> +1`` as this host can run it.

    Was ``sudo shutdown`` everywhere: OpenBSD has no sudo (t480, 2026-12-01:
    "/bin/sh: sudo: not found" when rebooted from the UI), an agent running
    as root needs nothing, and a non-root BSD PATH has no /sbin.  The BSDs'
    doas / sudoers rules grant /sbin/shutdown by that path."""
    system = platform.system()
    if system == "Linux" and not shutil.which("shutdown") and shutil.which("reboot"):
        # Alpine's busybox has no shutdown: its reboot / poweroff take a
        # delay in seconds (28.3 lab, 2026-12-18: a reboot request did nothing).
        return elevate_shell(("reboot" if flag == "-r" else "poweroff") + " -d 60")
    binary = "shutdown" if system == "Linux" else "/sbin/shutdown"
    return elevate_shell(f"{binary} {flag} +1")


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
        # Default 5 minutes; 1 s up to a day, a number (ROADMAP 28.2).
        timeout = shell_bounds.timeout_seconds(parameters.get("timeout"))

        if not command:
            return {"success": False, "error": _("No command specified")}
        if timeout is None:
            return {"success": False, "error": _("Invalid timeout")}
        refused = shell_bounds.working_dir_refusal(working_dir)
        if refused:
            return {"success": False, "error": refused}

        try:
            process = await asyncio.create_subprocess_shell(
                # The execute_shell feature; agent_utils gates it with script_approval.
                # nosemgrep: sysmanage-subprocess-from-message -- gated: script_approval
                command,
                cwd=working_dir,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            try:
                stdout, stderr, cut = await asyncio.wait_for(
                    shell_bounds.communicate_capped(process), timeout=timeout
                )
            except asyncio.TimeoutError:
                # Kill the hung process
                with contextlib.suppress(ProcessLookupError):  # already gone
                    process.kill()
                    await process.wait()
                # Never the command itself: it may carry a secret.
                return {
                    "success": False,
                    "error": _("Command timed out after %d seconds") % timeout,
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
                    "stdout": stdout.decode(errors="replace"),
                    "stderr": stderr.decode(errors="replace"),
                    "exit_code": process.returncode,
                },
                "exit_code": process.returncode,
                **({"output_truncated": True} if cut else {}),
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
        command, refusal = fips_switch.command_for(method, enable)
        if refusal:
            return {"success": False, "error": refusal}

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
        self, parameters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:  # NOSONAR - async required by interface
        """Apply every routine update this host's scan finds (system_update).
        ``parameters`` may carry a Mac's volume owner password, still
        encrypted to this host (operations/macos_volume_owner)."""
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.operations import system_update

        try:
            return await system_update.update_system(
                self.agent_instance,
                UpdateDetector().get_available_updates,
                parameters,
            )
        except Exception as error:
            self.logger.error(_("Failed to update system: %s"), error)
            return {"success": False, "error": str(error)}

    async def restart_service(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Restart a system service."""
        service_name = parameters.get("service_name")

        if not service_name:
            return {"success": False, "error": _("No service name specified")}

        try:
            # The same service control the service_control command uses:
            # systemd, OpenRC, the BSDs, launchd and sc.exe, through the
            # privileged runner -- this used to be ``sudo systemctl restart``
            # on every OS (ROADMAP 28.16, G-13).
            handler = getattr(self.agent_instance, "message_processor", None)
            control = getattr(handler, "_process_service_control_action", None)
            if inspect.iscoroutinefunction(control):
                return await control("restart", service_name)
            return await self._restart_by_argv(service_name)
        except Exception as error:
            self.logger.error(
                _("Failed to restart service %s: %s"), service_name, error
            )
            return {"success": False, "error": str(error)}

    async def _restart_by_argv(self, service_name: Any) -> Dict[str, Any]:
        """restart_service with no message processor to hand it to: the argv
        core/service_manager builds (a validated name, ``--`` before a
        systemd unit), never a shell (ROADMAP 28.2)."""
        try:
            argv = service_manager.build_control_cmd("restart", service_name)
        except service_manager.InvalidServiceName:
            self.logger.warning(_("Refused to restart invalid service name"))
            return {"success": False, "error": _("Invalid service name")}
        if argv is None:
            return {
                "success": False,
                "error": _("No supported service manager was found on this host"),
            }
        if service_manager.is_windows_restart("restart"):
            ok, error = await service_manager.windows_restart(
                argv[0], service_name, run_command_async
            )
            return {"success": True} if ok else {"success": False, "error": error}
        result = await run_command_async(escalate_service_cmd(argv), timeout=60.0)
        if result.returncode == 0:
            return {"success": True, "service": service_name}
        return {
            "success": False,
            "error": (result.stderr or "").strip()
            or (result.stdout or "").strip()
            or _("Unknown error"),
        }

    async def _ready_to_reboot(self) -> Dict[str, Any]:
        """collection/boot_safety.prepare_for_reboot, off the event loop: no
        package manager running, anything left part-way finished, and the
        host able to boot (2026-11-19)."""
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.collection import boot_safety

        return await asyncio.get_running_loop().run_in_executor(
            None, boot_safety.prepare_for_reboot
        )

    async def reboot_system(
        self, parameters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Reboot the system -- after the backup jobs running on it finish
        (backup/reboot_hold; ``force`` reboots now anyway), and never when it
        would not come back."""
        if (parameters or {}).get("force"):
            if reboot_hold.release() and reboot_hold.deferred_reboot():
                # The waiting reboot goes ahead now, in its own task.
                return {
                    "success": True,
                    "result": _("System reboot starting within a minute"),
                }
            return await self._reboot_now()
        waiting = reboot_hold.defer_reboot(self._reboot_now)
        if waiting is None:
            return await self._reboot_now()
        job = (waiting.get("job") or {}).get("action") or ""
        self.logger.info("Reboot deferred until backup job %s finishes", job)
        return {
            "success": True,
            "deferred": True,
            "waiting_for": waiting.get("job"),
            "deadline": waiting.get("deadline"),
            "result": _(
                "Reboot deferred: it waits for the running backup job (%(job)s) "
                "to finish, at most until %(deadline)s."
            )
            % {"job": job, "deadline": waiting.get("deadline")},
        }

    async def _reboot_now(self) -> Dict[str, Any]:
        """Reboot the system now -- unless it would not come back."""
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
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.operations import (
            release_upgrade,
            release_upgrade_resume,
        )

        requested = parameters.get("method")
        to_version = parameters.get("to_version")
        job_id = parameters.get("job_id")

        # The host's own method (operations/release_upgrade): the server
        # infers one from the OS name, which sent Debian, RHEL and SLES
        # commands they do not have (GAP-A9).
        method, command, error = release_upgrade.command_for(
            requested, to_version, release_upgrade.host_identity()
        )
        if self._macos_with_volume_owner(method, to_version, parameters):
            return await self._macos_release_upgrade(parameters, job_id, method)
        if command is None:
            return {
                "success": False,
                "error": error,
                "job_id": job_id,
                "method": method,
                "to_version": to_version,
            }
        if method != requested:
            self.logger.info("Release upgrade: %s requested, %s fits this host",
                             requested, method)  # fmt: skip

        self.logger.info(
            "Starting release-upgrade (job %s): %s -> %s",
            job_id,
            method,
            to_version,
        )
        # It reboots the host at its end: not under a running backup job.
        await reboot_hold.wait_until_idle(reboot_hold.RELEASE_UPGRADE)
        if method == release_upgrade.FREEBSD:
            # The userland goes in after the reboot (release_upgrade_resume).
            release_upgrade_resume.write_marker(
                release_upgrade.freebsd_release(to_version), job_id
            )
        # Hours, not the 5-minute default: a timeout kills the upgrade
        # part-way, which is how a host is left unbootable.
        result = await self.execute_shell_command(
            {"command": command, "timeout": RELEASE_UPGRADE_TIMEOUT}
        )
        if method == release_upgrade.FREEBSD and not result.get("success"):
            release_upgrade_resume.clear_marker()
        # Echoed so the server closes the job this answers (G24).
        result.update({"job_id": job_id, "method": method, "to_version": to_version})
        return result

    @staticmethod
    def _macos_with_volume_owner(method, to_version, parameters) -> bool:
        """An Apple Silicon macOS upgrade the server sent a volume owner
        password for (operations/macos_volume_owner)."""
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.operations import macos_volume_owner, release_upgrade

        if method != release_upgrade.MACOS:
            return False
        if parameters.get(macos_volume_owner.PARAMETER) is None:
            return False
        return not to_version or bool(release_upgrade.version_ok(to_version))

    async def _macos_release_upgrade(self, parameters, job_id, method):
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.operations import macos_volume_owner

        to_version = parameters.get("to_version")
        self.logger.info("Starting release-upgrade (job %s): %s -> %s as the "
                         "volume owner", job_id, method, to_version)  # fmt: skip
        await reboot_hold.wait_until_idle(reboot_hold.RELEASE_UPGRADE)
        result = await asyncio.get_running_loop().run_in_executor(
            None,
            functools.partial(
                macos_volume_owner.release_upgrade,
                to_version,
                parameters,
                RELEASE_UPGRADE_TIMEOUT,
            ),
        )
        result.update({"job_id": job_id, "method": method, "to_version": to_version})
        return result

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

    async def _update_agent_packaged(self) -> Optional[Dict[str, Any]]:
        """Flatpak and snap builds, which their stores update; None for a
        native package."""
        if os.environ.get("FLATPAK_ID") == FLATPAK_APP:
            return self._update_agent_flatpak()
        snap = os.environ.get("SNAP_NAME", "")
        if snap == agent_update_source.STRICT_SNAP:
            # Strict confinement has no snapd-control plug and no snap
            # binary: snapd's own refresh is the only path (E-13).
            return {
                "success": True,
                "result": _("The snap store updates this agent automatically"),
            }
        if snap.startswith("sysmanage-agent"):
            # snapd does the refresh (and the restart); --no-wait returns
            # before it stops this agent.
            return await self._agent_update_command(
                f"snap refresh --no-wait {shlex.quote(snap)}"
            )
        return None

    @staticmethod
    def _update_agent_flatpak() -> Dict[str, Any]:
        """The sandbox cannot update itself (ROADMAP 28.16).  Its user unit
        (installer/flatpak) runs ``flatpak update`` before every start, so
        under that unit the agent answers, then exits for systemd to restart
        it; started any other way, it says what to run on the host."""
        if not package_applicability.flatpak_updater():
            return {
                "success": False,
                "error": _(
                    "The Flatpak sandbox cannot update the agent itself. On the "
                    "host, run %(command)s, or install the agent's service with "
                    "%(script)s, which updates the agent every time it starts."
                )
                % {
                    "command": "flatpak update org.sysmanage.Agent",
                    "script": "sysmanage-service-install.sh",
                },
            }
        asyncio.get_running_loop().call_later(
            FLATPAK_EXIT_DELAY, os._exit, FLATPAK_EXIT_CODE
        )
        return {
            "success": True,
            "result": _(
                "The Flatpak sandbox cannot update the agent itself: the agent "
                "stops now, and its service runs %(command)s before starting it "
                "again."
            )
            % {"command": "flatpak update"},
        }

    async def _update_agent_linux(self) -> Dict[str, Any]:
        """Update agent on Linux using the appropriate package manager."""
        packaged = await self._update_agent_packaged()
        if packaged is not None:
            return packaged
        distro_id, distro_id_like = self._detect_linux_distro()
        if distro_id is None:
            return {
                "success": False,
                "error": _("Cannot detect Linux distribution"),
            }

        combined = f"{distro_id} {distro_id_like}"

        if "debian" in combined or "ubuntu" in combined:
            family = "debian"
            command = (
                elevate_shell("apt-get update")
                + " && "
                + elevate_shell("apt-get install --only-upgrade -y sysmanage-agent")
            )
        elif "fedora" in combined or "rhel" in combined:
            family = "rhel"
            command = elevate_shell("dnf upgrade -y sysmanage-agent")
        elif "suse" in combined:
            family = "suse"
            command = elevate_shell("zypper --non-interactive update sysmanage-agent")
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

        refusal = await self._no_newer_agent(family)
        if refusal is not None:
            return refusal
        return await self._agent_update_command(command)

    async def _no_newer_agent(self, family: str) -> Optional[Dict[str, Any]]:
        """The answer when no repository offers a newer agent; None to go
        ahead.  The package managers exit 0 with nothing to upgrade, which
        was reported as an upgrade (GAP-A30)."""
        state = await asyncio.get_running_loop().run_in_executor(
            None, agent_update_source.repository_state, family
        )
        if state == agent_update_source.CURRENT:
            return {
                "success": True,
                "result": _(
                    "The agent is already at the latest version its repository offers"
                ),
            }
        if state == agent_update_source.NO_REPOSITORY:
            return {
                "success": False,
                "error": _(
                    "No package repository on this host offers sysmanage-agent "
                    "(it was installed from a downloaded package), so it cannot "
                    "update itself. Add the SysManage package repository, or "
                    "install the new package by hand."
                ),
            }
        return None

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
                job = functools.partial(upgrade.upgrade_from_aur, current, local)
            else:
                job = functools.partial(upgrade.upgrade, local, current, system=system,
                                        vouch=self._vouch_from_thread())  # fmt: skip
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

    def _vouch_from_thread(self):
        """``vouch(kind, names, channel)`` for the upgrade's worker thread:
        the server's signed checksum (and its command keys), asked on this
        loop (ROADMAP 28.3: a non-root agent installs only what it signed)."""
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.core import package_vouch

        loop = asyncio.get_running_loop()
        agent = self.agent_instance

        def vouch(kind, names, channel):
            future = asyncio.run_coroutine_threadsafe(
                package_vouch.signed_hashes(agent, kind, names, channel), loop
            )
            try:
                envelope = future.result(timeout=180)
            except Exception as error:  # pylint: disable=broad-except
                raise package_vouch.VouchError(str(error)) from error
            return envelope, package_vouch.announcement_of(agent)

        return vouch

    async def _update_agent_freebsd(self) -> Dict[str, Any]:
        """Update agent on FreeBSD: with pkg where a repository carries it,
        otherwise through agent_self_upgrade, which first configures the
        project's signed pkg repository with its pinned key (an agent
        installed from a file is in no pkg repository, so ``pkg upgrade``
        found nothing -- freebsd lab, 2026-12-10; never a package file since
        28.6, 2026-12-27)."""
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.collection import agent_release_updates

        loop = asyncio.get_running_loop()
        if not await loop.run_in_executor(
            None, agent_release_updates.freebsd_from_repository
        ):
            return await self._update_agent_from_repository(None, system="freebsd")
        return await self._agent_update_command(
            elevate_shell("pkg update")
            + " && "
            + elevate_shell("pkg upgrade -y sysmanage-agent")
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

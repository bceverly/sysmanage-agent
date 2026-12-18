# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Package operations module for SysManage agent.
Handles package installation, uninstallation, and related operations.
"""

import asyncio
import json
import logging
import os
import socket
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from src.sysmanage_agent.core.agent_privileges import elevate, elevate_shell
from src.database.base import get_database_manager
from src.database.models import InstallationRequestTracking
from src.i18n import N_, _
from src.sysmanage_agent.collection.update_detection import UpdateDetector
from src.sysmanage_agent.operations import package_installation_helpers
from src.sysmanage_agent.operations import package_uninstall
from src.sysmanage_agent.operations.package_name_guard import (
    package_list_problem,
    package_name_problem,
)
from src.sysmanage_agent.operations.package_removal_guard import protected_package

# apt runs non-interactively.  These travel in the ENVIRONMENT, kept across
# sudo by the sudoers ``env_keep`` line, not as ``sudo VAR=value`` arguments:
# sudo refuses those unless the rule carries SETENV, so every install from
# the Install dialog failed on Ubuntu with "sudo: sorry, you are not allowed
# to set the following environment variables" (found on a fresh Ubuntu
# 24.04 install, 2026-11-05).  A host with an older sudoers file just drops
# the variables -- apt has no terminal and stays non-interactive anyway.
# 28.2: fixed answers for refused requests (the reason goes to the log).
_BAD_PACKAGE_LIST = N_("Invalid package list")
_PROTECTED_REMOVAL = N_(
    "%s is never removed by SysManage: the host needs it to stay reachable and managed"
)

_APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "DEBCONF_NONINTERACTIVE_SEEN": "true"}


# distro family -> the command that refreshes its package catalog.  Arch has
# none on purpose: ``pacman -Sy`` alone is a partial upgrade.
_REFRESH_COMMANDS = {
    "debian": "apt-get update",
    "rhel": "dnf check-update",
    "suse": "zypper refresh",
    "alpine": "apk update",
}


def _apt_env() -> Dict[str, str]:
    return {**os.environ, **_APT_ENV}


def _create_uninstall_record(
    request_id: str, requested_by: str, packages: List[Dict[str, Any]]
) -> Tuple[bool, str]:
    """Create a tracking record for an uninstall request."""
    try:
        db_manager = get_database_manager()
        with db_manager.get_session() as session:
            tracking_record = InstallationRequestTracking(
                request_id=request_id,
                requested_by=requested_by,
                status="in_progress",
                packages_json=json.dumps(packages),
                received_at=datetime.now(timezone.utc),
                started_at=datetime.now(timezone.utc),
            )
            session.add(tracking_record)
            session.commit()
        return True, ""
    except Exception as error:
        return False, f"Failed to store uninstall request: {str(error)}"


def _install_outcome(result: Any) -> Tuple[bool, Any, Any]:
    """``(success, error_message, installed_version)`` of one install."""
    if isinstance(result, dict):
        return result.get("success", True), result.get("error"), result.get("version")
    if isinstance(result, str) and (
        # Some installations return string output
        "error" in result.lower()
        or "failed" in result.lower()
    ):
        return False, result, None
    return True, None, None


def _validate_uninstall_packages(
    packages: List[Dict[str, Any]], logger: logging.Logger
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Validate packages for uninstallation."""
    valid_packages = []
    failed_packages = []
    for package in packages:
        package_name = package.get("package_name")
        if not package_name:
            logger.warning(_("Skipping package with no name"))
            failed_packages.append({"package": package, "error": _("No package name")})
            continue
        problem = package_name_problem(package_name, package.get("package_manager"))
        if problem:
            logger.warning("Refusing package %r: %s", package_name, problem)
            failed_packages.append({"package": package, "error": problem})
            continue
        protected = protected_package(package_name)
        if protected:
            # 28.2: sudo, sshd, the kernel meta package, the agent itself.
            logger.warning("Refusing to remove protected package %r", package_name)
            failed_packages.append(
                {"package": package, "error": _(_PROTECTED_REMOVAL) % protected}
            )
            continue
        valid_packages.append(package)
    return valid_packages, failed_packages


def _group_uninstall_packages(
    valid_packages: List[Dict[str, Any]],
) -> Dict[str, List[Dict[str, Any]]]:
    """Group packages by package manager for uninstallation."""
    package_groups: Dict[str, List[Dict[str, Any]]] = {}
    for package in valid_packages:
        package_manager = package.get("package_manager", "auto") or "auto"
        if package_manager == "auto":
            # The host's own manager, as for installs: this said "apt" on
            # every OS, so removals elsewhere could never work (GAP-A1).
            package_manager = (
                package_installation_helpers._host_package_manager()  # pylint: disable=protected-access
            )
        if package_manager not in package_groups:
            package_groups[package_manager] = []
        package_groups[package_manager].append(package)
    return package_groups


def _process_apt_uninstall_result(
    result: Dict[str, Any], pkg_list: List[Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    """Process the result of one batch removal (apt or any other manager)."""
    success_packages = []
    failed_packages = []
    uninstall_log = []

    if result.get("success", False):
        for package in pkg_list:
            package_name = package["package_name"]
            success_packages.append({"package_name": package_name, "result": result})
            uninstall_log.append(f"[OK] {package_name} uninstalled successfully")
    else:
        error_msg = result.get("error", "Unknown error")
        for package in pkg_list:
            package_name = package["package_name"]
            failed_packages.append(
                {"package_name": package_name, "error": error_msg, "result": result}
            )
            uninstall_log.append(f"[FAIL] {package_name} failed: {error_msg}")

    return success_packages, failed_packages, uninstall_log


def _update_uninstall_record(
    request_id: str,
    overall_success: bool,
    uninstall_log_text: str,
    logger: logging.Logger,
) -> None:
    """Update the tracking record with completion status."""
    try:
        db_manager = get_database_manager()
        with db_manager.get_session() as session:
            tracking_record = (
                session.query(InstallationRequestTracking)
                .filter_by(request_id=request_id)
                .first()
            )
            if tracking_record:
                tracking_record.status = "completed" if overall_success else "failed"
                tracking_record.completed_at = datetime.now(timezone.utc)
                tracking_record.result_log = uninstall_log_text
                tracking_record.success = "true" if overall_success else "false"
                session.commit()
    except Exception as error:
        logger.exception(_("Failed to update uninstall tracking record: %s"), error)


class PackageOperations:
    """Handles package-related operations for the agent."""

    def __init__(self, agent_instance):
        """Initialize package operations with agent instance."""
        self.agent_instance = agent_instance
        self.logger = logging.getLogger(__name__)

    async def install_package(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Install a package using the appropriate package manager."""
        package_name = parameters.get("package_name")
        package_manager = parameters.get("package_manager")
        installation_id = parameters.get("installation_id")
        requested_by = parameters.get("requested_by")

        if not package_name:
            return {"success": False, "error": _("No package name specified")}
        # 28.2: the batch paths checked names, this one did not, so
        # ``https://host/x.rpm`` reached dnf as root.
        problem = package_name_problem(package_name, package_manager)
        if problem:
            self.logger.warning("Refusing package %r: %s", package_name, problem)
            return {"success": False, "error": problem}

        self.logger.info(
            "Installing package %s (installation_id: %s, requested_by: %s)",
            package_name,
            installation_id,
            requested_by,
        )

        try:
            # Send installation started status update
            if installation_id:
                await self._send_installation_status_update(
                    installation_id, "installing", package_name, requested_by
                )

            # On a worker thread: the install is a blocking package-manager run
            # (up to minutes), and on the event loop it froze the WHOLE agent
            # -- heartbeats, and the urgent hardware report of an md array
            # failing while a ClamAV deploy plan ran (2026-10-14, 22 s late).
            update_detector = UpdateDetector()
            result = await asyncio.to_thread(
                update_detector.install_package, package_name, package_manager
            )

            success, error_message, installed_version = _install_outcome(result)

            # Send installation completion status update
            if installation_id:
                await self._send_installation_status_update(
                    installation_id,
                    "completed" if success else "failed",
                    package_name,
                    requested_by,
                    error_message=error_message,
                    installed_version=installed_version,
                    installation_log=str(result) if result else None,
                )

            return {
                "success": success,
                "result": result,
                "installation_id": installation_id,
                "package_name": package_name,
                "installed_version": installed_version,
                "error": error_message,
            }

        except Exception as error:
            error_message = str(error)
            self.logger.error(
                _("Failed to install package %s: %s"), package_name, error
            )

            # Send installation failed status update
            if installation_id:
                await self._send_installation_status_update(
                    installation_id,
                    "failed",
                    package_name,
                    requested_by,
                    error_message=error_message,
                )

            return {
                "success": False,
                "error": error_message,
                "installation_id": installation_id,
                "package_name": package_name,
            }

    async def install_packages(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Install multiple packages using UUID-based grouping.

        This is the new method that handles the UUID request from the server.
        It stores the request in the database and installs all packages as a group.
        """
        request_id = parameters.get("request_id")
        packages = parameters.get("packages", [])
        requested_by = parameters.get("requested_by")

        if not request_id:
            return {"success": False, "error": _("No request_id specified")}

        if not packages:
            return {
                "success": False,
                "error": _("No packages specified for installation"),
            }
        problem = package_list_problem(packages)
        if problem:
            self.logger.warning("Refused an install request: %s", problem)
            return {"success": False, "error": _(_BAD_PACKAGE_LIST)}

        self.logger.info(
            "Installing %d packages for request %s (requested_by: %s)",
            len(packages),
            request_id,
            requested_by,
        )

        # Store the request in agent database for tracking
        success, error_msg = (
            package_installation_helpers.create_installation_tracking_record(
                request_id, requested_by, packages
            )
        )
        if not success:
            return {"success": False, "error": error_msg}

        # Validate packages and extract valid ones
        valid_packages, failed_packages = (
            package_installation_helpers.validate_packages(packages, self.logger)
        )

        if not valid_packages:
            installation_log = ["No valid packages to install"]
            return {
                "success": True,
                "message": "No packages to install",
                "log": installation_log,
                "failed_packages": failed_packages,
                "success_packages": [],
            }

        # Group packages by package manager
        package_groups = package_installation_helpers.group_packages_by_manager(
            valid_packages
        )

        # Install packages for each package manager
        success_packages = []
        installation_log = []

        for pkg_manager, pkg_list in package_groups.items():
            if pkg_manager == "apt":
                apt_success, apt_failed, apt_log = (
                    await package_installation_helpers.install_apt_packages(
                        pkg_list, self._install_packages_with_apt, self.logger
                    )
                )
                success_packages.extend(apt_success)
                failed_packages.extend(apt_failed)
                installation_log.extend(apt_log)
            else:
                # In a thread: each install can take minutes, and blocking
                # the loop froze heartbeats (GAP-A31).
                non_apt_success, non_apt_failed, non_apt_log = await asyncio.to_thread(
                    package_installation_helpers.install_non_apt_packages,
                    pkg_list,
                    pkg_manager,
                    self.logger,
                )
                success_packages.extend(non_apt_success)
                failed_packages.extend(non_apt_failed)
                installation_log.extend(non_apt_log)

        # Determine overall success
        overall_success = len(failed_packages) == 0
        installation_log_text = "\n".join(installation_log)

        # Update tracking record with completion
        package_installation_helpers.update_installation_tracking_record(
            request_id, overall_success, installation_log_text
        )

        # Send completion notification to server via HTTP POST
        try:
            await self._send_installation_completion(
                request_id, overall_success, installation_log_text
            )
        except Exception as error:
            self.logger.error(
                _("Failed to send installation completion to server: %s"), error
            )

        return {
            "success": overall_success,
            "request_id": request_id,
            "successful_packages": success_packages,
            "failed_packages": failed_packages,
            "installation_log": installation_log_text,
            "summary": f"Installed {len(success_packages)}/{len(packages)} packages successfully",
        }

    async def uninstall_packages(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Uninstall multiple packages using UUID-based grouping.

        This method handles the UUID request from the server to uninstall packages.
        It stores the request in the database and uninstalls all packages as a group.
        """
        request_id = parameters.get("request_id")
        packages = parameters.get("packages", [])
        requested_by = parameters.get("requested_by")

        if not request_id:
            return {"success": False, "error": _("No request_id specified")}

        if not packages:
            return {
                "success": False,
                "error": _("No packages specified for uninstallation"),
            }
        problem = package_list_problem(packages)
        if problem:
            self.logger.warning("Refused an uninstall request: %s", problem)
            return {"success": False, "error": _(_BAD_PACKAGE_LIST)}

        self.logger.info(
            "Uninstalling %d packages for request %s (requested_by: %s)",
            len(packages),
            request_id,
            requested_by,
        )

        # Store the request in agent database for tracking
        success, error_msg = _create_uninstall_record(
            request_id, requested_by, packages
        )
        if not success:
            self.logger.error(error_msg)
            return {"success": False, "error": error_msg}

        # Validate and process packages
        success_packages, failed_packages, uninstall_log = (
            await self._process_uninstall_packages(packages)
        )

        # Determine overall success and finalize
        overall_success = len(failed_packages) == 0
        uninstall_log_text = "\n".join(uninstall_log)

        # Update tracking record
        _update_uninstall_record(
            request_id, overall_success, uninstall_log_text, self.logger
        )

        # Send completion notification -- unless the caller reports the
        # outcome itself (a deployment plan's removal step).
        if parameters.get("notify", True):
            await self._send_uninstall_completion(
                request_id, overall_success, uninstall_log_text
            )

        return {
            "success": overall_success,
            "request_id": request_id,
            "successful_packages": success_packages,
            "failed_packages": failed_packages,
            "uninstall_log": uninstall_log_text,
            "summary": f"Uninstalled {len(success_packages)}/{len(packages)} packages successfully",
        }

    async def _process_uninstall_packages(
        self, packages: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
        """Process uninstallation for all packages."""
        valid_packages, failed_packages = _validate_uninstall_packages(
            packages, self.logger
        )

        if not valid_packages:
            return [], failed_packages, ["No valid packages to uninstall"]

        package_groups = _group_uninstall_packages(valid_packages)
        success_packages: List[Dict[str, Any]] = []
        uninstall_log: List[str] = []

        for pkg_manager, pkg_list in package_groups.items():
            if pkg_manager == "apt":
                apt_success, apt_failed, apt_log = (
                    await self._uninstall_apt_package_group(pkg_list)
                )
                success_packages.extend(apt_success)
                failed_packages.extend(apt_failed)
                uninstall_log.extend(apt_log)
            else:
                other_success, other_failed, other_log = (
                    await self._uninstall_other_package_group(pkg_manager, pkg_list)
                )
                success_packages.extend(other_success)
                failed_packages.extend(other_failed)
                uninstall_log.extend(other_log)

        return success_packages, failed_packages, uninstall_log

    async def _uninstall_apt_package_group(
        self, pkg_list: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
        """Uninstall a group of apt packages."""
        result = await self._uninstall_packages_with_apt(
            [pkg["package_name"] for pkg in pkg_list]
        )
        return _process_apt_uninstall_result(result, pkg_list)

    async def _uninstall_other_package_group(
        self, pkg_manager: str, pkg_list: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
        """Remove a group with any manager but apt (operations/package_uninstall),
        off the event loop: a package manager can take minutes."""
        names = [pkg["package_name"] for pkg in pkg_list]
        self.logger.info("Uninstalling with %s: %s", pkg_manager, ", ".join(names))
        result = await asyncio.to_thread(
            package_uninstall.uninstall, pkg_manager, names
        )
        return _process_apt_uninstall_result(result, pkg_list)

    async def _send_uninstall_completion(
        self, request_id: str, overall_success: bool, uninstall_log_text: str
    ) -> None:
        """Send uninstall completion notification to server."""
        try:
            await self._send_installation_completion(
                request_id, overall_success, uninstall_log_text
            )
        except Exception as error:
            self.logger.error(
                _("Failed to send uninstall completion to server: %s"), error
            )

    async def _install_packages_with_apt(
        self, package_names: list
    ) -> Dict[str, Any]:  # pylint: disable=too-many-nested-blocks
        """Install multiple packages with a single apt-get command."""
        try:
            if not package_names:
                return {"success": False, "error": _("No packages to install")}

            self.logger.info(
                "Installing packages with apt-get: %s", ", ".join(package_names)
            )

            # Update package list first
            # Pass env vars as sudo arguments for maximum portability across
            # all sudo versions (Linux, macOS, BSDs)
            update_process = await asyncio.create_subprocess_exec(
                *elevate(["apt-get", "update"]),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=_apt_env(),
            )
            await update_process.communicate()

            # Install all packages in a single command
            install_cmd = elevate(["apt-get", "install", "-y", "--"] + package_names)
            install_process = await asyncio.create_subprocess_exec(
                *install_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=_apt_env(),
            )

            stdout, stderr = await install_process.communicate()
            stdout_text = stdout.decode() if stdout else ""
            stderr_text = stderr.decode() if stderr else ""

            if install_process.returncode == 0:
                # Get versions for installed packages
                versions = await self._get_package_versions(package_names)
                return {"success": True, "versions": versions, "output": stdout_text}

            return {
                "success": False,
                "error": _("apt-get install failed: %s") % (stderr_text or stdout_text),
                "output": stderr_text or stdout_text,
            }

        except Exception as error:
            self.logger.error(_("Failed to install packages with apt-get: %s"), error)
            return {
                "success": False,
                "error": _("Exception during apt-get install: %s") % str(error),
            }

    async def _uninstall_packages_with_apt(self, package_names: list) -> Dict[str, Any]:
        """Uninstall multiple packages with a single apt-get command."""
        try:
            if not package_names:
                return {"success": False, "error": _("No packages to uninstall")}

            self.logger.info(
                "Uninstalling packages with apt-get: %s", ", ".join(package_names)
            )

            # Uninstall all packages in a single command.  Never --autoremove:
            # it can take the last kernel known to boot (27.8); the package
            # cleanup removes what is left over, with the kernels protected.
            uninstall_cmd = elevate(["apt-get", "remove", "-y", "--"] + package_names)
            uninstall_process = await asyncio.create_subprocess_exec(
                *uninstall_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=_apt_env(),
            )

            stdout, stderr = await uninstall_process.communicate()
            stdout_text = stdout.decode() if stdout else ""
            stderr_text = stderr.decode() if stderr else ""

            if uninstall_process.returncode == 0:
                return {"success": True, "output": stdout_text}

            return {
                "success": False,
                "error": _("apt-get remove failed: %s") % (stderr_text or stdout_text),
                "output": stderr_text or stdout_text,
            }

        except Exception as error:
            self.logger.error(_("Failed to uninstall packages with apt-get: %s"), error)
            return {
                "success": False,
                "error": _("Exception during apt-get remove: %s") % str(error),
            }

    async def _send_installation_completion(
        self, request_id: str, success: bool, result_log: str
    ):
        """Send completion notification to the server via the outbound queue.

        Architecture: agents must never POST directly to the server from
        business-logic code; the SQLite outbound queue + background sender
        is the only sanctioned path.  The server-side ``installation_complete``
        message handler (``backend/api/handlers/software_package_handlers.py``)
        records completion against the ``InstallationRequest``."""
        try:
            host_approval = self.agent_instance.get_host_approval_from_db()
            try:
                system_info = self.agent_instance.registration.get_system_info()
                hostname = system_info.get("hostname") or socket.gethostname()
            except Exception:
                hostname = socket.gethostname()

            # The payload goes in "data", like every other message: the server
            # queues message.data only, so these fields sent at the top level
            # never reached the handler ("installation_complete ... missing
            # request_id"), and every install from the Install dialog stayed
            # "in progress" forever (found 2026-11-05).
            data = {
                "request_id": request_id,
                "success": success,
                "result_log": result_log,
                "hostname": hostname,
            }
            if host_approval and host_approval.host_id:
                data["host_id"] = str(host_approval.host_id)
            completion_message = self.agent_instance.create_message(
                "installation_complete", data
            )

            queued = await self.agent_instance.send_message(completion_message)
            if queued:
                self.logger.info(
                    "Queued installation completion for request %s",
                    request_id,
                )
            else:
                self.logger.error(
                    _("Failed to queue installation completion for request %s"),
                    request_id,
                )

        except Exception as error:
            self.logger.error(_("Error queueing installation completion: %s"), error)
            raise

    async def _send_installation_status_update(  # pylint: disable=too-many-positional-arguments
        self,
        installation_id: str,
        status: str,
        package_name: str,
        requested_by: str,
        error_message: str = None,
        installed_version: str = None,
        installation_log: str = None,
    ):
        """Send package installation status update to server."""
        try:
            # Get host information for the status update
            host_approval = self.agent_instance.get_host_approval_from_db()
            system_info = self.agent_instance.registration.get_system_info()

            # Get hostname with fallback
            hostname = system_info.get("hostname") or socket.gethostname()

            # Payload in "data", as for installation_complete above.
            data = {
                "installation_id": installation_id,
                "status": status,
                "package_name": package_name,
                "requested_by": requested_by,
                "hostname": hostname,
            }

            # Add optional fields
            if error_message:
                data["error_message"] = error_message
            if installed_version:
                data["installed_version"] = installed_version
            if installation_log:
                data["installation_log"] = installation_log

            # Add host identification
            if host_approval and host_approval.host_id:
                data["host_id"] = str(host_approval.host_id)
            update_message = self.agent_instance.create_message(
                "package_installation_status", data
            )

            # Send the status update message
            await self.agent_instance.send_message(update_message)

            self.logger.info(
                "Sent package installation status update: %s for %s",
                status,
                package_name,
            )

        except Exception as error:
            self.logger.error(
                _("Failed to send package installation status update: %s"), error
            )

    async def _get_package_versions(self, package_names: list) -> dict:
        """Get installed versions for a list of package names."""
        versions = {}
        for package_name in package_names:
            try:
                version_process = await asyncio.create_subprocess_exec(
                    "dpkg",
                    "-s",
                    package_name,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                version_stdout, _version_stderr = await version_process.communicate()

                if version_process.returncode != 0:
                    versions[package_name] = "unknown"
                    continue

                version_text = version_stdout.decode()
                for line in version_text.split("\n"):
                    if line.startswith("Version:"):
                        versions[package_name] = line.split(":", 1)[1].strip()
                        break
                else:
                    versions[package_name] = "unknown"
            except Exception:
                versions[package_name] = "unknown"
        return versions

    async def _run_package_update(self) -> None:
        """Refresh the package catalog after repository changes.

        By os-release ID / ID_LIKE (collection/distro_family), so Amazon
        Linux, Oracle Linux, SLES and Alpine are refreshed too; this asked
        ``system_ops._detect_linux_distro``, which SystemOperations does not
        have, so it never ran at all."""
        # pylint: disable-next=import-outside-toplevel
        import platform

        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.collection import distro_family

        try:
            if platform.system() != "Linux":
                return
            command = _REFRESH_COMMANDS.get(distro_family.family())
            if command:
                await self.agent_instance.system_ops.execute_shell_command(
                    {"command": elevate_shell(command)}
                )
        except Exception as error:
            self.logger.error(_("Error running package update: %s"), error)

    async def _trigger_update_detection(self) -> None:
        """Trigger update detection and send results to server."""
        try:
            # Trigger an immediate update check to detect new packages from the repository
            self.logger.debug("Triggering update detection after repository change")
            await self.agent_instance.check_updates()
        except Exception as error:
            self.logger.error(_("Error triggering update detection: %s"), error)

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Update operations module for SysManage agent.
Handles package update checking and application operations.
"""

import asyncio
import concurrent.futures
import logging
from typing import Any, Dict

from src.database import run_ledger
from src.i18n import _
from src.sysmanage_agent.operations import macos_volume_owner
from src.sysmanage_agent.operations import update_disk_preflight as disk_preflight
from src.sysmanage_agent.operations import update_scan_check
from src.sysmanage_agent.collection import restate_release_updates
from src.sysmanage_agent.collection.update_detection import UpdateDetector
from src.sysmanage_agent.communication import send_on_change
from src.sysmanage_agent.operations.package_name_guard import (
    label_problem,
    package_list_problem,
    package_name_problem,
)

# The agent's own package: upgraded last, on its own (2026-11-19).
SELF_PACKAGE = "sysmanage-agent"
MAX_UPDATE_NAMES = 2000


class UpdateOperations:
    """Handles update-related operations for the agent."""

    def __init__(self, agent_instance):
        """Initialize update operations with agent instance."""
        self.agent = agent_instance
        self.logger = logging.getLogger(__name__)
        self._background_update_task = None
        # One batch at a time: a second apply_updates replaced the task of
        # one still running, and the two ran package managers at once (28.2).
        self._update_lock = asyncio.Lock()

    async def check_updates(self) -> Dict[str, Any]:
        """Check for available updates for installed packages."""
        try:
            # Initialize update detector
            update_detector = UpdateDetector()

            # ``get_available_updates`` shells out to the system package
            # manager (``dnf check-update``, ``yum check-update``,
            # ``apt-get -s upgrade``, etc.) and on a fresh OL9 host the
            # full pass takes 3+ minutes -- long enough that the asyncio
            # event loop can't service the WebSocket keepalive ping/pong
            # from the server, which then closes the connection with a
            # 1011 internal error.  The agent reconnects, the
            # SYSTEM_INFO handshake replays, and the cycle repeats.
            # Run the blocking call in a thread so the event loop keeps
            # delivering heartbeats while updates are being detected.
            update_info = await asyncio.to_thread(update_detector.get_available_updates)
            update_scan_check.remember(update_info)

            # Add hostname to update data for server processing
            system_info = self.agent.registration.get_system_info()
            update_info["hostname"] = system_info["hostname"]

            self.logger.info(
                "Update check completed: %d updates found",
                update_info.get("total_updates", 0),
            )

            # Create update message
            update_message = self.agent.create_message(
                "package_updates_update", update_info
            )

            # Send update information to server
            await self.agent.send_message(update_message)
            # Recorded however the check was triggered (timer, connect,
            # server command), so a reconnect does not repeat it (Phase 22.1).
            run_ledger.mark_run(run_ledger.UPDATE_CHECK)

            return {
                "success": True,
                "result": "Update check completed",
                "total_updates": update_info.get("total_updates", 0),
            }
        except Exception as error:
            self.logger.error(_("Failed to check updates: %s"), error)
            return {"success": False, "error": str(error)}

    async def apply_updates(  # NOSONAR - async required by interface
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Apply updates for specified packages."""
        try:
            # Support both old and new parameter formats
            # Old format: {"package_names": [...], "package_managers": [...]}
            # New format: {"packages": [{"package_name": "...", "bundle_id": "...", "package_manager": "..."}]}

            packages_list = parameters.get("packages") or []
            problem = package_list_problem(packages_list)
            if problem:
                return self._refused_request(problem)
            if packages_list:
                # New format with packages array
                package_names = [pkg.get("package_name") for pkg in packages_list]
                package_managers = [pkg.get("package_manager") for pkg in packages_list]
            else:
                # Old format with separate lists
                package_names = parameters.get("package_names", [])
                package_managers = parameters.get("package_managers")

            if not package_names:
                return {
                    "success": False,
                    "error": _("No packages specified for update"),
                }
            if (
                not isinstance(package_names, list)
                or len(package_names) > MAX_UPDATE_NAMES
            ):
                return self._refused_request(
                    "package_names is not a list of a sane length"
                )

            # Start the update process in a background task to avoid blocking WebSocket
            # Store task reference to prevent garbage collection
            self._background_update_task = asyncio.create_task(
                self._apply_updates_background(
                    package_names,
                    package_managers,
                    packages_list,
                    # A macOS update's volume owner password, still encrypted
                    # to this host (operations/macos_volume_owner).
                    volume_owner=parameters.get(macos_volume_owner.PARAMETER),
                )
            )

            return {
                "success": True,
                "result": _("Updates started in background"),
                "packages": package_names,
            }
        except Exception as error:
            self.logger.error(_("Failed to start updates: %s"), error)
            return {"success": False, "error": str(error)}

    def _refused_request(self, problem: str) -> Dict[str, Any]:
        """A malformed request (28.2): the reason to the log, a fixed answer."""
        self.logger.warning("Refused an update request: %s", problem)
        return {"success": False, "error": _("Invalid package list")}

    @staticmethod
    def _command_name(package: dict):
        """What the package manager is actually handed.  fwupd installs by
        DEVICE id (``fwupdmgr update <id>``); its "name" is a display label
        such as "Microsoft UEFI dbx (-> 20260707)" that never reaches a
        command -- checking the label refused every firmware update (beast,
        2026-10-19)."""
        if package.get("package_manager") == "fwupd":
            return package.get("device_id") or package.get("bundle_id")
        if package.get("package_manager") == "Windows Update":
            # Installed by UpdateID (a GUID) when there is one; its title
            # "Lenovo System Driver Update (2.2.111.9)" is a label (x13s,
            # 2026-12-01).  Without an id the title IS what is searched for,
            # so it is checked as strictly as a name.
            return (
                package.get("update_id")
                or package.get("bundle_id")
                or (package.get("name"))
            )
        if package.get("package_manager") in ("winget", "mas"):
            # What their applicators hand the tool: the id when there is one
            # (winget upgrade --id, mas upgrade); a "name" alone was checked
            # while the unchecked bundle_id ran (28.2).
            return package.get("bundle_id") or package.get("name")
        return package.get("name")

    def _drop_unsafe_names(self, packages: list):
        """Refuse names a package manager would read as an option or a file.
        Returns (kept, refused) -- a refused package is reported back as
        failed, never dropped silently."""
        kept, refused = [], []
        for package in packages:
            if package.get("package_manager") == "mac_app_store":
                # softwareupdate installs by label, a title with spaces.
                problem = label_problem(package.get("bundle_id") or package.get("name"))
            else:
                problem = package_name_problem(
                    self._command_name(package), package.get("package_manager")
                )
            if problem:
                self.logger.warning(
                    "Refusing package %r: %s", package.get("name"), problem
                )
                refused.append(
                    {
                        "package_name": package.get("name"),
                        "package_manager": package.get("package_manager"),
                        "error": problem,
                    }
                )
                continue
            kept.append(package)
        return kept, refused

    def _validate_packages_from_list(self, packages_list: list) -> list:
        """Validate packages from new format (packages array with bundle_id)."""
        valid_packages = []
        for pkg in packages_list:
            package_name = pkg.get("package_name")
            package_manager = pkg.get("package_manager")
            bundle_id = pkg.get("bundle_id")

            self.logger.info(
                "Received update request: package='%s', manager='%s', bundle_id='%s'",
                package_name,
                package_manager,
                bundle_id if bundle_id else "NULL",
            )

            if package_name and package_manager:
                entry = {
                    "name": package_name,
                    "package_manager": package_manager,
                    "bundle_id": bundle_id,
                }
                if pkg.get("device_id"):
                    entry["device_id"] = pkg["device_id"]
                valid_packages.append(entry)
        return valid_packages

    def _validate_packages_from_managers_list(
        self, package_names: list, package_managers: list
    ) -> list:
        """Validate packages when package_managers is a list."""
        valid_packages = []
        for i, package_name in enumerate(package_names):
            if i < len(package_managers):
                valid_packages.append(
                    {"name": package_name, "package_manager": package_managers[i]}
                )
            else:
                self.logger.warning(
                    _("No package manager specified for %s"), package_name
                )
        return valid_packages

    def _validate_packages_from_managers_dict(
        self, package_names: list, package_managers, update_detector
    ) -> list:
        """Validate packages when package_managers is a dict or needs detection."""
        valid_packages = []
        for package_name in package_names:
            if package_managers and package_name in package_managers:
                valid_packages.append(
                    {
                        "name": package_name,
                        "package_manager": package_managers[package_name],
                    }
                )
            else:
                # pylint: disable-next=protected-access
                available_managers = update_detector._detect_package_managers()
                if available_managers:
                    detected_manager = available_managers[0]
                    self.logger.info(
                        "Using detected package manager '%s' for %s",
                        detected_manager,
                        package_name,
                    )
                    valid_packages.append(
                        {"name": package_name, "package_manager": detected_manager}
                    )
                else:
                    self.logger.warning(
                        _("Could not determine package manager for %s"), package_name
                    )
        return valid_packages

    @staticmethod
    def _split_own_package(packages: list):
        """``(others, own)``: the agent's own package comes out of the batch.

        Production, 2026-11-19: "update all" upgraded sysmanage-agent in the
        same apt run as a new kernel.  Its postinst restarted the agent mid
        run, which lost the result -- seven of nine hosts never answered --
        and took the agent's private /var/tmp with it, so the kernel's
        initramfs could not be built and three hosts were left one reboot
        from not booting.  So everything else runs and is answered first,
        and the agent upgrades itself after (:meth:`_upgrade_self_last`)."""
        own = [p for p in packages if p.get("name") == SELF_PACKAGE]
        return [p for p in packages if p.get("name") != SELF_PACKAGE], own

    async def _upgrade_self_last(self) -> None:
        """Upgrade the agent through "Update Agent"'s own path, after the
        batch's result is sent; the agent restarts when it is done."""
        self.logger.info("Upgrading the agent's own package after the batch")
        try:
            outcome = await self.agent.update_agent()
        except Exception as error:  # pylint: disable=broad-except
            self.logger.error(_("Failed to upgrade the agent after updates: %s"), error)
            return
        if not outcome.get("success"):
            self.logger.error(
                _("Failed to upgrade the agent after updates: %s"),
                outcome.get("error"),
            )

    async def _send_update_results_with_retry(self, update_message: dict) -> bool:
        """Send update results with retry logic."""
        max_retries = 30
        for retry in range(max_retries):
            if self.agent.connected and self.agent.websocket:
                success = await self.agent.send_message(update_message)
                if success:
                    self.logger.info("Successfully sent update results to server")
                    return True
                self.logger.warning(_("Failed to send update results, will retry..."))
            else:
                self.logger.info(
                    "Waiting for reconnection to send update results (attempt %d/%d)",
                    retry + 1,
                    max_retries,
                )
            await asyncio.sleep(10)

        self.logger.error(
            _("Failed to send update results after %d attempts"), max_retries
        )
        return False

    async def _rescan_and_send_updates(self, hostname: str) -> None:
        """Rescan for available updates and send to server."""
        self.logger.info("Rescanning for available updates after batch completion")
        fresh_update_detector = UpdateDetector()
        loop = asyncio.get_event_loop()

        fresh_update_info = await loop.run_in_executor(
            None, fresh_update_detector.get_available_updates
        )
        update_scan_check.remember(fresh_update_info)
        fresh_update_info["hostname"] = hostname

        self.logger.info(
            "Post-update scan completed: %d updates remaining",
            fresh_update_info.get("total_updates", 0),
        )

        fresh_update_message = self.agent.create_message(
            "package_updates_update", fresh_update_info
        )

        if self.agent.connected and self.agent.websocket:
            await self.agent.send_message(fresh_update_message)
            self.logger.info("Successfully sent fresh update list to server")
        else:
            self.logger.warning(_("Could not send fresh update list - not connected"))

        # Whether the host now needs a reboot changes with what was just
        # installed (a kernel), so report it even if it equals the last value
        # sent: the server sets "reboot required" from the update results, and
        # an unforced report after the reboot ("not required", the same as
        # before the run) was dropped as unchanged, leaving the host flagged
        # for up to a day (26.1 lab, 2026-11-16).
        with send_on_change.forced():
            await self.agent.update_manager.check_reboot_status()

    async def _apply_updates_background(
        self,
        package_names: list,
        package_managers,
        packages_list=None,
        volume_owner=None,
    ):
        """Apply updates in background to avoid blocking WebSocket connection;
        a batch waits for the one before it to finish."""
        async with self._update_lock:
            await self._apply_updates_batch(
                package_names, package_managers, packages_list, volume_owner
            )

    async def _apply_updates_batch(
        self,
        package_names: list,
        package_managers,
        packages_list=None,
        volume_owner=None,
    ):
        """One update batch, start to finish."""
        try:
            self.logger.info("Starting background update process")
            update_detector = UpdateDetector()

            # Validate packages based on input format
            if packages_list:
                valid_packages = self._validate_packages_from_list(packages_list)
            elif isinstance(package_managers, list):
                valid_packages = self._validate_packages_from_managers_list(
                    package_names, package_managers
                )
            else:
                valid_packages = self._validate_packages_from_managers_dict(
                    package_names, package_managers, update_detector
                )

            valid_packages, refused = self._drop_unsafe_names(valid_packages)
            # Only what this host's own scan lists (28.2): an "update" of a
            # package that is not installed installs it on some managers.
            valid_packages, unlisted = await update_scan_check.split(
                valid_packages, update_detector.get_available_updates
            )
            refused.extend(unlisted)
            # restate from its GitHub release: Equip's upgrade, not a
            # package manager (collection/restate_release_updates.py).
            valid_packages, restate = restate_release_updates.split(valid_packages)
            # Room on disk first (2026-11-20): a batch that runs out part-way
            # leaves the package manager half-configured.  Refused whole, the
            # agent's own upgrade too, before anything is touched.
            # A few statvfs calls of local paths: quick enough inline.
            short = disk_preflight.shortfall(valid_packages)
            if short:
                why = disk_preflight.describe(short)
                self.logger.error(why)
                refused.extend(disk_preflight.refused(valid_packages, why, short))
                valid_packages = []
            valid_packages, own = self._split_own_package(valid_packages)
            if valid_packages and volume_owner is not None and update_detector.detector:
                # Opened by the macOS detector at the moment it installs.
                update_detector.detector.volume_owner = volume_owner
            if valid_packages:
                # Run update process in executor
                loop = asyncio.get_event_loop()
                with concurrent.futures.ThreadPoolExecutor() as executor:
                    update_results = await loop.run_in_executor(
                        executor,
                        lambda: update_detector.apply_updates(packages=valid_packages),
                    )
            elif refused or own or restate:
                # Nothing to run, but the server is waiting on these: answer.
                update_results = {"updated_packages": [], "failed_packages": []}
            else:
                self.logger.error(_("No valid packages found for update"))
                return
            update_results.setdefault("failed_packages", []).extend(refused)
            done, failed = await restate_release_updates.apply(restate)
            update_results.setdefault("updated_packages", []).extend(done)
            update_results["failed_packages"].extend(failed)
            # The agent's own package is upgraded last, below: answered as
            # applied now, since the agent restarts when it is.  If that
            # upgrade fails, the next update scan lists it again.
            update_results.setdefault("updated_packages", []).extend(
                {"package_name": pkg["name"], "package_manager": pkg["package_manager"],
                 "old_version": None, "new_version": None, "deferred": True}
                for pkg in own
            )  # fmt: skip

            system_info = self.agent.registration.get_system_info()
            update_results["hostname"] = system_info["hostname"]
            self.logger.info("Background update process completed")

            update_message = self.agent.create_message(
                "update_apply_result", update_results
            )
            results_sent = await self._send_update_results_with_retry(update_message)

            if results_sent:
                try:
                    await self._rescan_and_send_updates(system_info["hostname"])
                except Exception as scan_error:
                    self.logger.error(
                        _("Failed to rescan for updates after batch: %s"), scan_error
                    )
            if own:
                await self._upgrade_self_last()

        except Exception as error:
            self.logger.error(_("Background update process failed: %s"), error)

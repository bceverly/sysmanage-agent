# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Utility functions for the SysManage agent to reduce main.py complexity.
"""

import asyncio
import logging
import socket
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from src.database.base import get_database_manager
from src.database import run_ledger
from src.database.models import Priority, ScriptExecution
from src.i18n import N_, _
from src.sysmanage_agent.collection.package_collection import PackageCollector
from src.sysmanage_agent.communication import send_on_change
from src.sysmanage_agent.core import (
    bsd_service_control,
    root_helper,
    schedule_jitter,
    service_manager,
)

# Re-export async utilities for backwards compatibility
# pylint: disable=unused-import
from src.sysmanage_agent.core.async_utils import (  # noqa: F401
    AsyncProcessResult,
    read_file_async,
    run_command_async,
    write_file_async,
)

# Re-export privilege / sudoers helpers for backwards compatibility.  These
# were moved to ``agent_privileges`` to keep this module small; existing
# imports and test patch targets (e.g. ``agent_utils.is_running_privileged``)
# must keep resolving here.
from src.sysmanage_agent.core.agent_privileges import (  # noqa: F401
    _check_sudoers_privileges,
    _compute_running_privileged,
    _parse_sudoers_content,
    _parse_sudoers_line,
    _read_sudoers_file,
    _reset_priv_cache_for_tests,
    _test_sudo_access,
    is_running_privileged,
)
from src.sysmanage_agent.core.auth_helper import (  # noqa: F401 - re-export
    AuthenticationHelper,
)
from src.sysmanage_agent.core.server_endpoint import ServerEndpoint
from src.sysmanage_agent.operations import command_policy, script_approval
from src.sysmanage_agent.utils import log_redaction
from src.sysmanage_agent.core.agent_privileges import (
    escalate_service_cmd,
    privilege_mode,
    privilege_report,
)
from src.sysmanage_agent.core.inflight_reconcile import (  # noqa: F401 - re-export
    reconcile_inflight_journal,
)

# pylint: enable=unused-import

# Constant for duplicated error message used in service control functions
_SYSTEMCTL_NOT_FOUND = N_("systemctl not found")


class UpdateChecker:
    """Handles periodic update checking logic."""

    def __init__(self, agent, logger: logging.Logger):
        self.agent = agent
        self.logger = logger

    async def perform_periodic_check(self) -> bool:
        """
        Perform a single periodic update check.
        Returns True if successful, False otherwise.
        """
        if not (self.agent.running and self.agent.connected):
            return False

        self.logger.info("Performing periodic update check")
        try:
            update_result = await self.agent.check_updates()
            if update_result.get("total_updates", 0) > 0:
                self.logger.info(
                    "Found %d available updates during periodic check",
                    update_result["total_updates"],
                )
            return True
        except Exception as error:
            self.logger.error(_("Error during periodic update check: %s"), error)
            return False

    async def run_update_checker_loop(self):
        """Main update checker loop."""
        self.logger.debug("Update checker started")

        update_check_interval = self.agent.config.get_update_check_interval()
        # Varied every time it is used, so a fleet started together drifts
        # apart (Phase 22.1).
        next_interval = schedule_jitter.jittered(update_check_interval)

        while self.agent.running:
            try:
                # Due by the PERSISTED last run (Phase 22.1): this task restarts
                # with every connection, so a clock started here re-ran the
                # check after every reconnect.  The attempt is recorded even if
                # it fails, so a broken package manager is not hit every minute.
                if run_ledger.is_due(run_ledger.UPDATE_CHECK, next_interval):
                    await self.perform_periodic_check()
                    run_ledger.mark_run(run_ledger.UPDATE_CHECK)
                    next_interval = schedule_jitter.jittered(update_check_interval)

                # Sleep for a shorter interval to check timing more frequently
                await asyncio.sleep(
                    60
                )  # Check every minute if it's time for update check

            except asyncio.CancelledError:
                self.logger.debug("Update checker canceled")
                raise
            except Exception as error:
                self.logger.error(_("Update checker error: %s"), error)
                # Wait before next attempt instead of terminating
                await asyncio.sleep(30)
                continue


class PackageCollectionScheduler:
    """Handles periodic package collection logic."""

    def __init__(self, agent, logger: logging.Logger):
        self.agent = agent
        self.logger = logger
        self.package_collector = PackageCollector()
        # The collection running in the thread pool, shared by every caller.
        self._collection: Optional["asyncio.Future[bool]"] = None

    async def perform_package_collection(self) -> bool:
        """
        Perform a single package collection run.
        Returns True if successful, False otherwise.

        Runs the blocking package collection in a thread pool to prevent
        blocking the async event loop and causing WebSocket keepalive timeouts.
        """
        if not self.agent.config.is_package_collection_enabled():
            self.logger.debug("Package collection is disabled in configuration")
            return False

        try:
            # One collection at a time: a caller that finds one running waits
            # for it.  The scheduler and the server's collect command started
            # two together, and a reconnect cancels the waiting coroutine but
            # never the thread; both threads wrote through the one shared
            # SQLite connection ("bad parameter or other API misuse") and the
            # event loop, blocked behind them, left commands unanswered
            # (production, ubiquiti and nextcloud, 2026-11-02).
            if self._collection is None or self._collection.done():
                self.logger.info("Starting package collection")
                # In the thread pool: it runs for minutes, off the event loop.
                self._collection = asyncio.ensure_future(
                    asyncio.get_event_loop().run_in_executor(
                        None, self.package_collector.collect_all_available_packages
                    )
                )
            else:
                self.logger.info("Package collection already running; waiting for it")
            success = await asyncio.shield(self._collection)
            if success:
                self.logger.info("Package collection completed successfully")
            else:
                self.logger.warning(_("Package collection completed with some issues"))
            return success
        except Exception as error:
            self.logger.error(_("Error during package collection: %s"), error)
            return False

    async def run_package_collection_loop(self):
        """Main package collection loop."""
        self.logger.debug("Package collection scheduler started")

        if not self.agent.config.is_package_collection_enabled():
            self.logger.info("Package collection is disabled - scheduler will not run")
            return

        package_collection_interval = (
            self.agent.config.get_package_collection_interval()
        )

        # Run collection at startup if configured -- and if it is due: this
        # task restarts with every CONNECTION, so "at startup" used to mean
        # "after every reconnect", re-fetching whole package catalogs (Windows:
        # the public Chocolatey/winget APIs) each time (Phase 22.1).
        if self.agent.config.is_package_collection_at_startup_enabled():
            if run_ledger.is_due(
                run_ledger.PACKAGE_COLLECTION, package_collection_interval
            ):
                self.logger.info("Running initial package collection at startup")
                await self.perform_package_collection()
                run_ledger.mark_run(run_ledger.PACKAGE_COLLECTION)
            else:
                self.logger.info("Package collection ran recently; not repeating it")

        while self.agent.running:
            try:
                # Due by the persisted last run, not a per-connection clock.
                if run_ledger.is_due(
                    run_ledger.PACKAGE_COLLECTION, package_collection_interval
                ):
                    await self.perform_package_collection()
                    run_ledger.mark_run(run_ledger.PACKAGE_COLLECTION)

                # Sleep for a shorter interval to check timing more frequently
                await asyncio.sleep(
                    300
                )  # Check every 5 minutes if it's time for package collection

            except asyncio.CancelledError:
                self.logger.debug("Package collection scheduler canceled")
                raise
            except Exception as error:
                self.logger.error(_("Package collection scheduler error: %s"), error)
                # Wait before next attempt instead of terminating
                await asyncio.sleep(60)
                continue


MAX_COMMAND_NESTING = 4

# Handed their command id as ``_message_id``.  Phase 11.6: a deployment
# plan's in-flight journal is keyed by it, so an agent restarted mid-plan can
# still answer the server's row.  A malware scan answers later, as this
# command's result (x13s, 2026-12-02: a scan held on the queue blocked every
# other command), and so does a ``pro`` command (28.20: a hung attach did).
# A tuple: a fuzzed command_type may be a list, which no set can hold.
_ANSWERS_LATER = ("apply_deployment_plan", "run_malware_scan", "ubuntu_pro_attach",
                  "ubuntu_pro_detach", "ubuntu_pro_enable_service", "ubuntu_pro_disable_service")  # fmt: skip


class MessageProcessor:
    """Handles WebSocket message processing."""

    def __init__(self, agent, logger: logging.Logger):
        self.agent = agent
        self.logger = logger

    async def handle_command(self, message: Dict[str, Any]):
        """Handle command from server and send response."""
        # A malformed command (data or parameters not a mapping) is answered
        # with an error, never allowed to raise out of here (Lucky 13 #1).
        message = message if isinstance(message, dict) else {}
        command_id = message.get("message_id")
        command_data = message.get("data")
        if not isinstance(command_data, dict):
            command_data = {}
        command_type = command_data.get("command_type")
        parameters = command_data.get("parameters")
        if not isinstance(parameters, dict):
            parameters = {}

        # Names only, never values (ROADMAP 28.2): parameters carry passwords,
        # tokens, keys, script bodies and file contents.
        self.logger.info(
            "Received command: %s (%s)",
            log_redaction.one_line(command_type),
            log_redaction.describe_parameters(parameters),
        )

        # The command id, under a key no real parameter uses (_ANSWERS_LATER).
        if command_type in _ANSWERS_LATER and command_id:
            parameters = dict(parameters)
            parameters["_message_id"] = command_id

        try:
            # The server asked: whatever this command reports goes out even if
            # unchanged (send-on-change, server Phase 22.1).
            token = root_helper.set_current_message(message, self.agent)
            try:
                with send_on_change.forced():
                    result = await self._dispatch_command(command_type, parameters)
            finally:
                root_helper.reset_current_message(token)
        except Exception as error:
            self.logger.error(
                _("Command %s failed: %s"), log_redaction.one_line(command_type), error
            )
            result = {"success": False, "error": str(error)}
        if not isinstance(result, dict):  # a handler bug, never a crash here
            result = {"success": False, "error": _("The command returned no result")}

        # Send result back to server (skip for script execution as it sends dedicated result)
        if command_type != "execute_script" or command_policy.is_refusal(result):
            # Extract standard command result fields, put everything else in result field
            success = result.get("success", True)
            error = result.get("error")
            exit_code = result.get("exit_code")

            # Create a clean result payload - remove standard fields from result data
            result_data = {
                k: v
                for k, v in result.items()
                if k not in ["success", "error", "exit_code"]
            }

            response = self.agent.create_message(
                "command_result",
                {
                    "command_id": command_id,
                    "command_type": command_type,
                    "success": success,
                    "result": result_data if result_data else None,
                    "error": error,
                    "exit_code": exit_code,
                },
            )
            await self.agent.send_message(response)

    def get_command_handlers(self) -> Dict[str, Any]:
        """Public view of the command-handler map.

        Exists so capability advertisement can derive what this build can
        route from the SAME dict ``_dispatch_command`` routes on, without
        reaching into a private method.  See
        ``src.sysmanage_agent.core.capabilities``.
        """
        return self._get_command_handlers()

    async def _handle_get_capabilities(  # NOSONAR - async required by caller interface
        self,
    ) -> Dict[str, Any]:
        """Report what this build can route, derived from the live handler map.

        Uses the same ``build_capability_report`` the registration payload
        uses, over the same handler table -- so the answer to a live query and
        the set the server stored at enrollment cannot drift apart.  Anything
        that fabricated a list here would defeat the purpose of the feature.
        """
        from src.sysmanage_agent.core.capabilities import (  # noqa: PLC0415
            build_capability_report,
            release_upgrade_section,
        )
        from src.sysmanage_agent.core.capability_probes import (  # noqa: PLC0415
            build_excluded_from_env,
            detect_suppressed,
            host_properties,
            host_switched_off,
            sandbox_kind,
        )

        try:
            handlers = self._get_command_handlers()
            # Reached through the agent, and defensively: this method is
            # called on doubles that carry only the handler map.  A missing
            # config is not an error state for the fact section -- it means
            # the floor provider, which is the correct answer when nobody has
            # opted this host into osquery.
            config = getattr(getattr(self, "agent", None), "config", None)
            suppressed = detect_suppressed(
                handlers,
                build_excluded={
                    **build_excluded_from_env(),
                    **host_switched_off(config),
                },
                privilege=privilege_mode(),
                sandbox=sandbox_kind(),
            )
            report = build_capability_report(
                handlers,
                suppressed,
                config,
                host_properties(),
                privilege_report(),
                release_upgrade_section(),
            )
            return {"success": True, "result": report}
        except Exception as error:  # pylint: disable=broad-except
            self.logger.error(_("Failed to build capability report: %s"), error)
            return {"success": False, "error": str(error)}

    def _get_command_handlers(self) -> Dict[str, Any]:
        """Get mapping of command types to their handlers."""
        return {
            # Gated here, not in execute_shell_command: the agent's own code
            # calls that for its fixed commands (ROADMAP 28.2).
            "execute_shell": self._handle_execute_shell,
            "get_system_info": lambda params: self.agent.get_detailed_system_info(),
            "install_package": self.agent.install_package,
            "install_packages": self.agent.install_packages,  # New UUID-based handler
            "uninstall_packages": self.agent.uninstall_packages,  # New UUID-based uninstall handler
            "update_system": lambda params: self.agent.update_system(),
            "restart_service": self.agent.restart_service,
            "reboot_system": self.agent.reboot_system,
            "shutdown_system": lambda params: self.agent.shutdown_system(),
            "os_release_upgrade": self.agent.release_upgrade,
            "fips_enable": self.agent.fips_enable,
            "fips_disable": self.agent.fips_disable,
            "update_os_version": lambda params: self.agent.update_os_version(),
            "update_hardware": lambda params: self.agent.update_hardware(),
            "update_user_access": lambda params: self.agent.update_user_access(),
            "check_updates": lambda params: self.agent.check_updates(),
            # The antivirus memory floor: SysManage's own swap file.
            "ensure_swap": self.agent.ensure_swap,
            "remove_swap": self.agent.remove_swap,
            "apply_updates": self.agent.apply_updates,
            "ubuntu_pro_attach": self.agent.ubuntu_pro_attach,
            "ubuntu_pro_detach": self.agent.ubuntu_pro_detach,
            "ubuntu_pro_enable_service": self.agent.ubuntu_pro_enable_service,
            "ubuntu_pro_disable_service": self.agent.ubuntu_pro_disable_service,
            "execute_script": self._handle_execute_script,
            "check_reboot_status": lambda params: self.agent.check_reboot_status(),
            # Phase 19: answer "what can you do?" on demand.  The set is
            # already sent at registration and with SYSTEM_INFO, but those are
            # snapshots -- an operator debugging "why is this action grayed
            # out?" needs to ask the RUNNING agent, not read what it said when
            # it last enrolled.  Deliberately a command over the existing
            # server-initiated channel rather than a local listener: the agent
            # opens one outbound WebSocket and accepts no inbound connections,
            # and adding a socket would change that on every platform.
            "get_capabilities": lambda params: self._handle_get_capabilities(),
            "collect_diagnostics": self.agent.collect_diagnostics,
            # Bare reference (like collect_diagnostics above): the command's
            # parameters carry `known_fingerprint`, the catalog the server
            # already holds, so they must reach the handler rather than being
            # dropped by a `lambda params: ...()` wrapper.
            "collect_available_packages": self.agent.collect_available_packages,
            "collect_certificates": lambda params: self.agent.collect_certificates(),
            "collect_roles": lambda params: self.agent.collect_roles(),
            "collect_processes": lambda params: self.agent.collect_processes(),
            "kill_process": self.agent.kill_process,
            "service_control": self._handle_service_control,
            "get_service_status": self._handle_get_service_status,
            "deploy_files": self.agent.deploy_files,
            # 28.2: trust deployed CA anchors with this OS's own fixed command
            # (operations/ca_trust.py); not a script, so it works with
            # script_execution off.
            "refresh_ca_trust": self.agent.refresh_ca_trust,
            "install_gpg_key": self.agent.install_gpg_key,
            "remove_gpg_key": self.agent.remove_gpg_key,
            "sync_custom_metrics": self.agent.sync_custom_metrics,
            "configure_network_discovery": self.agent.configure_network_discovery,
            "run_network_sweep": self.agent.run_network_sweep,
            "execute_command_sequence": self.agent.execute_command_sequence,
            "apply_deployment_plan": self.agent.apply_deployment_plan,
            # Phase 20.1: desired-state config profiles.  Bare reference, not
            # a `lambda params: ...()` wrapper -- the profile itself rides in
            # the parameters and would be dropped by one.
            "apply_config_profile": self.agent.apply_config_profile,
            "run_query_pack": self.agent.run_query_pack,
            "run_malware_scan": self.agent.run_malware_scan,
            "resync_clock": self.agent.resync_clock,
            # 28.4: the server's "Request certificate" for hosts not on mTLS.
            "request_host_certificate": (
                self.agent.registration_manager.certificates.request_now
            ),
            "collect_compliance_evidence": self.agent.collect_compliance_evidence,
            "quarantine_file": self.agent.quarantine_file,
            "restore_file": self.agent.restore_file,
            # Phase 10.2: observability runs through apply_deployment_plan
            # (Pro+ observability_engine plans); its legacy handlers are gone.
            # Phase 24: backups with restate (bare references: params ride along).
            "backup_configure": self.agent.backup_ops.backup_configure,
            "equip_backup": self.agent.equip_backup,
            "repair_package_manager": self.agent.repair_package_manager,
            "check_backup_storage": self.agent.check_backup_storage,
            # 24.12: iCloud Photos to local, on the backup storage host.
            "cloud_backup_enable": self.agent.cloud_backup_enable,
            "cloud_backup_run": self.agent.cloud_backup_run,
            "cloud_backup_remove": self.agent.cloud_backup_remove,
            # 27.5: Drive, Contacts / Calendars, Notes.
            "cloud_drive_run": self.agent.cloud_drive_run,
            "cloud_dav_run": self.agent.cloud_dav_run,
            "cloud_notes_run": self.agent.cloud_notes_run,
            "cloud_notes_export": self.agent.cloud_notes_export,
            # 27.3: the off-site cloud copy (S3 Glacier Deep Archive).
            "offsite_cloud_run": self.agent.offsite_cloud_run,
            # 27.8: old kernels and unneeded packages, removed safely.
            "package_cleanup": self.agent.package_cleanup,
            "backup_run": self.agent.backup_ops.backup_run,
            "backup_restore": self.agent.backup_ops.backup_restore,
            "list_third_party_repositories": self.agent.list_third_party_repositories,
            "add_third_party_repository": self.agent.add_third_party_repository,
            "delete_third_party_repositories": self.agent.delete_third_party_repositories,
            "enable_third_party_repositories": self.agent.enable_third_party_repositories,
            "disable_third_party_repositories": self.agent.disable_third_party_repositories,
            # Phase 3: legacy AV/firewall handlers removed. The server now
            # sends a declarative deploy plan via "apply_deployment_plan" and
            # the agent runs it via deploy_files+execute_command_sequence+
            # service_control under the hood.
            "enable_package_manager": self.agent.enable_package_manager,
            "create_host_user": self.agent.create_host_user,
            "create_host_group": self.agent.create_host_group,
            "delete_host_user": self.agent.delete_host_user,
            "delete_host_group": self.agent.delete_host_group,
            "change_hostname": self.agent.change_hostname,
            "update_agent": self.agent.update_agent,
            # Child host management commands
            "check_virtualization_support": self.agent.child_host_ops.check_virtualization_support,
            "list_child_hosts": self.agent.child_host_ops.list_child_hosts,
            "create_child_host": self.agent.child_host_ops.create_child_host,
            "enable_wsl": self.agent.child_host_ops.enable_wsl,
            "initialize_lxd": self.agent.child_host_ops.initialize_lxd,
            "initialize_vmm": self.agent.child_host_ops.initialize_vmm,
            "initialize_kvm": self.agent.child_host_ops.initialize_kvm,
            "initialize_bhyve": self.agent.child_host_ops.initialize_bhyve,
            "disable_bhyve": self.agent.child_host_ops.disable_bhyve,
            "enable_kvm_modules": self.agent.child_host_ops.enable_kvm_modules,
            "disable_kvm_modules": self.agent.child_host_ops.disable_kvm_modules,
            "start_child_host": self.agent.child_host_ops.start_child_host,
            "stop_child_host": self.agent.child_host_ops.stop_child_host,
            "restart_child_host": self.agent.child_host_ops.restart_child_host,
            "delete_child_host": self.agent.child_host_ops.delete_child_host,
            "update_child_agent": self.agent.child_host_ops.update_child_agent,
            # KVM networking commands
            "setup_kvm_networking": self.agent.child_host_ops.setup_kvm_networking,
            "list_kvm_networks": self.agent.child_host_ops.list_kvm_networks,
        }

    async def _handle_execute_shell(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Run a server-supplied shell command, only when this host's agent
        configuration allows server-supplied code (and, on a host that
        requires approval for scripts, only an approved one)."""
        refused = script_approval.check_script(self.agent, parameters, "execute_shell")
        if refused:
            return refused
        return await self.agent.execute_shell_command(parameters)

    async def _handle_execute_script(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Handle script execution with UUID tracking."""
        # Check if this execution UUID has already been processed
        execution_uuid = parameters.get("execution_uuid")
        if execution_uuid and await self._check_execution_uuid_processed(
            execution_uuid
        ):
            self.logger.warning(
                _("Script execution UUID %s already processed, skipping duplicate"),
                execution_uuid,
            )
            return {
                "success": True,
                "message": _("Already processed"),
                "duplicate": True,
            }

        # Store the execution UUID before processing
        if execution_uuid:
            await self._store_execution_uuid(parameters)

        result = await self.agent.execute_script(parameters)

        # Send script execution result as a separate message for better tracking
        await self._send_script_execution_result(parameters, result)
        return result

    async def _dispatch_command(
        self, command_type: str, parameters: Dict[str, Any], depth: int = 0
    ) -> Dict[str, Any]:
        """Dispatch command to appropriate handler."""
        # Handle generic_command wrapper - unwrap nested commands (one level is
        # all the server sends; unbounded nesting is refused, Lucky 13 #1).
        if command_type == "generic_command":
            nested_command_type = parameters.get("command_type")
            nested_parameters = parameters.get("parameters")
            if not isinstance(nested_parameters, dict):
                nested_parameters = {}
            if depth >= MAX_COMMAND_NESTING:
                error = _("Generic command nested too deeply")
            elif nested_command_type:
                self.logger.debug(
                    "Unwrapping generic_command: %s (%s)",
                    log_redaction.one_line(nested_command_type),
                    log_redaction.describe_parameters(nested_parameters),
                )
                return await self._dispatch_command(
                    nested_command_type, nested_parameters, depth + 1
                )
            else:
                error = _("Generic command missing nested command_type")
        else:
            handler = None
            if isinstance(command_type, str):
                handler = self._get_command_handlers().get(command_type)
            if handler:
                # This host's own allow-list (28.3), after any unwrapping.
                refused = await self._refused_by_policy(command_type, parameters)
                return refused or await handler(parameters)
            error = _("Unknown command type: %s") % log_redaction.one_line(command_type)
        # Refused and logged (28.2): never a handler for what is not a command.
        self.logger.warning(_("Refused a command from the server: %s"), error)
        return {"success": False, "error": error}

    async def _refused_by_policy(
        self, command_type: str, parameters: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """The refusal when this host's command policy does not accept the
        command; a refused script is also reported as the script's result."""
        refused = command_policy.check(self.agent, command_type, parameters)
        if refused and command_type == "execute_script":
            await self._send_script_execution_result(parameters, refused)
        return refused

    async def _send_script_execution_result(
        self, parameters: Dict[str, Any], result: Dict[str, Any]
    ):
        """
        Send script execution result as a dedicated high-priority message.

        This ensures script results are properly tracked and queued separately
        from regular command results, improving reliability.
        """
        try:
            # Extract execution details
            execution_id = parameters.get("execution_id")
            execution_uuid = parameters.get("execution_uuid")
            script_name = parameters.get("script_name", "Unknown")

            # Get host_id from database and FQDN from registration system
            host_approval = self.agent.get_host_approval_from_db()
            system_info = self.agent.registration.get_system_info()
            fqdn = system_info.get("fqdn", socket.gethostname())

            # Build script execution result message with host_id and FQDN
            result_message = {
                "message_type": "script_execution_result",
                "message_id": str(uuid.uuid4()),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "hostname": fqdn,  # Use FQDN instead of short hostname
                "execution_id": execution_id,
                "execution_uuid": execution_uuid,  # Include the UUID for tracking
                "script_name": script_name,
                "success": result.get("success", False),
                "exit_code": result.get("exit_code"),
                "stdout": result.get("stdout", ""),
                "stderr": result.get("stderr", ""),
                "execution_time": result.get("execution_time"),
                "shell_used": result.get("shell_used"),
                "error": result.get("error"),
                "timeout": result.get("timeout", False),
                "original_timestamp": parameters.get(
                    "timestamp"
                ),  # Original request timestamp
            }

            # Add host_id if available (preferred over hostname validation)
            if host_approval and host_approval.host_id:
                result_message["host_id"] = str(host_approval.host_id)

            # Queue the script execution result message with high priority
            await self.agent.message_handler.queue_outbound_message(
                result_message, priority=Priority.HIGH
            )

            self.logger.info(
                "Queued script execution result for execution_id: %s", execution_id
            )

        except Exception as error:
            self.logger.error(_("Failed to queue script execution result: %s"), error)

    async def _check_execution_uuid_processed(  # NOSONAR - async required by caller interface
        self, execution_uuid: str
    ) -> bool:
        """Check if an execution UUID has already been processed."""
        try:
            db_manager = get_database_manager()
            session = db_manager.get_session()
            try:
                execution = (
                    session.query(ScriptExecution)
                    .filter(ScriptExecution.execution_uuid == execution_uuid)
                    .first()
                )
                return execution is not None
            finally:
                session.close()
        except Exception as error:
            self.logger.error(_("Error checking execution UUID: %s"), error)
            return False  # Allow processing if we can't check

    async def _store_execution_uuid(  # NOSONAR - async required by caller interface
        self, parameters: Dict[str, Any]
    ):
        """Store execution UUID and metadata in database."""
        try:
            execution_id = parameters.get("execution_id")
            execution_uuid = parameters.get("execution_uuid")
            script_name = parameters.get("script_name", "Unknown")
            shell_type = parameters.get("shell_type")

            if not execution_uuid:
                self.logger.warning(_("No execution UUID provided, cannot track"))
                return

            db_manager = get_database_manager()
            session = db_manager.get_session()
            try:
                # Check if already exists
                existing = (
                    session.query(ScriptExecution)
                    .filter(ScriptExecution.execution_uuid == execution_uuid)
                    .first()
                )

                if existing:
                    self.logger.warning(
                        _("Execution UUID %s already exists in database"),
                        execution_uuid,
                    )
                    return

                # Store new execution record
                execution_record = ScriptExecution(
                    execution_id=execution_id,
                    execution_uuid=execution_uuid,
                    script_name=script_name,
                    shell_type=shell_type,
                    status="pending",
                    received_at=datetime.now(timezone.utc),
                )

                session.add(execution_record)
                session.commit()

                self.logger.info(
                    "Stored execution UUID %s for tracking", execution_uuid
                )
            finally:
                session.close()

        except Exception as error:
            self.logger.error(_("Error storing execution UUID: %s"), error)

    # Actions accepted by the generic service-control handler. The first three
    # change running state; the last two change boot-time enablement.
    _SERVICE_CONTROL_ACTIONS = ("start", "stop", "restart", "enable", "disable")

    async def _handle_service_control(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Handle service control commands.

        Supported actions: start, stop, restart, enable, disable. Picks the
        appropriate service manager for the host (systemctl, rc-service+rc-update,
        launchctl, sc.exe) so the same message works across distros.
        """
        try:
            action = parameters.get("action")
            services = parameters.get("services", [])

            if not action or action not in self._SERVICE_CONTROL_ACTIONS:
                return {
                    "success": False,
                    "error": _("Invalid or missing action. Must be one of: %s")
                    % ", ".join(self._SERVICE_CONTROL_ACTIONS),
                }

            if not services:
                return {"success": False, "error": _("No services specified")}
            if not service_manager.service_list_ok(
                services
            ) or not service_manager.service_names_ok(services):
                # 28.2: a list of names, sanely sized (each is a root command).
                self.logger.warning("Refused a service_control list")
                return {"success": False, "error": _("Invalid service list")}

            self.logger.info(
                "Service control requested: %s for services: %s", action, services
            )

            # Check if running in privileged mode
            if not is_running_privileged():
                return {
                    "success": False,
                    "error": _("Service control requires privileged mode"),
                }

            results = {}
            overall_success = True

            for service in services:
                service_result = await self._process_service_control_action(
                    action, service
                )
                results[service] = service_result
                if not service_result.get("success", False):
                    overall_success = False

            # Trigger role collection after service control to update status
            await self._collect_roles_after_service_change()

            return {
                "success": overall_success,
                "action": action,
                "services": services,
                "results": results,
                "message": _("Service %(action)s completed for %(count)d services")
                % {"action": action, "count": len(services)},
            }

        except Exception as error:
            self.logger.error(_("Error in service control handler: %s"), error)
            return {"success": False, "error": str(error)}

    async def _process_service_control_action(
        self, action: str, service: str
    ) -> Dict[str, Any]:
        """Execute one service control action for one service.

        Picks the correct service manager for the host:
            systemctl  -- most modern Linux distros
            rc-service / rc-update -- Alpine, Gentoo (OpenRC)
            launchctl  -- macOS
            sc.exe     -- Windows

        Args:
            action: start | stop | restart | enable | disable
            service: The service name (or unit name) to act on.

        Returns:
            Dict with success status and message or error.
        """
        try:
            self.logger.info("Executing %s for service: %s", action, service)

            bsd = bsd_service_control.bsd_system()
            if bsd:
                return await self._bsd_service_control_action(bsd, action, service)

            cmd = self._build_service_control_cmd(action, service)
            if cmd is None:
                # No supported service manager found on this host
                self.logger.error(_(_SYSTEMCTL_NOT_FOUND))
                return {"success": False, "error": _(_SYSTEMCTL_NOT_FOUND)}

            if service_manager.is_windows_restart(action):
                # sc.exe has no restart: stop, wait for STOPPED, start (G-11).
                ok, error = await service_manager.windows_restart(
                    cmd[0], service, run_command_async
                )
                if ok:
                    return self._service_ok(action, service)
                return self._service_failed(action, service, error)

            result = await run_command_async(escalate_service_cmd(cmd), timeout=30.0)

            if result.returncode == 0:
                return self._service_ok(action, service)

            error_msg = (
                result.stderr.strip() or result.stdout.strip() or _("Unknown error")
            )
            return self._service_failed(action, service, error_msg)

        except asyncio.TimeoutError:
            error_msg = _("Service %s timed out after 30 seconds") % action
            self.logger.error(
                _("Service control timeout for %s: %s"), service, error_msg
            )
            return {"success": False, "error": error_msg}

        except Exception as error:
            error_msg = str(error)
            self.logger.error(_("Service control error for %s: %s"), service, error_msg)
            return {"success": False, "error": error_msg}

    @staticmethod
    def _build_service_control_cmd(action: str, service: str) -> Optional[list]:
        """The service-manager argv for this host (``service_manager``):
        systemctl, OpenRC, launchctl or sc.exe, whichever is on PATH first;
        None when there is none.  The BSDs never reach here."""
        return service_manager.build_control_cmd(action, service)

    async def _bsd_service_control_action(
        self, system: str, action: str, service: str
    ) -> Dict[str, Any]:
        """One action on FreeBSD/OpenBSD/NetBSD (see bsd_service_control)."""
        if not bsd_service_control.valid_service(service):
            return {"success": False, "error": _("Invalid service name: %s") % service}
        cmd = bsd_service_control.build_command(system, action, service)
        if cmd is None:  # NetBSD enable/disable: an rc.conf edit, not a command
            ok, error = bsd_service_control.netbsd_set_enabled(
                service, action == "enable"
            )
            if ok:
                return self._service_ok(action, service)
            return self._service_failed(action, service, error)
        result = await run_command_async(escalate_service_cmd(cmd), timeout=60.0)
        output = f"{result.stdout}\n{result.stderr}"
        if result.returncode == 0 or bsd_service_control.already_in_state(
            action, output
        ):
            return self._service_ok(action, service)
        error_msg = result.stderr.strip() or result.stdout.strip() or _("Unknown error")
        return self._service_failed(action, service, error_msg)

    def _service_ok(self, action: str, service: str) -> Dict[str, Any]:
        self.logger.info("Successfully %s service: %s", action, service)
        return {"success": True, "message": _("Service %s successful") % action}

    def _service_failed(self, action: str, service: str, error: str) -> Dict[str, Any]:
        self.logger.error(_("Failed to %s service %s: %s"), action, service, error)
        return {"success": False, "error": error}

    async def _collect_roles_after_service_change(self) -> None:
        """Trigger role collection after a service control operation to update status."""
        try:
            self.logger.info("Triggering role collection after service control")
            await self.agent.collect_roles()
        except Exception as error:
            self.logger.warning(
                _("Failed to update roles after service control: %s"), error
            )

    async def _handle_get_service_status(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Get status of one or more systemd services."""
        try:
            services = parameters.get("services", [])

            if not services:
                return {"success": False, "error": _("No services specified")}

            self.logger.info("Service status check requested for: %s", services)

            # Check if running in privileged mode
            if not is_running_privileged():
                return {
                    "success": False,
                    "error": _("Service status check requires privileged mode"),
                }

            results = {}
            overall_success = True

            for service in services:
                service_result = await self._detect_single_service_status(service)
                results[service] = service_result
                if not service_result.get("success", False):
                    overall_success = False

            return {
                "success": overall_success,
                "services": services,
                "results": results,
                "message": _("Service status check completed for %d services")
                % len(services),
            }

        except Exception as error:
            self.logger.error(_("Error in service status handler: %s"), error)
            return {"success": False, "error": str(error)}

    async def _detect_single_service_status(self, service: str) -> Dict[str, Any]:
        """The status of one service with this host's service manager:
        systemd, OpenRC, launchd, Windows SCM or the BSDs' rc.d / rcctl
        (``service_manager.service_status``; G-12).

        Returns:
            Dict with success, status (in systemd's words) and active fields
        """
        try:
            self.logger.info("Checking status for service: %s", service)
            result = await service_manager.service_status(service, run_command_async)
            if result.get("success"):
                self.logger.info("Service %s status: %s", service, result["status"])
            else:
                self.logger.error(
                    _("Service status error for %s: %s"), service, result.get("error")
                )
            return result

        except asyncio.TimeoutError:
            error_msg = _("Service status check timed out after 10 seconds")
            self.logger.error(
                _("Service status timeout for %s: %s"), service, error_msg
            )
            return {
                "success": False,
                "status": "unknown",
                "error": error_msg,
            }

        except Exception as error:
            error_msg = str(error)
            self.logger.error(_("Service status error for %s: %s"), service, error_msg)
            return {
                "success": False,
                "status": "unknown",
                "error": error_msg,
            }

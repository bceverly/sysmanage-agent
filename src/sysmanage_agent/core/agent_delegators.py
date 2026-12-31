# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Agent delegator mixin classes.

This module contains mixin classes that provide delegator methods for the
SysManageAgent class. These methods simply forward calls to the appropriate
operations handler, providing a unified interface.

Extracted from main.py to reduce file size while maintaining API compatibility.
"""

import asyncio
from typing import Any, Dict, Optional

from src.sysmanage_agent.operations import ca_trust
from src.sysmanage_agent.operations import clock_resync
from src.sysmanage_agent.operations import swap_file


class SystemOperationsDelegator:
    """Mixin providing system operations delegators."""

    async def execute_shell_command(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a shell command."""
        return await self.system_ops.execute_shell_command(parameters)

    async def get_detailed_system_info(self) -> Dict[str, Any]:
        """Get detailed system information."""
        return await self.system_ops.get_detailed_system_info()

    async def install_package(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Install a package using the appropriate package manager."""
        return await self.system_ops.install_package(parameters)

    async def install_packages(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Install multiple packages using the appropriate package manager."""
        return await self.system_ops.install_packages(parameters)

    async def uninstall_packages(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Uninstall multiple packages using the appropriate package manager."""
        return await self.system_ops.uninstall_packages(parameters)

    async def update_system(
        self, parameters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Update the system using the default package manager."""
        return await self.system_ops.update_system(parameters)

    async def restart_service(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Restart a system service."""
        return await self.system_ops.restart_service(parameters)

    async def reboot_system(
        self, parameters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Reboot the system (``force``: without waiting for backup jobs)."""
        return await self.system_ops.reboot_system(parameters)

    async def shutdown_system(self) -> Dict[str, Any]:
        """Shutdown the system."""
        return await self.system_ops.shutdown_system()

    async def release_upgrade(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Perform a distro release-upgrade (Phase 14.3)."""
        return await self.system_ops.release_upgrade(parameters)

    async def fips_enable(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Enable FIPS mode on this host (Phase 14.4)."""
        return await self.system_ops.fips_enable(parameters)

    async def fips_disable(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Disable FIPS mode on this host (Phase 14.4)."""
        return await self.system_ops.fips_disable(parameters)

    async def update_agent(self, parameters=None) -> Dict[str, Any]:
        """Update the sysmanage-agent to the latest version."""
        return await self.system_ops.update_agent(parameters)

    async def ubuntu_pro_attach(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Attach Ubuntu Pro subscription using provided token."""
        return await self.system_ops.ubuntu_pro_attach(parameters)

    async def ubuntu_pro_detach(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Detach Ubuntu Pro subscription."""
        return await self.system_ops.ubuntu_pro_detach(parameters)

    async def ubuntu_pro_enable_service(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Enable Ubuntu Pro service."""
        return await self.system_ops.ubuntu_pro_enable_service(parameters)

    async def ubuntu_pro_disable_service(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Disable Ubuntu Pro service."""
        return await self.system_ops.ubuntu_pro_disable_service(parameters)

    async def deploy_files(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Deploy files to the filesystem."""
        return await self.system_ops.deploy_files(parameters)

    async def install_gpg_key(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Import a GPG key into the target user's/host keyring."""
        return await self.system_ops.install_gpg_key(parameters)

    async def remove_gpg_key(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Remove a GPG key from the target user's/host keyring."""
        return await self.system_ops.remove_gpg_key(parameters)

    async def execute_command_sequence(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Execute a sequence of commands."""
        return await self.system_ops.execute_command_sequence(parameters)

    async def apply_deployment_plan(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Apply a declarative deployment plan (packages+files+commands+services)."""
        return await self.system_ops.apply_deployment_plan(parameters)

    async def apply_config_profile(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Apply a desired-state configuration profile (Phase 20.1)."""
        return await self.config_mgmt_ops.apply_config_profile(parameters)

    async def run_query_pack(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Run a query pack against this host's facts (Phase 21.1 S4)."""
        return await self.query_pack_ops.run_query_pack(parameters)

    # Phase 10.2 step 7 close-out (2026-05-14): the legacy
    # ``deploy_opentelemetry`` / ``remove_opentelemetry`` /
    # ``attach_to_graylog`` delegators here used to route to
    # ``operations/opentelemetry_operations.py`` and
    # ``operations/graylog_attachment.py``.  Both modules are
    # deleted now -- every observability operation goes through the
    # Pro+ ``observability_engine`` plan-builders + ``apply_deployment_plan``
    # path.  The matching WS-command handlers in agent_utils.py are
    # also gone; an OSS-tier host that receives a stale
    # ``deploy_opentelemetry`` / ``remove_opentelemetry`` /
    # ``attach_to_graylog`` WS command now sees
    # ``Unknown command type`` back, matching what the never-wired
    # ``start_opentelemetry_service`` etc. siblings always did.

    async def list_third_party_repositories(
        self, parameters: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        """List all third-party repositories on the system."""
        return await self.system_ops.list_third_party_repositories(parameters or {})

    async def add_third_party_repository(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Add a third-party repository to the system."""
        return await self.system_ops.add_third_party_repository(parameters)

    async def delete_third_party_repositories(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Delete third-party repositories from the system."""
        return await self.system_ops.delete_third_party_repositories(parameters)

    async def enable_third_party_repositories(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Enable third-party repositories on the system."""
        return await self.system_ops.enable_third_party_repositories(parameters)

    async def disable_third_party_repositories(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Disable third-party repositories on the system."""
        return await self.system_ops.disable_third_party_repositories(parameters)

    async def create_host_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a new user account on the host."""
        return await self.system_ops.create_host_user(parameters)

    async def create_host_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a new group on the host."""
        return await self.system_ops.create_host_group(parameters)

    async def delete_host_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a user account from the host."""
        return await self.system_ops.delete_host_user(parameters)

    async def delete_host_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a group from the host."""
        return await self.system_ops.delete_host_group(parameters)

    async def change_hostname(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Change the system hostname."""
        return await self.system_ops.change_hostname(parameters)


class DataCollectorDelegator:
    """Mixin providing data collector delegators."""

    async def send_initial_data_updates(self):
        """Send initial data updates after WebSocket connection."""
        await self.data_collector.send_initial_data_updates()

    async def update_os_version(self) -> Dict[str, Any]:
        """Gather and send updated OS version information to the server."""
        return await self.data_collector.update_os_version()

    async def update_hardware(self) -> Dict[str, Any]:
        """Gather and send updated hardware information to the server."""
        return await self.data_collector.update_hardware()

    async def update_user_access(self) -> Dict[str, Any]:
        """Gather and send updated user access information to the server."""
        return await self.data_collector.update_user_access()

    async def update_checker(self):
        """Periodically check for updates."""
        await self.data_collector.update_checker()

    async def _send_software_inventory_update(self):
        """Send software inventory update."""
        await self.data_collector._send_software_inventory_update()  # pylint: disable=protected-access

    async def _send_user_access_update(self):
        """Send user access update."""
        await self.data_collector._send_user_access_update()  # pylint: disable=protected-access

    async def _send_hardware_update(self):
        """Send hardware update."""
        await self.data_collector._send_hardware_update()  # pylint: disable=protected-access

    async def _send_certificate_update(self):
        """Send certificate update."""
        await self.data_collector._send_certificate_update()  # pylint: disable=protected-access

    async def _send_role_update(self):
        """Send role update."""
        await self.data_collector._send_role_update()  # pylint: disable=protected-access

    async def _send_os_version_update(self):
        """Send OS version update."""
        await self.data_collector._send_os_version_update()  # pylint: disable=protected-access

    async def _send_reboot_status_update(self):
        """Send reboot status update."""
        await self.data_collector._send_reboot_status_update()  # pylint: disable=protected-access

    async def _send_third_party_repository_update(self):
        """Send third-party repository update."""
        await self.data_collector._send_third_party_repository_update()  # pylint: disable=protected-access

    async def _send_antivirus_status_update(self):
        """Send antivirus status update."""
        await self.data_collector._send_antivirus_status_update()  # pylint: disable=protected-access

    async def _collect_and_send_periodic_data(self):
        """Collect and send all periodic data."""
        await self.data_collector._collect_and_send_periodic_data()  # pylint: disable=protected-access

    async def package_collector(self):
        """Periodically collect and send package information."""
        return await self.data_collector.package_collector()

    async def child_host_heartbeat(self):
        """Delegate to data_collector for frequent child host status updates."""
        return await self.data_collector.child_host_heartbeat()

    async def collect_available_packages(self, parameters=None) -> Dict[str, Any]:
        """Delegate to data_collector."""
        return await self.data_collector.collect_available_packages(parameters)

    async def _send_available_packages_paginated(
        self,
        package_managers: Dict[str, list],
        os_name: str,
        os_version: str,
        total_packages: int,
    ) -> bool:
        """Send available packages using pagination to avoid large message issues."""
        return await self.data_collector._send_available_packages_paginated(  # pylint: disable=protected-access
            package_managers, os_name, os_version, total_packages
        )

    async def collect_certificates(self) -> Dict[str, Any]:
        """Delegate to data_collector."""
        return await self.data_collector.collect_certificates()

    async def collect_roles(self) -> Dict[str, Any]:
        """Delegate to data_collector."""
        return await self.data_collector.collect_roles()

    async def collect_processes(self) -> Dict[str, Any]:
        """Delegate to data_collector."""
        return await self.data_collector.collect_processes()

    async def kill_process(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delegate to data_collector."""
        return await self.data_collector.kill_process(parameters)


class RegistrationDelegator:
    """Mixin providing registration manager delegators."""

    async def get_auth_token(self) -> str:
        """Get authentication token for WebSocket connection."""
        return await self.registration_manager.get_auth_token()

    async def ensure_certificates(self) -> bool:
        """Ensure agent has valid certificates for mTLS."""
        return await self.registration_manager.ensure_certificates()

    async def handle_host_approval(self, message: Dict[str, Any]) -> None:
        """Handle host approval notification from server."""
        await self.registration_manager.handle_host_approval(message)

    async def clear_host_approval(self) -> None:
        """Clear all host approval records from local database."""
        await self.registration_manager.clear_host_approval()

    async def store_host_approval(
        self,
        host_id: str,
        approval_status: str,
        certificate: str = None,
        host_token: str = None,
    ) -> None:
        """Store host approval information in local database."""
        await self.registration_manager.store_host_approval(
            host_id, approval_status, certificate, host_token
        )

    async def handle_registration_success(self, message: Dict[str, Any]) -> None:
        """Handle registration success notification from server."""
        await self.registration_manager.handle_registration_success(message)

    async def get_stored_host_id(self) -> str:
        """Get the stored host_id from local database."""
        return await self.registration_manager.get_stored_host_id()

    async def get_stored_host_token(self) -> str:
        """Get the stored host_token from local database."""
        return await self.registration_manager.get_stored_host_token()

    def get_stored_host_token_sync(self) -> str:
        """Get the stored host_token from local database synchronously."""
        return self.registration_manager.get_stored_host_token_sync()

    def get_host_approval_from_db(self):
        """Get the host approval record from local database."""
        return self.registration_manager.get_host_approval_from_db()

    def get_stored_host_id_sync(self) -> str:
        """Get the stored host_id from local database synchronously."""
        return self.registration_manager.get_stored_host_id_sync()

    def cleanup_corrupt_database_entries(self) -> None:
        """Clean up any corrupt entries from database (e.g., invalid UUIDs)."""
        self.registration_manager.cleanup_corrupt_database_entries()

    async def clear_stored_host_id(self) -> None:
        """Clear the stored host_id from local database and related data."""
        await self.registration_manager.clear_stored_host_id()


class UpdateManagerDelegator:
    """Mixin providing update manager delegators."""

    async def check_updates(self) -> Dict[str, Any]:
        """Check for available updates for installed packages."""
        return await self.update_manager.check_updates()

    async def apply_updates(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Apply updates for specified packages."""
        return await self.update_manager.apply_updates(parameters)

    async def check_reboot_status(self) -> Dict[str, Any]:
        """Check if the system requires a reboot."""
        return await self.update_manager.check_reboot_status()

    async def send_reboot_status_update(self, requires_reboot: bool) -> None:
        """Send reboot status update to server."""
        await self.update_manager.send_reboot_status_update(requires_reboot)


class MiscDelegator:
    """Mixin providing miscellaneous operation delegators."""

    async def handle_command(self, message: Dict[str, Any]):
        """Handle command from server."""
        await self.message_processor.handle_command(message)

    async def execute_script(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a script with proper security controls."""
        return await self.script_ops.execute_script(parameters)

    async def sync_custom_metrics(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Replace the agent's custom-metric set with the server's set."""
        return await self.custom_metrics_ops.sync_custom_metrics(parameters)

    async def configure_network_discovery(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Turn passive network discovery on or off (Phase 21.6)."""
        return await self.network_discovery_ops.configure_network_discovery(parameters)

    async def resync_clock(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Step the clock now through the host's time service (Phase 23.3 S5).
        Blocking commands, so off the event loop."""
        return await asyncio.to_thread(clock_resync.resync, parameters)

    async def collect_compliance_evidence(
        self, _parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Send the compliance evidence now, so the server's Run scan judges
        the host as it is (forced past send-on-change, as every
        server-requested command is)."""
        outcome = await self.data_collector.send_compliance_evidence()
        return {"success": outcome in ("sent", "not_collected"), "evidence": outcome}

    async def ensure_swap(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Add SysManage's swap file for the antivirus memory floor, then
        report the hardware again so the server sees the new swap at once."""
        result = await asyncio.to_thread(swap_file.ensure_swap, parameters)
        if result.get("success"):
            await self.update_hardware()
        return result

    async def refresh_ca_trust(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Make the OS trust CA anchors a deploy wrote (28.2); the agent picks
        the command, the server names only the files.  Off the event loop."""
        return await asyncio.to_thread(ca_trust.refresh_ca_trust, parameters)

    async def remove_swap(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Remove the swap file SysManage added, then report the hardware."""
        result = await asyncio.to_thread(swap_file.remove_swap, parameters)
        if result.get("removed"):
            await self.update_hardware()
        return result

    async def run_malware_scan(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Run a malware scan (Phase 21.3)."""
        return await self.malware_scan_ops.run_malware_scan(parameters)

    async def quarantine_file(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Quarantine a detected file (Phase 21.3 S4)."""
        return await self.malware_scan_ops.quarantine_file(parameters)

    async def restore_file(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Restore a quarantined file (Phase 21.3 S4)."""
        return await self.malware_scan_ops.restore_file(parameters)

    async def run_network_sweep(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Sweep one on-link network on the server's request (Phase 21.6 S4)."""
        return await self.network_discovery_ops.run_network_sweep(parameters)

    async def equip_backup(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Install restate so this host can back up ("Equip for backup").  The
        server sends nothing but the request -- and ``proxy`` for a storage
        host serving restate-proxy; backup/equip.py decides what runs."""
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.backup import equip  # noqa: PLC0415
        from src.sysmanage_agent.operations import backup_operations  # noqa: PLC0415

        proxy = (parameters or {}).get("proxy") is True
        # An air-gapped site (25.9): from the host's own repositories only.
        local = (parameters or {}).get("local") is True
        # "Repair or upgrade restate": the newest over the installed one.
        upgrade = (parameters or {}).get("upgrade") is True
        return await equip.equip(
            backup_operations.default_state_dir(), proxy=proxy, local=local,
            detect=equip.detect_commercial, upgrade=upgrade,
        )  # fmt: skip

    async def repair_package_manager(
        self, _parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Repair the package manager ("Repair package manager" in the hosts
        grid); collection/package_manager_health.py decides how.  The
        server sends nothing but the request."""
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.collection import (  # noqa: PLC0415
            boot_safety,
            package_manager_health,
        )

        result = await asyncio.get_running_loop().run_in_executor(
            None, package_manager_health.repair
        )
        # Whether a reboot is safe now, too: a repair is what makes it so.
        result["health"] = boot_safety.with_reboot_safety(result.get("health"))
        return result

    async def check_backup_storage(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Can this host reach its backup storage's restate-proxy?  The
        server sends only the storage host's address and the proxy's port;
        backup/storage_reach.py."""
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.backup import storage_reach  # noqa: PLC0415

        return await storage_reach.check(parameters)

    def _cloud_backup(self):
        """The iCloud Photos commands (24.12), made on first use."""
        ops = getattr(self, "_cloud_backup_ops", None)
        if ops is None:
            # pylint: disable=import-outside-toplevel
            from src.sysmanage_agent.cloud_backup import operations  # noqa: PLC0415
            from src.sysmanage_agent.operations import (
                backup_operations,
            )  # noqa: PLC0415

            ops = operations.CloudBackupOperations(
                self, backup_operations.default_state_dir()
            )
            self._cloud_backup_ops = (
                ops  # pylint: disable=attribute-defined-outside-init
            )
        return ops

    async def cloud_backup_enable(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """ "Enable iCloud backup" on the backup storage host (24.12)."""
        return await self._cloud_backup().cloud_backup_enable(parameters)

    async def cloud_backup_run(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """One iCloud account's job: sign in, download, list libraries."""
        return await self._cloud_backup().cloud_backup_run(parameters)

    async def cloud_backup_remove(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Forget an iCloud account's sign-in (its photos are kept)."""
        return await self._cloud_backup().cloud_backup_remove(parameters)

    async def cloud_drive_run(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """iCloud Drive by rclone: sign in or download (27.5)."""
        return await self._cloud_backup().kinds.cloud_drive_run(parameters)

    async def cloud_dav_run(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """iCloud Contacts or Calendars by vdirsyncer (27.5)."""
        return await self._cloud_backup().kinds.cloud_dav_run(parameters)

    async def cloud_notes_run(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """iCloud Notes from iCloud itself by pyicloud, reads only (27.5)."""
        return await self._cloud_backup().kinds.cloud_notes_run(parameters)

    async def cloud_notes_export(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """iCloud Notes exported on a Mac signed into the Apple ID (27.5)."""
        return await self._cloud_backup().kinds.cloud_notes_export(parameters)

    def _offsite_cloud(self):
        """The off-site cloud copy's commands (27.3), made on first use."""
        ops = getattr(self, "_offsite_cloud_ops", None)
        if ops is None:
            # pylint: disable=import-outside-toplevel
            from src.sysmanage_agent.offsite_cloud import operations  # noqa: PLC0415
            from src.sysmanage_agent.operations import (
                backup_operations,
            )  # noqa: PLC0415

            ops = operations.OffsiteCloudOperations(
                self, backup_operations.default_state_dir()
            )
            self._offsite_cloud_ops = (
                ops  # pylint: disable=attribute-defined-outside-init
            )
        return ops

    async def package_cleanup(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Plan or apply the old-kernel and unneeded-package cleanup (27.8)."""
        ops = getattr(self, "_package_cleanup_ops", None)
        if ops is None:
            # pylint: disable=import-outside-toplevel
            from src.sysmanage_agent.operations import package_cleanup  # noqa: PLC0415

            ops = package_cleanup.PackageCleanup(self)
            self._package_cleanup_ops = (
                ops  # pylint: disable=attribute-defined-outside-init
            )
        return await ops.package_cleanup(parameters)

    async def offsite_cloud_run(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """One off-site cloud copy run: check, upload or restore (27.3)."""
        return await self._offsite_cloud().offsite_cloud_run(parameters)

    async def collect_diagnostics(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Collect system diagnostics and send to server.  A backup storage
        host also re-sends its storage audit (Request Host Data is how an
        operator asks for fresh data; storage_reaudit says why)."""
        result = await self.diagnostic_collector.collect_diagnostics(parameters)
        try:
            await self.backup_ops.reaudit_storage()
        except Exception as error:  # pylint: disable=broad-except
            self.logger.warning("Storage re-audit after diagnostics failed: %s", error)
        return result

    # Phase 10.2 step 7 close-out: see the block-comment above the
    # apply_deployment_plan delegator for the rationale on why this
    # method, plus the matching agent_utils.py dispatch entry, are
    # gone.  Graylog attaches go through the Pro+ engine's
    # ``build_graylog_*_plan`` family + apply_deployment_plan path.

    async def enable_package_manager(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Enable an additional package manager on this host."""
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.operations.package_manager_operations import (
            PackageManagerOperations,
        )

        pm_ops = PackageManagerOperations(self, self.logger)
        return await pm_ops.enable_package_manager(parameters)


class AgentDelegatorMixin(
    SystemOperationsDelegator,
    DataCollectorDelegator,
    RegistrationDelegator,
    UpdateManagerDelegator,
    MiscDelegator,
):
    """Combined mixin providing all delegator methods for SysManageAgent."""

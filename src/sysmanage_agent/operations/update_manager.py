# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Update Manager module for SysManage agent.
Handles all update-related operations including package updates and reboot status.
"""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from src.sysmanage_agent.collection import boot_unlock, kernel_state, reboot_state
from src.sysmanage_agent.collection.update_detection import UpdateDetector
from src.sysmanage_agent.operations.update_operations import UpdateOperations
from src.i18n import _


def _kernel_reason() -> Optional[str]:
    """ "Kernel X is installed; Y is running", when that is why (27.8)."""
    try:
        newer = kernel_state.newer_kernel()
    except OSError:
        return None
    if not newer:
        return None
    text = _("Kernel %(installed)s is installed; %(running)s is running") % {
        "installed": newer,
        "running": kernel_state.running_release(),
    }
    return text[:255]


class UpdateManager:
    """Manages all update-related operations for the agent."""

    def __init__(self, agent_instance):
        """
        Initialize update manager with agent instance.

        Args:
            agent_instance: The main SysManageAgent instance
        """
        self.agent = agent_instance
        self.logger = logging.getLogger(__name__)

        # Initialize update operations component
        self.update_ops = UpdateOperations(agent_instance)

    async def check_updates(self) -> Dict[str, Any]:
        """
        Check for available updates for installed packages.

        Returns:
            Dict containing success status and update information
        """
        return await self.update_ops.check_updates()

    async def apply_updates(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Apply updates for specified packages.

        Args:
            parameters: Dict containing package_names and package_managers

        Returns:
            Dict containing success status and update results
        """
        return await self.update_ops.apply_updates(parameters)

    async def check_reboot_status(self) -> Dict[str, Any]:
        """
        Check if the system requires a reboot.

        Returns:
            Dict containing success status and reboot_required boolean
        """
        try:
            detector = UpdateDetector()
            requires_reboot = detector.check_reboot_required()
            reason = None
            if requires_reboot:
                reason = _kernel_reason() or reboot_state.pending_reason()

            result = {
                "success": True,
                "reboot_required": requires_reboot,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            if reason:
                result["reboot_required_reason"] = reason

            # Send reboot status update to server
            await self.send_reboot_status_update(requires_reboot, reason)

            return result

        except Exception as error:
            self.logger.error(_("Failed to check reboot status: %s"), error)
            return {
                "success": False,
                "error": str(error),
                "reboot_required": False,
            }

    async def send_reboot_status_update(
        self, requires_reboot: bool, reason: Optional[str] = None
    ) -> None:
        """
        Send reboot status update to server.

        Args:
            requires_reboot: Boolean indicating if reboot is required
            reason: why, when known (a newer kernel installed than running)
        """
        try:
            self.logger.info("Sending reboot status update: %s", requires_reboot)

            # Get hostname for server processing
            system_info = self.agent.registration.get_system_info()
            hostname = system_info.get("hostname", "unknown")

            reboot_data = {
                "hostname": hostname,
                "reboot_required": requires_reboot,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            if reason:
                reboot_data["reboot_required_reason"] = reason
            # Whether a reboot stops at a disk passphrase prompt (t14's LUKS,
            # 2026-12-01): the server asks before it sends one.
            reboot_data[
                "boot_unlock"
            ] = await asyncio.get_running_loop().run_in_executor(
                None, boot_unlock.detect
            )

            reboot_message = self.agent.create_message(
                "reboot_status_update", reboot_data
            )
            await self.agent.send_message(reboot_message)

            self.logger.debug("Reboot status message sent successfully")

        except Exception as error:
            self.logger.error(_("Failed to send reboot status update: %s"), error)

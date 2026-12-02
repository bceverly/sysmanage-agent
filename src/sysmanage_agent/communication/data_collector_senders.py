# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Periodic telemetry senders for the SysManage agent DataCollector.

Split out of ``data_collector.py`` to keep each module within the 1000-line
limit.  ``DataCollectorSendersMixin`` is mixed into ``DataCollector`` and relies
on attributes that ``DataCollector`` sets up (``agent``, ``logger``, and the
``*_collector`` helpers) plus its ``collect_certificates`` / ``collect_roles``
methods.

Every collector runs in a worker thread (``asyncio.to_thread``), never on the
event loop: the loop also answers the server's websocket keepalive pings, and
synchronous collection on a slow host with a large inventory kept it busy past
the ping timeout -- ubiquiti dropped and reconnected about 49 times in a day
(production, 2026-10-30/31).
"""

import asyncio
import uuid
from datetime import datetime, timezone

from src.i18n import _
from src.sysmanage_agent.communication import send_on_change
from src.sysmanage_agent.collection.compliance_evidence import (
    collect_compliance_evidence,
)
from src.sysmanage_agent.collection import package_sources
from src.sysmanage_agent.collection.hardware_health import collect_hardware_health
from src.sysmanage_agent.collection.time_service import collect_time_status

_UNKNOWN_ERROR = "Unknown error"


class DataCollectorSendersMixin:
    """Per-telemetry "send update" methods used by periodic + initial collection."""

    async def _send_software_inventory_update(self):
        """Send software inventory update."""
        self.logger.debug("AGENT_DEBUG: Collecting software inventory data")
        software_info = await asyncio.to_thread(
            self.agent.registration.get_software_inventory_info
        )
        software_info["hostname"] = self.agent.registration.get_system_info()[
            "hostname"
        ]

        # Add host_id if available
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if host_approval:
            software_info["host_id"] = str(host_approval.host_id)

        software_message = self.agent.create_message(
            "software_inventory_update", software_info
        )
        self.logger.debug(
            "AGENT_DEBUG: Sending periodic software inventory message: %s",
            software_message["message_id"],
        )
        success = await self.agent.send_message(software_message)
        if success:
            self.logger.debug(
                "AGENT_DEBUG: Periodic software inventory sent successfully"
            )
        else:
            self.logger.warning(_("Failed to send periodic software inventory data"))

    async def _send_user_access_update(self):
        """Send user access update."""
        self.logger.debug("AGENT_DEBUG: Collecting user access data")
        user_info = await asyncio.to_thread(
            self.agent.registration.get_user_access_info
        )
        user_info["hostname"] = self.agent.registration.get_system_info()["hostname"]

        # Add host_id if available
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if host_approval:
            user_info["host_id"] = str(host_approval.host_id)

        user_message = self.agent.create_message("user_access_update", user_info)
        self.logger.debug(
            "AGENT_DEBUG: Sending periodic user access message: %s",
            user_message["message_id"],
        )
        success = await self.agent.send_message(user_message)
        if success:
            self.logger.debug(
                "AGENT_DEBUG: Periodic user access data sent successfully"
            )
        else:
            self.logger.warning(_("Failed to send periodic user access data"))

    async def _send_hardware_update(self):
        """Send hardware update."""
        self.logger.debug("AGENT_DEBUG: Collecting hardware data")
        hardware_info = await asyncio.to_thread(
            self.agent.registration.get_hardware_info
        )
        hardware_info["hostname"] = self.agent.registration.get_system_info()[
            "hostname"
        ]

        # Add host_id if available
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if host_approval:
            hardware_info["host_id"] = str(host_approval.host_id)

        hardware_message = self.agent.create_message("hardware_update", hardware_info)
        self.logger.debug(
            "AGENT_DEBUG: Sending periodic hardware message: %s",
            hardware_message["message_id"],
        )
        success = await self.agent.send_message(hardware_message)
        if success:
            self.logger.debug("AGENT_DEBUG: Periodic hardware data sent successfully")
        else:
            self.logger.warning(_("Failed to send periodic hardware data"))

    async def _send_certificate_update(self):
        """Send certificate update."""
        self.logger.debug("AGENT_DEBUG: Collecting certificate data")
        certificate_result = await self.collect_certificates()
        if certificate_result.get("success", False):
            cert_count = certificate_result.get("certificate_count", 0)
            if cert_count > 0:
                self.logger.debug(
                    "AGENT_DEBUG: Periodic certificate collection found and sent %d certificates",
                    cert_count,
                )
            else:
                self.logger.debug(
                    "AGENT_DEBUG: No certificates found during periodic collection"
                )
        else:
            error_msg = certificate_result.get("error", _UNKNOWN_ERROR)
            self.logger.warning(
                _("Periodic certificate collection failed: %s"), error_msg
            )

    async def _send_role_update(self):
        """Send role update."""
        self.logger.debug("AGENT_DEBUG: Collecting role data")
        role_result = await self.collect_roles()
        if role_result.get("success", False):
            role_count = role_result.get("role_count", 0)
            if role_count > 0:
                self.logger.debug(
                    "AGENT_DEBUG: Periodic role collection found and sent %d server roles",
                    role_count,
                )
            else:
                self.logger.debug(
                    "AGENT_DEBUG: No server roles found during periodic collection"
                )
        else:
            error_msg = role_result.get("error", _UNKNOWN_ERROR)
            self.logger.warning(_("Periodic role collection failed: %s"), error_msg)

    async def _send_os_version_update(self):
        """Send OS version update."""
        self.logger.debug("AGENT_DEBUG: About to collect OS version info")
        os_info = await asyncio.to_thread(self.agent.registration.get_os_version_info)
        self.logger.debug("AGENT_DEBUG: OS info collected: %s", os_info)

        os_message = {
            "message_type": "os_version_update",
            "message_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": os_info,
        }

        self.logger.debug(
            "AGENT_DEBUG: Sending periodic OS version message: %s",
            os_message["message_id"],
        )
        success = await self.agent.send_message(os_message)

        if success:
            self.logger.debug("AGENT_DEBUG: Periodic OS version data sent successfully")
        else:
            self.logger.warning(_("Failed to send periodic OS version data"))

    async def _send_reboot_status_update(self):
        """Send reboot status update."""
        self.logger.debug("AGENT_DEBUG: Checking reboot status")
        result = await self.agent.update_manager.check_reboot_status()
        self.logger.debug(
            "AGENT_DEBUG: Reboot required: %s", result.get("reboot_required", False)
        )
        self.logger.debug("AGENT_DEBUG: Periodic reboot status sent successfully")

    async def _send_third_party_repository_update(self):
        """Send third-party repository update."""
        self.logger.debug("AGENT_DEBUG: Collecting third-party repository data")

        # Call system_ops to list repositories
        repo_result = await self.agent.system_ops.list_third_party_repositories({})

        if not repo_result.get("success", False):
            error_msg = repo_result.get("error", _UNKNOWN_ERROR)
            self.logger.warning(
                _("Failed to collect third-party repositories: %s"), error_msg
            )
            return

        repositories = repo_result.get("repositories", [])

        # Create message data
        repo_info = {
            "repositories": repositories,
            # Every enabled source, the main archive and mirrors too: a
            # restore drill's sandbox may reach these and nothing else.
            "package_sources": package_sources.collect(),
            "count": len(repositories),
            "hostname": self.agent.registration.get_system_info()["hostname"],
        }

        # Add host_id if available
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if host_approval:
            repo_info["host_id"] = str(host_approval.host_id)

        # Create and send message
        repo_message = self.agent.create_message(
            "third_party_repository_update", repo_info
        )
        self.logger.debug(
            "AGENT_DEBUG: Sending third-party repository message: %s",
            repo_message["message_id"],
        )
        success = await self.agent.send_message(repo_message)

        if success:
            self.logger.debug(
                "AGENT_DEBUG: Third-party repository data sent successfully (%d repositories)",
                len(repositories),
            )
        else:
            self.logger.warning(_("Failed to send third-party repository data"))

    async def _send_antivirus_status_update(self):
        """Send antivirus status update."""
        self.logger.debug("AGENT_DEBUG: Collecting antivirus status data")

        antivirus_info = await asyncio.to_thread(
            self.agent.antivirus_collector.collect_antivirus_status
        )

        # Add host_id if available
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if host_approval:
            antivirus_message_data = {
                "host_id": str(host_approval.host_id),
                "software_name": antivirus_info["software_name"],
                "install_path": antivirus_info["install_path"],
                "version": antivirus_info["version"],
                "enabled": antivirus_info["enabled"],
            }

            antivirus_message = self.agent.create_message(
                "antivirus_status_update", antivirus_message_data
            )
            self.logger.debug(
                "AGENT_DEBUG: Sending antivirus status message: %s",
                antivirus_message["message_id"],
            )
            success = await self.agent.send_message(antivirus_message)
            if success:
                self.logger.debug(
                    "AGENT_DEBUG: Antivirus status data sent successfully"
                )
            else:
                self.logger.warning(_("Failed to send antivirus status data"))
        else:
            self.logger.warning(
                _("Cannot send antivirus status data: no host approval")
            )

    async def _send_firewall_status_update(self):
        """Send firewall status update."""
        self.logger.debug("AGENT_DEBUG: Collecting firewall status data")

        firewall_info = await asyncio.to_thread(
            self.firewall_collector.collect_firewall_status
        )

        # Add host_id and hostname if available
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if host_approval:
            firewall_message_data = {
                "hostname": self.agent.registration.get_system_info()["hostname"],
                "host_id": str(host_approval.host_id),
                "firewall_name": firewall_info["firewall_name"],
                "enabled": firewall_info["enabled"],
                "tcp_open_ports": firewall_info["tcp_open_ports"],
                "udp_open_ports": firewall_info["udp_open_ports"],
                "ipv4_ports": firewall_info.get("ipv4_ports"),
                "ipv6_ports": firewall_info.get("ipv6_ports"),
            }

            firewall_message = self.agent.create_message(
                "firewall_status_update", firewall_message_data
            )
            self.logger.debug(
                "AGENT_DEBUG: Sending firewall status message: %s",
                firewall_message["message_id"],
            )
            success = await self.agent.send_message(firewall_message)
            if success:
                self.logger.debug("AGENT_DEBUG: Firewall status data sent successfully")
            else:
                self.logger.warning(_("Failed to send firewall status data"))
        else:
            self.logger.warning(_("Cannot send firewall status data: no host approval"))

    async def _send_commercial_antivirus_status_update(self):
        """Every commercial antivirus product on this host (2026-12-02):
        detected on every collection, sent when it changed."""
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.collection import commercial_antivirus_collection

        collector = commercial_antivirus_collection.CommercialAntivirusCollector()
        products = await asyncio.to_thread(
            collector.collect_commercial_antivirus_products
        )
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if not host_approval:
            return
        data = commercial_antivirus_collection.status_message(
            products, self.agent.registration.get_system_info()["hostname"]
        )
        data["host_id"] = str(host_approval.host_id)
        await self.agent.send_message(
            self.agent.create_message("commercial_antivirus_status_update", data)
        )

    async def _send_graylog_status_update(self):
        """Send Graylog attachment status update."""
        self.logger.debug("AGENT_DEBUG: Collecting Graylog attachment status data")

        graylog_info = await asyncio.to_thread(
            self.graylog_collector.collect_graylog_status
        )

        # Add host_id and hostname if available
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if host_approval:
            graylog_message_data = {
                "hostname": self.agent.registration.get_system_info()["hostname"],
                "host_id": str(host_approval.host_id),
                "is_attached": graylog_info["is_attached"],
                "target_hostname": graylog_info["target_hostname"],
                "target_ip": graylog_info["target_ip"],
                "mechanism": graylog_info["mechanism"],
                "port": graylog_info["port"],
            }

            graylog_message = self.agent.create_message(
                "graylog_status_update", graylog_message_data
            )
            self.logger.debug(
                "AGENT_DEBUG: Sending Graylog status message: %s",
                graylog_message["message_id"],
            )
            success = await self.agent.send_message(graylog_message)
            if success:
                self.logger.debug("AGENT_DEBUG: Graylog status data sent successfully")
            else:
                self.logger.warning(_("Failed to send Graylog status data"))
        else:
            self.logger.warning(_("Cannot send Graylog status data: no host approval"))

    async def _send_process_update(self):
        """Collect running processes and send a snapshot to the server."""
        self.logger.debug("AGENT_DEBUG: Collecting running process data")

        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if not host_approval:
            self.logger.warning(_("Cannot send process data: no host approval"))
            return

        # Collection samples CPU over ~0.5s, so run it off the event loop.
        processes, truncated = await asyncio.to_thread(
            self.process_collector.collect_processes
        )

        process_message = self.agent.create_message(
            "process_status_update",
            {
                "hostname": self.agent.registration.get_system_info()["hostname"],
                "host_id": str(host_approval.host_id),
                "processes": processes,
                "process_count": len(processes),
                "truncated": truncated,
                "collected_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        self.logger.debug(
            "AGENT_DEBUG: Sending process status message: %s",
            process_message["message_id"],
        )
        success = await self.agent.send_message(process_message)
        if success:
            self.logger.debug(
                "AGENT_DEBUG: Process data sent successfully (%d processes)",
                len(processes),
            )
        else:
            self.logger.warning(_("Failed to send process status data"))

    async def _send_host_metrics_update(self):
        """Send the five host-level resource metrics (Phase 21.5).

        The server keeps a history of these for the built-in metric graphs;
        it stores one sample per series per 15 minutes and ignores the rest,
        so sending on every periodic run costs one small message.
        """
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if not host_approval:
            self.logger.warning(_("Cannot send host metrics: no host approval"))
            return

        # disk_usage walks every local mount; keep it off the event loop.
        payload = await asyncio.to_thread(self.host_metrics_collector.collect)
        payload["host_id"] = str(host_approval.host_id)
        message = self.agent.create_message("host_metrics", payload)
        if await self.agent.send_message(message):
            self.logger.debug(
                "AGENT_DEBUG: Host metrics sent (%d series)", len(payload["metrics"])
            )
        else:
            self.logger.warning(_("Failed to send host metrics"))

    async def _send_time_status_update(self):
        """Send what the host's own time service says about itself (23.3).

        The server measures the clock offset independently from timestamped
        heartbeats; this is the host's claim beside it -- which service, is
        it running and synchronized, its source -- so a stopped Windows Time
        shows as stopped instead of as nothing.  Send-on-change keeps it to
        one message whenever the claim changes.
        """
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if not host_approval:
            self.logger.warning(_("Cannot send clock status: no host approval"))
            return
        # w32tm / chronyc / sntp are subprocesses; keep them off the event loop.
        payload = await asyncio.to_thread(collect_time_status)
        payload["host_id"] = str(host_approval.host_id)
        message = self.agent.create_message("time_status_update", payload)
        if not await self.agent.send_message(message):
            self.logger.warning(_("Failed to send clock status"))

    async def _send_package_manager_health(self):
        """Can the package manager install anything, and would a reboot come
        back (collection/package_manager_health.py, boot_safety.py)?

        Its own message since 2026-11-19: it rode only on the update scan,
        which a reconnecting agent skips when one ran recently, so a host left
        with a half-configured kernel showed healthy for hours.  This runs with
        every periodic collection -- the first one right after connecting --
        and send-on-change sends it only when it changes.
        """
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.collection import (  # noqa: PLC0415
            boot_safety,
            package_manager_health,
        )

        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if not host_approval:
            return
        # dpkg --audit / dnf check are subprocesses; keep them off the loop.
        found = await asyncio.to_thread(package_manager_health.check)
        if not found.get("manager"):
            return  # nothing checked on this platform
        payload = await asyncio.to_thread(boot_safety.with_reboot_safety, found)
        payload["host_id"] = str(host_approval.host_id)
        message = self.agent.create_message("package_manager_health", payload)
        if not await self.agent.send_message(message):
            self.logger.warning(_("Failed to send package manager health"))

    async def send_requested_hardware_health(self):
        """Hardware health right now, sent changed or not: an operator asked
        for this host's data ("Request Host Data", which sends
        ``update_hardware``), so a fresh install of smartmontools shows on the
        page at once instead of at the next 15-minute report.  Never fails the
        caller -- the inventory it rides along with is already sent."""
        try:
            await self._send_hardware_health_update(requested=True)
        except Exception as error:  # pylint: disable=broad-except
            self.logger.error(_("Error collecting/sending hardware health: %s"), error)

    async def _send_hardware_health_update(self, evidence=None, requested=False):
        """Send the host's hardware health (23.1): drives, arrays, pools,
        sensors and memory, each judged, with every source's status.

        Periodically, send-on-change sends it when a component's state
        changes, else every 15 minutes (its temperatures change on every
        read).  With ``evidence`` -- lines in which the operating system just
        announced a hardware problem (S3, ``hardware_event_loop``) -- it is
        re-collected and sent at once, changed or not, ahead of the queue.
        """
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if not host_approval:
            self.logger.warning(_("Cannot send hardware health: no host approval"))
            return
        # smartctl / zpool / PowerShell are subprocesses; off the event loop.
        payload = await asyncio.to_thread(collect_hardware_health)
        payload["host_id"] = str(host_approval.host_id)
        if evidence:
            payload["trigger"] = "event"
        elif requested:
            payload["trigger"] = "requested"
        else:
            payload["trigger"] = "periodic"
        if evidence:
            payload["evidence"] = evidence
        message = self.agent.create_message("hardware_health_update", payload)
        if evidence or requested:
            with send_on_change.forced():
                sent = await self.agent.send_message(message)
        else:
            sent = await self.agent.send_message(message)
        if not sent:
            self.logger.warning(_("Failed to send hardware health"))

    async def _send_compliance_evidence_update(self):
        """Send what the compliance checks read (server ROADMAP 24.4): the
        effective sshd settings, sysctls, file modes, PAM, auditd, AIDE...

        Send-on-change sends it when any of it changes, else daily; the
        server re-scans the host when fresh evidence arrives.  Nothing is
        sent on an OS this agent does not collect it for yet.
        """
        await self.send_compliance_evidence()

    async def send_compliance_evidence(self) -> str:
        """Collect and send the evidence; what happened: ``sent``,
        ``not_sent``, ``not_collected`` (an OS nothing is collected for) or
        ``not_approved``.  The server's ``collect_compliance_evidence`` calls
        this, under send_on_change.forced(), so Run scan judges it fresh."""
        host_approval = self.agent.registration_manager.get_host_approval_from_db()
        if not host_approval:
            self.logger.warning(_("Cannot send compliance evidence: no host approval"))
            return "not_approved"
        # sshd -T / auditctl / systemctl are subprocesses; off the event loop.
        payload = await asyncio.to_thread(collect_compliance_evidence)
        if payload is None:
            return "not_collected"
        payload["host_id"] = str(host_approval.host_id)
        message = self.agent.create_message("compliance_evidence_update", payload)
        if not await self.agent.send_message(message):
            self.logger.warning(_("Failed to send compliance evidence"))
            return "not_sent"
        return "sent"

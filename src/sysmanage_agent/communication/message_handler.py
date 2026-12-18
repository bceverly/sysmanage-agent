# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Message Handler with Persistent Queue Integration.
Provides reliable message delivery with queue-based persistence and message processing.
"""

import asyncio
import inspect
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict

import aiohttp
import websockets

from src.database.queue_manager import MessageQueueManager
from src.sysmanage_agent.collection import kernel_state
from src.i18n import _
from src.security import client_tls
from src.sysmanage_agent.backup import restate_probe
from src.sysmanage_agent.communication import command_guard
from src.sysmanage_agent.communication import delivery_confirmation as delivery
from src.sysmanage_agent.communication import send_on_change
from src.sysmanage_agent.communication import receive_pump
from src.sysmanage_agent.communication.clock_probe import ClockProbe
from src.sysmanage_agent.communication.message_handler_queue import (
    MessageHandlerQueueMixin,
    is_express,
)
from src.sysmanage_agent.communication.message_logging_helpers import (
    log_child_host_received,
    log_duplicate_message,
)
from src.sysmanage_agent.core import schedule_jitter
from src.sysmanage_agent.core.agent_utils import is_running_privileged
from src.sysmanage_agent.core.logging_digest import config_digest
from src.sysmanage_agent.core.server_endpoint import ServerEndpoint
from src.sysmanage_agent.core.version import get_agent_version
from src.sysmanage_agent.utils import log_redaction

# How many consecutive host_not_registered errors the agent tolerates (reconnecting
# with its identity intact so the server can re-resolve it) before concluding the
# host is genuinely gone and discarding host_id to re-register.  Keeps a spurious /
# transient server-side tenant-routing miss from wiping a valid host's identity and
# spawning phantom duplicates.
HOST_NOT_REGISTERED_STRIKE_LIMIT = 3


# Seconds before asking again after host_credential_required; the last repeats.
REFUSAL_RETRY_SECONDS = (60, 120, 300, 600, 900)
# A connection's system_info the outbound queue refused is queued again this often.
REGISTRATION_RETRY_SECONDS = 10


def _boot_time():
    """When this host last booted (UTC ISO), or None.  The server tells "the
    host rebooted and came back" from "the agent never stopped" by it, after
    an automatic update's reboot (ROADMAP 26.1)."""
    try:
        import psutil  # pylint: disable=import-outside-toplevel

        return datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc).isoformat()
    except Exception:  # pylint: disable=broad-exception-caught
        return None


def _mapping(value: Any) -> Dict[str, Any]:
    """``value`` when it is a mapping, else {} (a server field of the wrong type)."""
    return value if isinstance(value, dict) else {}


class MessageHandler(MessageHandlerQueueMixin):
    """
    Message handler that integrates persistent queues with WebSocket communication.

    Handles message creation, sending, receiving, and error handling for the agent.
    Ensures all messages are persisted before sending and replayed on reconnection.
    """

    def __init__(self, agent_instance):
        """
        Initialize the message handler.

        Args:
            agent_instance: Reference to the main SysManageAgent instance
        """
        self.agent = agent_instance
        self.logger = logging.getLogger(__name__)
        self.queue_manager = MessageQueueManager()
        # Sent messages kept until the server confirms them (2026-11-06).
        self.delivery = delivery.Awaiting()
        # The agent's half of the server's clock-offset measurement (23.3).
        self.clock_probe = ClockProbe()

        # Queue processing state
        self.queue_processor_running = False
        self.processing_task = None
        # Re-asking after host_credential_required (see _retry_after_refusal).
        self.refusal_attempts = 0
        self.refusal_task = None

        # Inbound queue processing state
        self.inbound_queue_processor_running = False
        self.inbound_processing_task = None
        # The express lane: short commands that must not wait behind a long
        # one (see MessageHandlerQueueMixin.process_express_queue).
        self.express_queue_processor_running = False
        self.express_processing_task = None

        self.logger.info("Message handler initialized")

    def create_message(
        self, message_type: str, data: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        """Create a standardized message."""
        self.logger.debug("AGENT_DEBUG: Creating message of type: %s", message_type)
        message_data = data or {}

        # Include host_id if available and not already present
        if "host_id" not in message_data:
            self.logger.debug(
                "AGENT_DEBUG: No host_id in message_data, attempting to retrieve from database"
            )
            # Skip async context check for now - just proceed with sync approach
            # This code block exists for potential future enhancement
            # where we might handle async context differently

            # For now, we'll get the host_id and host_token synchronously
            stored_host_id = self.agent.registration_manager.get_stored_host_id_sync()
            stored_host_token = (
                self.agent.registration_manager.get_stored_host_token_sync()
            )
            self.logger.debug(
                "AGENT_DEBUG: Retrieved stored_host_id",
            )
            if stored_host_id:
                message_data["host_id"] = stored_host_id
                self.logger.debug(
                    "AGENT_DEBUG: Added host_id %s to message data", stored_host_id
                )
            if stored_host_token:
                message_data["host_token"] = stored_host_token
                self.logger.debug("AGENT_DEBUG: Added host_token to message data")

            if not stored_host_id and not stored_host_token:
                self.logger.debug(
                    "AGENT_DEBUG: No stored host_id or host_token found - message will be sent without authentication"
                )
        else:
            self.logger.debug(
                "AGENT_DEBUG: host_id already present in message_data: %s",
                message_data.get("host_id"),
            )

        message_id = str(uuid.uuid4())
        message = {
            "message_type": message_type,
            "message_id": message_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": message_data,
        }

        # Log the final message structure (truncated for large messages)
        data_size = len(str(message_data))
        if data_size > 1000:
            self.logger.debug(
                "AGENT_DEBUG: Created message %s of type %s with %s bytes of data",
                message_id,
                message_type,
                data_size,
            )
        else:
            self.logger.debug(
                "AGENT_DEBUG: Created message %s of type %s with data keys: %s",
                message_id,
                message_type,
                sorted(message_data, key=str),  # never values: host_token
            )

        return message

    def create_system_info_message(self):
        """Create system info message."""
        system_info = self.agent.registration.get_system_info()
        # Server 22.2: lets the server skip re-pushing an unchanged config.
        system_info["logging_config_digest"] = config_digest(
            getattr(self.agent, "_logging_overrides", None)
        )
        # This agent keeps each message until the server confirms storing it.
        system_info[delivery.FLAG] = delivery.SUPPORTED
        return self.create_message("system_info", system_info)

    def create_heartbeat_message(self):
        """Create heartbeat message."""
        # Include system info in heartbeat to allow server to recreate deleted hosts
        system_info = self.agent.registration.get_system_info()
        # No public IP: the agent never asks a third party for it.  The server
        # records the address it sees the connection come from (2026-12-14).
        payload = {
            "agent_status": "healthy",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "hostname": system_info["hostname"],
            "ipv4": system_info["ipv4"],
            "ipv6": system_info["ipv6"],
            "is_privileged": is_running_privileged(),
            "script_execution_enabled": self.agent.config.is_script_execution_enabled(),
            "script_approval_required": self.agent.config.is_script_approval_required(),
            "enabled_shells": self.agent.config.get_allowed_shells(),
            "agent_version": get_agent_version(),
        }
        # What it is running for the server and what waits behind it: an
        # update queued behind a long scan shows as waiting, not stuck.
        payload["activity"] = self.activity()
        # The key exchange the connection negotiated (post-quantum, 28.18).
        report = getattr(self.agent, "tls_report", None)
        if isinstance(report, dict):
            payload["tls"] = report
        # restate and restate-proxy: the server's Backups pages follow an
        # upgrade without reconfiguring the host (2026-12-04).
        try:
            payload["backup_tools"] = restate_probe.tool_versions()
        except Exception as error:  # pylint: disable=broad-except
            self.logger.debug("restate versions not read: %s", error)
        booted = _boot_time()
        if booted:
            payload["boot_time"] = booted
            # With the boot time, the server records which kernel each boot
            # ran: a kernel is proven only by a boot that stayed up (27.8).
            payload["kernel_release"] = kernel_state.running_release()
        return self.create_message("heartbeat", payload)

    async def send_message(self, message: Dict[str, Any]):
        """Send a message to the server using persistent queue."""
        try:
            # Queue message for reliable delivery
            message_id = await self.queue_outbound_message(message)
            self.logger.debug(
                "Queued message: %s (ID: %s)", message.get("message_type"), message_id
            )
            return True
        except Exception as error:
            self.logger.error(_("Failed to queue message: %s"), error)
            return False

    async def handle_command(self, message: Dict[str, Any]):
        """Handle command from server."""
        await self.agent.message_processor.handle_command(message)

    async def _send_command_acknowledgment(self, message_id: str) -> bool:
        """
        Queue an acknowledgment to the server confirming receipt of a command.

        Goes through the standard outbound queue rather than ``send_message_direct``
        to honor the architectural rule that all agent -> server traffic flows
        through the SQLite outbound queue.  ``queue_outbound_message`` gives
        ``command_acknowledgment`` HIGH priority so it overtakes queued reports
        and the server sees it before its 60-second no-ack retry fires.

        Args:
            message_id: The server's message_id that we're acknowledging

        Returns:
            bool: True if acknowledgment was queued successfully
        """
        try:
            ack_message = {
                "message_type": "command_acknowledgment",
                "message_id": message_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

            success = await self.send_message(ack_message)

            if success:
                self.logger.info(
                    "Queued command acknowledgment for message: %s", message_id
                )
            else:
                self.logger.warning(
                    _("Failed to queue command acknowledgment for message: %s"),
                    message_id,
                )

            return success

        except Exception as error:
            self.logger.error(
                _("Error queueing command acknowledgment for %s: %s"),
                message_id,
                error,
            )
            return False

    async def _check_server_health(self) -> bool:
        """Check if server is available by testing the root endpoint."""
        try:
            # Build health check URL - use base server URL without /api prefix
            # since health check should be unauthenticated
            endpoint = ServerEndpoint(self.agent.config)
            http_url = endpoint.base_url()

            # One SSL context builder for the whole agent -- it is also what
            # honors ca_bundle, so a corporate TLS-inspecting proxy works here
            # without anyone having to remember to disable verification.
            timeout = aiohttp.ClientTimeout(total=5)  # 5 second timeout

            async with aiohttp.ClientSession(
                timeout=timeout, **endpoint.session_kwargs()
            ) as session, session.get(
                f"{http_url}/", proxy=endpoint.proxy()
            ) as response:
                return response.status == 200
        except Exception as error:
            self.logger.debug("Server health check failed: %s", error)
            return False

    async def _handle_server_error(self, data: Dict[str, Any]) -> None:
        """Handle error messages from server."""
        # Server sends error_type and message at top level, not in data field
        error_code = data.get("error_type", "unknown")
        error_message = data.get("message", "No error message provided")

        # Check if this is a stale error message
        if self._is_stale_error_message(data, error_code):
            return

        self.logger.error(_("Server error [%s]: %s"), error_code, error_message)

        # Handle specific error codes from server
        await self._dispatch_server_error(error_code, error_message)

    def _is_stale_error_message(self, data: Dict[str, Any], error_code: str) -> bool:
        """Check if an error message is stale (older than our last registration).

        Returns:
            True if the message is stale and should be ignored, False otherwise.
        """
        message_timestamp = data.get("timestamp")
        self.logger.debug(
            "Error message timestamp validation - timestamp: %s, last_registration_time: %s",
            message_timestamp,
            self.agent.last_registration_time,
        )

        if not message_timestamp or not self.agent.last_registration_time:
            if not message_timestamp:
                self.logger.debug("No timestamp in error message, processing normally")
            if not self.agent.last_registration_time:
                self.logger.debug(
                    "No last_registration_time set, processing error normally"
                )
            return False

        try:
            msg_time = self._parse_message_timestamp(message_timestamp)

            self.logger.debug(
                "Timestamp comparison - msg_time: %s, last_registration: %s",
                msg_time,
                self.agent.last_registration_time,
            )

            # If the error message is older than our last registration, ignore it
            if msg_time < self.agent.last_registration_time:
                self.logger.info(
                    "Ignoring stale error message [%s] from %s (registration at %s)",
                    error_code,
                    msg_time,
                    self.agent.last_registration_time,
                )
                return True

            self.logger.debug(
                "Error message is NOT stale - msg_time: %s >= last_registration: %s",
                msg_time,
                self.agent.last_registration_time,
            )
        except (ValueError, TypeError) as error:
            self.logger.warning(
                _("Could not parse message timestamp for stale check: %s"), error
            )

        return False

    def _parse_message_timestamp(self, message_timestamp) -> datetime:
        """Parse a message timestamp string into a timezone-aware datetime.

        Also ensures self.agent.last_registration_time is timezone-aware as a side effect.

        Returns:
            A timezone-aware datetime object.
        """
        if isinstance(message_timestamp, str):
            # Handle ISO format timestamps
            if message_timestamp.endswith("+00:00"):
                message_timestamp = message_timestamp[:-6] + "Z"
            msg_time = datetime.fromisoformat(message_timestamp.replace("Z", "+00:00"))
        else:
            msg_time = message_timestamp

        # Ensure both timestamps are timezone-aware
        if msg_time.tzinfo is None:
            msg_time = msg_time.replace(tzinfo=timezone.utc)
        if self.agent.last_registration_time.tzinfo is None:
            self.agent.last_registration_time = (
                self.agent.last_registration_time.replace(tzinfo=timezone.utc)
            )

        return msg_time

    def _forget_reports_sent_while_pending(self) -> None:
        """The server drops a pending host's reports, so none of them count
        as sent: after approval every report goes out again.

        The approval notice (``host_approved``) resets this memory too, but a
        server that failed to deliver it (2026-10-16: "Unknown outbound
        message type") left beast's hardware -- sent while pending -- held
        back for a day as "unchanged", and network discovery could not match
        the host's interfaces."""
        try:
            send_on_change.gate.reset()
        except Exception as error:  # pylint: disable=broad-except
            self.logger.debug("Could not reset the report memory: %s", error)

    async def _dispatch_server_error(self, error_code: str, error_message: str) -> None:
        """Dispatch handling for specific server error codes."""
        if error_code == "host_not_registered":
            await self._handle_host_not_registered()
        elif error_code == "host_not_approved":
            self._forget_reports_sent_while_pending()
            self.logger.warning(
                _(
                    "Host registration is pending approval. Will continue periodic attempts."
                )
            )
        elif error_code == "host_credential_required":
            self._retry_after_refusal()
        elif error_code in client_tls.REFUSAL_CODES:
            # mTLS refusal of system_info: logged, and for required/expired
            # a certificate is requested (registration/host_certificate.py).
            client_tls.notify_refusal(error_code, error_message)
        elif error_code == "missing_hostname":
            self.logger.error(
                _("Server reports missing hostname in message. This is a bug.")
            )
        elif error_code == "queue_error":
            self.logger.error(_("Server failed to queue message: %s"), error_message)

    def _retry_after_refusal(self) -> None:
        """The server refused this agent's claim to its host (it presented no
        credential for a host name the server already knows).  The server's
        own advice is to remove the old host and approve the new
        registration -- but the agent sent its registration ONCE per
        connection, so after the operator did exactly that it sat on its open
        connection, never registered, until someone restarted it (the T480,
        2026-10-15).  So: ask again on the same connection, 1, 2, 5, 10, then
        every 15 minutes, until registration is confirmed.  Not a reconnect:
        that would repeat the HTTP registration, which can spend an
        enrollment-token use every time."""
        if self.refusal_task is not None and not self.refusal_task.done():
            return
        delay = REFUSAL_RETRY_SECONDS[
            min(self.refusal_attempts, len(REFUSAL_RETRY_SECONDS) - 1)
        ]
        self.refusal_attempts += 1
        self.logger.warning(
            _(
                "This host's registration was refused; asking the server again "
                "in %d seconds."
            ),
            delay,
        )
        self.refusal_task = asyncio.create_task(self._resend_registration(delay))

    async def _resend_registration(self, delay: int) -> None:
        await asyncio.sleep(delay)
        if (
            self.agent.running
            and self.agent.connected
            and not self.agent.registration_confirmed
        ):
            await self.send_message(self.create_system_info_message())

    async def _handle_host_not_registered(self) -> None:
        """React to a host_not_registered error from the server.

        A SINGLE such error is frequently spurious: under multi-tenancy the server
        resolves a host's tenant database from its host_id, and a transient routing
        miss (or a handler that doesn't consult the tenant index) reports a host
        that genuinely lives in its tenant DB as "not registered".  Blindly
        clearing our host_id and re-registering on the first error is the ROOT of
        the phantom-duplicate churn: it discards the tenant binding, burns an
        enrollment-token use on every reconnect, and once the token is exhausted a
        token-less re-registration lands server-scoped (the phantom duplicate).

        So we tolerate a few strikes, reconnecting WITHOUT dropping our identity --
        which lets the server re-resolve us from the still-present host_id -- and
        only treat the host as genuinely gone (clear + re-register) once the error
        PERSISTS.  Any inbound message the server only sends to a recognized host
        resets the strike count (see _dispatch_received_message)."""
        strikes = self.agent.bump_host_not_registered_strike()

        if strikes < HOST_NOT_REGISTERED_STRIKE_LIMIT:
            self.logger.warning(
                _(
                    "Server reported host_not_registered (strike %(n)d/%(limit)d) -- "
                    "reconnecting WITHOUT discarding host_id so the server can "
                    "re-resolve this host from its tenant index; will re-register "
                    "only if it persists."
                ),
                {"n": strikes, "limit": HOST_NOT_REGISTERED_STRIKE_LIMIT},
            )
            # Disconnect to force a fresh connection; identity is preserved.
            self.agent.running = False
            return

        self.logger.warning(
            _(
                "host_not_registered persisted (%(n)d strikes) -- registering this "
                "host again; its stored identity is kept until the server's "
                "registration reply replaces it."
            ),
            {"n": strikes},
        )

        # The stored host_id and token are NOT cleared (28.2, Bryan
        # 2026-12-17): this error arrives unsigned, so a forged one must not
        # be able to wipe the identity.  Registration matches the host by
        # name, and its sealed reply replaces the stored identity in one
        # step (_store_auth_data); a host really deleted on the server gets
        # its new identity there.
        self.agent.reset_host_not_registered_strikes()
        self.agent.registration_status = None
        self.agent.registration_confirmed = False
        self.agent.registration.registered = False
        # Schedule re-registration on next connection attempt
        self.agent.needs_registration = True
        # Disconnect immediately to trigger reconnection with re-registration
        self.logger.info("Disconnecting to trigger re-registration...")
        self.agent.running = False

    async def _handle_broadcast_message(self, data: Dict[str, Any]) -> None:
        """Handle a Phase 8.5 BROADCAST message from the server.

        Broadcasts are server-fanned-out one-to-many messages used for
        operator-initiated fleet actions like ``refresh_inventory`` or
        a global banner.  The action semantic is encoded in
        ``data["broadcast_action"]``;  the agent picks how to react.

        Currently supported actions:

          ``refresh_inventory``   Re-collect software inventory + push
                                  an out-of-band ``software_inventory_update``
                                  via the existing data collector.
          ``banner``              Log the message at INFO level so it's
                                  visible in agent logs / journalctl.
          (anything else)         Logged as warning, no action taken.

        New broadcast actions are added by name here -- keeping the
        dispatch in one place makes the supported-actions list easy to
        document and audit."""
        broadcast_id = data.get("broadcast_id", "unknown")
        action = data.get("broadcast_action", "")
        self.logger.info(
            "Received broadcast %s action=%s issued_by=%s",
            broadcast_id,
            action,
            data.get("issued_by", "unknown"),
        )

        if action == "refresh_inventory":
            try:
                # The collector's method is the underscored one; the public
                # name this used to call never existed, so the refresh was a
                # caught AttributeError and a warning -- never a refresh.
                # The server asked: send even if unchanged (Phase 22.1).
                with send_on_change.forced():
                    # pylint: disable-next=protected-access
                    await self.agent.data_collector._send_software_inventory_update()
                self.logger.info(
                    "Broadcast %s: software inventory refreshed", broadcast_id
                )
            except Exception as exc:  # pylint: disable=broad-exception-caught
                self.logger.error(
                    _("Broadcast %s: inventory refresh failed: %s"),
                    broadcast_id,
                    exc,
                )
        elif action == "banner":
            message = data.get("message") or "(no message)"
            # Structural diagnostic marker, not user prose -- keep untranslated.
            self.logger.info("[BANNER] %s", message)
        else:
            self.logger.warning(
                _("Broadcast %s: unknown action '%s' -- ignored"),
                broadcast_id,
                action,
            )

    async def _handle_command_message(self, data: Dict[str, Any]) -> None:
        """
        Handle a command message from the server.

        Processes the command (or acknowledges a duplicate) and triggers
        inbound queue processing if needed.

        Args:
            data: Parsed message data
        """
        # Get the queue_message_id for acknowledgment (this is what the server tracks)
        queue_message_id = data.get("queue_message_id") or data.get("message_id")

        # Extract command details for logging (not a mapping: the processor
        # answers it as malformed; 28.2 fuzz)
        command_data = _mapping(data.get("data"))
        command_type = command_data.get("command_type")
        params = _mapping(command_data.get("parameters"))

        # Detailed logging for create_child_host commands
        if command_type == "create_child_host":
            log_child_host_received(self.logger, data, queue_message_id, params)

        # Check for duplicate messages (server retry).  A database read, so in
        # a worker thread: on the event loop it waited behind the shared
        # database connection for minutes during a catalog write, the loop
        # answered no pings, and the server dropped the websocket (production,
        # ubiquiti, 2026-11-01).
        if queue_message_id and await asyncio.to_thread(
            self.queue_manager.is_duplicate_message, queue_message_id
        ):
            log_duplicate_message(self.logger, command_type, params, queue_message_id)
            await self._send_command_acknowledgment(queue_message_id)
            return  # Duplicate handled

        # Queue command for reliable processing
        await self.queue_inbound_message(data)

        if command_type == "create_child_host":
            # Structural diagnostic marker (field=value trace), not user prose.
            self.logger.info(
                ">>> [CREATE_CHILD_HOST_QUEUED] vm_name=%s queue_message_id=%s",
                params.get("vm_name"),
                queue_message_id,
            )

        # Send acknowledgment to server to confirm receipt
        if queue_message_id:
            await self._send_command_acknowledgment(queue_message_id)

        # Trigger inbound queue processing if not already running
        if not self.inbound_queue_processor_running:
            self.inbound_processing_task = asyncio.create_task(
                self.process_inbound_queue()
            )
        if is_express(data) and not self.express_queue_processor_running:
            self.express_processing_task = asyncio.create_task(
                self.process_express_queue()
            )

    async def message_receiver(self):  # pylint: disable=too-many-branches
        """Handle incoming messages from server.

        Exits cleanly on ``ConnectionClosed`` (the outer ``run()`` loop
        treats that as a normal completion and reconnects).  Any other
        exception is logged and **re-raised** so the connection-error
        path in ``_run_agent_tasks`` / ``run()`` gets a chance to tear
        down + reconnect.  Without the re-raise, the receiver task
        quietly dies, the sender task keeps the WS pumping outbound
        traffic, and inbound commands silently disappear forever
        (observed: ``'NoneType' object has no attribute 'recv'`` race
        when ``self.agent.websocket`` is cleared mid-loop by another
        coroutine -- the resulting ``AttributeError`` was being
        swallowed and the agent stopped processing all server
        commands until manual restart).
        """
        self.logger.debug("Message receiver started")
        # A reader task stamps each frame's arrival (t2) while this loop
        # handles the previous one -- see receive_pump for why that matters.
        inbox: asyncio.Queue = asyncio.Queue()
        reader = asyncio.create_task(
            receive_pump.read_frames(self.agent, inbox, self._log_websocket_cleared)
        )
        try:
            while self.agent.running:
                frame = await receive_pump.next_frame(inbox, reader)
                if frame is None:
                    return
                message, received_wall, received_mono = frame
                # Never the frame itself: commands carry secrets (28.2).
                self.logger.debug("Received a frame of %d bytes", len(message))

                try:
                    data = json.loads(message)
                    self.clock_probe.received(data, received_wall, received_mono)
                    should_exit = await self._dispatch_received_message(data)
                    if should_exit:
                        return

                except json.JSONDecodeError:
                    self.logger.error(
                        _("Invalid JSON received: %s"),
                        log_redaction.one_line(log_redaction.redact_text(message), 200),
                    )
                except Exception as error:  # pylint: disable=broad-exception-caught
                    self.logger.error(_("Error processing message: %s"), error)

        except websockets.ConnectionClosed:
            self.logger.info(
                "WEBSOCKET_COMMUNICATION_ERROR: Connection to server closed"
            )
            self.agent.connected = False
            self.agent.websocket = None
            # Returning normally here is intentional -- the outer
            # ``_run_agent_tasks`` waits with FIRST_COMPLETED and ``run()``
            # reconnects via _handle_connection_error.
        except Exception as error:
            self.logger.error(
                _("WEBSOCKET_UNKNOWN_ERROR: Message receiver error: %s"), error
            )
            self.agent.connected = False
            self.agent.websocket = None
            # Re-raise so ``_run_agent_tasks`` sees the failure via
            # ``task.exception()`` and propagates it to ``run()``'s
            # connection-error handler.  Previously this was swallowed,
            # leaving the receiver task dead but the sender alive -- the
            # net effect was inbound commands silently disappearing
            # until the agent was manually restarted.
            raise
        finally:
            if not reader.done():
                reader.cancel()

    def _log_websocket_cleared(self) -> None:
        self.logger.info(
            _(
                "Message receiver: websocket cleared by concurrent "
                "disconnect; exiting receive loop to allow reconnect"
            )
        )

    async def _dispatch_received_message(self, data: Dict[str, Any]) -> bool:
        """Dispatch a received message to the appropriate handler.

        Returns:
            True if the message receiver loop should exit, False otherwise.
        """
        message_type = data.get("message_type") if isinstance(data, dict) else None
        if not isinstance(message_type, str):
            # Refused and logged, never routed (28.2 fuzz: a list here raised).
            self.logger.warning(_("Refused a malformed message from the server"))
            return False

        # Proof-of-life: any message the server only sends to a REGISTERED,
        # recognized host clears accumulated host_not_registered strikes, so a
        # transient/spurious not-registered error can't snowball into an identity
        # wipe.  Excludes ping/broadcast (connection-level, not host-specific) and
        # error (which may itself be host_not_registered).
        if message_type in self._host_recognized_message_types():
            self.agent.reset_host_not_registered_strikes()

        if message_type == "error":
            # The one message that can end the loop: re-registration needed.
            await self._handle_server_error(data)
            return bool(self.agent.needs_registration)
        handler = self._received_message_handlers().get(message_type)
        if handler is not None:
            # Signed messages (ROADMAP 28.4): checked here, the one door every
            # message from the server comes through (WebSocket and polling).
            verdict = await asyncio.to_thread(command_guard.screen, self.agent, data)
            if not verdict.obey:
                await self._refuse_message(data, verdict)
                return False
            # Handlers that only update local state are plain functions.
            outcome = handler(data)
            if inspect.isawaitable(outcome):
                await outcome
            await asyncio.to_thread(command_guard.remember, self.agent, verdict)
            return False
        if message_type in self._get_status_confirmation_types():
            self._handle_status_confirmation(message_type, data)
        else:
            self.logger.warning(_("Unknown message type: %s"), message_type)
        return False

    async def _refuse_message(self, data: Dict[str, Any], verdict) -> None:
        """Log a refused message; a refused command is answered as failed."""
        message_type = data.get("message_type")
        queue_message_id = data.get("queue_message_id") or data.get("message_id")
        if verdict.code == "replayed":
            # Already obeyed once: answer like a duplicate, run nothing.
            self.logger.warning(
                _("Ignored a %s message from the server: %s"),
                message_type,
                verdict.reason,
            )
        else:
            self.logger.error(
                _("Refused a %s message from the server: %s"),
                message_type,
                verdict.reason,
            )
        if message_type != "command" or not queue_message_id:
            return
        await self._send_command_acknowledgment(queue_message_id)
        if verdict.code == "replayed":
            return
        command_data = data.get("data")
        await self.send_message(
            self.create_message(
                "command_result",
                {
                    "command_id": data.get("message_id"),
                    "command_type": (
                        command_data.get("command_type")
                        if isinstance(command_data, dict)
                        else None
                    ),
                    "success": False,
                    "result": {"refused": verdict.code},
                    "error": _("Refused by the agent: %s") % verdict.reason,
                    "exit_code": None,
                },
            )
        )

    def _received_message_handlers(self) -> Dict[str, Any]:
        """``message_type`` -> handler, async or plain (``error`` is handled apart)."""
        return {
            "command": self._handle_command_message,
            "broadcast": self._handle_broadcast_message,
            "ping": self._on_ping,
            "ack": self._on_ack,
            "host_approved": self.agent.handle_host_approval,
            "registration_success": self._on_registration_success,
            delivery.MESSAGE_TYPE: self._on_delivery_confirmed,
            "registration_pending": self._on_registration_pending,
            "logging_config_update": self._on_logging_config_update,
        }

    async def _on_ping(self, data: Dict[str, Any]) -> None:
        pong = self.create_message("pong", {"ping_id": data.get("message_id")})
        await self.send_message(pong)

    def _on_ack(self, data: Dict[str, Any]) -> None:
        self._handle_ack_message(data)

    async def _on_registration_success(self, data: Dict[str, Any]) -> None:
        self.delivery.server_says(data)
        await self.agent.handle_registration_success(data)

    def _on_delivery_confirmed(self, data: Dict[str, Any]) -> None:
        self.delivery_confirmed(data)

    def _on_registration_pending(self, _data: Dict[str, Any]) -> None:
        # The server's answer to system_info while this host awaits
        # approval -- expected, not an unknown message (it was logged as
        # one until 2026-10-15).
        self._forget_reports_sent_while_pending()
        self.logger.info(
            _("Host registration is pending approval. Will continue periodic attempts.")
        )

    def _on_logging_config_update(self, data: Dict[str, Any]) -> None:
        # The payload is nested under the envelope's "data" key (same as
        # command/ack messages), not at the top level.
        logging_config = _mapping(_mapping(data.get("data")).get("logging"))
        self.agent.apply_logging_config(logging_config)

    def _host_recognized_message_types(self) -> set:
        """Message types the server only sends to a registered, recognized host.

        Receiving any of these proves the server knows this host, so it resets the
        host_not_registered strike counter.  Deliberately excludes ping/broadcast
        (connection-level, not host-specific) and error."""
        return {
            "command",
            "ack",
            "host_approved",
            "registration_success",
        } | set(self._get_status_confirmation_types())

    def _get_status_confirmation_types(self) -> dict:
        """Return mapping of status confirmation message types to log descriptions."""
        return {
            "diagnostic_result_ack": "diagnostic processing",
            "available_packages_batch_queued": "packages batch queued",
            "available_packages_batch_start_queued": "packages batch start queued",
            "available_packages_batch_end_queued": "packages batch end queued",
        }

    def _handle_status_confirmation(
        self, message_type: str, data: Dict[str, Any]
    ) -> None:
        """Handle status confirmation messages from the server."""
        status = data.get("status", "unknown")
        description = self._get_status_confirmation_types()[message_type]
        self.logger.debug("Server confirmed %s: %s", description, status)

    def _handle_ack_message(self, data: Dict[str, Any]) -> None:
        """Handle an acknowledgment message from the server."""
        ack_data = _mapping(data.get("data"))
        queue_id = data.get("queue_id")
        acked_msg_id = (
            ack_data.get("acked_message_id")
            or ack_data.get("message_id")
            or data.get("message_id", "unknown")
        )
        status = data.get("status", "unknown")

        if queue_id:
            self.logger.debug(
                "Server acknowledged message queue_id: %s (status: %s)",
                queue_id,
                status,
            )
        else:
            self.logger.debug(
                "Server acknowledged message: %s (status: %s)",
                acked_msg_id,
                status,
            )

    async def message_sender(self):
        """Handle periodic outgoing messages to server."""
        self.logger.debug("Message sender started")

        # Send initial system info.  It is what registers this connection, so
        # one the queue refuses (a full disk) is tried again: dropped, the host
        # stayed connected and heartbeating yet "down" for hours (production,
        # beast, 2026-11-01).
        while not await self.send_message(self.create_system_info_message()):
            if not self.agent.running:
                return
            await asyncio.sleep(REGISTRATION_RETRY_SECONDS)

        # Send periodic heartbeats
        ping_interval = self.agent.config.get_ping_interval()
        while self.agent.running:
            try:
                # +/-10%: a fleet that connected together must not heartbeat
                # together forever (Phase 22.1).
                await asyncio.sleep(schedule_jitter.jittered(ping_interval, 0.1))
                if self.agent.running and self.agent.connected:
                    heartbeat = self.create_heartbeat_message()
                    success = await self.send_message(heartbeat)
                    if not success:
                        self.logger.warning(
                            _("Heartbeat failed, connection may be lost")
                        )
                        # Don't break, let the connection handling in run() deal with it
                        return
            except asyncio.CancelledError:
                # Graceful shutdown - re-raise to propagate cancellation
                self.logger.debug("Message sender canceled")
                raise
            except Exception as error:
                self.logger.error(_("Message sender error: %s"), error)
                # Don't break the loop on non-critical errors, but return to trigger reconnection
                return

    def close(self):
        """Clean up resources."""
        try:
            # Cancel outbound processing task
            if self.processing_task and not self.processing_task.done():
                self.processing_task.cancel()
            # Cancel inbound processing task
            if self.inbound_processing_task and not self.inbound_processing_task.done():
                self.inbound_processing_task.cancel()
            if hasattr(self.queue_manager, "db_manager"):
                self.queue_manager.db_manager.close()
        except Exception as error:
            self.logger.error(_("Error closing message handler: %s"), error)

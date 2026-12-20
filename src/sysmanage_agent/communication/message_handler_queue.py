# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Store-and-forward queue mixin for the message handler.

Provides the persistent-queue methods (outbound/inbound enqueue, queue
processors, connection lifecycle hooks, statistics and cleanup) that
:class:`~src.sysmanage_agent.communication.message_handler.MessageHandler`
mixes in.  These methods rely on attributes/methods set up by
``MessageHandler`` (``self.agent``, ``self.logger``, ``self.queue_manager``,
``self.handle_command``, ``self.send_message_direct``, and the various queue
processor state flags), which is fine because the mixin is combined into that
class at runtime.
"""

import asyncio
import json
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

from src.database.models import Priority, QueueDirection, QueueStatus
from src.i18n import _
from src.sysmanage_agent.backup import reboot_hold
from src.sysmanage_agent.communication import delivery_confirmation as delivery
from src.sysmanage_agent.communication import send_on_change

# Set once this process has recovered its predecessor's in_progress messages.
_RECOVERED_SINCE_START = threading.Event()

# Commands short, self-contained and urgent enough to run BESIDE a long one.
# The inbound queue runs one command at a time, and a fresh agent's first
# package collection (11 minutes for winget's 4,303 packages on the x13s)
# held a clock resync until the server gave up on it.  These are queued
# URGENT and run by the express lane as well; only add a command that is
# quick and safe to run concurrently with any other.
EXPRESS_COMMANDS = frozenset(
    {
        "resync_clock",
        "check_backup_storage",
        # Run scan waits on it: never behind a long command (2026-11-30).
        "collect_compliance_evidence",
    }
)


# How many waiting commands the heartbeat names.
ACTIVITY_WAITING_MAX = 20


def _command_entry(message: Dict[str, Any], when) -> Dict[str, Any]:
    """One command, as the heartbeat's activity names it."""
    data = message.get("data") if isinstance(message, dict) else None
    data = data if isinstance(data, dict) else {}
    if when is not None and getattr(when, "tzinfo", None) is None:
        when = when.replace(tzinfo=timezone.utc)
    return {
        "command_type": str(data.get("command_type") or "unknown")[:64],
        "command_id": str(message.get("message_id") or "")[:64],
        "started_at": when.isoformat() if when is not None else None,
    }


def is_express(message: Dict[str, Any]) -> bool:
    data = message.get("data") if isinstance(message, dict) else None
    if not isinstance(data, dict):
        return False
    kind = data.get("command_type")
    # A list here raised TypeError (unhashable) out of the dispatcher (28.2 fuzz).
    if isinstance(kind, str) and kind in EXPRESS_COMMANDS:
        return True
    # "Reboot now anyway" (backup/reboot_hold): it must reach a host whose
    # main lane is held by a release upgrade waiting for a backup job.
    params = data.get("parameters")
    if kind == "reboot_system" and isinstance(params, dict):
        return params.get("force") is True
    # A deployment plan the server marks express: short, and safe beside any
    # other (a canceled clone's teardown must not wait two hours behind the
    # install it ends, 2026-12-04).
    params = data.get("parameters")
    plan = params.get("plan") if isinstance(params, dict) else None
    return (
        data.get("command_type") == "apply_deployment_plan"
        and isinstance(plan, dict)
        and plan.get("express") is True
    )


# A main-lane command running longer than this when the agent reconnects is
# set aside: a new worker takes the commands behind it while it runs on.
# It is never canceled and never run again -- it is still running.
LONG_COMMAND_MINUTES = 10


def _running_since(entry: Dict[str, Any]) -> float:
    """Seconds since the command started (0 when unknown)."""
    try:
        started = datetime.fromisoformat(entry.get("started_at") or "")
    except (TypeError, ValueError):
        return 0.0
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - started).total_seconds()


class MessageHandlerQueueMixin:
    """Persistent store-and-forward queue behavior for ``MessageHandler``."""

    async def queue_outbound_message(
        self,
        message: Dict[str, Any],
        priority: Priority = Priority.NORMAL,
        correlation_id: str = None,
    ) -> str:
        """
        Queue an outbound message for delivery to server.

        Args:
            message: Message to queue
            priority: Message priority
            correlation_id: Optional correlation ID for request/response tracking

        Returns:
            str: Message ID of queued message
        """
        message_type = message.get("message_type", "unknown")

        # Priority mapping based on message type.
        #
        # ``system_info`` is the WebSocket registration handshake -- it
        # binds the connection to a host on the server, populates
        # ``connection.hostname`` / ``connection.host_id``, and unlocks
        # processing for every other inbound message type.  It MUST go
        # out before any other queued message on a fresh connection;
        # giving it ``Priority.NORMAL`` previously meant the outbound
        # drain shipped 11 other inventory messages first and registration
        # arrived ~2 seconds late, so on the server side everything that
        # raced ahead landed with a NULL ``_connection_info.hostname``
        # and was dropped by the inbound processor as
        # "Missing hostname and host_id".  ``URGENT`` puts it at the
        # head of the queue so it always wins the drain order.
        if message_type == "system_info":
            priority = Priority.URGENT
        elif message_type == "heartbeat":
            priority = Priority.HIGH
        elif message_type == "command_acknowledgment":
            # The server re-sends a command it has no acknowledgment for after
            # 60 s, three times, then marks it FAILED.  At NORMAL an ack waited
            # behind the reconnect burst of inventory reports and arrived
            # ~107 s late -- after the server had given up on an
            # apply_updates that then installed 11 of 11 (2026-10-16).  HIGH,
            # not URGENT: ``system_info`` must still drain first on a fresh
            # connection, or the server drops the ack as host-less.
            priority = Priority.HIGH
        elif message_type == "command_result":
            priority = Priority.HIGH
        elif message_type == "script_execution_result":
            priority = Priority.HIGH  # Script results are time-sensitive
        elif message_type == "error":
            priority = Priority.URGENT
        elif message_type == "hardware_health_update" and (
            message.get("data") or {}
        ).get("evidence"):
            # 23.1 S3: the OS just announced a hardware problem.
            priority = Priority.URGENT

        # Send-on-change (server Phase 22.1): an unchanged snapshot report is
        # not queued at all.  See communication/send_on_change.py.
        send, fingerprint = send_on_change.gate.decide(message)
        if not send:
            self.logger.debug("Unchanged %s not sent (send-on-change)", message_type)
            return message.get("message_id")

        # Run blocking database operation in thread to avoid blocking event loop
        message_id = await asyncio.to_thread(
            self.queue_manager.enqueue_message,
            message_type=message_type,
            message_data=message,
            direction=QueueDirection.OUTBOUND,
            priority=priority,
            correlation_id=correlation_id,
            supersede=send_on_change.supersedes(message_type),
        )
        # Remembered only once queued, so a failed queue never suppresses
        # the next attempt.
        send_on_change.gate.record(message_type, fingerprint)

        self.logger.info(
            "Queued outbound message: %s (ID: %s)", message_type, message_id
        )

        # Trigger queue processing if connected
        if self.agent.connected and not self.queue_processor_running:
            self.logger.info(
                "Creating queue processing task from queue_outbound_message"
            )
            try:
                task = asyncio.create_task(self.process_outbound_queue())
                self.logger.info("Task created from queue_outbound_message: %s", task)
            except Exception as error:
                self.logger.error(
                    _("Failed to create task from queue_outbound_message: %s"), error
                )

        return message_id

    async def queue_inbound_message(self, message: Dict[str, Any]) -> str:
        """
        Queue an inbound message received from server.

        Args:
            message: Message received from server

        Returns:
            str: Message ID of queued message
        """
        message_type = message.get("message_type", "unknown")

        # Run blocking database operation in thread to avoid blocking event loop
        message_id = await asyncio.to_thread(
            self.queue_manager.enqueue_message,
            message_type=message_type,
            message_data=message,
            direction=QueueDirection.INBOUND,
            priority=Priority.URGENT if is_express(message) else Priority.NORMAL,
            correlation_id=message.get("correlation_id"),
            reply_to=message.get("reply_to"),
        )

        self.logger.debug(
            "Queued inbound message: %s (ID: %s)", message_type, message_id
        )
        return message_id

    async def process_inbound_queue(self):
        """
        Process queued inbound messages (commands from server).
        Processes messages one at a time to ensure reliable execution.
        """
        if self.inbound_queue_processor_running:
            self.logger.debug("Inbound queue processor already running, exiting")
            return  # Already running

        self.inbound_queue_processor_running = True
        self.logger.info("Starting inbound queue processing")

        try:
            while self.agent.running:
                # Get pending inbound messages ordered by priority
                messages = self.queue_manager.dequeue_messages(
                    direction=QueueDirection.INBOUND, limit=1, priority_order=True
                )

                if not messages:
                    # No messages to process, exit the loop
                    # Will be restarted when new messages arrive
                    break

                if not self._is_current_inbound_worker():
                    break  # set aside on a long command; its successor runs on
                for message in messages:
                    if not self.agent.running:
                        break  # Agent shutting down
                    await self._process_single_inbound_message(message)

                # Small delay between processing messages to prevent CPU spinning
                await asyncio.sleep(0.1)

        except Exception as error:
            self.logger.error(_("Error in inbound queue processor: %s"), error)
        finally:
            # A worker replaced as abandoned (below) must not clear the flag
            # its replacement now holds.
            if self._is_current_inbound_worker():
                self.inbound_queue_processor_running = False
            self.logger.debug("Inbound queue processing stopped")

    def _is_current_inbound_worker(self) -> bool:
        task = getattr(self, "inbound_processing_task", None)
        try:
            current = asyncio.current_task()
        except RuntimeError:
            return True
        return task is None or task is current or task.done()

    def _replace_abandoned_inbound_worker(self) -> bool:
        """The inbound worker has been on one command for longer than
        ``LONG_COMMAND_MINUTES`` (or the command's row is no longer
        in_progress): a new worker takes the commands queued behind it.  x13s,
        2026-12-02: a malware scan that never returned held sixteen commands
        until the agent was restarted, because a reconnect only said "already
        running, not starting another".

        The old worker is NOT canceled and its command is NOT run again: it
        is still running, and its result is still sent when it ends.  Lab,
        2026-12-04: canceling it (after recovery had put a 28-minute clone
        install back to pending) ran the plan a second time ("refuse to
        replace an existing VM") and lost the first run's result for good.
        The old worker stops once its command ends."""
        if not self.inbound_queue_processor_running:
            return False
        running = self._running_commands()
        waiting_on = {
            message_id: entry for message_id, entry in running.items()
            if entry.get("command_type") not in EXPRESS_COMMANDS
        }  # fmt: skip
        long_ago = LONG_COMMAND_MINUTES * 60
        aside = [
            message_id for message_id, entry in waiting_on.items()
            if _running_since(entry) >= long_ago
            or (found := self.queue_manager.get_message(message_id)) is None
            or found.status != QueueStatus.IN_PROGRESS.value
        ]  # fmt: skip
        if not waiting_on or len(aside) != len(waiting_on):
            return False
        self.logger.warning(
            "Inbound worker busy on %s; it runs on, and a new worker takes the "
            "commands behind it",
            aside,
        )
        self.inbound_processing_task = None
        self.inbound_queue_processor_running = False
        return True

    async def process_express_queue(self):
        """The express lane: URGENT inbound commands only (``EXPRESS_COMMANDS``),
        run while the main loop may be busy with a long one.  Both loops claim
        a message through ``mark_processing`` -- check-and-set on the one
        event loop -- so a command runs once, whichever lane gets it."""
        if self.express_queue_processor_running:
            return
        self.express_queue_processor_running = True
        try:
            while self.agent.running:
                messages = self.queue_manager.dequeue_messages(
                    direction=QueueDirection.INBOUND,
                    limit=1,
                    priority=Priority.URGENT,
                )
                if not messages:
                    break
                await self._process_single_inbound_message(messages[0])
                await asyncio.sleep(0.1)
        except Exception as error:
            self.logger.error(_("Error in express queue processor: %s"), error)
        finally:
            self.express_queue_processor_running = False

    async def _process_single_inbound_message(self, message) -> None:
        """Process a single inbound message from the queue."""
        # Mark message as being processed
        if not self.queue_manager.mark_processing(message.message_id):
            self.logger.warning(
                _("Could not mark inbound message %s as processing"),
                message.message_id,
            )
            return  # Already processed or failed to mark

        running = self._running_commands()
        try:
            # Deserialize message data
            message_data = self.queue_manager.deserialize_message_data(message)

            self.logger.info(
                "Processing queued inbound command: %s (queue_id: %s)",
                message_data.get("data", {}).get("command_type", "unknown"),
                message.message_id,
            )
            running[message.message_id] = _command_entry(
                message_data, datetime.now(timezone.utc)
            )

            # Process the command
            await self.handle_command(message_data)

            # Mark message as completed
            self.queue_manager.mark_completed(message.message_id)
            self.logger.info(
                "Successfully processed inbound message: %s",
                message.message_id,
            )

        except Exception as error:
            # Mark message as failed with retry
            error_msg = f"Exception processing inbound message: {str(error)}"
            self.queue_manager.mark_failed(message.message_id, error_msg, retry=True)
            self.logger.error(
                _("Error processing inbound message %s: %s"),
                message.message_id,
                error,
            )
        finally:
            running.pop(message.message_id, None)

    def _running_commands(self) -> Dict[str, Dict[str, Any]]:
        """The commands being run now, by queue id (the main lane's one, and
        any express command beside it)."""
        if not hasattr(self, "_activity_running"):
            self._activity_running: Dict[str, Dict[str, Any]] = {}
        return self._activity_running

    def activity(self) -> Dict[str, Any]:
        """What the agent is doing for the server, for the heartbeat: the
        command it is running and the ones waiting behind it.  Commands run
        one at a time, so an update can wait behind a malware scan; the
        server shows that rather than leaving the update looking stuck
        (2026-11-30).  Never raises."""
        running = sorted(
            self._running_commands().values(), key=lambda e: e.get("started_at") or ""
        )
        main = [e for e in running if e.get("command_type") not in EXPRESS_COMMANDS]
        waiting: List[Dict[str, Any]] = []
        try:
            pending = self.queue_manager.dequeue_messages(
                direction=QueueDirection.INBOUND,
                limit=ACTIVITY_WAITING_MAX,
                priority_order=True,
            )
            for message in pending:
                data = self.queue_manager.deserialize_message_data(message)
                entry = _command_entry(data, getattr(message, "created_at", None))
                entry["queued_at"] = entry.pop("started_at")
                waiting.append(entry)
        except Exception:  # pylint: disable=broad-except
            waiting = []
        out = {
            "running": (main or running or [None])[0],
            "waiting": waiting,
        }
        # A reboot (or a job that reboots) waiting for a backup job to
        # finish (backup/reboot_hold): the host's page says so (2026-12-20).
        deferred = reboot_hold.view()
        if deferred is not None:
            out["reboot_deferred"] = deferred
        return out

    async def send_message_direct(self, message: Dict[str, Any]) -> bool:
        """
        Send message directly over WebSocket (bypassing queue).

        Args:
            message: Message to send

        Returns:
            bool: True if sent successfully, False otherwise
        """
        if not self.agent.connected or not self.agent.websocket:
            self.logger.warning(_("Cannot send message: not connected to server"))
            return False

        try:
            # t3 of the clock measurement is taken HERE, at the socket write,
            # never when the heartbeat was created or queued (23.3).
            probe = getattr(self, "clock_probe", None)
            if probe is not None:
                message = probe.stamp(message)
            await self.agent.websocket.send(json.dumps(message))
            self.logger.debug("Sent message directly: %s", message.get("message_type"))
            return True
        except Exception as error:
            self.logger.error(_("Failed to send message directly: %s"), error)
            # Mark connection as broken
            self.agent.connected = False
            self.agent.websocket = None
            return False

    async def process_outbound_queue(self):
        """
        Process queued outbound messages and send them to server.
        Only processes messages when connected.
        """
        self.logger.info(
            "Process outbound queue called, current running status: %s",
            self.queue_processor_running,
        )
        if self.queue_processor_running:
            self.logger.info("Queue processor already running, exiting")
            return  # Already running

        self.queue_processor_running = True
        self.logger.info("Starting outbound queue processing")
        self.logger.info("Agent connected status: %s", self.agent.connected)

        # Monotonic, not wall clock: a clock step (NTP correction, suspend/resume)
        # must not skip a prune for hours or trigger one every pass.
        next_prune = time.monotonic() + self.QUEUE_PRUNE_INTERVAL_SECONDS

        try:
            while self.agent.connected:
                next_prune = await self._outbound_pass(next_prune)

        except Exception as error:
            self.logger.error(_("Error in queue processor: %s"), error)
        finally:
            self.queue_processor_running = False
            self.logger.debug("Outbound queue processing stopped")

    async def _outbound_pass(self, next_prune: float) -> float:
        """One pass of the outbound queue; returns when the next prune is due."""
        # An agent that stays connected for weeks never returns to
        # on_connection_established, so the prune has to recur here or
        # retention silently stops applying to exactly the long-lived
        # agents that need it most.
        if time.monotonic() >= next_prune:
            self._prune_completed_messages()
            next_prune = time.monotonic() + self.QUEUE_PRUNE_INTERVAL_SECONDS
        if self.delivery.due_for_check():
            self._resend_unconfirmed()

        # Get pending messages ordered by priority
        messages = self.queue_manager.dequeue_messages(
            direction=QueueDirection.OUTBOUND, limit=10, priority_order=True
        )
        if not messages:
            # No messages to process, wait a bit
            await asyncio.sleep(1)
            return next_prune

        for message in messages:
            if not self.agent.connected:
                break  # Connection lost during processing
            if await self._process_single_outbound_message(message):
                break  # The send failed: the connection is likely broken

        # Delay between message sends to prevent WebSocket buffer overflow
        await asyncio.sleep(1.0)
        return next_prune

    async def _process_single_outbound_message(self, message) -> bool:
        """Process a single outbound message from the queue.

        Returns:
            True if the send failed (connection likely broken), False otherwise.
        """
        # Mark message as being processed
        if not self.queue_manager.mark_processing(message.message_id):
            return False  # Already processed or failed to mark

        try:
            # Deserialize message data
            message_data = self.queue_manager.deserialize_message_data(message)

            # Send message
            success = await self.send_message_direct(message_data)

            if success:
                # Kept until the server confirms storing it, when it does.
                if self.delivery.sent(
                    message_data.get("message_id"), message.message_id
                ):
                    self.queue_manager.mark_sent(message.message_id)
                    return False
                self.queue_manager.mark_completed(message.message_id)
                self.logger.info(
                    "Successfully sent queued message: %s",
                    message.message_id,
                )
                return False

            # Mark message as failed, will retry according to retry policy
            self.queue_manager.mark_failed(
                message.message_id,
                "Failed to send over WebSocket",
                retry=True,
            )
            return True  # Connection is likely broken

        except Exception as error:
            error_msg = f"Exception processing message: {str(error)}"
            self.queue_manager.mark_failed(message.message_id, error_msg, retry=True)
            self.logger.error(
                _("Error processing queued message %s: %s"),
                message.message_id,
                error,
            )
            return False

    def _resend_unconfirmed(self) -> None:
        """Sent but not confirmed in time (the server could not store them,
        or its answer was lost): pending again.  Also catches rows left
        ``sent`` that this connection is not waiting on."""
        try:
            late = self.delivery.overdue()
            count = self.queue_manager.requeue_unconfirmed(late) if late else 0
            count += self.queue_manager.requeue_unconfirmed(
                keep=set(self.delivery.tracked())
            )
            if count:
                self.logger.warning(
                    _("The server did not confirm %d message(s); sending them again"),
                    count,
                )
        except Exception as error:
            self.logger.error(_("Error requeuing unconfirmed messages: %s"), error)

    def delivery_confirmed(self, data: Dict[str, Any]) -> None:
        """``message_stored``: the server has the message (or never will)."""
        body = data.get("data") if isinstance(data.get("data"), dict) else data
        wire_id = body.get("message_id")
        for queue_id in self.delivery.confirmed(wire_id):
            if body.get("status") == delivery.REJECTED:
                self.logger.warning(
                    _("The server refused message %s; it will not be sent again"),
                    wire_id,
                )
                self.queue_manager.mark_failed(
                    queue_id, "refused by the server", retry=False
                )
            else:
                self.queue_manager.mark_completed(queue_id)

    def _requeue_unconfirmed_on_connect(self) -> None:
        """Put back what an earlier connection sent but never saw confirmed."""
        try:
            resent = self.queue_manager.requeue_unconfirmed()
            if resent:
                self.logger.info(
                    "Sending %d message(s) again: the server never confirmed them",
                    resent,
                )
        except Exception as error:
            self.logger.error(_("Error requeuing unconfirmed messages: %s"), error)

    def _recover_stuck_on_connect(self) -> None:
        """Release messages left ``in_progress`` by a crash or disconnect."""
        # Recover any messages stuck in 'in_progress' state from previous crash/disconnect.
        # On this process's first connection every in_progress message is an
        # orphan -- the process that started it is gone -- whatever its age.
        # With the 10-minute rule alone, a command cut off by an agent restart
        # was younger than that when the agent reconnected seconds later, so it
        # stayed in_progress until some later reconnect and its backup run sat
        # queued on the server for 12 hours (server-loss drill, 2026-11-06).
        # Later reconnects keep the 10 minutes: a handler may still be running.
        stale_minutes = 10 if _RECOVERED_SINCE_START.is_set() else 0
        _RECOVERED_SINCE_START.set()
        try:
            # Never a command this process is still running: it would run
            # twice, and the first run's result be lost (lab, 2026-12-04).
            recovered = self.queue_manager.recover_stuck_messages(
                stale_minutes=stale_minutes, keep=set(self._running_commands())
            )
            if recovered > 0:
                self.logger.info(
                    "Recovered %d stuck messages on connection establishment",
                    recovered,
                )
        except Exception as error:
            self.logger.error(_("Error recovering stuck messages: %s"), error)

    async def on_connection_established(  # NOSONAR - async required by caller interface
        self,
    ):
        """
        Called when WebSocket connection is established.
        Recovers stuck messages and starts processing queued messages.

        Note: async is required because callers await this method.
        """
        self.logger.info("Connection established, starting queue processing")

        # Nothing sent on an earlier connection will be confirmed on this one.
        self.delivery.reset()
        self._requeue_unconfirmed_on_connect()
        self._recover_stuck_on_connect()

        # Prune completed history.  ``cleanup_old_messages`` has existed (and been
        # unit-tested) since the queue landed, but NOTHING in the agent ever
        # called it -- so message_queue grew without bound for the life of the
        # process.  A dev agent reached 11.3 GB in eight days (112,798 completed
        # outbound rows, 83% of it available_packages_batch at ~122 KB each),
        # which is what finally surfaced it: the screenshot VM ran out of disk
        # copying agent.db in, and the error named the file but not the cause.
        #
        # This runs here because it is already the agent's maintenance point
        # (recover_stuck_messages above) and it is cheap: a single indexed
        # DELETE.  The periodic re-run lives in the outbound loop, so an agent
        # that stays connected for weeks still prunes.
        self._prune_completed_messages()

        # Start outbound queue processing task
        if not self.queue_processor_running:
            self.logger.info(
                "Creating outbound queue processing task from on_connection_established"
            )
            try:
                self.processing_task = asyncio.create_task(
                    self.process_outbound_queue()
                )
                self.logger.info(
                    "Outbound queue processing task created successfully: %s",
                    self.processing_task,
                )
            except Exception as error:
                self.logger.error(
                    _("Failed to create outbound queue processing task: %s"),
                    error,
                    exc_info=True,
                )
        else:
            self.logger.info(
                "Outbound queue processor already running, not starting another"
            )

        # Express commands left pending across a reconnect must not wait for
        # the main lane either.
        if not self.express_queue_processor_running:
            try:
                self.express_processing_task = asyncio.create_task(
                    self.process_express_queue()
                )
            except Exception as error:
                self.logger.error(
                    _("Failed to create express queue processing task: %s"), error
                )

        # Start inbound queue processing task (to handle any pending commands)
        self._replace_abandoned_inbound_worker()
        if not self.inbound_queue_processor_running:
            self.logger.info(
                "Creating inbound queue processing task from on_connection_established"
            )
            try:
                self.inbound_processing_task = asyncio.create_task(
                    self.process_inbound_queue()
                )
                self.logger.info(
                    "Inbound queue processing task created successfully: %s",
                    self.inbound_processing_task,
                )
            except Exception as error:
                self.logger.error(
                    _("Failed to create inbound queue processing task: %s"),
                    error,
                    exc_info=True,
                )
        else:
            self.logger.info(
                "Inbound queue processor already running, not starting another"
            )

    async def on_connection_lost(self):
        """
        Called when WebSocket connection is lost.
        Stops outbound queue processing (inbound continues to process any pending commands).
        """
        self.logger.info("Connection lost, stopping outbound queue processing")

        # Stop outbound queue processing
        if self.processing_task and not self.processing_task.done():
            self.processing_task.cancel()
            try:
                await self.processing_task
            except asyncio.CancelledError:  # NOSONAR
                pass

        # Reset the outbound queue processor flag so it can start again on reconnection
        self.queue_processor_running = False

        # Note: We intentionally do NOT stop inbound queue processing here.
        # Inbound commands should continue to process even when disconnected,
        # as they have already been received and queued.

    def get_queue_statistics(self) -> Dict[str, Any]:
        """
        Get queue statistics for monitoring.

        Returns:
            Dict[str, Any]: Queue statistics
        """
        outbound_stats = self.queue_manager.get_queue_stats(QueueDirection.OUTBOUND)
        inbound_stats = self.queue_manager.get_queue_stats(QueueDirection.INBOUND)

        return {
            "outbound": outbound_stats,
            "inbound": inbound_stats,
            "total": {
                "pending": outbound_stats["pending"] + inbound_stats["pending"],
                "in_progress": outbound_stats["in_progress"]
                + inbound_stats["in_progress"],
                "completed": outbound_stats["completed"] + inbound_stats["completed"],
                "failed": outbound_stats["failed"] + inbound_stats["failed"],
            },
        }

    # Delivered messages are now removed at acknowledgement (see
    # queue_manager.mark_completed), so this window only governs FAILED rows --
    # kept for diagnosis -- and any legacy ``completed`` rows written by an older
    # agent before that change.
    QUEUE_RETENTION_DAYS = 7

    # How often the outbound loop re-runs the prune while connected.
    QUEUE_PRUNE_INTERVAL_SECONDS = 3600

    def _prune_completed_messages(self) -> None:
        """Delete completed queue history older than the retention window.

        Best-effort: a failure here must never stop message processing, but it
        IS logged -- silent failure is how this went unnoticed in the first
        place.
        """
        try:
            days = getattr(self, "queue_retention_days", self.QUEUE_RETENTION_DAYS)
            deleted = self.queue_manager.cleanup_old_messages(older_than_days=days)
            if deleted:
                self.logger.info(
                    "Pruned %d stale queue row(s) older than %d day(s)",
                    deleted,
                    days,
                )
            # Same maintenance pass collects the two finished-work ledgers, which
            # otherwise grow by one row per script run / install request for the
            # life of the agent.
            tracked = self.queue_manager.cleanup_old_tracking_records(
                older_than_days=days
            )
            if tracked:
                self.logger.info(
                    "Pruned %d finished tracking record(s) older than %d day(s)",
                    tracked,
                    days,
                )
        except Exception as error:  # pylint: disable=broad-exception-caught
            self.logger.error(_("Error pruning completed queue messages: %s"), error)

    async def cleanup_old_messages(  # NOSONAR - async required by caller interface
        self, older_than_days: int = 7
    ) -> int:
        """
        Clean up old completed messages.

        Note: async is required because callers await this method.

        Args:
            older_than_days: Remove messages older than this many days

        Returns:
            int: Number of messages cleaned up
        """
        return self.queue_manager.cleanup_old_messages(older_than_days)

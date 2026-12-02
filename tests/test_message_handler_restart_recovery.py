# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A command cut off by an agent restart is run again on the new process's
first connection, whatever its age; later reconnects keep the 10 minutes
(a handler may still be running)."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.database.models import QueueStatus
from src.sysmanage_agent.communication import message_handler_queue as mhq
from tests.message_handler_test_base import MessageHandlerTestBase


class TestRestartRecovery(MessageHandlerTestBase):
    """The first connection of a process recovers every orphan."""

    @patch("asyncio.create_task")
    @pytest.mark.asyncio
    async def test_first_connection_recovers_all_then_ten_minutes(self, _task):
        mhq._RECOVERED_SINCE_START.clear()  # pylint: disable=protected-access
        recover = self.handler.queue_manager.recover_stuck_messages
        recover.return_value = 0
        await self.handler.on_connection_established()
        await self.handler.on_connection_established()
        assert [c.kwargs["stale_minutes"] for c in recover.call_args_list] == [0, 10]


class TestAbandonedInboundWorker(MessageHandlerTestBase):
    """x13s, 2026-12-02: a scan that never returned held the inbound queue;
    once recovery gives up on the command the worker waits on, a reconnect
    starts a new worker instead of "already running, not starting another"."""

    def _waiting_on(self, status):
        running = self.handler._running_commands()  # pylint: disable=protected-access
        running.clear()
        running["q1"] = {"command_type": "run_malware_scan", "command_id": "c1"}
        self.handler.inbound_queue_processor_running = True
        self.handler.queue_manager.get_message.return_value = SimpleNamespace(
            status=status
        )
        self.handler.queue_manager.recover_stuck_messages.return_value = 1

    @patch("asyncio.create_task")
    @pytest.mark.asyncio
    async def test_a_worker_on_a_given_up_command_is_replaced(self, create_task):
        self._waiting_on(QueueStatus.FAILED.value)
        stuck = MagicMock()
        stuck.done.return_value = False
        self.handler.inbound_processing_task = stuck
        await self.handler.on_connection_established()
        stuck.cancel.assert_called_once()
        started = [c.args[0] for c in create_task.call_args_list]
        assert any("process_inbound_queue" in repr(coro) for coro in started)
        for coro in started:
            coro.close()

    @patch("asyncio.create_task")
    @pytest.mark.asyncio
    async def test_a_worker_on_a_live_command_is_left_alone(self, create_task):
        self._waiting_on(QueueStatus.IN_PROGRESS.value)
        busy = MagicMock()
        busy.done.return_value = False
        self.handler.inbound_processing_task = busy
        await self.handler.on_connection_established()
        busy.cancel.assert_not_called()
        started = [c.args[0] for c in create_task.call_args_list]
        assert not any("process_inbound_queue" in repr(coro) for coro in started)
        for coro in started:
            coro.close()

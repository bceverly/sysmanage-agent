# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A command cut off by an agent restart is run again on the new process's
first connection, whatever its age; later reconnects keep the 10 minutes
(a handler may still be running)."""

from datetime import datetime, timedelta, timezone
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


class TestLongCommandWorker(MessageHandlerTestBase):
    """x13s, 2026-12-02: a scan that never returned held the inbound queue.
    Lab, 2026-12-04: a 28-minute clone install was put back to pending on a
    reconnect, its worker canceled, the plan run a second time and the
    first run's result lost.  Now a long command is set aside -- never
    canceled, never run again -- and a new worker takes the queue."""

    def _waiting_on(self, status, minutes_ago):
        running = self.handler._running_commands()  # pylint: disable=protected-access
        running.clear()
        started = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
        running["q1"] = {"command_type": "apply_deployment_plan", "command_id": "c1",
                         "started_at": started.isoformat()}  # fmt: skip
        self.handler.inbound_queue_processor_running = True
        self.handler.queue_manager.get_message.return_value = SimpleNamespace(
            status=status
        )
        self.handler.queue_manager.recover_stuck_messages.return_value = 0

    async def _reconnect(self, create_task):
        busy = MagicMock()
        busy.done.return_value = False
        self.handler.inbound_processing_task = busy
        await self.handler.on_connection_established()
        started = [c.args[0] for c in create_task.call_args_list]
        new_worker = any("process_inbound_queue" in repr(coro) for coro in started)
        for coro in started:
            coro.close()
        return busy, new_worker

    @patch("asyncio.create_task")
    @pytest.mark.asyncio
    async def test_a_long_command_is_set_aside_not_canceled(self, create_task):
        self._waiting_on(QueueStatus.IN_PROGRESS.value, 28)
        busy, new_worker = await self._reconnect(create_task)
        busy.cancel.assert_not_called()
        assert new_worker
        # Still listed as running: recovery never puts it back to pending.
        assert (
            "q1" in self.handler._running_commands()
        )  # pylint: disable=protected-access
        recover = self.handler.queue_manager.recover_stuck_messages
        assert recover.call_args.kwargs["keep"] == {"q1"}

    @patch("asyncio.create_task")
    @pytest.mark.asyncio
    async def test_a_given_up_command_is_set_aside_too(self, create_task):
        self._waiting_on(QueueStatus.FAILED.value, 1)
        busy, new_worker = await self._reconnect(create_task)
        busy.cancel.assert_not_called()
        assert new_worker

    @patch("asyncio.create_task")
    @pytest.mark.asyncio
    async def test_a_short_live_command_keeps_its_worker(self, create_task):
        self._waiting_on(QueueStatus.IN_PROGRESS.value, 1)
        busy, new_worker = await self._reconnect(create_task)
        busy.cancel.assert_not_called()
        assert not new_worker


class TestSetAsideWorkerStops(MessageHandlerTestBase):
    """A worker set aside stops once its command ends; it never takes the
    next command from its successor."""

    @pytest.mark.asyncio
    async def test_a_replaced_worker_takes_no_more_commands(self):
        successor = MagicMock()
        successor.done.return_value = False
        self.handler.inbound_processing_task = successor
        self.handler.inbound_queue_processor_running = False
        self.handler.agent.running = True
        self.handler.queue_manager.dequeue_messages.return_value = [
            SimpleNamespace(message_id="next")
        ]
        self.handler.queue_manager.mark_processing.return_value = True
        await self.handler.process_inbound_queue()
        self.handler.queue_manager.mark_processing.assert_not_called()
        # Its successor holds the flag; the old worker leaves it alone.
        assert self.handler.inbound_queue_processor_running is True


def test_an_express_plan_takes_the_express_lane():
    plan = {"data": {"command_type": "apply_deployment_plan",
                     "parameters": {"plan": {"express": True, "commands": []}}}}  # fmt: skip
    assert mhq.is_express(plan)
    plan["data"]["parameters"]["plan"]["express"] = "yes"
    assert not mhq.is_express(plan)
    assert not mhq.is_express({"data": {"command_type": "apply_deployment_plan",
                                        "parameters": {"plan": {}}}})  # fmt: skip

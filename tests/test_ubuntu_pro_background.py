# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Ubuntu Pro commands never block the agent's serial inbound queue (28.20).

Clone lab, 2026-12-23: a tenant's automatic ``pro attach`` hung and held the
inbound queue for its whole 180 s timeout, and every command behind it
waited.  A ``pro`` command is now accepted at once and runs in the
background; its outcome (a hang as a failed attach with the reason) is sent
later as the same command's result.
"""

import asyncio
import logging
import os
import tempfile
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.database.base import DatabaseManager
from src.database.queue_manager import MessageQueueManager
from src.sysmanage_agent.communication.message_handler_queue import (
    MessageHandlerQueueMixin,
)
from src.sysmanage_agent.core import agent_utils
from src.sysmanage_agent.core.agent_utils import MessageProcessor
from src.sysmanage_agent.operations import elevated_argv, ubuntu_pro_operations
from src.sysmanage_agent.operations.ubuntu_pro_operations import UbuntuProOperations

TOKEN = "C1abcDEF234"


class _Agent:
    """Records every message sent; ``create_message`` as the real one shapes it."""

    running = True

    def __init__(self):
        self.sent = []
        self.config = None

    def create_message(self, message_type, data):
        return {"message_type": message_type, "data": data}

    async def send_message(self, message):
        self.sent.append(message)
        return True

    def results(self, command_type=None):
        return [
            m["data"]
            for m in self.sent
            if m["message_type"] == "command_result"
            and (command_type is None or m["data"]["command_type"] == command_type)
        ]


def _hanging_run(started: asyncio.Event):
    """``run_command_async`` for a ``pro`` that never answers: only its
    timeout ends it (``run_elevated`` turns that into a failure)."""

    async def run(cmd, timeout):
        started.set()
        await asyncio.wait_for(asyncio.sleep(3600), timeout=timeout)

    return run


def _ops(agent):
    ops = UbuntuProOperations(agent)
    ops._send_os_update_after_pro_change = (
        AsyncMock()
    )  # pylint: disable=protected-access
    ops._in_container = AsyncMock(return_value=True)  # pylint: disable=protected-access
    return ops


@pytest.mark.asyncio
async def test_attach_is_accepted_at_once_and_answered_later():
    agent = _Agent()
    ops = _ops(agent)
    done = {"success": True, "result": {"stdout": "attached", "stderr": ""}}
    with patch.object(ubuntu_pro_operations, "run_pro", AsyncMock(return_value=done)):
        first = await ops.ubuntu_pro_attach({"token": TOKEN, "_message_id": "cmd-1"})
        assert first == {"success": True, "accepted": True}
        await asyncio.gather(*ops._background)  # pylint: disable=protected-access
    (final,) = agent.results("ubuntu_pro_attach")
    assert final["command_id"] == "cmd-1"
    assert final["success"] is True
    assert final["error"] is None
    assert final["result"]["services"] == {"esm-infra": True, "esm-apps": True}


@pytest.mark.asyncio
async def test_a_hung_attach_is_reported_as_a_failed_attach_with_the_reason():
    agent = _Agent()
    ops = _ops(agent)
    started = asyncio.Event()
    with patch.object(
        ubuntu_pro_operations, "ATTACH_TIMEOUT_SECONDS", 0.2
    ), patch.object(
        elevated_argv, "run_command_async", side_effect=_hanging_run(started)
    ):
        first = await ops.ubuntu_pro_attach({"token": TOKEN, "_message_id": "cmd-2"})
        assert first["accepted"] is True
        assert not agent.results()  # nothing yet: it is still running
        await asyncio.gather(*ops._background)  # pylint: disable=protected-access
    (final,) = agent.results("ubuntu_pro_attach")
    assert final["command_id"] == "cmd-2"
    assert final["success"] is False
    assert "Failed to attach Ubuntu Pro" in final["error"]
    assert "timed out" in final["error"]


@pytest.mark.asyncio
async def test_the_whole_operation_is_cut_off():
    """However long ``pro`` takes, the operation ends and says so."""
    agent = _Agent()
    ops = _ops(agent)

    async def forever(*_args, **_kwargs):
        await asyncio.sleep(3600)

    with patch.object(
        ubuntu_pro_operations, "OPERATION_LIMIT_SECONDS", 0.2
    ), patch.object(ubuntu_pro_operations, "run_pro", side_effect=forever):
        await ops.ubuntu_pro_detach({"_message_id": "cmd-3"})
        await asyncio.gather(*ops._background)  # pylint: disable=protected-access
    (final,) = agent.results("ubuntu_pro_detach")
    assert final["success"] is False
    assert "timed out" in final["error"]


@pytest.mark.asyncio
async def test_pro_commands_wait_for_each_other_not_for_anything_else():
    agent = _Agent()
    ops = _ops(agent)
    order = []
    gate = asyncio.Event()

    async def run_pro(args, **_kwargs):
        order.append(("start", args[0]))
        if args[0] == "attach":
            await gate.wait()
        order.append(("end", args[0]))
        return {"success": True, "result": {"stdout": "", "stderr": ""}}

    with patch.object(ubuntu_pro_operations, "run_pro", side_effect=run_pro):
        await ops.ubuntu_pro_attach({"token": TOKEN, "_message_id": "a"})
        await ops.ubuntu_pro_detach({"_message_id": "d"})
        await asyncio.sleep(0.05)
        # the detach waits behind the attach, not beside it
        assert order == [("start", "attach")]
        gate.set()
        await asyncio.gather(*ops._background)  # pylint: disable=protected-access
    assert order[:2] == [("start", "attach"), ("end", "attach")]
    assert order[-2:] == [("start", "detach"), ("end", "detach")]
    assert [r["command_id"] for r in agent.results()] == ["a", "d"]


@pytest.mark.asyncio
async def test_without_a_command_id_it_runs_inline():
    agent = _Agent()
    ops = _ops(agent)
    done = {"success": True, "result": {"stdout": "ok", "stderr": ""}}
    with patch.object(ubuntu_pro_operations, "run_pro", AsyncMock(return_value=done)):
        result = await ops.ubuntu_pro_enable_service({"service": "esm-apps"})
    assert result["success"] is True
    assert "accepted" not in result
    assert not agent.results()


@pytest.mark.asyncio
async def test_a_refused_token_is_answered_at_once_and_never_runs_pro():
    agent = _Agent()
    ops = _ops(agent)
    run = AsyncMock()
    with patch.object(ubuntu_pro_operations, "run_pro", run):
        result = await ops.ubuntu_pro_attach({"token": "tok; id", "_message_id": "x"})
    assert result["success"] is False
    assert not ops._background  # pylint: disable=protected-access
    run.assert_not_called()


@pytest.mark.asyncio
async def test_a_result_that_cannot_be_queued_is_tried_again():
    agent = _Agent()
    answers = iter([False, RuntimeError("disk full"), True])

    async def send(message):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        agent.sent.append(message)
        return answer

    agent.send_message = send
    ops = _ops(agent)
    with patch.object(ubuntu_pro_operations, "RESEND_SECONDS", 0):
        sent = await ops._send_result(  # pylint: disable=protected-access
            "c", "ubuntu_pro_detach", {"success": True, "output": "x"}
        )
    assert sent is True
    assert agent.results()[0]["result"] == {"output": "x"}


@pytest.mark.asyncio
async def test_giving_up_after_the_last_attempt():
    agent = _Agent()
    agent.send_message = AsyncMock(return_value=False)
    ops = _ops(agent)
    with patch.object(ubuntu_pro_operations, "RESEND_SECONDS", 0), patch.object(
        ubuntu_pro_operations, "RESEND_ATTEMPTS", 3
    ):
        sent = await ops._send_result(  # pylint: disable=protected-access
            "c", "ubuntu_pro_detach", {"success": False, "error": "e"}
        )
    assert sent is False
    assert agent.send_message.await_count == 3


def test_pro_commands_are_handed_their_command_id():
    for command in (
        "ubuntu_pro_attach",
        "ubuntu_pro_detach",
        "ubuntu_pro_enable_service",
        "ubuntu_pro_disable_service",
    ):
        assert command in agent_utils._ANSWERS_LATER  # pylint: disable=protected-access


# ----------------------------------------------------------------------
# through the real inbound queue: a hung attach no longer holds it
# ----------------------------------------------------------------------


@pytest.fixture(name="queue_manager")
def fixture_queue_manager():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    manager = MessageQueueManager()
    manager.db_manager = DatabaseManager(path)
    manager.db_manager.create_tables()
    yield manager
    manager.db_manager.close()
    os.unlink(path)


class _QueueHandler(MessageHandlerQueueMixin):
    """The serial inbound queue in front of the real ``handle_command``."""

    def __init__(self, queue_manager, processor):
        self.queue_manager = queue_manager
        self.agent = processor.agent
        self.logger = logging.getLogger("pro-background-test")
        self.inbound_queue_processor_running = False
        self.express_queue_processor_running = False
        self.processor = processor

    async def handle_command(self, message):
        await self.processor.handle_command(message)


def _command(command_type, message_id, parameters):
    return {
        "message_type": "command",
        "message_id": message_id,
        "data": {"command_type": command_type, "parameters": parameters},
    }


def test_other_commands_proceed_while_an_attach_hangs(queue_manager):
    agent = _Agent()
    ops = _ops(agent)
    processor = MessageProcessor(agent, logging.getLogger("pro-background-test"))
    quick_ran = []

    async def quick(_parameters):
        quick_ran.append(True)
        return {"success": True, "result": "pong"}

    handlers = {"ubuntu_pro_attach": ops.ubuntu_pro_attach, "get_uptime": quick}
    handler = _QueueHandler(queue_manager, processor)

    async def scenario():
        started = asyncio.Event()
        with patch.object(
            processor, "_get_command_handlers", return_value=handlers
        ), patch.object(
            agent_utils.command_policy, "check", MagicMock(return_value=None)
        ), patch.object(
            ubuntu_pro_operations, "ATTACH_TIMEOUT_SECONDS", 1.5
        ), patch.object(
            elevated_argv, "run_command_async", side_effect=_hanging_run(started)
        ):
            await handler.queue_inbound_message(
                _command("ubuntu_pro_attach", "attach-1", {"token": TOKEN})
            )
            await handler.queue_inbound_message(_command("get_uptime", "quick-1", {}))
            # The serial queue gets through both while the attach still hangs.
            await asyncio.wait_for(handler.process_inbound_queue(), timeout=1.0)
            assert started.is_set()
            assert quick_ran == [True]
            ids = [(r["command_id"], r["success"]) for r in agent.results()]
            assert ids == [("attach-1", True), ("quick-1", True)]
            assert agent.results()[0]["result"] == {"accepted": True}
            # ... and the attach's own answer comes later: failed, with why.
            await asyncio.wait_for(asyncio.gather(*ops._background), timeout=5)

    asyncio.run(scenario())
    final = agent.results()[-1]
    assert final["command_id"] == "attach-1"
    assert final["success"] is False
    assert "timed out" in final["error"]

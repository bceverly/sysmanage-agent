# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The heartbeat says what the agent is running and what waits behind it:
t14's updates waited behind a malware scan and looked stuck (2026-11-30)."""

import asyncio
import json
from datetime import datetime, timezone
from types import SimpleNamespace

from src.sysmanage_agent.communication import message_handler_queue as mq


class _Queue:
    def __init__(self, pending=()):
        self.pending = list(pending)

    def dequeue_messages(self, **_kwargs):
        return self.pending

    @staticmethod
    def deserialize_message_data(message):
        return message.data

    @staticmethod
    def mark_processing(_message_id):
        return True

    def mark_completed(self, _message_id):
        pass

    def mark_failed(self, *_args, **_kwargs):
        pass


class _Handler(mq.MessageHandlerQueueMixin):
    def __init__(self, queue):
        self.queue_manager = queue
        self.logger = SimpleNamespace(
            info=print, warning=print, error=print, debug=print
        )
        self.seen = None

    async def handle_command(self, message_data):
        self.seen = self.activity()


def _command(kind, message_id):
    return {"message_id": message_id, "data": {"command_type": kind}}


def test_the_running_command_and_the_ones_waiting_are_reported():
    waiting = SimpleNamespace(
        message_id="q2",
        data=_command("apply_updates", "srv-2"),
        created_at=datetime(2026, 11, 30, 22, 21, 44),
    )
    handler = _Handler(_Queue([waiting]))
    scan = SimpleNamespace(message_id="q1", data=_command("run_malware_scan", "srv-1"))
    asyncio.run(
        handler._process_single_inbound_message(scan)
    )  # pylint: disable=protected-access
    seen = handler.seen
    assert seen["running"]["command_type"] == "run_malware_scan"
    assert seen["running"]["command_id"] == "srv-1"
    assert seen["waiting"] == [{
        "command_type": "apply_updates", "command_id": "srv-2",
        "queued_at": "2026-11-30T22:21:44+00:00",
    }]  # fmt: skip
    json.dumps(seen)  # it rides in the heartbeat
    # Done: nothing running any more.
    assert handler.activity()["running"] is None


def test_an_express_command_beside_a_long_one_is_not_what_it_waits_on():
    handler = _Handler(_Queue())
    now = datetime.now(timezone.utc)
    running = handler._running_commands()  # pylint: disable=protected-access
    running["a"] = mq._command_entry(
        _command("run_malware_scan", "s"), now
    )  # pylint: disable=protected-access
    running["b"] = mq._command_entry(
        _command("resync_clock", "c"), now
    )  # pylint: disable=protected-access
    assert handler.activity()["running"]["command_type"] == "run_malware_scan"


def test_a_broken_queue_never_breaks_the_heartbeat():
    class Broken(_Queue):
        def dequeue_messages(self, **_kwargs):
            raise RuntimeError("locked")

    assert _Handler(Broken()).activity() == {"running": None, "waiting": []}

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The one door every server message comes through, fuzzed (ROADMAP 28.2).

``MessageHandler._dispatch_received_message`` (WebSocket and HTTP polling),
``command_guard.screen`` (signatures) and ``MessageProcessor.handle_command``
/ ``_dispatch_command`` (commands off the inbound queue) must never raise on
any JSON a server can send, must never run a program or write a file for a
message they refuse, and must log the refusal.
"""

# pylint: disable=protected-access

import logging
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from hypothesis import example, given
from hypothesis import strategies as st

from src.sysmanage_agent.communication import command_guard
from src.sysmanage_agent.communication.message_handler import MessageHandler
from src.sysmanage_agent.core.agent_utils import MAX_COMMAND_NESTING, MessageProcessor
from tests.fuzz.fuzz_support import (
    LogCapture,
    SideEffects,
    json_objects,
    json_values,
    objects_with,
    run,
    text,
)

MESSAGE_TYPES = [
    "command", "broadcast", "ping", "ack", "host_approved",
    "registration_success", "registration_pending", "logging_config_update",
    "error", "delivery_confirmed", "diagnostic_result_ack",
    "available_packages_batch_queued", "no_such_type", "",
]  # fmt: skip

message_types = st.one_of(st.sampled_from(MESSAGE_TYPES), json_values)
envelopes = st.one_of(
    objects_with(
        [
            "message_type",
            "message_id",
            "queue_message_id",
            "data",
            "signature",
            "host_id",
            "host_token",
            "status",
            "broadcast_action",
        ],
    ),
    st.builds(
        lambda kind, data, extra: {**extra, "message_type": kind, "data": data},
        message_types,
        st.one_of(json_values, objects_with(["command_type", "parameters", "logging"])),
        json_objects,
    ),
    json_values,
)


def _handler():
    agent = Mock()
    agent.connected = True
    agent.running = True
    agent.needs_registration = False
    agent.cert_store.config_dir = None  # no command keys: unsigned is obeyed
    agent.config.get = Mock(return_value=None)
    agent.handle_registration_success = AsyncMock()
    agent.handle_host_approval = AsyncMock()
    agent.bump_host_not_registered_strike = Mock(return_value=1)
    agent.data_collector._send_software_inventory_update = AsyncMock()
    agent.get_stored_host_id_sync = Mock(return_value=None)
    agent.get_stored_host_token_sync = Mock(return_value=None)
    with patch("src.sysmanage_agent.communication.message_handler.MessageQueueManager"):
        handler = MessageHandler(agent)
    handler.queue_manager = MagicMock()
    handler.queue_manager.is_duplicate_message = Mock(return_value=False)
    handler.queue_inbound_message = AsyncMock()
    handler.send_message = AsyncMock(return_value=True)
    handler._send_command_acknowledgment = AsyncMock()
    handler.inbound_queue_processor_running = True
    handler.express_queue_processor_running = True
    return handler


_HANDLER = _handler()


@given(envelopes)
@example({"message_type": []})
@example({"message_type": {"a": 1}})
@example(["message_type", "command"])
@example("command")
@example({"message_type": "ack", "data": []})
@example({"message_type": "logging_config_update", "data": "x"})
@example({"message_type": "command", "data": ["command_type"]})
@example({"message_type": "command", "data": {"command_type": ["resync_clock"]}})
def test_the_dispatcher_never_raises_and_never_acts_on_a_refusal(envelope):
    handler = _HANDLER
    handler.queue_inbound_message.reset_mock()
    with SideEffects() as guard, LogCapture() as logs:
        exit_loop = run(handler._dispatch_received_message(envelope))
    assert exit_loop in (True, False)
    assert not guard.calls, guard.calls
    kind = envelope.get("message_type") if isinstance(envelope, dict) else None
    known = (
        set(handler._received_message_handlers())
        | set(handler._get_status_confirmation_types())
        | {"error"}
    )
    if not isinstance(kind, str) or kind not in known:
        # Unknown, unhashable or missing type: refused and logged, never queued.
        handler.queue_inbound_message.assert_not_called()
        assert logs.warned()


@given(envelopes)
@example({"message_type": ["command"]})
@example({"message_type": "registration_success", "host_id": ["x"]})
@example({"message_type": "host_approved", "data": 5, "signature": {}})
def test_the_signature_screen_never_raises(envelope):
    agent = _HANDLER.agent
    with SideEffects() as guard:
        verdict = command_guard.screen(agent, envelope, now=1_700_000_000)
    assert verdict.obey in (True, False)
    assert isinstance(verdict.reason, str)
    assert not guard.calls, guard.calls


class _StubAgent:
    """Every handler the processor can route to, as an AsyncMock."""

    def __init__(self):
        self.config = MagicMock()
        self.config.is_script_execution_enabled.return_value = False
        self.config.get.return_value = None
        self.sent = []
        self.backup_ops = self
        self.child_host_ops = self
        self.message_handler = MagicMock()

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        handler = AsyncMock(return_value={"success": True})
        setattr(self, name, handler)
        return handler

    @staticmethod
    def create_message(message_type, data):
        return {"message_type": message_type, "data": data}

    async def send_message(self, message):
        self.sent.append(message)
        return True


def _processor():
    agent = _StubAgent()
    processor = MessageProcessor(agent, logging.getLogger("fuzz.processor"))
    processor._handle_get_capabilities = AsyncMock(return_value={"success": True})
    processor._handle_service_control = AsyncMock(return_value={"success": True})
    processor._handle_get_service_status = AsyncMock(return_value={"success": True})
    processor._check_execution_uuid_processed = AsyncMock(return_value=False)
    processor._store_execution_uuid = AsyncMock()
    processor._send_script_execution_result = AsyncMock()
    return processor, agent


_PROCESSOR, _AGENT = _processor()
_KNOWN = sorted(_PROCESSOR._get_command_handlers())
command_types = st.one_of(
    st.sampled_from(_KNOWN + ["generic_command", "no_such_command"]), json_values
)
commands = st.one_of(
    st.builds(
        lambda kind, parameters, extra: {
            **extra,
            "message_id": "m-1",
            "data": {"command_type": kind, "parameters": parameters},
        },
        command_types,
        st.one_of(json_values, objects_with(["command_type", "parameters"])),
        json_objects,
    ),
    objects_with(["message_id", "data"]),
    json_values,
)


def _awaited_handlers(agent):
    return [
        name
        for name, value in vars(agent).items()
        if isinstance(value, AsyncMock) and value.await_count
    ]


@given(commands)
@example({"data": {"command_type": ["x"]}})
@example({"data": {"command_type": ("a", "b")}})
@example({"data": {"command_type": "no_such_command", "parameters": []}})
@example(
    {"data": {"command_type": "generic_command", "parameters": {"command_type": {}}}}
)
@example(
    {"data": {"command_type": "generic_command",
              "parameters": {"command_type": "generic_command"}}}
)  # fmt: skip
@example(None)
@example([1, 2])
def test_a_command_never_raises_and_only_its_own_handler_runs(message):
    processor, agent = _PROCESSOR, _AGENT
    for value in list(vars(agent).values()):
        if isinstance(value, AsyncMock):
            value.reset_mock()
    agent.sent.clear()
    with SideEffects() as guard, LogCapture() as logs:
        run(processor.handle_command(message))
    assert not guard.calls, guard.calls
    data = message.get("data") if isinstance(message, dict) else None
    data = data if isinstance(data, dict) else {}
    kind = _routed_type(data)
    if kind != "execute_script":
        assert len(agent.sent) == 1
        assert agent.sent[0]["message_type"] == "command_result"
    awaited = _awaited_handlers(agent)
    assert len(awaited) <= 1, awaited
    if kind is None:
        assert not awaited
        assert agent.sent[0]["data"]["success"] is False
        assert logs.warned()


def _routed_type(data):
    """The command type the processor routes to, or None when none."""
    kind, parameters = data.get("command_type"), data.get("parameters")
    for _depth in range(MAX_COMMAND_NESTING + 1):
        if kind != "generic_command":
            break
        parameters = parameters if isinstance(parameters, dict) else {}
        kind, parameters = parameters.get("command_type"), parameters.get("parameters")
    else:
        return None
    return kind if isinstance(kind, str) and kind in _KNOWN else None


@given(st.dictionaries(text, json_values, max_size=4), json_values)
@example({}, None)
@example({}, ["success"])
def test_a_handler_that_returns_junk_is_answered_not_raised(parameters, junk):
    processor, agent = _processor()
    agent.check_updates = AsyncMock(return_value=junk)
    with SideEffects() as guard:
        run(
            processor.handle_command(
                {"data": {"command_type": "check_updates", "parameters": parameters}}
            )
        )
    assert not guard.calls
    assert agent.sent and agent.sent[0]["message_type"] == "command_result"

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``collect_compliance_evidence``: the server's Run scan asks for evidence
now.  beast's sshd was fixed, and Run scan still judged the evidence from
before the fix; the next 5-minute cycle sent the new setting two minutes later
(production, 2026-11-30)."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.sysmanage_agent.communication.data_collector_senders import (
    DataCollectorSendersMixin,
)
from src.sysmanage_agent.communication.message_handler_queue import is_express
from src.sysmanage_agent.core.agent_delegators import MiscDelegator
from src.sysmanage_agent.core.agent_utils import MessageProcessor
from src.sysmanage_agent.core.capabilities import CAPABILITY_GROUPS

COMMAND = "collect_compliance_evidence"
COLLECT = (
    "src.sysmanage_agent.communication.data_collector_senders."
    "collect_compliance_evidence"
)


class _Senders(DataCollectorSendersMixin):
    def __init__(self, approved=True, sent=True):
        self.agent = MagicMock()
        approval = MagicMock(host_id="h-1") if approved else None
        self.agent.registration_manager.get_host_approval_from_db.return_value = (
            approval
        )
        self.agent.create_message.side_effect = lambda kind, data: {
            "message_type": kind, "data": data,
        }  # fmt: skip
        self.agent.send_message = AsyncMock(return_value=sent)
        self.logger = MagicMock()


def _send(senders, payload):
    with patch(COLLECT, return_value=payload):
        return asyncio.run(senders.send_compliance_evidence())


def test_evidence_is_sent_with_the_host_id():
    senders = _Senders()
    assert _send(senders, {"sections": {"ssh_config": {}}}) == "sent"
    message = senders.agent.send_message.call_args.args[0]
    assert message["message_type"] == "compliance_evidence_update"
    assert message["data"]["host_id"] == "h-1"


@pytest.mark.parametrize(
    "senders,payload,outcome",
    [
        (_Senders(approved=False), {}, "not_approved"),
        (_Senders(), None, "not_collected"),
        (_Senders(sent=False), {"sections": {}}, "not_sent"),
    ],
)
def test_what_did_not_happen_is_said(senders, payload, outcome):
    assert _send(senders, payload) == outcome


@pytest.mark.parametrize(
    "outcome,success",
    [
        ("sent", True),
        ("not_collected", True),
        ("not_sent", False),
        ("not_approved", False),
    ],
)
def test_the_command_reports_the_outcome(outcome, success):
    delegator = MiscDelegator.__new__(MiscDelegator)
    delegator.data_collector = MagicMock()
    delegator.data_collector.send_compliance_evidence = AsyncMock(return_value=outcome)
    answer = asyncio.run(delegator.collect_compliance_evidence({}))
    assert answer == {"success": success, "evidence": outcome}


def test_the_command_is_routed_advertised_and_express():
    processor = MessageProcessor(MagicMock(), MagicMock())
    assert COMMAND in processor.get_command_handlers()
    assert any(COMMAND in commands for commands in CAPABILITY_GROUPS.values())
    # A Run scan waits on it: it must never queue behind a long command.
    assert is_express({"data": {"command_type": COMMAND}})

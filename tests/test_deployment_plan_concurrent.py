# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""An express plan (a canceled clone's teardown) runs beside a long one (the
clone's install, 2026-12-04): each plan journals its subprocess under its
OWN message id, never the other's."""

import asyncio
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.operations.generic_deployment import GenericDeployment


@pytest.mark.asyncio
async def test_two_plans_at_once_journal_their_own_ids():
    agent = Mock()
    agent.send_message = AsyncMock()
    deployment = GenericDeployment(agent)
    long_started, teardown_done = asyncio.Event(), asyncio.Event()
    journaled = []

    async def _spawn(*argv, **_kwargs):
        proc = AsyncMock()
        proc.returncode = 0
        proc.pid = 4242

        async def _communicate():
            if argv[-1] == "install":
                long_started.set()
                await teardown_done.wait()
            return b"", b""

        proc.communicate = _communicate
        proc.kill = Mock()
        proc.wait = AsyncMock()
        return proc

    def _write(message_id, **_kwargs):
        journaled.append(message_id)

    async def _teardown():
        await long_started.wait()
        await deployment.apply_deployment_plan(
            {"plan": {"commands": [{"argv": ["teardown"]}]}, "_message_id": "short"}
        )
        teardown_done.set()

    with patch("asyncio.create_subprocess_exec", new=_spawn), patch(
        "src.sysmanage_agent.operations.inflight_journal.journal_write", new=_write
    ), patch("src.sysmanage_agent.operations.inflight_journal.journal_set_pid"), patch(
        "src.sysmanage_agent.operations.inflight_journal.journal_clear"
    ):
        await asyncio.gather(
            deployment.apply_deployment_plan(
                {
                    "plan": {"commands": [{"argv": ["install"]}, {"argv": ["start"]}]},
                    "_message_id": "long",
                }
            ),
            _teardown(),
        )
    # The long plan's next step, after the express one ended, is still its own.
    assert journaled == ["long", "short", "long"]

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A deployment plan's lists and command timeouts are bounded before any
phase runs, so a bad plan never half-applies (ROADMAP 28.2)."""

from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.operations.generic_deployment import GenericDeployment


def _deployment():
    agent = Mock()
    agent.config.is_script_execution_enabled.return_value = True
    agent.config.is_script_approval_required.return_value = False
    return GenericDeployment(agent)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "plan",
    [
        {"files": [{"path": "/x", "content": ""}],
         "commands": [{"argv": ["true"], "timeout": "soon"}]},
        {"files": [{"path": "/x", "content": ""}],
         "commands": [{"argv": ["true"]}] * 1001},
        {"commands": "rm -rf /"},
    ],
)  # fmt: skip
async def test_a_bad_plan_runs_no_phase(plan):
    deployment = _deployment()
    with patch.object(deployment, "deploy_files", AsyncMock()) as deploy, patch.object(
        deployment, "_apply_plan_commands", AsyncMock()
    ) as run:
        result = await deployment.apply_deployment_plan({"plan": plan})
    assert result["success"] is False
    deploy.assert_not_called()
    run.assert_not_called()

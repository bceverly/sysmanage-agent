# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""script_execution.enabled is enforced by the agent on every path that runs
server-supplied code, not only reported to the server (ROADMAP 28.2)."""

# pylint: disable=protected-access

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest

from src.sysmanage_agent.core.agent_utils import MessageProcessor
from src.sysmanage_agent.operations import script_approval
from src.sysmanage_agent.operations.custom_metrics_operations import (
    CustomMetricsOperations,
)
from src.sysmanage_agent.operations.generic_deployment import GenericDeployment
from src.sysmanage_agent.operations.script_operations import ScriptOperations

OFF = "turned off"


def _agent(enabled):
    agent = MagicMock()
    agent.running = True
    agent.config.is_script_execution_enabled.return_value = enabled
    agent.config.is_script_approval_required.return_value = False
    agent.config.get_max_script_timeout.return_value = 600
    agent.execute_shell_command = AsyncMock(return_value={"success": True})
    agent.apply_deployment_plan = AsyncMock(return_value={"success": True})
    agent.send_message = AsyncMock()
    agent.create_message = Mock(return_value={})
    return agent


@pytest.mark.parametrize(
    "value,expected",
    [
        (True, True),
        ("true", True),
        ("yes", True),
        (False, False),
        ("false", False),
        (None, False),
        (1, False),
    ],
)
def test_only_a_real_yes_turns_scripts_on(value, expected):
    assert script_approval.scripts_enabled(_agent(value)) is expected


def test_no_configuration_means_scripts_are_off():
    assert script_approval.scripts_enabled(SimpleNamespace()) is False


def test_an_approved_script_is_still_refused_when_scripts_are_off():
    refused = script_approval.check_script(_agent(False), {"approval_id": "a1"})
    assert refused["success"] is False
    assert OFF in refused["error"]


def test_a_script_plan_is_refused_when_scripts_are_off():
    plan = {"kind": "script", "approval_id": "a1", "commands": []}
    refused = script_approval.check_plan(_agent(False), {"plan": plan})
    assert refused["success"] is False
    assert OFF in refused["error"]


def test_a_plan_that_is_not_a_script_is_not_held():
    assert script_approval.check_plan(_agent(False), {"plan": {"packages": []}}) is None


@pytest.mark.asyncio
async def test_execute_script_is_refused_when_scripts_are_off():
    agent = _agent(False)
    result = await ScriptOperations(agent).execute_script({"script_content": "id"})
    assert result["success"] is False
    assert OFF in result["error"]
    agent.apply_deployment_plan.assert_not_called()


@pytest.mark.asyncio
async def test_the_execute_shell_command_is_refused_when_scripts_are_off():
    agent = _agent(False)
    processor = MessageProcessor(agent, Mock())
    handler = processor._get_command_handlers()["execute_shell"]
    result = await handler({"command": "id"})
    assert result["success"] is False
    assert OFF in result["error"]
    agent.execute_shell_command.assert_not_called()


@pytest.mark.asyncio
async def test_the_execute_shell_command_runs_when_scripts_are_on():
    agent = _agent(True)
    processor = MessageProcessor(agent, Mock())
    handler = processor._get_command_handlers()["execute_shell"]
    assert (await handler({"command": "id"}))["success"] is True
    agent.execute_shell_command.assert_awaited_once_with({"command": "id"})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "steps",
    [
        [{"type": "shell", "command": "id"}],
        [{"type": "wait_condition", "command": "id", "match": "x"}],
        [{"command": "id"}],  # no type defaults to shell
        [{"type": "deploy_file", "path": "/x", "content": ""}, {"command": "id"}],
    ],
)
async def test_a_command_sequence_that_runs_commands_is_refused(steps):
    agent = _agent(False)
    deployment = GenericDeployment(agent)
    with patch.object(deployment, "_deploy_single_file", AsyncMock()) as deploy:
        result = await deployment.execute_command_sequence({"steps": steps})
    assert result["success"] is False
    assert OFF in result["error"]
    agent.execute_shell_command.assert_not_called()
    deploy.assert_not_called()  # nothing half-applied


@pytest.mark.asyncio
async def test_a_file_only_sequence_still_runs_when_scripts_are_off():
    agent = _agent(False)
    deployment = GenericDeployment(agent)
    ok = AsyncMock(return_value={"success": True})
    with patch.object(deployment, "_deploy_single_file", ok):
        result = await deployment.execute_command_sequence(
            {"steps": [{"type": "deploy_file", "path": "/x", "content": ""}]}
        )
    assert result["success"] is True


METRIC = {"id": "m1", "script": "echo 1", "interpreter": "sh", "cadence_seconds": 60}


@pytest.mark.asyncio
async def test_custom_metrics_are_not_stored_when_scripts_are_off():
    ops = CustomMetricsOperations(_agent(False))
    ops._metrics = {"old": {"metric_id": "old"}}
    with patch.object(ops, "_persist_metrics") as persist:
        result = await ops.sync_custom_metrics({"metrics": [METRIC]})
    assert result["success"] is False
    assert OFF in result["error"]
    assert not ops._metrics
    persist.assert_called_once_with({})  # the stored set is wiped


@pytest.mark.asyncio
async def test_an_empty_metric_sync_succeeds_when_scripts_are_off():
    ops = CustomMetricsOperations(_agent(False))
    with patch.object(ops, "_persist_metrics"):
        result = await ops.sync_custom_metrics({"metrics": []})
    assert result == {"success": True, "metric_count": 0, "skipped": 0}


def test_stored_metrics_are_not_loaded_when_scripts_are_off():
    ops = CustomMetricsOperations(_agent(False))
    with patch(
        "src.sysmanage_agent.operations.custom_metrics_operations."
        "get_database_manager"
    ) as dbm, patch.object(ops, "_persist_metrics") as persist:
        assert ops.load_persisted_metrics() == 0
    dbm.assert_not_called()
    persist.assert_called_once_with({})
    assert not ops._metrics


@pytest.mark.asyncio
async def test_a_due_metric_does_not_run_once_scripts_are_off():
    agent = _agent(False)
    ops = CustomMetricsOperations(agent)
    ops._metrics = {
        "m1": {
            "metric_id": "m1",
            "name": "m1",
            "script": "echo 1",
            "interpreter": "sh",
            "cadence_seconds": 60,
        }
    }
    ops._last_run = {"m1": None}
    with patch.object(ops, "_run_metric", AsyncMock()) as run, patch.object(
        ops, "_persist_metrics"
    ):
        await ops._tick()
    run.assert_not_called()
    agent.send_message.assert_not_called()
    assert not ops._metrics


@pytest.mark.asyncio
async def test_execute_shell_is_held_on_a_host_that_requires_approval():
    agent = _agent(True)
    agent.config.is_script_approval_required.return_value = True
    processor = MessageProcessor(agent, Mock())
    handler = processor._get_command_handlers()["execute_shell"]
    result = await handler({"command": "id"})
    assert result["success"] is False
    assert "requires approval" in result["error"]
    agent.execute_shell_command.assert_not_called()


@pytest.mark.asyncio
async def test_custom_metrics_are_held_on_a_host_that_requires_approval():
    agent = _agent(True)
    agent.config.is_script_approval_required.return_value = True
    ops = CustomMetricsOperations(agent)
    with patch.object(ops, "_persist_metrics") as persist:
        result = await ops.sync_custom_metrics({"metrics": [METRIC]})
    assert result["success"] is False
    assert "requires approval" in result["error"]
    persist.assert_called_once_with({})

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""restate's and restate-proxy's versions for the server (2026-12-04): on
every heartbeat and on Request Host Data, so the Backups pages follow an
upgrade without the host being reconfigured."""

from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.backup import restate_probe
from src.sysmanage_agent.operations.system_control import SystemControl


def test_both_versions_when_both_are_installed():
    assert restate_probe.tool_versions(
        restate=lambda: {"version": "4.1.0.5", "job_keys": []},
        proxy=lambda: {"version": "4.1.0.5", "grant_keys": []},
    ) == {"restate": "4.1.0.5", "restate_proxy": "4.1.0.5"}


def test_none_for_what_is_not_installed():
    assert restate_probe.tool_versions(restate=lambda: None, proxy=lambda: None) == {
        "restate": None,
        "restate_proxy": None,
    }


def test_a_feature_object_without_a_version_says_none():
    assert restate_probe.tool_versions(restate=lambda: {}, proxy=lambda: None) == {
        "restate": None,
        "restate_proxy": None,
    }


def test_restate_is_asked_through_the_cached_probe():
    with (
        patch.object(restate_probe, "locate", return_value="/usr/sbin/restate"),
        patch.object(
            restate_probe, "features", return_value={"version": "4.1.0.4"}
        ) as features,
        patch.object(restate_probe, "proxy_features", return_value=None),
    ):
        assert restate_probe.tool_versions()["restate"] == "4.1.0.4"
    features.assert_called_once_with("/usr/sbin/restate")


def test_no_restate_on_the_host_asks_nothing():
    with (
        patch.object(restate_probe, "locate", return_value=None),
        patch.object(restate_probe, "features") as features,
        patch.object(restate_probe, "proxy_features", return_value=None),
    ):
        assert restate_probe.tool_versions()["restate"] is None
    features.assert_not_called()


def _agent():
    agent = Mock()
    agent.update_os_version = AsyncMock()
    agent.update_hardware = AsyncMock()
    agent.data_collector._send_graylog_status_update = AsyncMock()
    agent.message_handler.create_heartbeat_message = Mock(
        return_value={"message_type": "heartbeat"}
    )
    agent.message_handler.send_message = AsyncMock(return_value=True)
    return agent


def _quiet(control):
    """The antivirus collectors are not what these tests are about."""
    return (
        patch.object(control, "_send_antivirus_status_update", new=AsyncMock()),
        patch.object(
            control, "_send_commercial_antivirus_status_update", new=AsyncMock()
        ),
        patch(
            "src.sysmanage_agent.operations.system_control.AntivirusCollector",
            return_value=Mock(collect_antivirus_status=Mock(return_value={})),
        ),
        patch(
            "src.sysmanage_agent.operations.system_control.CommercialAntivirusCollector",
            return_value=Mock(
                collect_commercial_antivirus_products=Mock(return_value=[])
            ),
        ),
    )


@pytest.mark.asyncio
async def test_request_host_data_sends_a_heartbeat():
    agent = _agent()
    control = SystemControl(agent)
    first, second, third, fourth = _quiet(control)
    with first, second, third, fourth:
        result = await control.get_detailed_system_info()
    assert result["success"] is True
    agent.message_handler.send_message.assert_awaited_once_with(
        {"message_type": "heartbeat"}
    )


@pytest.mark.asyncio
async def test_a_heartbeat_that_cannot_be_sent_does_not_fail_the_request():
    agent = _agent()
    agent.message_handler.send_message = AsyncMock(side_effect=OSError("down"))
    control = SystemControl(agent)
    first, second, third, fourth = _quiet(control)
    with first, second, third, fourth:
        result = await control.get_detailed_system_info()
    assert result["success"] is True

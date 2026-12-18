# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""SystemControl.restart_service with no message processor to hand it to
(ROADMAP 28.2): the argv core/service_manager builds -- a validated name,
``--`` before a systemd unit -- never ``systemctl restart <name>`` through
the shell."""

from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.operations.system_control import SystemControl


@pytest.fixture
def system_control():
    """A SystemControl whose agent has no coroutine service-control action."""
    return SystemControl(Mock())


class TestRestartService:
    """Tests for restart_service method."""

    @staticmethod
    def _systemd(returncode=0, stderr=""):
        result = Mock(returncode=returncode, stdout="", stderr=stderr)
        runner = AsyncMock(return_value=result)
        return (
            patch(
                "src.sysmanage_agent.core.service_manager.detect_manager",
                return_value=("systemd", "/usr/bin/systemctl"),
            ),
            patch(
                "src.sysmanage_agent.operations.system_control.run_command_async",
                runner,
            ),
            patch(
                "src.sysmanage_agent.operations.system_control.escalate_service_cmd",
                lambda argv: ["sudo", "-n", *argv],
            ),
            runner,
        )

    @pytest.mark.asyncio
    async def test_restart_service_success(self, system_control):
        """The fallback runs systemctl as an argv with ``--``, never a shell."""
        detect, run, escalate, runner = self._systemd()
        with (
            detect,
            run,
            escalate,
            patch.object(
                system_control, "execute_shell_command", new_callable=AsyncMock
            ) as mock_exec,
        ):
            result = await system_control.restart_service({"service_name": "nginx"})

        assert result["success"] is True
        mock_exec.assert_not_called()
        runner.assert_awaited_once()
        assert runner.call_args[0][0] == [
            "sudo", "-n", "/usr/bin/systemctl", "restart", "--", "nginx",
        ]  # fmt: skip

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "name", ["nginx; reboot", "--now", "-H evil", "a b", "../x", "$(id)"]
    )
    async def test_restart_service_refuses_an_unsafe_name(self, system_control, name):
        """ROADMAP 28.2: the fallback used to build ``systemctl restart <name>``
        through the shell with no name check and no ``--``."""
        detect, run, escalate, runner = self._systemd()
        with (
            detect,
            run,
            escalate,
            patch.object(
                system_control, "execute_shell_command", new_callable=AsyncMock
            ) as mock_exec,
        ):
            result = await system_control.restart_service({"service_name": name})

        assert result == {"success": False, "error": "Invalid service name"}
        mock_exec.assert_not_called()
        runner.assert_not_called()

    @pytest.mark.asyncio
    async def test_restart_service_reports_the_tool_failure(self, system_control):
        detect, run, escalate, _runner = self._systemd(
            1, "Unit nginx.service not found."
        )
        with detect, run, escalate:
            result = await system_control.restart_service({"service_name": "nginx"})
        assert result == {"success": False, "error": "Unit nginx.service not found."}

    @pytest.mark.asyncio
    async def test_restart_service_with_no_service_manager(self, system_control):
        with patch(
            "src.sysmanage_agent.core.service_manager.detect_manager",
            return_value=None,
        ):
            result = await system_control.restart_service({"service_name": "nginx"})
        assert result["success"] is False

    @pytest.mark.asyncio
    async def test_restart_service_no_service_name(self, system_control):
        """Test service restart without service name."""
        result = await system_control.restart_service({})

        assert result["success"] is False
        assert "No service name specified" in result["error"]

    @pytest.mark.asyncio
    async def test_restart_service_exception(self, system_control):
        """Test service restart with exception."""
        with patch(
            "src.sysmanage_agent.core.service_manager.detect_manager",
            side_effect=Exception("test error"),
        ):
            result = await system_control.restart_service({"service_name": "nginx"})

        assert result["success"] is False
        assert "test error" in result["error"]

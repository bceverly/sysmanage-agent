# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Two unprivileged-agent failures seen on beast (2026-10-16):

* antivirus plan service steps ran ``systemctl enable/start`` without sudo,
  so polkit refused them ("requires interactive authentication");
* ``pro enable livepatch`` on an already-enabled host exits 1 and prints
  "... already enabled - nothing to do." on STDOUT, so the agent logged
  "Failed to enable Ubuntu Pro service livepatch: " with an empty reason.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.sysmanage_agent.core import agent_privileges
from src.sysmanage_agent.operations import elevated_argv, ubuntu_pro_operations
from src.sysmanage_agent.operations.ubuntu_pro_operations import (
    UbuntuProOperations,
    _already_in_state,
    _pro_output,
)

SYSTEMCTL = ["/usr/bin/systemctl", "enable", "clamav-daemon"]


class TestServiceEscalation:
    @pytest.mark.usefixtures("unprivileged_sudo")
    def test_unprivileged_systemctl_goes_through_sudo(self):
        with patch.object(
            agent_privileges.os, "geteuid", return_value=999, create=True
        ):
            assert (
                agent_privileges.escalate_service_cmd(SYSTEMCTL)
                == ["sudo", "-n"] + SYSTEMCTL
            )

    def test_root_runs_it_directly(self):
        with patch.object(agent_privileges.os, "geteuid", return_value=0, create=True):
            assert agent_privileges.escalate_service_cmd(SYSTEMCTL) == SYSTEMCTL

    def test_windows_sc_is_never_prefixed(self):
        cmd = [r"C:\Windows\System32\sc.exe", "start", "svc"]
        with patch.object(
            agent_privileges.os, "geteuid", return_value=999, create=True
        ):
            assert agent_privileges.escalate_service_cmd(cmd) == cmd

    @pytest.mark.usefixtures("unprivileged_sudo")
    @pytest.mark.asyncio
    async def test_the_service_control_path_uses_it(self):
        from src.sysmanage_agent.core import agent_utils

        processor = agent_utils.MessageProcessor.__new__(agent_utils.MessageProcessor)
        processor.logger = MagicMock()
        ran = {}

        async def fake_run(cmd, timeout):
            ran["cmd"] = cmd
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch.object(
            agent_utils.bsd_service_control, "bsd_system", return_value=None
        ), patch.object(
            agent_utils.MessageProcessor,
            "_build_service_control_cmd",
            return_value=list(SYSTEMCTL),
        ), patch.object(
            agent_utils, "run_command_async", side_effect=fake_run
        ), patch.object(
            agent_privileges.os, "geteuid", return_value=999, create=True
        ):
            result = await processor._process_service_control_action(
                "enable", "clamav-daemon"
            )
        assert result["success"] is True
        assert ran["cmd"][:2] == ["sudo", "-n"]


def _shell(success, stdout="", stderr=""):
    return {"success": success, "result": {"stdout": stdout, "stderr": stderr}}


ALREADY = (
    "One moment, checking your subscription first\n"
    "Livepatch is already enabled - nothing to do.\n"
    "See: sudo pro status\nCould not enable Livepatch.\n"
)


class TestProOutcome:
    def test_already_enabled_is_the_requested_state(self):
        assert _already_in_state(_shell(False, stdout=ALREADY))

    def test_a_real_failure_is_not(self):
        assert not _already_in_state(
            _shell(False, stdout="This machine is not attached")
        )

    def test_the_reason_falls_back_to_stdout(self):
        assert _pro_output(_shell(False, stdout="not attached")) == "not attached"
        assert _pro_output(_shell(False, stdout="x", stderr="boom")) == "boom"

    @pytest.mark.usefixtures("unprivileged_sudo")
    @pytest.mark.asyncio
    async def test_enable_reports_success_and_escalates_noninteractively(self):
        ops = UbuntuProOperations(MagicMock())
        ops._send_os_update_after_pro_change = AsyncMock()
        ran = {}

        async def fake_run(cmd, timeout):
            ran["cmd"] = cmd
            return SimpleNamespace(returncode=1, stdout=ALREADY, stderr="")

        with patch.object(elevated_argv, "run_command_async", side_effect=fake_run):
            result = await ops.ubuntu_pro_enable_service({"service": "livepatch"})
        assert result["success"] is True
        assert ran["cmd"] == [
            "sudo", "-n", "pro", "enable", "--assume-yes", "livepatch"
        ]  # fmt: skip

    @pytest.mark.asyncio
    async def test_a_failure_carries_what_pro_said(self):
        with patch.object(
            ubuntu_pro_operations,
            "run_pro",
            new_callable=AsyncMock,
            return_value=_shell(
                False, stdout="This machine is not attached to a Pro subscription."
            ),
        ):
            result = await UbuntuProOperations(MagicMock()).ubuntu_pro_enable_service(
                {"service": "livepatch"}
            )
        assert result["success"] is False
        assert "not attached" in result["error"]


class TestProArgumentInjection:
    """28.2: the token and service name went into ``pro ... {value}`` run
    through /bin/sh as root; ``tok; id`` ran ``id``.  Now an argv, and the
    values are checked first."""

    @pytest.mark.parametrize(
        "token",
        ["tok; id", "tok $(id)", "-h", "--attach-config=/etc/x", "a b", "", "t`id`"],
    )
    @pytest.mark.asyncio
    async def test_a_bad_token_never_runs_pro(self, token):
        run = AsyncMock()
        with patch.object(ubuntu_pro_operations, "run_pro", run):
            result = await UbuntuProOperations(MagicMock()).ubuntu_pro_attach(
                {"token": token}
            )
        assert result["success"] is False
        run.assert_not_called()

    @pytest.mark.parametrize(
        "service", ["esm-infra; id", "-h", "--format=json", "esm-infra esm-apps", "x"]
    )
    @pytest.mark.parametrize("verb", ["enable", "disable"])
    @pytest.mark.asyncio
    async def test_an_unknown_service_never_runs_pro(self, service, verb):
        run = AsyncMock()
        ops = UbuntuProOperations(MagicMock())
        with patch.object(ubuntu_pro_operations, "run_pro", run):
            result = await getattr(ops, f"ubuntu_pro_{verb}_service")(
                {"service": service}
            )
        assert result["success"] is False
        run.assert_not_called()

    @pytest.mark.asyncio
    async def test_attach_runs_an_argv_not_a_shell(self):
        ran = []

        async def fake_run(cmd, timeout):
            ran.append(cmd)
            return SimpleNamespace(returncode=0, stdout="ok", stderr="")

        ops = UbuntuProOperations(MagicMock())
        ops._send_os_update_after_pro_change = AsyncMock()
        ops._in_container = AsyncMock(return_value=True)
        with patch.object(
            elevated_argv, "run_command_async", side_effect=fake_run
        ), patch.object(agent_privileges, "is_root", return_value=True):
            result = await ops.ubuntu_pro_attach({"token": "C1abcDEF234"})
        assert result["success"] is True
        assert ran[0][:4] == ["pro", "attach", "--no-auto-enable", "--attach-config"]
        assert len(ran[0]) == 5
        assert "C1abcDEF234" not in ran[0]
        assert all(isinstance(cmd, list) for cmd in ran)

    @pytest.mark.asyncio
    async def test_a_timeout_is_a_failure_not_an_exception(self):
        with patch.object(
            elevated_argv,
            "run_command_async",
            side_effect=asyncio.TimeoutError(),
        ):
            result = await ubuntu_pro_operations.run_pro(["detach"], timeout=5)
        assert result["success"] is False
        assert result["result"]["exit_code"] == -1

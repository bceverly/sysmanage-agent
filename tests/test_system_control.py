# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Tests for system control operations module.
Tests shell execution, reboot, shutdown, and system update operations.
"""

# pylint: disable=redefined-outer-name,protected-access
# pylint: disable=missing-class-docstring,missing-function-docstring,unused-argument

import tempfile
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.operations.system_control import SystemControl

TMP = tempfile.gettempdir()


class _Reader:  # pylint: disable=too-few-public-methods
    """A stream that yields ``data`` (the agent reads output in chunks)."""

    def __init__(self, data):
        self.data = data

    async def read(self, size):
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


def _streams(process, out, err):
    """Give a mock process stdout/stderr streams holding ``out``/``err``."""
    process.stdout = _Reader(out)
    process.stderr = _Reader(err)
    process.wait = AsyncMock(return_value=process.returncode)


@pytest.fixture
def mock_agent():
    """Create a mock agent instance."""
    agent = Mock()
    agent.registration = Mock()
    agent.registration.get_system_info = Mock(
        return_value={
            "hostname": "test-host",
            "platform": "Linux",
        }
    )
    agent.config = Mock()
    agent.config.is_script_execution_enabled = Mock(return_value=True)
    agent.config.get_allowed_shells = Mock(return_value=["bash", "sh"])
    agent.create_message = Mock(return_value={"message_type": "test"})
    agent.send_message = AsyncMock()
    agent.update_os_version = AsyncMock()
    agent.update_hardware = AsyncMock()
    agent.data_collector = Mock()
    agent.data_collector._send_graylog_status_update = AsyncMock()
    return agent


@pytest.fixture
def system_control(mock_agent):
    """Create a SystemControl instance for testing."""
    return SystemControl(mock_agent)


class TestSystemControlInit:
    """Tests for SystemControl initialization."""

    def test_init_sets_agent_instance(self, mock_agent):
        """Test that __init__ sets agent_instance."""
        control = SystemControl(mock_agent)
        assert control.agent_instance == mock_agent

    def test_init_creates_logger(self, mock_agent):
        """Test that __init__ creates logger."""
        control = SystemControl(mock_agent)
        assert control.logger is not None


class TestExecuteShellCommand:
    """Tests for execute_shell_command method."""

    @pytest.mark.asyncio
    async def test_execute_shell_command_success(self, system_control):
        """Test successful shell command execution."""
        mock_process = Mock()
        mock_process.returncode = 0
        _streams(mock_process, b"hello\n", b"")

        with patch("asyncio.create_subprocess_shell", return_value=mock_process):
            result = await system_control.execute_shell_command(
                {"command": "echo hello"}
            )

        assert result["success"] is True
        assert result["result"]["stdout"] == "hello\n"
        assert result["result"]["stderr"] == ""
        assert result["exit_code"] == 0

    @pytest.mark.asyncio
    async def test_execute_shell_command_failure(self, system_control):
        """Test failed shell command execution."""
        mock_process = Mock()
        mock_process.returncode = 1
        _streams(mock_process, b"", b"error\n")

        with patch("asyncio.create_subprocess_shell", return_value=mock_process):
            result = await system_control.execute_shell_command({"command": "false"})

        assert result["success"] is False
        assert result["exit_code"] == 1

    @pytest.mark.asyncio
    async def test_execute_shell_command_no_command(self, system_control):
        """Test shell command execution without command."""
        result = await system_control.execute_shell_command({})

        assert result["success"] is False
        assert "No command specified" in result["error"]

    @pytest.mark.asyncio
    async def test_execute_shell_command_with_working_dir(self, system_control):
        """Test shell command execution with working directory."""
        mock_process = Mock()
        mock_process.returncode = 0
        _streams(mock_process, b"output\n", b"")

        with patch(
            "asyncio.create_subprocess_shell", return_value=mock_process
        ) as mock_subprocess:
            result = await system_control.execute_shell_command(
                {"command": "pwd", "working_directory": TMP}
            )

        mock_subprocess.assert_called_once()
        call_kwargs = mock_subprocess.call_args[1]
        assert call_kwargs["cwd"] == TMP
        assert result["success"] is True

    @pytest.mark.asyncio
    async def test_execute_shell_command_exception(self, system_control):
        """Test shell command execution with exception."""
        with patch(
            "asyncio.create_subprocess_shell", side_effect=Exception("test error")
        ):
            result = await system_control.execute_shell_command(
                {"command": "echo hello"}
            )

        assert result["success"] is False
        assert "test error" in result["error"]


class TestGetDetailedSystemInfo:
    """Tests for get_detailed_system_info method."""

    @pytest.mark.asyncio
    async def test_get_detailed_system_info_success(self, system_control, mock_agent):
        """Test successful system info retrieval."""
        with patch.object(
            system_control, "_send_antivirus_status_update", new_callable=AsyncMock
        ):
            with patch.object(
                system_control,
                "_send_commercial_antivirus_status_update",
                new_callable=AsyncMock,
            ):
                with patch(
                    "src.sysmanage_agent.operations.system_control.AntivirusCollector"
                ) as mock_av:
                    mock_av_instance = Mock()
                    mock_av_instance.collect_antivirus_status = Mock(
                        return_value={
                            "software_name": "ClamAV",
                            "enabled": True,
                        }
                    )
                    mock_av.return_value = mock_av_instance

                    with patch(
                        "src.sysmanage_agent.operations.system_control.CommercialAntivirusCollector"
                    ) as mock_cav:
                        mock_cav_instance = Mock()
                        mock_cav_instance.collect_commercial_antivirus_status = Mock(
                            return_value=None
                        )
                        mock_cav.return_value = mock_cav_instance

                        result = await system_control.get_detailed_system_info()

        assert result["success"] is True
        mock_agent.update_os_version.assert_called_once()
        mock_agent.update_hardware.assert_called_once()

    @pytest.mark.asyncio
    async def test_get_detailed_system_info_exception(self, system_control, mock_agent):
        """Test system info retrieval with exception."""
        mock_agent.update_os_version.side_effect = Exception("test error")

        result = await system_control.get_detailed_system_info()

        assert result["success"] is False
        assert "test error" in result["error"]


class TestUpdateSystem:
    """Tests for update_system method (operations/system_update, GAP-A2)."""

    @pytest.mark.asyncio
    async def test_update_system_success(self, system_control):
        """Every routine update goes to apply_updates; held, release and
        firmware entries do not."""
        system_control.agent_instance.apply_updates = AsyncMock(
            return_value={"success": True}
        )
        updates = [
            {"package_name": "curl", "package_manager": "apt"},
            {"package_name": "nginx", "package_manager": "apt", "held": True},
            {"package_name": "Ubuntu Release Upgrade",
             "package_manager": "ubuntu-release", "is_release_upgrade": True},
            {"package_name": "BIOS", "package_manager": "fwupd", "device_id": "x"},
            {"package_name": "Microsoft.Edge", "package_manager": "winget",
             "bundle_id": "Microsoft.Edge"},
        ]  # fmt: skip
        with patch(
            "src.sysmanage_agent.operations.system_control.UpdateDetector"
        ) as mock_detector:
            mock_detector.return_value.get_available_updates = Mock(
                return_value={"available_updates": updates}
            )
            result = await system_control.update_system()

        assert result["success"] is True
        sent = system_control.agent_instance.apply_updates.await_args[0][0]
        assert sent == {
            "packages": [
                {"package_name": "curl", "package_manager": "apt"},
                {"package_name": "Microsoft.Edge", "package_manager": "winget",
                 "bundle_id": "Microsoft.Edge"},
            ]
        }  # fmt: skip

    @pytest.mark.asyncio
    async def test_update_system_nothing_to_do(self, system_control):
        system_control.agent_instance.apply_updates = AsyncMock()
        with patch(
            "src.sysmanage_agent.operations.system_control.UpdateDetector"
        ) as mock_detector:
            mock_detector.return_value.get_available_updates = Mock(
                return_value={"available_updates": []}
            )
            result = await system_control.update_system()
        assert result["success"] is True
        system_control.agent_instance.apply_updates.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_update_system_scan_error(self, system_control):
        with patch(
            "src.sysmanage_agent.operations.system_control.UpdateDetector"
        ) as mock_detector:
            mock_detector.return_value.get_available_updates = Mock(
                return_value={"available_updates": [], "error": "Unsupported platform"}
            )
            result = await system_control.update_system()
        assert result["success"] is False
        assert "Unsupported platform" in result["error"]

    @pytest.mark.asyncio
    async def test_update_system_failure(self, system_control):
        """Test failed system update."""
        with patch(
            "src.sysmanage_agent.operations.system_control.UpdateDetector"
        ) as mock_detector:
            mock_detector.return_value.get_available_updates = Mock(
                side_effect=Exception("update failed")
            )
            result = await system_control.update_system()

        assert result["success"] is False
        assert "update failed" in result["error"]


class TestRebootSystem:
    """Tests for reboot_system method."""

    @pytest.fixture(autouse=True)
    def ready(self, system_control):
        """The host is ready to reboot unless a test says otherwise (the
        pre-reboot step itself: tests/test_boot_safety.py)."""
        with patch.object(
            system_control, "_ready_to_reboot", new_callable=AsyncMock
        ) as mock_ready:
            mock_ready.return_value = {
                "ok": True, "reason": None, "repaired": False, "output": "",
            }  # fmt: skip
            yield mock_ready

    @pytest.mark.asyncio
    async def test_a_host_that_would_not_boot_is_not_rebooted(
        self, system_control, ready
    ):
        """2026-11-19: a half-configured kernel -- the reboot is refused with
        the reason, and nothing is scheduled."""
        ready.return_value = {
            "ok": False, "reason": "Not safe to reboot: linux-image-x",
            "repaired": True, "output": "$ dpkg --configure -a",
        }  # fmt: skip
        with patch("platform.system", return_value="Linux"):
            with patch.object(
                system_control, "execute_shell_command", new_callable=AsyncMock
            ) as mock_exec:
                result = await system_control.reboot_system()
        assert result["success"] is False
        assert result["reboot_refused"] is True
        assert "linux-image-x" in result["error"]
        mock_exec.assert_not_called()

    @pytest.mark.asyncio
    async def test_windows_skips_the_package_check(self, system_control, ready):
        with patch("platform.system", return_value="Windows"):
            with patch.object(
                system_control, "execute_shell_command", new_callable=AsyncMock
            ) as mock_exec:
                mock_exec.return_value = {"success": True}
                await system_control.reboot_system()
        ready.assert_not_called()

    @pytest.mark.asyncio
    async def test_reboot_system_linux_success(self, system_control):
        """Test successful Linux reboot."""
        # shutdown on the PATH, whatever the CI host has (FreeBSD CI, 2026-12-19).
        with (
            patch("platform.system", return_value="Linux"),
            patch("shutil.which", side_effect=lambda name: f"/sbin/{name}"),
        ):
            with patch.object(
                system_control, "execute_shell_command", new_callable=AsyncMock
            ) as mock_exec:
                mock_exec.return_value = {"success": True}

                result = await system_control.reboot_system()

        assert result["success"] is True
        assert "reboot scheduled" in result["result"].lower()
        mock_exec.assert_called_once()
        call_args = mock_exec.call_args[0][0]
        assert "shutdown -r" in call_args["command"]

    @pytest.mark.asyncio
    async def test_reboot_system_windows_success(self, system_control):
        """Test successful Windows reboot."""
        with patch("platform.system", return_value="Windows"):
            with patch.object(
                system_control, "execute_shell_command", new_callable=AsyncMock
            ) as mock_exec:
                mock_exec.return_value = {"success": True}

                result = await system_control.reboot_system()

        assert result["success"] is True
        mock_exec.assert_called_once()
        call_args = mock_exec.call_args[0][0]
        assert "shutdown /r" in call_args["command"]

    @pytest.mark.asyncio
    async def test_reboot_system_failure(self, system_control):
        """Test failed reboot."""
        with patch("platform.system", return_value="Linux"):
            with patch.object(
                system_control, "execute_shell_command", new_callable=AsyncMock
            ) as mock_exec:
                mock_exec.return_value = {
                    "success": False,
                    "error": "permission denied",
                }

                result = await system_control.reboot_system()

        assert result["success"] is False

    @pytest.mark.asyncio
    async def test_reboot_system_exception(self, system_control):
        """Test reboot with exception."""
        with patch("platform.system", return_value="Linux"):
            with patch.object(
                system_control,
                "execute_shell_command",
                side_effect=Exception("test error"),
            ):
                result = await system_control.reboot_system()

        assert result["success"] is False
        assert "test error" in result["error"]


class TestShutdownSystem:
    """Tests for shutdown_system method."""

    @pytest.mark.asyncio
    async def test_shutdown_system_linux_success(self, system_control):
        """Test successful Linux shutdown."""
        # shutdown on the PATH, whatever the CI host has (FreeBSD CI, 2026-12-19).
        with (
            patch("platform.system", return_value="Linux"),
            patch("shutil.which", side_effect=lambda name: f"/sbin/{name}"),
        ):
            with patch.object(
                system_control, "execute_shell_command", new_callable=AsyncMock
            ) as mock_exec:
                mock_exec.return_value = {"success": True}

                result = await system_control.shutdown_system()

        assert result["success"] is True
        assert "shutdown scheduled" in result["result"].lower()
        mock_exec.assert_called_once()
        call_args = mock_exec.call_args[0][0]
        assert "shutdown -h" in call_args["command"]

    @pytest.mark.asyncio
    async def test_shutdown_system_windows_success(self, system_control):
        """Test successful Windows shutdown."""
        with patch("platform.system", return_value="Windows"):
            with patch.object(
                system_control, "execute_shell_command", new_callable=AsyncMock
            ) as mock_exec:
                mock_exec.return_value = {"success": True}

                result = await system_control.shutdown_system()

        assert result["success"] is True
        mock_exec.assert_called_once()
        call_args = mock_exec.call_args[0][0]
        assert "shutdown /s" in call_args["command"]

    @pytest.mark.asyncio
    async def test_shutdown_system_failure(self, system_control):
        """Test failed shutdown."""
        with patch("platform.system", return_value="Linux"):
            with patch.object(
                system_control, "execute_shell_command", new_callable=AsyncMock
            ) as mock_exec:
                mock_exec.return_value = {
                    "success": False,
                    "error": "permission denied",
                }

                result = await system_control.shutdown_system()

        assert result["success"] is False

    @pytest.mark.asyncio
    async def test_shutdown_system_exception(self, system_control):
        """Test shutdown with exception."""
        with patch("platform.system", return_value="Linux"):
            with patch.object(
                system_control,
                "execute_shell_command",
                side_effect=Exception("test error"),
            ):
                result = await system_control.shutdown_system()

        assert result["success"] is False
        assert "test error" in result["error"]


class TestSendAntivirusStatusUpdate:
    """Tests for _send_antivirus_status_update method."""

    @pytest.mark.asyncio
    async def test_send_antivirus_status_update_success(
        self, system_control, mock_agent
    ):
        """Test successful antivirus status update."""
        antivirus_status = {
            "software_name": "ClamAV",
            "install_path": "/usr/bin/clamscan",
            "version": "0.103.0",
            "enabled": True,
        }

        await system_control._send_antivirus_status_update(antivirus_status)

        mock_agent.create_message.assert_called_once()
        mock_agent.send_message.assert_called_once()

    @pytest.mark.asyncio
    async def test_send_antivirus_status_update_exception(
        self, system_control, mock_agent
    ):
        """Test antivirus status update with exception."""
        mock_agent.send_message.side_effect = Exception("send failed")

        # Should not raise exception, just log error
        await system_control._send_antivirus_status_update(
            {
                "software_name": "ClamAV",
            }
        )


class TestSendCommercialAntivirusStatusUpdate:
    """Tests for _send_commercial_antivirus_status_update method."""

    @pytest.mark.asyncio
    async def test_send_commercial_antivirus_status_update_success(
        self, system_control, mock_agent
    ):
        """Test successful commercial antivirus status update."""
        commercial_status = {
            "product_name": "Windows Defender",
            "product_version": "4.18.0",
            "service_enabled": True,
            "antispyware_enabled": True,
            "antivirus_enabled": True,
            "realtime_protection_enabled": True,
            "full_scan_age": 7,
            "quick_scan_age": 1,
            "full_scan_end_time": "2024-01-15T10:00:00",
            "quick_scan_end_time": "2024-01-15T12:00:00",
            "signature_last_updated": "2024-01-15T08:00:00",
            "signature_version": "1.401.123.0",
            "tamper_protection_enabled": True,
        }

        await system_control._send_commercial_antivirus_status_update(commercial_status)

        mock_agent.create_message.assert_called_once()
        call_args = mock_agent.create_message.call_args
        assert call_args[0][0] == "commercial_antivirus_status_update"
        mock_agent.send_message.assert_called_once()

    @pytest.mark.asyncio
    async def test_send_commercial_antivirus_status_update_exception(
        self, system_control, mock_agent
    ):
        """Test commercial antivirus status update with exception."""
        mock_agent.send_message.side_effect = Exception("send failed")

        # Should not raise exception, just log error
        await system_control._send_commercial_antivirus_status_update(
            {
                "product_name": "Test AV",
            }
        )


# ---------------------------------------------------------------------------
# Extended coverage: timeout path, update_agent dispatcher, distro detection
# ---------------------------------------------------------------------------


class TestExecuteShellCommandBounds:
    """Timeout, working directory and output are bounded (ROADMAP 28.2)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("timeout", ["soon", -1, 0, True, 10**9, float("nan")])
    async def test_bad_timeout_refused_before_the_shell(self, system_control, timeout):
        with patch("asyncio.create_subprocess_shell") as shell:
            result = await system_control.execute_shell_command(
                {"command": "true", "timeout": timeout}
            )
        assert result["success"] is False
        shell.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cwd", ["relative/dir", "/no/such/dir/sysmanage"])
    async def test_bad_working_directory_refused(self, system_control, cwd):
        with patch("asyncio.create_subprocess_shell") as shell:
            result = await system_control.execute_shell_command(
                {"command": "true", "working_directory": cwd}
            )
        assert result["success"] is False
        shell.assert_not_called()

    @pytest.mark.asyncio
    async def test_output_is_capped(self, system_control):
        proc = Mock()
        proc.returncode = 0
        _streams(proc, b"x" * 300, b"")
        with (
            patch("asyncio.create_subprocess_shell", return_value=proc),
            patch("src.sysmanage_agent.operations.shell_bounds.MAX_OUTPUT", 100),
        ):
            result = await system_control.execute_shell_command({"command": "yes"})
        assert result["result"]["stdout"] == "x" * 100
        assert result["output_truncated"] is True

    @pytest.mark.asyncio
    async def test_timeout_error_does_not_echo_the_command(self, system_control):
        proc = Mock()
        proc.kill = Mock()
        proc.wait = AsyncMock()
        with (
            patch(
                "src.sysmanage_agent.operations.system_control.asyncio.create_subprocess_shell",
                return_value=proc,
            ),
            patch(
                "src.sysmanage_agent.operations.system_control.asyncio.wait_for",
                side_effect=__import__("asyncio").TimeoutError(),
            ),
        ):
            result = await system_control.execute_shell_command(
                {"command": "curl -u admin:hunter2 x", "timeout": 1}
            )
        assert "hunter2" not in result["error"]


class TestExecuteShellCommandTimeout:
    @pytest.mark.asyncio
    async def test_timeout_kills_process_and_returns_error(self, system_control):
        """Process exceeds timeout → kill + structured timeout payload."""
        proc = Mock()
        proc.kill = Mock()
        proc.wait = AsyncMock()
        proc.communicate = AsyncMock(side_effect=__import__("asyncio").TimeoutError())

        with (
            patch(
                "src.sysmanage_agent.operations.system_control.asyncio.create_subprocess_shell",
                return_value=proc,
            ),
            patch(
                "src.sysmanage_agent.operations.system_control.asyncio.wait_for",
                side_effect=__import__("asyncio").TimeoutError(),
            ),
        ):
            result = await system_control.execute_shell_command(
                {"command": "sleep 9999", "timeout": 1}
            )
        assert result["success"] is False
        assert "timed out" in result["error"].lower()
        proc.kill.assert_called_once()

    @pytest.mark.asyncio
    async def test_timeout_with_already_dead_process_swallows_lookup_error(
        self, system_control
    ):
        proc = Mock()
        proc.kill = Mock(side_effect=ProcessLookupError())
        proc.wait = AsyncMock()

        with (
            patch(
                "src.sysmanage_agent.operations.system_control.asyncio.create_subprocess_shell",
                return_value=proc,
            ),
            patch(
                "src.sysmanage_agent.operations.system_control.asyncio.wait_for",
                side_effect=__import__("asyncio").TimeoutError(),
            ),
        ):
            result = await system_control.execute_shell_command(
                {"command": "sleep 9999", "timeout": 1}
            )
        # Even when kill() raised, the function should still return a structured timeout.
        assert result["exit_code"] == -1


class TestGetDetailedSystemInfoExceptionArms:
    @pytest.mark.asyncio
    async def test_antivirus_collection_failure_logged_not_raised(
        self, system_control, mock_agent
    ):
        with (
            patch(
                "src.sysmanage_agent.operations.system_control.AntivirusCollector",
                side_effect=RuntimeError("av broken"),
            ),
            patch(
                "src.sysmanage_agent.operations.system_control.CommercialAntivirusCollector"
            ) as commercial,
        ):
            commercial.return_value.collect_commercial_antivirus_status.return_value = (
                None
            )
            result = await system_control.get_detailed_system_info()
        # The outer call should still report success.
        assert result["success"] is True

    @pytest.mark.asyncio
    async def test_commercial_antivirus_failure_logged_not_raised(self, system_control):
        with (
            patch(
                "src.sysmanage_agent.operations.system_control.AntivirusCollector"
            ) as av_cls,
            patch(
                "src.sysmanage_agent.operations.system_control.CommercialAntivirusCollector",
                side_effect=RuntimeError("commercial broken"),
            ),
        ):
            av_cls.return_value.collect_antivirus_status.return_value = {}
            result = await system_control.get_detailed_system_info()
        assert result["success"] is True

    @pytest.mark.asyncio
    async def test_graylog_status_failure_logged_not_raised(
        self, system_control, mock_agent
    ):
        mock_agent.data_collector._send_graylog_status_update = AsyncMock(
            side_effect=RuntimeError("graylog down")
        )
        with (
            patch(
                "src.sysmanage_agent.operations.system_control.AntivirusCollector"
            ) as av_cls,
            patch(
                "src.sysmanage_agent.operations.system_control.CommercialAntivirusCollector"
            ) as commercial,
        ):
            av_cls.return_value.collect_antivirus_status.return_value = {}
            commercial.return_value.collect_commercial_antivirus_status.return_value = (
                None
            )
            result = await system_control.get_detailed_system_info()
        assert result["success"] is True


class TestUpdateAgentDispatcher:
    @pytest.mark.asyncio
    async def test_linux_dispatches_to_linux_helper(self, system_control):
        with (
            patch(
                "src.sysmanage_agent.operations.system_control.platform.system",
                return_value="Linux",
            ),
            patch.object(
                system_control,
                "_update_agent_linux",
                new=AsyncMock(return_value={"success": True, "result": "ok"}),
            ) as helper,
        ):
            result = await system_control.update_agent()
        assert result == {"success": True, "result": "ok"}
        helper.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_freebsd_dispatches_to_freebsd_helper(self, system_control):
        with (
            patch(
                "src.sysmanage_agent.operations.system_control.platform.system",
                return_value="FreeBSD",
            ),
            patch.object(
                system_control,
                "_update_agent_freebsd",
                new=AsyncMock(return_value={"success": True, "result": "ok"}),
            ) as helper,
        ):
            result = await system_control.update_agent()
        assert result["success"] is True
        helper.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("system", ["Windows", "Darwin", "OpenBSD", "NetBSD"])
    async def test_other_platforms_upgrade_from_the_repository(
        self, system_control, system
    ):
        # They refused outright until 2026-12-01 (agent_self_upgrade).
        with (
            patch(
                "src.sysmanage_agent.operations.system_control.platform.system",
                return_value=system,
            ),
            patch.object(
                system_control,
                "_update_agent_from_repository",
                new_callable=AsyncMock,
                return_value={"success": True},
            ) as helper,
        ):
            result = await system_control.update_agent({"x": 1})
        assert result["success"] is True
        helper.assert_awaited_once_with({"x": 1})

    @pytest.mark.asyncio
    async def test_unknown_platform_returns_unsupported(self, system_control):
        with (
            patch(
                "src.sysmanage_agent.operations.system_control.platform.system",
                return_value="Plan9",
            ),
            patch(
                "src.sysmanage_agent.core.version.get_agent_version",
                return_value="3.15.0.23",
            ),
        ):
            result = await system_control.update_agent()
        assert result["success"] is False
        assert "plan9" in result["error"].lower()

    @pytest.mark.asyncio
    async def test_exception_during_dispatch_returns_failure(self, system_control):
        with patch(
            "src.sysmanage_agent.operations.system_control.platform.system",
            side_effect=RuntimeError("platform down"),
        ):
            result = await system_control.update_agent()
        assert result["success"] is False
        assert "platform down" in result["error"]


class TestDetectLinuxDistro:
    # `create=True` on the three patches below lets the tests run on
    # Python 3.9, where platform.freedesktop_os_release does not exist
    # in the stdlib.  The patch materializes the attribute so the
    # production code's `hasattr(platform, ...)` guard sees it and
    # exercises the freedesktop branch under test.
    def test_uses_freedesktop_when_available(self):
        with patch(
            "src.sysmanage_agent.operations.system_control.platform.freedesktop_os_release",
            return_value={"ID": "Ubuntu", "ID_LIKE": "Debian"},
            create=True,
        ):
            distro_id, distro_id_like = SystemControl._detect_linux_distro()
        assert distro_id == "ubuntu"
        assert distro_id_like == "debian"

    def test_falls_back_to_os_release_file(self):
        # freedesktop helper raises OSError → falls through to file parse.
        os_release_content = 'ID="rocky"\nID_LIKE="rhel fedora"\n'
        with (
            patch(
                "src.sysmanage_agent.operations.system_control.platform.freedesktop_os_release",
                side_effect=OSError("no module"),
                create=True,
            ),
            patch(
                "builtins.open",
                __import__("unittest").mock.mock_open(read_data=os_release_content),
            ),
        ):
            distro_id, distro_id_like = SystemControl._detect_linux_distro()
        assert distro_id == "rocky"
        assert distro_id_like == "rhel fedora"

    def test_returns_none_tuple_when_no_os_release_file(self):
        with (
            patch(
                "src.sysmanage_agent.operations.system_control.platform.freedesktop_os_release",
                side_effect=OSError("no module"),
                create=True,
            ),
            patch("builtins.open", side_effect=FileNotFoundError),
        ):
            distro_id, distro_id_like = SystemControl._detect_linux_distro()
        assert distro_id is None
        assert distro_id_like is None


class TestUpdateAgentLinux:
    @pytest.mark.asyncio
    async def test_unknown_distro_returns_failure(self, system_control):
        with patch.object(
            SystemControl, "_detect_linux_distro", return_value=(None, None)
        ):
            result = await system_control._update_agent_linux()
        assert result["success"] is False
        assert "Cannot detect" in result["error"]

    @pytest.mark.asyncio
    async def test_debian_path_uses_apt_get(self, system_control):
        with (
            patch.object(
                SystemControl, "_detect_linux_distro", return_value=("ubuntu", "debian")
            ),
            patch.object(
                system_control,
                "execute_shell_command",
                new=AsyncMock(return_value={"success": True}),
            ) as exec_cmd,
        ):
            result = await system_control._update_agent_linux()
        assert result["success"] is True
        cmd = exec_cmd.call_args.args[0]["command"]
        assert "apt-get" in cmd
        assert "sysmanage-agent" in cmd

    @pytest.mark.asyncio
    async def test_fedora_path_uses_dnf(self, system_control):
        with (
            patch.object(
                SystemControl, "_detect_linux_distro", return_value=("fedora", "")
            ),
            patch.object(
                system_control,
                "execute_shell_command",
                new=AsyncMock(return_value={"success": True}),
            ) as exec_cmd,
        ):
            result = await system_control._update_agent_linux()
        assert result["success"] is True
        assert "dnf" in exec_cmd.call_args.args[0]["command"]

    @pytest.mark.asyncio
    async def test_suse_path_uses_zypper(self, system_control):
        with (
            patch.object(
                SystemControl, "_detect_linux_distro", return_value=("opensuse", "suse")
            ),
            patch.object(
                system_control,
                "execute_shell_command",
                new=AsyncMock(return_value={"success": True}),
            ) as exec_cmd,
        ):
            await system_control._update_agent_linux()
        assert "zypper" in exec_cmd.call_args.args[0]["command"]

    @pytest.mark.asyncio
    async def test_alpine_upgrades_from_the_agent_repository(self, system_control):
        # No apk repository carries the agent: ``apk upgrade sysmanage-agent``
        # could never find it (2026-12-09).
        with (
            patch.object(
                SystemControl, "_detect_linux_distro", return_value=("alpine", "")
            ),
            patch.object(
                system_control,
                "_update_agent_from_repository",
                new=AsyncMock(return_value={"success": True}),
            ) as from_repo,
            patch.object(
                system_control, "execute_shell_command", new=AsyncMock()
            ) as exec_cmd,
        ):
            await system_control._update_agent_linux()
        from_repo.assert_awaited_once_with(None, system="alpine")
        exec_cmd.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_unsupported_distro_returns_failure(self, system_control):
        with patch.object(
            SystemControl, "_detect_linux_distro", return_value=("plan9", "")
        ):
            result = await system_control._update_agent_linux()
        assert result["success"] is False
        assert "plan9" in result["error"].lower()

    @pytest.mark.asyncio
    async def test_command_failure_propagates(self, system_control):
        with (
            patch.object(
                SystemControl, "_detect_linux_distro", return_value=("ubuntu", "debian")
            ),
            patch.object(
                system_control,
                "execute_shell_command",
                new=AsyncMock(return_value={"success": False, "error": "apt locked"}),
            ),
        ):
            result = await system_control._update_agent_linux()
        assert result["success"] is False
        assert result["error"] == "apt locked"


class TestUpdateAgentFreebsd:
    """An agent a pkg repository carries upgrades with pkg (one installed from
    a file upgrades from the agent repository: test_agent_release_updates)."""

    @pytest.fixture(autouse=True)
    def _from_a_repository(self):
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.collection import agent_release_updates

        with patch.object(
            agent_release_updates, "freebsd_from_repository", return_value=True
        ):
            yield

    @pytest.mark.asyncio
    async def test_success_uses_pkg(self, system_control):
        with patch.object(
            system_control,
            "execute_shell_command",
            new=AsyncMock(return_value={"success": True}),
        ) as exec_cmd:
            result = await system_control._update_agent_freebsd()
        assert result["success"] is True
        assert "pkg" in exec_cmd.call_args.args[0]["command"]

    @pytest.mark.asyncio
    async def test_failure_propagates(self, system_control):
        with patch.object(
            system_control,
            "execute_shell_command",
            new=AsyncMock(return_value={"success": False, "error": "pkg broken"}),
        ):
            result = await system_control._update_agent_freebsd()
        assert result["success"] is False

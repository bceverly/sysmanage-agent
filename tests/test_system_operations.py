# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Unit tests for src.sysmanage_agent.operations.system_operations module.
Tests system-level operations and commands.
"""

# pylint: disable=protected-access,attribute-defined-outside-init

import asyncio
import os
import tempfile
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.operations.system_operations import SystemOperations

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


RUN_PRO = "src.sysmanage_agent.operations.ubuntu_pro_operations.run_pro"

# 28.16: commands carry ``sudo -n`` only for an unprivileged agent.
pytestmark = pytest.mark.usefixtures("unprivileged_sudo")


class TestSystemOperations:  # pylint: disable=too-many-public-methods
    """Test cases for SystemOperations class."""

    def setup_method(self):
        """Set up test fixtures."""
        self.mock_agent = Mock()
        self.mock_agent.hostname = "test-host"
        self.mock_agent.platform = "Linux"
        self.mock_agent.ipv4 = "192.168.1.100"
        self.mock_agent.ipv6 = "::1"

        # Mock the registration.get_system_info() method
        self.mock_agent.registration.get_system_info.return_value = {
            "hostname": "test-host"
        }
        # Mock registration.get_os_version_info() to return a dict
        self.mock_agent.registration.get_os_version_info.return_value = {
            "os": "Ubuntu",
            "version": "22.04",
        }

        self.system_ops = SystemOperations(self.mock_agent)
        # Link agent to system_ops for delegated operations
        self.mock_agent.system_ops = self.system_ops

    def test_init(self):
        """Test SystemOperations initialization."""
        assert self.system_ops.agent == self.mock_agent
        assert self.system_ops.logger is not None

    @pytest.mark.asyncio
    async def test_execute_shell_command_success(self):
        """Test successful shell command execution."""
        mock_process = Mock()
        mock_process.returncode = 0
        _streams(mock_process, b"output", b"")

        with patch(
            "asyncio.create_subprocess_shell", new_callable=AsyncMock
        ) as mock_subprocess:
            mock_subprocess.return_value = mock_process

            parameters = {"command": "echo hello"}
            result = await self.system_ops.execute_shell_command(parameters)

            assert result["success"] is True
            assert result["result"]["stdout"] == "output"
            assert result["result"]["stderr"] == ""
            assert result["result"]["exit_code"] == 0
            assert result["exit_code"] == 0

            mock_subprocess.assert_called_once_with(
                "echo hello",
                cwd=None,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

    @pytest.mark.asyncio
    async def test_execute_shell_command_with_working_directory(self):
        """Test shell command execution with working directory."""
        mock_process = Mock()
        mock_process.returncode = 0
        _streams(mock_process, b"", b"")

        with patch(
            "asyncio.create_subprocess_shell", new_callable=AsyncMock
        ) as mock_subprocess:
            mock_subprocess.return_value = mock_process

            parameters = {"command": "ls", "working_directory": TMP}
            result = await self.system_ops.execute_shell_command(parameters)

            assert result["success"] is True
            mock_subprocess.assert_called_once_with(
                "ls",
                cwd=TMP,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

    @pytest.mark.asyncio
    async def test_execute_shell_command_failure(self):
        """Test shell command execution with non-zero exit code."""
        mock_process = Mock()
        mock_process.returncode = 1
        _streams(mock_process, b"", b"error")

        with patch(
            "asyncio.create_subprocess_shell", new_callable=AsyncMock
        ) as mock_subprocess:
            mock_subprocess.return_value = mock_process

            parameters = {"command": "false"}
            result = await self.system_ops.execute_shell_command(parameters)

            assert result["success"] is False
            assert result["result"]["stderr"] == "error"
            assert result["result"]["exit_code"] == 1

    @pytest.mark.asyncio
    async def test_execute_shell_command_no_command(self):
        """Test shell command execution without command parameter."""
        parameters = {}
        result = await self.system_ops.execute_shell_command(parameters)

        assert result["success"] is False
        assert "No command specified" in result["error"]

    @pytest.mark.asyncio
    async def test_execute_shell_command_exception(self):
        """Test shell command execution with exception."""
        with patch(
            "asyncio.create_subprocess_shell", side_effect=Exception("Test error")
        ):
            parameters = {"command": "echo test"}
            result = await self.system_ops.execute_shell_command(parameters)

            assert result["success"] is False
            assert "Test error" in result["error"]

    @pytest.mark.asyncio
    async def test_get_detailed_system_info_success(self):
        """Test successful system info collection."""
        # Mock the async methods
        self.mock_agent.update_os_version = AsyncMock()
        self.mock_agent.update_hardware = AsyncMock()

        with patch(
            "src.sysmanage_agent.operations.system_control.AntivirusCollector"
        ) as mock_av_collector:
            mock_av_instance = Mock()
            mock_av_instance.collect_antivirus_status.return_value = {
                "software_name": "clamav",
                "enabled": True,
            }
            mock_av_collector.return_value = mock_av_instance

            self.system_ops._send_antivirus_status_update = AsyncMock()

            result = await self.system_ops.get_detailed_system_info()

            assert result["success"] is True
            assert result["result"] == "System info refresh initiated"
            self.mock_agent.update_os_version.assert_called_once()
            self.mock_agent.update_hardware.assert_called_once()

    @pytest.mark.asyncio
    async def test_get_detailed_system_info_exception(self):
        """Test system info collection with exception."""
        # Mock the async methods with one raising an exception
        self.mock_agent.update_os_version = AsyncMock(
            side_effect=Exception("Platform error")
        )
        self.mock_agent.update_hardware = AsyncMock()

        result = await self.system_ops.get_detailed_system_info()

        assert result["success"] is False
        assert "Platform error" in result["error"]

    @pytest.mark.asyncio
    async def test_install_package_success(self):
        """Test successful package installation."""
        mock_update_detector = Mock()
        mock_update_detector.install_package.return_value = (
            "Package installed successfully"
        )

        with patch(
            "src.sysmanage_agent.operations.package_operations.UpdateDetector"
        ) as mock_detector_class:
            mock_detector_class.return_value = mock_update_detector

            parameters = {"package_name": "vim", "package_manager": "apt"}
            result = await self.system_ops.install_package(parameters)

            assert result["success"] is True
            assert result["result"] == "Package installed successfully"
            mock_update_detector.install_package.assert_called_once_with("vim", "apt")

    @pytest.mark.asyncio
    async def test_install_package_no_name(self):
        """Test package installation without package name."""
        parameters = {}
        result = await self.system_ops.install_package(parameters)

        assert result["success"] is False
        assert "No package name specified" in result["error"]

    @pytest.mark.asyncio
    async def test_install_package_exception(self):
        """Test package installation with exception."""
        mock_update_detector = Mock()
        mock_update_detector.install_package.side_effect = Exception("Install failed")

        with patch(
            "src.sysmanage_agent.operations.package_operations.UpdateDetector"
        ) as mock_detector_class:
            mock_detector_class.return_value = mock_update_detector

            parameters = {"package_name": "vim"}
            result = await self.system_ops.install_package(parameters)

            assert result["success"] is False
            assert "Install failed" in result["error"]

    @pytest.mark.asyncio
    async def test_update_system_success(self):
        """update_system applies the scan's routine updates (GAP-A2)."""
        mock_update_detector = Mock()
        mock_update_detector.get_available_updates.return_value = {
            "available_updates": [
                {"package_name": "vim", "package_manager": "apt"},
            ]
        }
        self.mock_agent.apply_updates = AsyncMock(return_value={"success": True})

        with patch(
            "src.sysmanage_agent.operations.system_control.UpdateDetector"
        ) as mock_detector_class:
            mock_detector_class.return_value = mock_update_detector

            result = await self.system_ops.update_system()

            assert result["success"] is True
            assert result["packages"] == ["vim"]
            self.mock_agent.apply_updates.assert_awaited_once_with(
                {"packages": [{"package_name": "vim", "package_manager": "apt"}]}
            )

    @pytest.mark.asyncio
    async def test_update_system_exception(self):
        """Test system update with exception."""
        mock_update_detector = Mock()
        mock_update_detector.get_available_updates.side_effect = Exception(
            "Update failed"
        )

        with patch(
            "src.sysmanage_agent.operations.system_control.UpdateDetector"
        ) as mock_detector_class:
            mock_detector_class.return_value = mock_update_detector

            result = await self.system_ops.update_system()

            assert result["success"] is False
            assert "Update failed" in result["error"]

    @pytest.mark.asyncio
    async def test_restart_service_success(self):
        """Test successful service restart (an argv with ``--``, no shell)."""
        runner = AsyncMock(return_value=Mock(returncode=0, stdout="", stderr=""))
        with patch(
            "src.sysmanage_agent.core.service_manager.detect_manager",
            return_value=("systemd", "/usr/bin/systemctl"),
        ), patch(
            "src.sysmanage_agent.operations.system_control.run_command_async", runner
        ), patch(
            "src.sysmanage_agent.operations.system_control.escalate_service_cmd",
            lambda argv: ["sudo", "-n", *argv],
        ), patch.object(
            self.system_ops.system_control,
            "execute_shell_command",
            new_callable=AsyncMock,
        ) as mock_execute:
            parameters = {"service_name": "nginx"}
            result = await self.system_ops.restart_service(parameters)

            assert result["success"] is True
            mock_execute.assert_not_called()
            assert runner.call_args[0][0] == [
                "sudo", "-n", "/usr/bin/systemctl", "restart", "--", "nginx",
            ]  # fmt: skip

    @pytest.mark.asyncio
    async def test_restart_service_no_name(self):
        """Test service restart without service name."""
        parameters = {}
        result = await self.system_ops.restart_service(parameters)

        assert result["success"] is False
        assert "No service name specified" in result["error"]

    @pytest.mark.asyncio
    async def test_restart_service_exception(self):
        """Test service restart with exception."""
        with patch(
            "src.sysmanage_agent.core.service_manager.detect_manager",
            side_effect=Exception("Service error"),
        ):
            parameters = {"service_name": "nginx"}
            result = await self.system_ops.restart_service(parameters)

            assert result["success"] is False
            assert "Service error" in result["error"]

    @pytest.fixture(autouse=True)
    def _host_ready_to_reboot(self):
        """Reboot tests never consult the machine running them: the CI
        runner's own dpkg can be busy (boot_safety is tested on its own)."""
        with patch(
            "src.sysmanage_agent.operations.system_control.SystemControl"
            "._ready_to_reboot",
            new_callable=AsyncMock,
            return_value={"ok": True, "reason": None, "repaired": False,
                          "output": ""},
        ):  # fmt: skip
            yield

    @pytest.mark.asyncio
    async def test_reboot_system_success(self):
        """Test successful system reboot."""
        with patch.object(
            self.system_ops.system_control,
            "execute_shell_command",
            new_callable=AsyncMock,
        ) as mock_execute:
            mock_execute.return_value = {"success": True}

            result = await self.system_ops.reboot_system()

            assert result["success"] is True
            assert "System reboot scheduled" in result["result"]
            # Command varies by platform - just verify it was called
            mock_execute.assert_called_once()
            call_args = mock_execute.call_args[0][0]
            assert "command" in call_args

    @pytest.mark.asyncio
    async def test_reboot_system_command_failure(self):
        """Test system reboot with command failure."""
        with patch.object(
            self.system_ops.system_control,
            "execute_shell_command",
            new_callable=AsyncMock,
        ) as mock_execute:
            mock_execute.return_value = {"success": False, "error": "Permission denied"}

            result = await self.system_ops.reboot_system()

            assert result["success"] is False
            assert result["error"] == "Permission denied"

    @pytest.mark.asyncio
    async def test_reboot_system_exception(self):
        """Test system reboot with exception."""
        with patch.object(
            self.system_ops.system_control,
            "execute_shell_command",
            side_effect=Exception("Reboot error"),
        ):
            result = await self.system_ops.reboot_system()

            assert result["success"] is False
            assert "Reboot error" in result["error"]

    @pytest.mark.asyncio
    async def test_shutdown_system_success(self):
        """Test successful system shutdown."""
        with patch.object(
            self.system_ops.system_control,
            "execute_shell_command",
            new_callable=AsyncMock,
        ) as mock_execute:
            mock_execute.return_value = {"success": True}

            result = await self.system_ops.shutdown_system()

            assert result["success"] is True
            assert "System shutdown scheduled" in result["result"]
            # Command varies by platform - just verify it was called
            mock_execute.assert_called_once()
            call_args = mock_execute.call_args[0][0]
            assert "command" in call_args

    @pytest.mark.asyncio
    async def test_shutdown_system_command_failure(self):
        """Test system shutdown with command failure."""
        with patch.object(
            self.system_ops.system_control,
            "execute_shell_command",
            new_callable=AsyncMock,
        ) as mock_execute:
            mock_execute.return_value = {"success": False, "error": "Permission denied"}

            result = await self.system_ops.shutdown_system()

            assert result["success"] is False
            assert result["error"] == "Permission denied"

    @pytest.mark.asyncio
    async def test_shutdown_system_exception(self):
        """Test system shutdown with exception."""
        with patch.object(
            self.system_ops.system_control,
            "execute_shell_command",
            side_effect=Exception("Shutdown error"),
        ):
            result = await self.system_ops.shutdown_system()

            assert result["success"] is False
            assert "Shutdown error" in result["error"]

    @pytest.mark.asyncio
    async def test_ubuntu_pro_attach_success(self):
        """Test successful Ubuntu Pro attachment."""
        seen = {}

        async def fake_pro(args, **_kwargs):
            if args[0] == "attach":
                # The token is in the file pro reads, never on the command
                # line, and nothing follows a "--" (pro drops it).
                config = args[args.index("--attach-config") + 1]
                with open(config, encoding="utf-8") as handle:
                    seen["config"] = handle.read()
                seen["mode"] = os.stat(config).st_mode & 0o777
                seen["path"] = config
            return {"success": True, "result": {"stdout": "Attached successfully"}}

        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute:
            mock_execute.side_effect = fake_pro

            parameters = {"token": "test-token-123"}
            with patch.object(
                self.system_ops.ubuntu_pro_ops,
                "_in_container",
                new_callable=AsyncMock,
                return_value=True,
            ):
                result = await self.system_ops.ubuntu_pro_attach(parameters)

            assert result["success"] is True
            commands = [c.args[0] for c in mock_execute.await_args_list]
            assert commands[0][:3] == ["attach", "--no-auto-enable", "--attach-config"]
            assert "--" not in commands[0]
            assert "test-token-123" not in commands[0]
            assert seen["config"] == "token: test-token-123\n"
            assert seen["mode"] == 0o600
            assert not os.path.exists(seen["path"])  # removed after the attach
            # A container here: no livepatch.
            assert commands[1:] == [
                ["enable", "--assume-yes", "esm-infra"],
                ["enable", "--assume-yes", "esm-apps"],
            ]
            assert result["services"] == {"esm-infra": True, "esm-apps": True}

    @pytest.mark.asyncio
    async def test_attach_turns_on_what_a_plain_attach_would(self):
        """2026-11-19: attached with --no-auto-enable and nothing turned on
        after, a host got no ESM updates.  Outside a container, livepatch too;
        a service that will not enable is reported, the attach still works."""

        def answer(args, **_kwargs):
            if "livepatch" in args:
                return {"success": False,
                        "result": {"stdout": "", "stderr": "snap install failed"}}  # fmt: skip
            return {"success": True, "result": {"stdout": "ok", "stderr": ""}}

        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute, patch.object(
            self.system_ops.ubuntu_pro_ops,
            "_send_os_update_after_pro_change",
            new_callable=AsyncMock,
        ):
            mock_execute.side_effect = answer
            with patch.object(
                self.system_ops.ubuntu_pro_ops,
                "_in_container",
                new_callable=AsyncMock,
                return_value=False,
            ):
                result = await self.system_ops.ubuntu_pro_attach({"token": "t"})

        assert result["success"] is True
        assert result["services"] == {
            "esm-infra": True, "esm-apps": True, "livepatch": "snap install failed",
        }  # fmt: skip

    @pytest.mark.asyncio
    async def test_an_already_enabled_service_counts_as_enabled(self):
        def answer(args, **_kwargs):
            if args[0] == "enable":
                return {"success": False, "result": {
                    "stdout": "ESM Apps is already enabled - nothing to do.",
                    "stderr": ""}}  # fmt: skip
            return {"success": True, "result": {"stdout": "", "stderr": ""}}

        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute, patch.object(
            self.system_ops.ubuntu_pro_ops,
            "_send_os_update_after_pro_change",
            new_callable=AsyncMock,
        ):
            mock_execute.side_effect = answer
            with patch.object(
                self.system_ops.ubuntu_pro_ops,
                "_in_container",
                new_callable=AsyncMock,
                return_value=True,
            ):
                result = await self.system_ops.ubuntu_pro_attach({"token": "t"})
        assert result["services"] == {"esm-infra": True, "esm-apps": True}

    @pytest.mark.asyncio
    async def test_ubuntu_pro_attach_no_token(self):
        """Test Ubuntu Pro attachment without token."""
        parameters = {}
        result = await self.system_ops.ubuntu_pro_attach(parameters)

        assert result["success"] is False
        assert "Ubuntu Pro token is required" in result["error"]

    @pytest.mark.asyncio
    async def test_ubuntu_pro_attach_exception(self):
        """Test Ubuntu Pro attachment with exception."""
        with patch(RUN_PRO, side_effect=Exception("Pro error")):
            parameters = {"token": "test-token-123"}
            result = await self.system_ops.ubuntu_pro_attach(parameters)

            assert result["success"] is False
            assert "Pro error" in result["error"]

    @pytest.mark.asyncio
    async def test_ubuntu_pro_attach_command_failure(self):
        """Test Ubuntu Pro attachment with command failure."""
        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute:
            with patch.object(
                self.system_ops.ubuntu_pro_ops,
                "_send_os_update_after_pro_change",
                new_callable=AsyncMock,
            ):
                mock_execute.return_value = {
                    "success": False,
                    "result": {"stderr": "Invalid token"},
                }

                parameters = {"token": "invalid-token"}
                result = await self.system_ops.ubuntu_pro_attach(parameters)

                assert result["success"] is False
                assert "Failed to attach Ubuntu Pro" in result["error"]
                assert result["output"] == "Invalid token"

    @pytest.mark.asyncio
    async def test_ubuntu_pro_attach_success_with_update(self):
        """Test successful Ubuntu Pro attachment with OS update."""
        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute:
            with patch.object(
                self.system_ops.ubuntu_pro_ops,
                "_send_os_update_after_pro_change",
                new_callable=AsyncMock,
            ) as mock_update:
                mock_execute.return_value = {
                    "success": True,
                    "result": {"stdout": "Attached successfully"},
                }

                parameters = {"token": "valid-token"}
                result = await self.system_ops.ubuntu_pro_attach(parameters)

                assert result["success"] is True
                assert (
                    "Ubuntu Pro subscription attached successfully" in result["result"]
                )
                assert result["output"] == "Attached successfully"
                mock_update.assert_called_once()

    @pytest.mark.asyncio
    async def test_ubuntu_pro_detach_success(self):
        """Test successful Ubuntu Pro detachment."""
        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute:
            with patch.object(
                self.system_ops.ubuntu_pro_ops,
                "_send_os_update_after_pro_change",
                new_callable=AsyncMock,
            ) as mock_update:
                mock_execute.return_value = {
                    "success": True,
                    "result": {"stdout": "Detached successfully"},
                }

                result = await self.system_ops.ubuntu_pro_detach({})

                assert result["success"] is True
                assert (
                    "Ubuntu Pro subscription detached successfully" in result["result"]
                )
                assert result["output"] == "Detached successfully"
                mock_execute.assert_called_once_with(["detach", "--assume-yes"])
                mock_update.assert_called_once()

    @pytest.mark.asyncio
    async def test_ubuntu_pro_detach_failure(self):
        """Test Ubuntu Pro detachment failure."""
        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute:
            mock_execute.return_value = {
                "success": False,
                "result": {"stderr": "Not attached"},
            }

            result = await self.system_ops.ubuntu_pro_detach({})

            assert result["success"] is False
            assert "Failed to detach Ubuntu Pro" in result["error"]
            assert result["output"] == "Not attached"

    @pytest.mark.asyncio
    async def test_ubuntu_pro_detach_exception(self):
        """Test Ubuntu Pro detachment with exception."""
        with patch(RUN_PRO, side_effect=Exception("Detach error")):
            result = await self.system_ops.ubuntu_pro_detach({})

            assert result["success"] is False
            assert "Detach error" in result["error"]

    @pytest.mark.asyncio
    async def test_ubuntu_pro_enable_service_success(self):
        """Test successful Ubuntu Pro service enable."""
        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute:
            with patch.object(
                self.system_ops.ubuntu_pro_ops,
                "_send_os_update_after_pro_change",
                new_callable=AsyncMock,
            ) as mock_update:
                mock_execute.return_value = {
                    "success": True,
                    "result": {"stdout": "Service enabled"},
                }

                parameters = {"service": "esm-infra"}
                result = await self.system_ops.ubuntu_pro_enable_service(parameters)

                assert result["success"] is True
                assert (
                    "Ubuntu Pro service esm-infra enabled successfully"
                    in result["result"]
                )
                mock_execute.assert_called_once_with(
                    ["enable", "--assume-yes", "esm-infra"]
                )
                mock_update.assert_called_once()

    @pytest.mark.asyncio
    async def test_ubuntu_pro_enable_service_no_name(self):
        """Test Ubuntu Pro service enable without service name."""
        parameters = {}
        result = await self.system_ops.ubuntu_pro_enable_service(parameters)

        assert result["success"] is False
        assert "Service name is required" in result["error"]

    @pytest.mark.asyncio
    async def test_ubuntu_pro_enable_service_failure(self):
        """Test Ubuntu Pro service enable failure."""
        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute:
            mock_execute.return_value = {
                "success": False,
                "result": {"stderr": "Service not available"},
            }

            parameters = {"service": "fips-preview"}
            result = await self.system_ops.ubuntu_pro_enable_service(parameters)

            assert result["success"] is False
            assert "Failed to enable Ubuntu Pro service" in result["error"]

    @pytest.mark.asyncio
    async def test_ubuntu_pro_enable_service_exception(self):
        """Test Ubuntu Pro service enable with exception."""
        with patch(RUN_PRO, side_effect=Exception("Enable error")):
            parameters = {"service": "esm-infra"}
            result = await self.system_ops.ubuntu_pro_enable_service(parameters)

            assert result["success"] is False
            assert "Enable error" in result["error"]

    @pytest.mark.asyncio
    async def test_ubuntu_pro_disable_service_success(self):
        """Test successful Ubuntu Pro service disable."""
        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute:
            with patch.object(
                self.system_ops.ubuntu_pro_ops,
                "_send_os_update_after_pro_change",
                new_callable=AsyncMock,
            ) as mock_update:
                mock_execute.return_value = {
                    "success": True,
                    "result": {"stdout": "Service disabled"},
                }

                parameters = {"service": "esm-infra"}
                result = await self.system_ops.ubuntu_pro_disable_service(parameters)

                assert result["success"] is True
                assert (
                    "Ubuntu Pro service esm-infra disabled successfully"
                    in result["result"]
                )
                mock_execute.assert_called_once_with(
                    ["disable", "--assume-yes", "esm-infra"]
                )
                mock_update.assert_called_once()

    @pytest.mark.asyncio
    async def test_ubuntu_pro_disable_service_no_name(self):
        """Test Ubuntu Pro service disable without service name."""
        parameters = {}
        result = await self.system_ops.ubuntu_pro_disable_service(parameters)

        assert result["success"] is False
        assert "Service name is required" in result["error"]

    @pytest.mark.asyncio
    async def test_ubuntu_pro_disable_service_failure(self):
        """Test Ubuntu Pro service disable failure."""
        with patch(RUN_PRO, new_callable=AsyncMock) as mock_execute:
            mock_execute.return_value = {
                "success": False,
                "result": {"stderr": "Service not found"},
            }

            parameters = {"service": "fips-preview"}
            result = await self.system_ops.ubuntu_pro_disable_service(parameters)

            assert result["success"] is False
            assert "Failed to disable Ubuntu Pro service" in result["error"]

    @pytest.mark.asyncio
    async def test_ubuntu_pro_disable_service_exception(self):
        """Test Ubuntu Pro service disable with exception."""
        with patch(RUN_PRO, side_effect=Exception("Disable error")):
            parameters = {"service": "esm-infra"}
            result = await self.system_ops.ubuntu_pro_disable_service(parameters)

            assert result["success"] is False
            assert "Disable error" in result["error"]

    @pytest.mark.asyncio
    async def test_send_os_update_after_pro_change(self):
        """Test _send_os_update_after_pro_change method."""
        with patch("asyncio.sleep", new_callable=AsyncMock):
            self.system_ops.agent.registration.get_os_version_info.return_value = {
                "os": "Ubuntu",
                "version": "20.04",
            }
            self.system_ops.agent.registration.get_system_info.return_value = {
                "hostname": "test-host"
            }
            self.system_ops.agent.create_message.return_value = {
                "type": "os_version_update",
                "data": {"os": "Ubuntu", "version": "20.04", "hostname": "test-host"},
            }
            self.system_ops.agent.send_message = AsyncMock()

            await self.system_ops._send_os_update_after_pro_change()

            self.system_ops.agent.registration.get_os_version_info.assert_called_once()
            self.system_ops.agent.registration.get_system_info.assert_called_once()
            self.system_ops.agent.create_message.assert_called_once_with(
                "os_version_update",
                {"os": "Ubuntu", "version": "20.04", "hostname": "test-host"},
            )
            self.system_ops.agent.send_message.assert_called_once()

    @pytest.mark.asyncio
    async def test_send_os_update_after_pro_change_exception(self):
        """Test _send_os_update_after_pro_change with exception."""
        with patch("asyncio.sleep", new_callable=AsyncMock):
            self.system_ops.agent.registration.get_os_version_info.side_effect = (
                Exception("OS info error")
            )

            # Should not raise exception, just log it
            await self.system_ops._send_os_update_after_pro_change()

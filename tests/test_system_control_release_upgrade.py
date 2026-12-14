# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""SystemControl.release_upgrade: the agent picks the upgrade method that
fits the host (split from test_system_control.py for the line limit)."""

# pylint: disable=redefined-outer-name,protected-access
# pylint: disable=missing-class-docstring,missing-function-docstring,unused-argument

from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.operations.system_control import SystemControl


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


_RU = "src.sysmanage_agent.operations.release_upgrade"


def _ident(  # pylint: disable=too-many-arguments
    system="Linux", family="", distro_id="", id_like="", codename="", version=""
):
    return {
        "system": system,
        "family": family,
        "id": distro_id,
        "id_like": id_like,
        "codename": codename,
        "version": version,
    }


class TestReleaseUpgrade:
    """Tests for release_upgrade (Phase 14.3; the host's own method, 28.16)."""

    async def _run(self, system_control, params, ident):
        with (
            patch(f"{_RU}.host_identity", return_value=ident),
            patch(f"{_RU}_resume.write_marker"),
            patch(f"{_RU}_resume.clear_marker"),
            patch(f"{_RU}_platforms.freebsd_conf_path", return_value="/tmp/nomerge"),
            patch.object(
                system_control,
                "execute_shell_command",
                new=AsyncMock(return_value={"success": True}),
            ) as mock_exec,
        ):
            result = await system_control.release_upgrade(params)
        command = mock_exec.call_args[0][0] if mock_exec.call_args else None
        return result, command

    @pytest.mark.asyncio
    async def test_ubuntu_do_release_upgrade(self, system_control):
        result, call = await self._run(
            system_control,
            {"method": "do-release-upgrade", "to_version": "24.04", "job_id": "j1"},
            _ident(family="debian", distro_id="ubuntu", id_like="debian"),
        )
        assert result["success"] is True
        assert "do-release-upgrade" in call["command"]
        assert "DistUpgradeViewNonInteractive" in call["command"]
        # Hours, not the five-minute default that killed upgrades part-way.
        assert call["timeout"] >= 3600

    @pytest.mark.asyncio
    async def test_fedora_dnf_system_upgrade_uses_releasever(self, system_control):
        _result, call = await self._run(
            system_control,
            {"method": "dnf-system-upgrade", "to_version": "42", "job_id": "j2"},
            _ident(family="rhel", distro_id="fedora"),
        )
        assert "system-upgrade download --releasever=42" in call["command"]
        assert "system-upgrade reboot" in call["command"]

    @pytest.mark.asyncio
    async def test_dnf_requires_version(self, system_control):
        result, call = await self._run(
            system_control,
            {"method": "dnf-system-upgrade", "to_version": None},
            _ident(family="rhel", distro_id="fedora"),
        )
        assert result["success"] is False
        assert call is None

    @pytest.mark.asyncio
    async def test_rhel_gets_leapp_not_dnf_system_upgrade(self, system_control):
        with patch(f"{_RU}_platforms.leapp_available", return_value=True):
            _result, call = await self._run(
                system_control,
                {"method": "dnf-system-upgrade", "to_version": "10.0"},
                _ident(
                    family="rhel",
                    distro_id="rocky",
                    id_like="rhel centos fedora",
                    version="9.5",
                ),
            )
        assert "leapp upgrade --target 10.0" in call["command"]
        assert "leapp preupgrade --target 10.0" in call["command"]
        assert "leapp-data-rocky" in call["command"]
        assert "system-upgrade" not in call["command"]

    @pytest.mark.asyncio
    async def test_amazon_linux_releasever(self, system_control):
        _result, call = await self._run(
            system_control,
            {"method": "dnf-system-upgrade"},
            _ident(family="rhel", distro_id="amzn", id_like="fedora"),
        )
        assert "dnf upgrade -y --releasever=latest" in call["command"]

    @pytest.mark.asyncio
    async def test_zypper_dup_on_tumbleweed(self, system_control):
        _result, call = await self._run(
            system_control,
            {"method": "zypper-dup"},
            _ident(family="suse", distro_id="opensuse-tumbleweed"),
        )
        assert "zypper" in call["command"]
        assert "dup" in call["command"]
        assert "releasever" not in call["command"]

    @pytest.mark.asyncio
    async def test_leap_dup_carries_releasever(self, system_control):
        _result, call = await self._run(
            system_control,
            {"method": "zypper-dup", "to_version": "16.0"},
            _ident(family="suse", distro_id="opensuse-leap", id_like="suse opensuse"),
        )
        assert "--releasever=16.0" in call["command"]

    @pytest.mark.asyncio
    async def test_sles_uses_zypper_migration(self, system_control):
        _result, call = await self._run(
            system_control,
            {"method": "zypper-dup"},
            _ident(family="suse", distro_id="sles", id_like="suse"),
        )
        assert "zypper --non-interactive migration" in call["command"]

    @pytest.mark.asyncio
    async def test_freebsd_update_is_non_interactive(self, system_control):
        _result, call = await self._run(
            system_control,
            {"method": "freebsd-update", "to_version": "14.1-RELEASE"},
            _ident(system="FreeBSD"),
        )
        cmd = call["command"]
        assert "--not-running-from-cron -r 14.1-RELEASE upgrade" in cmd
        assert "freebsd-update -f " in cmd and "MergeChanges" in cmd
        assert "yes | " in cmd
        # Before sudo (kept by env_keep), never after it (needs SETENV).
        assert "sudo PAGER" not in cmd and "EDITOR=true" in cmd

    @pytest.mark.asyncio
    async def test_arch_is_rolling(self, system_control):
        result, call = await self._run(
            system_control,
            {"method": "zypper-dup"},
            _ident(family="arch", distro_id="arch"),
        )
        assert result["success"] is False
        assert call is None

    @pytest.mark.asyncio
    async def test_unknown_method(self, system_control):
        result, _call = await self._run(
            system_control, {"method": "bogus"}, _ident(system="Plan9")
        )
        assert result["success"] is False
        assert "bogus" in result["error"]

    @pytest.mark.asyncio
    async def test_result_echoes_job_and_method(self, system_control):
        result, _call = await self._run(
            system_control,
            {"method": "do-release-upgrade", "to_version": "26.10", "job_id": "j9"},
            _ident(family="debian", distro_id="ubuntu", id_like="debian"),
        )
        assert result["job_id"] == "j9"
        assert result["method"] == "do-release-upgrade"
        assert result["to_version"] == "26.10"

    @pytest.mark.asyncio
    async def test_freebsd_marker_written_and_cleared_on_failure(self, system_control):
        with (
            patch(f"{_RU}_resume.write_marker") as write,
            patch(f"{_RU}_resume.clear_marker") as clear,
            patch(f"{_RU}_platforms.freebsd_conf_path", return_value="/tmp/c"),
            patch(f"{_RU}.host_identity", return_value=_ident(system="FreeBSD")),
            patch.object(
                system_control,
                "execute_shell_command",
                new=AsyncMock(return_value={"success": False}),
            ),
        ):
            await system_control.release_upgrade(
                {"method": "freebsd-update", "to_version": "14.3", "job_id": "f1"}
            )
        write.assert_called_once_with("14.3-RELEASE", "f1")
        clear.assert_called_once()

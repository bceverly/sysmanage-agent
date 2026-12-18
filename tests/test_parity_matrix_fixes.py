# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Bugs the platform-parity matrix turned up, fixed (ROADMAP 28.16).

* The periodic child-host report asked the legacy child-host stubs, which
  always answer an empty list, so every host reported no child hosts; the
  reporter that runs the hypervisor listing was never wired in.
* A macOS account create ignored every failed ``dscl`` step and answered
  "created successfully" (audit G-3).
* Choosing a package manager for an install ran ``which``, which Arch's base
  and minimal Fedora/RHEL images do not have, and fell back to apt (C8).
"""

# pylint: disable=missing-function-docstring,protected-access

import subprocess
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.communication.child_host_reporter import ChildHostReporter
from src.sysmanage_agent.communication.data_collector import DataCollector
from src.sysmanage_agent.collection.update_detection import UpdateDetector
from src.sysmanage_agent.operations.user_account_operations import UserAccountOperations


def test_the_periodic_child_host_report_runs_the_listing():
    collector = DataCollector(Mock())
    assert isinstance(collector.child_host_collector, ChildHostReporter)


@pytest.mark.asyncio
async def test_the_listing_runs_off_the_event_loop():
    agent = Mock()
    agent.registration.get_system_info.return_value = {"hostname": "h"}
    agent.registration_manager.get_host_approval_from_db.return_value = None
    agent.create_message.return_value = {"message_id": "m"}
    agent.send_message = AsyncMock(return_value=True)
    reporter = ChildHostReporter(agent)
    with patch("platform.system", return_value="Linux"), patch(
        "asyncio.to_thread", new=AsyncMock(return_value="")
    ) as to_thread:
        await reporter.send_child_hosts_update()
    to_thread.assert_awaited_once_with(reporter._list_child_hosts, "linux")
    agent.send_message.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_failed_dscl_step_fails_the_macos_user_create():
    ops = UserAccountOperations(Mock())
    ops._macos_ids = AsyncMock(return_value={})  # no existing accounts (28.2)
    results = [{"success": True}, {"success": False, "error": "eDSPermissionError"}]
    with patch.object(
        ops,
        "_run_dscl_command",
        new=AsyncMock(side_effect=results + [{"success": True}] * 9),
    ), patch.object(ops, "_run_command", new=AsyncMock(return_value={"success": True})):
        result = await ops._create_macos_user({"username": "alice", "uid": 600})
    assert result["success"] is False
    assert "eDSPermissionError" in result["error"]


@pytest.mark.asyncio
async def test_a_failed_home_directory_fails_the_macos_user_create():
    ops = UserAccountOperations(Mock())
    ops._macos_ids = AsyncMock(return_value={})  # no existing accounts (28.2)
    with patch.object(
        ops, "_run_dscl_command", new=AsyncMock(return_value={"success": True})
    ), patch.object(
        ops,
        "_run_command",
        new=AsyncMock(return_value={"success": False, "error": "no"}),
    ):
        result = await ops._create_macos_user({"username": "alice", "uid": 600})
    assert result["success"] is False


@pytest.mark.asyncio
async def test_a_failed_dscl_step_fails_the_macos_group_create():
    ops = UserAccountOperations(Mock())
    ops._macos_ids = AsyncMock(return_value={})  # no existing accounts (28.2)
    with patch.object(
        ops, "_run_dscl_command",
        new=AsyncMock(return_value={"success": False, "error": "denied"}),
    ):  # fmt: skip
        result = await ops._create_macos_group({"group_name": "staff2", "gid": 700})
    assert result["success"] is False


def test_without_which_the_package_manager_is_found_on_path():
    detector = UpdateDetector()
    detector.platform = "linux"
    with patch("subprocess.run", side_effect=FileNotFoundError("which")), patch(
        "shutil.which",
        side_effect=lambda name: "/usr/bin/pacman" if name == "pacman" else None,
    ):
        assert detector._detect_best_package_manager() == "pacman"


def test_a_missing_command_is_still_missing():
    detector = UpdateDetector()
    detector.platform = "linux"
    with patch(
        "subprocess.run", side_effect=subprocess.CalledProcessError(1, ["which", "x"])
    ):
        assert detector._command_exists("x") is False

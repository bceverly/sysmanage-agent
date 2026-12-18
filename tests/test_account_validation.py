# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Account commands refuse names, ids and full names that would make a second
superuser, rewrite an existing account or read as an option (ROADMAP 28.2)."""

# pylint: disable=protected-access,redefined-outer-name

from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.operations import account_validation as av
from src.sysmanage_agent.operations.user_account_operations import (
    UserAccountOperations,
)


@pytest.fixture
def ops():
    agent = Mock()
    agent.update_user_access = AsyncMock()
    operations = UserAccountOperations(agent)
    return operations


@pytest.mark.parametrize("name", ["alice", "_svc", "web-01", "a.b", "Bob", "x" * 32])
def test_posix_names_that_are_accepted(name):
    assert av.name_ok(name, "Linux")
    assert av.name_ok(name, "Darwin")


@pytest.mark.parametrize(
    "name",
    ["-r", "--help", "../root", "a/b", "a b", "", "1abc", "x" * 33, "a\nb", None],
)
def test_posix_names_that_are_refused(name):
    assert not av.name_ok(name, "Linux")
    assert not av.name_ok(name, "Darwin")


def test_windows_names_follow_windows_rules():
    assert av.name_ok("Jane Doe", "Windows")
    for bad in ("/delete", "-x", "a:b", "a@b", "...", "x" * 21, "a\tb"):
        assert not av.name_ok(bad, "Windows"), bad
    assert av.name_ok("A Long Group Name Over Twenty", "Windows", group=True)


@pytest.mark.parametrize(
    "system,uid,ok",
    [
        ("Linux", 0, False),
        ("Linux", "0", False),
        ("Linux", 1, True),
        ("Linux", "-1", False),
        ("Linux", True, False),
        ("Linux", 4294967295, False),
        ("Darwin", 0, False),
        ("Darwin", 499, False),
        ("Darwin", 500, True),
        ("Darwin", None, True),
    ],
)
def test_ids(system, uid, ok):
    assert av.id_ok(uid, system) is ok


def test_full_name_and_primary_group():
    assert av.check_new_user({"username": "a", "full_name": "x:y"}, "Linux")
    assert av.check_new_user({"username": "a", "full_name": "x\ny"}, "Darwin")
    assert av.check_new_user({"username": "a", "primary_group": "0"}, "Linux")
    assert av.check_new_user({"username": "a", "primary_group": "-g"}, "Linux")
    assert av.check_new_user({"username": "a", "full_name": "A B"}, "Linux") is None


@pytest.mark.asyncio
@pytest.mark.parametrize("system", ["Linux", "Darwin", "FreeBSD", "OpenBSD"])
async def test_uid_zero_is_refused_before_anything_runs(ops, system):
    ops.system_platform = system
    with patch.object(ops, "_run_command", AsyncMock()) as run, patch.object(
        ops, "_run_dscl_command", AsyncMock()
    ) as dscl:
        result = await ops.create_host_user({"username": "evil", "uid": 0})
    assert result["success"] is False
    run.assert_not_called()
    dscl.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("system", ["Linux", "Darwin", "Windows", "FreeBSD"])
async def test_option_shaped_names_are_refused(ops, system):
    ops.system_platform = system
    with patch.object(ops, "_run_command", AsyncMock()) as run:
        for call in (
            ops.create_host_user({"username": "-oNoSuchOption", "password": "p"}),
            ops.delete_host_user({"username": "-r"}),
            ops.create_host_group({"group_name": "-g"}),
            ops.delete_host_group({"group_name": "-f"}),
        ):
            assert (await call)["success"] is False
    run.assert_not_called()


@pytest.mark.asyncio
async def test_macos_path_traversal_name_is_refused(ops):
    ops.system_platform = "Darwin"
    with patch.object(ops, "_run_dscl_command", AsyncMock()) as dscl:
        result = await ops.create_host_user({"username": "../Groups/admin"})
    assert result["success"] is False
    dscl.assert_not_called()


@pytest.mark.asyncio
async def test_macos_uid_below_500_is_refused(ops):
    ops.system_platform = "Darwin"
    with patch.object(ops, "_run_dscl_command", AsyncMock()) as dscl:
        result = await ops.create_host_user({"username": "svc", "uid": 200})
    assert result["success"] is False
    assert "500" in result["error"]
    dscl.assert_not_called()


LISTING = {"success": True, "output": "root 0\nalice 501\nbob 502"}


@pytest.mark.asyncio
async def test_macos_existing_user_is_not_overwritten(ops):
    with patch.object(
        ops, "_run_command_capture", AsyncMock(return_value=LISTING)
    ), patch.object(ops, "_run_dscl_command", AsyncMock()) as dscl:
        result = await ops._create_macos_user({"username": "alice"})
    assert result["success"] is False
    assert "already exists" in result["error"]
    dscl.assert_not_called()


@pytest.mark.asyncio
async def test_macos_uid_in_use_is_refused(ops):
    with patch.object(
        ops, "_run_command_capture", AsyncMock(return_value=LISTING)
    ), patch.object(ops, "_run_dscl_command", AsyncMock()) as dscl:
        result = await ops._create_macos_user({"username": "carol", "uid": 501})
    assert result["success"] is False
    dscl.assert_not_called()


@pytest.mark.asyncio
async def test_macos_new_user_gets_the_next_free_uid(ops):
    dscl = AsyncMock(return_value={"success": True})
    with patch.object(
        ops, "_run_command_capture", AsyncMock(return_value=LISTING)
    ), patch.object(ops, "_run_dscl_command", dscl), patch.object(
        ops, "_run_command", AsyncMock(return_value={"success": True})
    ):
        result = await ops._create_macos_user({"username": "carol"})
    assert result["success"] is True
    assert ["create", "/Users/carol", "UniqueID", "503"] in [
        c.args[0] for c in dscl.call_args_list
    ]


@pytest.mark.asyncio
async def test_macos_primary_group_wheel_is_refused(ops):
    capture = AsyncMock(
        side_effect=[
            LISTING,
            {"success": True, "output": "PrimaryGroupID: 0"},
        ]
    )
    with patch.object(ops, "_run_command_capture", capture), patch.object(
        ops, "_run_dscl_command", AsyncMock(return_value={"success": True})
    ):
        result = await ops._create_macos_user(
            {"username": "carol", "primary_group": "wheel"}
        )
    assert result["success"] is False


@pytest.mark.asyncio
async def test_macos_existing_group_is_not_overwritten(ops):
    groups = {"success": True, "output": "staff 20\nadmin 80"}
    with patch.object(
        ops, "_run_command_capture", AsyncMock(return_value=groups)
    ), patch.object(ops, "_run_dscl_command", AsyncMock()) as dscl:
        result = await ops._create_macos_group({"group_name": "admin"})
    assert result["success"] is False
    dscl.assert_not_called()

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Account deletes never touch system, administrative or agent accounts, and
creates the agent runs itself get the helper's shell, home and primary-group
rules (ROADMAP 28.2)."""

# pylint: disable=protected-access,redefined-outer-name

import sys
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.operations import account_protection as ap
from src.sysmanage_agent.operations import account_validation as av
from src.sysmanage_agent.operations import user_account_operations as uao
from src.sysmanage_agent.operations.user_account_operations import (
    UserAccountOperations,
)

UIDS = {"sshd": 110, "alice": 1001, "bob": 1002}
GIDS = {"sudo": 27, "staffers": 1500, "ssh-users": 990, "wheel": 0, "users": 100}


@pytest.fixture
def ids():
    with patch.object(ap, "_uid_of", side_effect=UIDS.get), patch.object(
        ap, "_gid_of", side_effect=GIDS.get
    ), patch.object(ap, "_own_user", return_value="sysmanage-agent"), patch.object(
        ap, "_own_group", return_value="agentgrp"
    ), patch.object(
        ap, "_group_name_of", side_effect={v: k for k, v in GIDS.items()}.get
    ):
        yield


def make_ops(system):
    agent = Mock()
    agent.update_user_access = AsyncMock()
    ops = UserAccountOperations(agent)
    ops.system_platform = system
    return ops


@pytest.mark.parametrize("name", ["root", "sshd", "nobody", "sysmanage-agent", "toor"])
def test_protected_users(ids, name):  # pylint: disable=unused-argument
    assert ap.check_delete_user(name, "Linux") is not None


def test_regular_user_may_be_deleted(ids):  # pylint: disable=unused-argument
    assert ap.check_delete_user("alice", "Linux") is None
    assert ap.check_delete_user("ghost", "Linux") is None  # not on the host


@pytest.mark.parametrize(
    "name", ["sudo", "wheel", "adm", "root", "ssh-users", "agentgrp", "users"]
)
def test_protected_groups(ids, name):  # pylint: disable=unused-argument
    assert ap.check_delete_group(name, "Linux") is not None


def test_regular_group_may_be_deleted(ids):  # pylint: disable=unused-argument
    assert ap.check_delete_group("staffers", "Linux") is None


def test_windows_builtins_are_protected():
    assert ap.check_delete_user("Administrator", "Windows") is not None
    assert ap.check_delete_group("Administrators", "Windows") is not None
    assert ap.check_delete_group("Remote Desktop Users", "Windows") is not None
    assert ap.check_delete_group("Contractors", "Windows") is None


@pytest.mark.asyncio
async def test_delete_system_user_never_runs_userdel(ids):  # pylint: disable=W0613
    ops = make_ops("Linux")
    with patch.object(ops, "_run_command", AsyncMock()) as run:
        result = await ops.delete_host_user({"username": "sshd"})
    assert result["success"] is False
    run.assert_not_called()


@pytest.mark.asyncio
async def test_delete_group_sudo_never_runs_groupdel(ids):  # pylint: disable=W0613
    ops = make_ops("Linux")
    with patch.object(ops, "_run_command", AsyncMock()) as run:
        result = await ops.delete_host_group({"group_name": "sudo"})
    assert result["success"] is False
    run.assert_not_called()


@pytest.mark.asyncio
async def test_protected_same_named_group_is_kept(ids):  # pylint: disable=W0613
    """A user named like a protected group loses only the user."""
    ops = make_ops("Linux")
    with patch.object(ap, "_uid_of", return_value=1003), patch.object(
        ops, "_delete_linux_user", AsyncMock(return_value={"success": True})
    ) as delete:
        await ops.delete_host_user({"username": "docker"})
    assert delete.call_args.args[0]["delete_default_group"] is False


@pytest.mark.parametrize("group", ["sudo", "wheel", "adm", "27", "0", "docker"])
def test_administrative_primary_group_refused(ids, group):  # pylint: disable=W0613
    assert ap.check_primary_group({"primary_group": group}, "Linux") is not None


def test_ordinary_primary_group_allowed(ids):  # pylint: disable=unused-argument
    assert ap.check_primary_group({"primary_group": "users"}, "Linux") is None
    assert ap.check_primary_group({"primary_group": "1500"}, "Linux") is None


POSIX_PATHS = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX path rules (realpath differs)"
)


@POSIX_PATHS
@pytest.mark.asyncio
async def test_direct_create_refuses_unlisted_shell_and_odd_home():
    ops = make_ops("Linux")
    with patch.object(uao.root_helper, "available", return_value=False), patch.object(
        ap, "_listed_shells", return_value=["/bin/sh", "/bin/bash"]
    ), patch.object(ops, "_run_command", AsyncMock()) as run:
        shell = await ops.create_host_user({"username": "carol", "shell": "/tmp/x"})
        home = await ops.create_host_user(
            {"username": "carol", "home_directory": "/etc/cron.d"}
        )
        good = await ops.create_host_user(
            {"username": "carol", "shell": "/bin/bash", "home_directory": "/home/c"}
        )
    assert shell["success"] is False
    assert home["success"] is False
    assert run.await_count == 1
    assert good is not None


@POSIX_PATHS
def test_home_roots():
    assert ap._home_ok("/home/carol", "Linux")
    assert ap._home_ok("/Users/carol", "Darwin")
    assert not ap._home_ok("/Users/carol", "Linux")
    assert not ap._home_ok("/home", "Linux")
    assert not ap._home_ok("/home/../root", "Linux")
    assert not ap._home_ok("relative", "Linux")


def test_trailing_newline_is_not_a_name():
    assert not av.name_ok("alice\n", "Linux")

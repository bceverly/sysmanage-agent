# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backfilled regression tests for 28.2 command-inventory fixes that had no
test of their own (ROADMAP 28.7).  Each test names its finding id in
``findings/28-2-inventory-part1.yaml``."""

# pylint: disable=protected-access,unused-import,redefined-outer-name

import os
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest

from src.sysmanage_agent.collection import (
    update_detection_windows_apply as windows_apply,
)
from src.sysmanage_agent.collection.update_detection_windows import (
    WindowsUpdateDetector,
)
from src.sysmanage_agent.operations import (
    linux_repository_operations,
    repository_files,
)
from src.sysmanage_agent.operations.linux_repository_operations import (
    LinuxRepositoryOperations,
)
from src.sysmanage_agent.operations.update_operations import UpdateOperations
from tests.agent_helper_support import _helper  # noqa: F401

POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")


@pytest.fixture
def repo_ops():
    """Linux repository operations with a stub agent."""
    return LinuxRepositoryOperations(MagicMock())


def _ok_runner():
    return AsyncMock(return_value={"success": True, "result": {"stdout": ""}})


# ------------------------------------------- repository names (notes 30, 34, 35)


@pytest.mark.asyncio
async def test_disable_refuses_an_option_shaped_name(repo_ops):
    """inv1-disable-repository-leading-dash: zypper modifyrepo --disable
    --all (and dnf config-manager --set-disabled with an option) disabled
    every repository as root."""
    run = AsyncMock()
    with patch.object(linux_repository_operations, "run_elevated", run):
        zypper = await repo_ops.disable_zypper_repository("--all")
        dnf = await repo_ops.disable_yum_repository("--setopt=gpgcheck=0")
    assert zypper["success"] is False
    assert dnf["success"] is False
    run.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method, argument, argv",
    [
        ("disable_zypper_repository", "myrepo",
         ["zypper", "modifyrepo", "--disable", "--", "myrepo"]),
        ("enable_zypper_repository", "myrepo",
         ["zypper", "modifyrepo", "--enable", "--", "myrepo"]),
        ("delete_zypper_repository", {"name": "myrepo"},
         ["zypper", "removerepo", "--", "myrepo"]),
        ("enable_yum_repository", "myrepo",
         ["dnf", "config-manager", "--set-enabled", "--", "myrepo"]),
        ("disable_yum_repository", "myrepo",
         ["dnf", "config-manager", "--set-disabled", "--", "myrepo"]),
    ],
)  # fmt: skip
async def test_repository_toggles_end_the_options(repo_ops, method, argument, argv):
    """inv1-delete-zypper-repository-leading-dash,
    inv1-disable-repository-leading-dash, inv1-enable-repository-leading-dash:
    the repository name follows '--', so it is never read as an option."""
    run = _ok_runner()
    with patch.object(linux_repository_operations, "run_elevated", run):
        await getattr(repo_ops, method)(argument)
    assert run.await_args.args[0] == argv


# ------------------------------------------------ repository files (note 31)


def test_a_root_agent_never_follows_a_repository_file_link():
    """inv1-root-repository-file-confined: a repository file that is a
    symlink could point a root rm -f or install at any file."""
    path = "/etc/yum.repos.d/x.repo"
    with patch.object(repository_files.os.path, "islink", return_value=True):
        assert repository_files.repository_path_problem(path) is not None
    with patch.object(repository_files.os.path, "islink", return_value=False):
        assert repository_files.repository_path_problem(path) is None


# ----------------------------------------------------- update ids (note 15)


def test_mas_is_checked_by_the_id_it_runs():
    """inv1-winget-mas-bundle-id-checked: mas upgrade ran bundle_id while
    only the name was checked."""
    ops = UpdateOperations(Mock())
    kept, refused = ops._drop_unsafe_names(
        [{"name": "Xcode", "package_manager": "mas", "bundle_id": "--evil"}]
    )
    assert not kept and refused


def test_winget_falls_back_to_the_checked_name_when_the_id_is_null():
    """inv1-winget-mas-bundle-id-checked: a null bundle_id reached winget as
    None instead of the name that was checked."""
    with patch("platform.system", return_value="Windows"):
        detector = WindowsUpdateDetector()
    process = Mock()
    process.poll.return_value = 0
    process.communicate.return_value = ("Success", "")
    results = {"updated_packages": [], "failed_packages": []}
    with patch.object(windows_apply.subprocess, "Popen", return_value=process) as popen:
        detector._apply_winget_updates(
            [{"package_name": "Git.Git", "bundle_id": None}], results
        )
    argv = popen.call_args.args[0]
    assert "Git.Git" in argv
    assert None not in argv


# ------------------------------------------- helper backup names (note 17)


@POSIX_ONLY
@pytest.mark.parametrize(
    "name, good", [("ACCOUNT", "restate"), ("REPO_DIR", "web01-old")]
)
def test_helper_backup_names_refuse_a_final_newline(helper, name, good):
    """inv1-backup-grant-fields-anchored: the root helper's account and
    repo_dir checks ended in '$', so a final newline passed into grant and
    job files."""
    pattern = helper.load_part("backup")[name]
    assert pattern.match(good)
    assert not pattern.match(good + "\n")

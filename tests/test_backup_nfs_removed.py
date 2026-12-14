# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""SysManage's NFS backup transport is gone (server ROADMAP 28.10).

restate-proxy is the only way a host reaches its backup storage.  A job file
that still names an NFS source or mount -- a configure from an older server,
or a policy saved before the agent was upgraded -- is refused with a plain
reason, reported back the way other job-validation refusals are, and logged
once."""

# pylint: disable=protected-access,redefined-outer-name,unused-import

import json
import logging
import sys

import pytest

from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401
    FEATURES,
    PID,
    RID,
    STORAGE_TARGET,
    _drain,
    _host_policy,
    _sent,
    _touch_jobs,
    agent,
    job_files,
    ops,
)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Linux-only feature")

NFS = {"server": "192.168.4.10", "path": "/restate/nas-1"}


def _nfs_host_policy():
    params = _host_policy()
    params["target"] = {"mount_point": "/mnt/sysmanage-backup", "repo_dir": "nas-1",
                        "nfs": NFS}  # fmt: skip
    return params


def _refusals(caplog):
    return [r for r in caplog.records if "no longer supports" in r.getMessage()]


@pytest.mark.asyncio
async def test_an_nfs_configure_is_refused_with_the_plain_reason(ops, caplog):
    caplog.set_level(logging.WARNING)
    answer = await ops.backup_configure(_nfs_host_policy())
    assert answer["success"] is False
    assert answer["reason"] == "invalid_policy"
    assert answer["error"] == v.nfs_removed_message()
    assert "restate-proxy on the server" in answer["error"]
    # Refused like any invalid policy: it still says what restate can do.
    assert "abilities" in answer
    assert ops._policy(PID) is None  # nothing installed, nothing saved
    assert not ops.fake.ran("install")


@pytest.mark.asyncio
async def test_the_refusal_is_logged_once_however_often_it_is_sent(ops, caplog):
    caplog.set_level(logging.WARNING)
    for _ in range(3):
        answer = await ops.backup_configure(_nfs_host_policy())
        assert answer["reason"] == "invalid_policy"
    assert len(_refusals(caplog)) == 1


@pytest.mark.asyncio
async def test_a_storage_configure_not_on_the_proxy_is_refused(ops):
    params = {"policy_id": PID, "role": "storage", "target": STORAGE_TARGET,
              "jobs": {"check": {"read_all": True}}}  # fmt: skip
    answer = await ops.backup_configure(params)
    assert answer["success"] is False and answer["reason"] == "invalid_policy"
    assert answer["error"] == v.nfs_removed_message()


def _save_policy(ops, **entry):
    policies = ops._load("policies.json")
    policies[PID] = {"role": "host", "repository": "/mnt/sysmanage-backup/nas-1",
                     "mount_point": "/mnt/sysmanage-backup",
                     "actions": ["capture", "snapshots"], **entry}  # fmt: skip
    ops._save("policies.json", policies)


@pytest.mark.asyncio
async def test_a_capture_of_a_policy_saved_on_nfs_is_refused(ops, job_files, caplog):
    caplog.set_level(logging.WARNING)
    _save_policy(ops, nfs=NFS, proxy=None, remote_jobs=[])
    _touch_jobs(job_files, "capture")
    for _ in range(2):
        answer = await ops.backup_run(
            {"run_id": RID, "policy_id": PID, "action": "capture"}
        )
        assert answer["success"] is False
        assert answer["reason"] == "invalid_policy"
        assert answer["error"] == v.nfs_removed_message()
    assert not ops.fake.ran("systemctl", "--no-block")  # nothing started
    assert not ops.fake.ran("mount") and not ops.fake.ran("systemd-mount")
    assert len(_refusals(caplog)) == 1


@pytest.mark.asyncio
async def test_a_proxy_policy_whose_restate_cannot_capture_is_told_to_upgrade(
    ops, job_files
):
    _save_policy(ops, proxy={"url": "https://nas:8443/v1/h"}, remote_jobs=[])
    _touch_jobs(job_files, "capture")
    answer = await ops.backup_run(
        {"run_id": RID, "policy_id": PID, "action": "capture"}
    )
    assert answer["success"] is False and answer["reason"] == "tool_outdated"
    assert "Upgrade restate" in answer["error"]


@pytest.mark.asyncio
async def test_a_configure_for_a_restate_that_cannot_capture_remotely_is_refused(
    ops, monkeypatch
):
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: FEATURES))
    answer = await ops.backup_configure(_host_policy())
    assert answer["success"] is False and answer["reason"] == "tool_outdated"


@pytest.mark.asyncio
async def test_an_estimate_needs_no_proxy(ops, job_files):
    _save_policy(ops, nfs=NFS, proxy=None, remote_jobs=[], actions=["estimate"])
    _touch_jobs(job_files, "estimate")
    answer = await ops.backup_run(
        {"run_id": RID, "policy_id": PID, "action": "estimate"}
    )
    assert answer["success"] is True, answer


@pytest.mark.asyncio
async def test_prepare_of_a_storage_policy_saved_on_nfs_reports_why(
    ops, agent, monkeypatch, tmp_path
):
    repository = tmp_path / "srv" / "h-1"
    policies = {PID: {"role": "storage", "repository": str(repository),
                      "mount_point": str(tmp_path / "srv"), "actions": ["check"],
                      "proxy": {"enabled": False}}}  # fmt: skip
    ops._save("policies.json", policies)
    answer = await ops.backup_run(
        {"run_id": RID, "policy_id": PID, "action": "prepare"}
    )
    assert answer["success"] is True
    await _drain(ops)
    report = _sent(agent, "backup_result")[0]
    assert report["status"] == "failed"
    assert report["result"]["reason"] == "nfs_removed"
    assert report["result"]["errors"] == [v.nfs_removed_message()]
    assert not ops.fake.ran("exportfs") and not ops.fake.ran("zfs")
    assert "sharenfs" not in json.dumps(ops.fake.calls)

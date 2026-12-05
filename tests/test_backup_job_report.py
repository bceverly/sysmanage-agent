# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""What the agent reports about the job files a run used and the storage it
serves (27.4 lab proof, 2026-12-04).

* A capture reports the repository its job file named when it started, and
  whether it encrypted: "Back up now" right after encryption was turned on
  ran the old job files, and the server recorded the unencrypted snapshot as
  being in the new, encrypted repository.
* A storage host lists its target's directory with each report, so a
  repository left on a pool (its policy deleted) counts against the quota
  until it is really gone."""

# pylint: disable=protected-access,redefined-outer-name

import asyncio
import json
import sys
from unittest.mock import AsyncMock

import pytest

from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_lifecycle_mixin as lifecycle
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import storage_space
from tests.backup_ops_support import (  # noqa: F401  pylint: disable=unused-import
    PID,
    RID,
    _drain,
    _host_policy,
    _sent,
    _touch_jobs,
    _write,
    agent,
    job_files,
    ops,
)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Linux-only feature")


@pytest.mark.asyncio
async def test_a_capture_reports_the_repository_its_job_file_named(
    ops, agent, job_files
):
    await ops.backup_configure(_host_policy())
    _touch_jobs(job_files, "capture")
    unit = contract.unit_name(PID, "capture")
    await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "capture"})
    # The job files change while it runs: what it STARTED with is reported.
    await ops.backup_configure(
        _host_policy(target={"mount_point": "/mnt/sysmanage-backup",
                             "repo_dir": "nas-1-enc"})  # fmt: skip
    )
    ops.fake.active.add(unit)
    await asyncio.sleep(0.01)
    _write(job_builder.result_path(ops.state_dir, PID, "capture"),
           json.dumps({"schema": 1, "exit": 0, "status": "ok"}))  # fmt: skip
    ops.fake.exit_status = "0"
    ops.fake.active.discard(unit)
    await _drain(ops)
    report = _sent(agent, "backup_result")[0]
    assert report["job"] == {"repo_dir": "nas-1", "encrypted": False}


@pytest.mark.asyncio
async def test_other_runs_report_no_job_facts(ops, agent, job_files):
    await ops.backup_configure(_host_policy())
    _touch_jobs(job_files, "snapshots")
    await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "snapshots"})
    _write(job_builder.result_path(ops.state_dir, PID, "snapshots"),
           json.dumps({"schema": 1, "exit": 0, "status": "ok"}))  # fmt: skip
    await _drain(ops)
    assert "job" not in _sent(agent, "backup_result")[0]


def test_job_facts_say_whether_the_capture_encrypts():
    assert lifecycle._job_facts(
        {"repository": "/mnt/b/web-01-enc", "encrypt_key": "-----BEGIN"}
    ) == {"repo_dir": "web-01-enc", "encrypted": True}
    assert lifecycle._job_facts({"repository": "/mnt/b/web-01/"}) == {
        "repo_dir": "web-01", "encrypted": False,
    }  # fmt: skip
    assert lifecycle._job_facts(None) is None
    assert lifecycle._job_facts({"repository": ""}) is None


@pytest.mark.asyncio
async def test_a_storage_report_lists_the_targets_directory(ops, agent, monkeypatch):
    storage = {"policy_id": PID, "role": "storage",
               "mount_point": "/srv/pool/acme", "repository": "/srv/pool/acme/h-1"}  # fmt: skip
    monkeypatch.setattr(ops, "_policy", lambda _pid: storage)
    monkeypatch.setattr(ops, "_storage_findings", AsyncMock(return_value=[]))
    monkeypatch.setattr(storage_space.os, "listdir",
                        lambda path: ["h-1", "gone-host", ".zfs"])  # fmt: skip
    await ops._report({"run_id": RID, "policy_id": PID})
    assert _sent(agent, "backup_result")[0]["storage_entries"] == ["gone-host", "h-1"]
    monkeypatch.setattr(storage_space.os, "listdir", _unreadable)
    await ops._report({"run_id": RID, "policy_id": PID})
    assert "storage_entries" not in _sent(agent, "backup_result")[1]


def _unreadable(path):
    raise PermissionError(path)


def test_entries_are_none_unless_the_whole_listing_can_be_sent():
    assert storage_space.entries("relative/path", lambda p: ["a"]) is None
    assert storage_space.entries(None) is None
    assert storage_space.entries("/srv", _unreadable) is None
    many = [f"h-{n}" for n in range(storage_space.MAX_ENTRIES + 1)]
    assert storage_space.entries("/srv", lambda p: many) is None
    assert storage_space.entries("/srv", lambda p: ["b", "a", ".hidden"]) == ["a", "b"]

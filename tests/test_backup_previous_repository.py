# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The repository before an encrypted one (Pro+ backup_engine, 24.6 S3).

Encryption starts a new repository; the plain one stays restorable.  The
agent reads it only when a restore or listing says ``previous: true`` and the
server configured it -- a request can never name a path.  Both are reached
through restate-proxy (28.10): a previous repository that still names an NFS
export is refused."""

# pylint: disable=protected-access,redefined-outer-name

import sys

import pytest

from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import repository_choice
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401  pylint: disable=unused-import
    PID,
    PROXY_FEATURES,
    PROXY_URL,
    RID,
    _host_policy,
    agent,
    ops,
)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Linux-only feature")
OLD_NFS = {"server": "192.168.4.10", "path": "/restate/nas-1"}
PROXY = {"url": PROXY_URL, "previous_url": PROXY_URL + ".previous"}


def _check(target):
    params = {"policy_id": PID, "role": "host",
              "target": dict(target, proxy=PROXY),
              "jobs": {"capture": {}, "snapshots": {}}}  # fmt: skip
    return v.check_policy(params, realpath=lambda p: p, isdir=lambda p: True)


def test_the_previous_repository_sits_beside_the_current_one():
    policy = _check({"mount_point": "/mnt/sysmanage-backup", "repo_dir": "nas-1-enc",
                     "previous": {"repo_dir": "nas-1"}})  # fmt: skip
    assert policy["previous"] == {"repository": "/mnt/sysmanage-backup/nas-1"}
    assert (
        _check({"mount_point": "/mnt/sysmanage-backup", "repo_dir": "x"})["previous"]
        is None
    )


@pytest.mark.parametrize(
    "previous",
    [{"repo_dir": "../etc"}, {"repo_dir": "nas-1-enc"}, {"repo_dir": "a", "path": "/x"},
     {"repo_dir": "a", "nfs": {"server": "nas", "path": "/x"}}, "nas-1"],
)  # fmt: skip
def test_a_hostile_previous_repository_is_refused(previous):
    with pytest.raises(v.PolicyError):
        _check({"mount_point": "/mnt/sysmanage-backup", "repo_dir": "nas-1-enc",
                "previous": previous})  # fmt: skip


def test_a_previous_repository_on_nfs_is_refused_plainly():
    with pytest.raises(v.NfsRemoved) as refused:
        _check({"mount_point": "/mnt/sysmanage-backup", "repo_dir": "nas-1-enc",
                "previous": {"repo_dir": "nas-1", "nfs": OLD_NFS}})  # fmt: skip
    assert "restate-proxy" in str(refused.value)
    # An empty one names nothing: still fine.
    policy = _check({"mount_point": "/mnt/sysmanage-backup", "repo_dir": "nas-1-enc",
                     "previous": {"repo_dir": "nas-1", "nfs": None}})  # fmt: skip
    assert policy["previous"] == {"repository": "/mnt/sysmanage-backup/nas-1"}


def test_a_request_cannot_ask_for_a_previous_repository_that_is_not_there():
    policy = {"repository": "/r/new", "previous": None}
    assert repository_choice.choose(policy, {}) == ("/r/new", False)
    with pytest.raises(v.PolicyError):
        repository_choice.choose(policy, {"previous": True})
    with pytest.raises(v.PolicyError):
        repository_choice.choose(policy, {"previous": "yes"})


@pytest.mark.asyncio
async def test_a_restore_from_the_previous_repository_goes_through_its_proxy(
    ops, monkeypatch
):
    rendered = []
    real = contract.render_job
    monkeypatch.setattr(
        contract, "render_job", lambda job: rendered.append(job) or real(job)
    )
    await ops.backup_configure(_host_policy(target={
        "mount_point": "/mnt/sysmanage-backup", "repo_dir": "nas-1-enc",
        "proxy": PROXY, "previous": {"repo_dir": "nas-1"}}))  # fmt: skip
    answer = await ops.backup_restore({"run_id": RID, "policy_id": PID,
                                       "include": ["/etc/hosts"], "previous": True})  # fmt: skip
    assert answer["status"] == "started", answer
    assert rendered[-1]["repository"] == PROXY_URL + ".previous"
    assert not ops.fake.ran("mount")
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_a_listing_of_the_current_repository_is_unchanged(ops, monkeypatch):
    features = dict(PROXY_FEATURES, job_commands=["capture", "list", "status"])
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: features))
    rendered = []
    real = contract.render_job
    monkeypatch.setattr(
        contract, "render_job", lambda job: rendered.append(job) or real(job)
    )
    await ops.backup_configure(_host_policy())
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "list",
                                   "snapshot": "s1", "path": "/"})  # fmt: skip
    assert answer["status"] == "started", answer
    assert rendered[-1]["snapshot"].startswith(PROXY_URL + "::")
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_previous_without_one_configured_is_refused(ops):
    await ops.backup_configure(_host_policy())
    answer = await ops.backup_restore({"run_id": RID, "policy_id": PID,
                                       "include": ["/etc"], "previous": True})  # fmt: skip
    assert answer["reason"] == "invalid_request"

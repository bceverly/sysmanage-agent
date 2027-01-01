# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``rekey --rewrap`` (restate 6.0.0.15; server ROADMAP 28.5): a repository
sealed to a post-quantum key SysManage holds moves onto a tenant's own
post-quantum key in place.  The agent reports the feature for its restate
and, on a storage host, for restate AND restate-proxy; it writes
``rewrap = true`` only when the server asks and its restate can, and never
without the old secret key for a real run (restate's exit 2)."""

# pylint: disable=protected-access,redefined-outer-name,unused-import

import json
import sys

import pytest

from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.backup import rekey
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401
    PID,
    RID,
    _host_policy,
    agent,
    ops,
)
from tests.test_backup_rekey import (  # noqa: F401
    KEM_PUBLIC,
    NEW,
    OLD,
    PROXY,
    _cancel,
    rekey_ops,
)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Linux-only feature")

PQ_OLD = "restate-secret-key 1\nkem ML-KEM-1024+X448\nid 8899aabbccddeeff\nkey z\n"
REWRAP = dict(NEW, rekey_rewrap=True)
PROXY_REWRAP = dict(PROXY, rekey_rewrap=True)


# --- what is reported -------------------------------------------------------


def test_the_host_reports_rekey_rewrap_only_when_its_restate_does():
    assert contract.REKEY_REWRAP in contract.host_abilities(REWRAP)
    assert contract.REKEY_REWRAP not in contract.host_abilities(NEW)
    # Never without a rekey that signs again what it rewrites.
    assert contract.REKEY_REWRAP not in contract.host_abilities(
        dict(REWRAP, encryption={"post_quantum": "x", "rekey": True})
    )


def test_the_storage_host_needs_restate_and_its_proxy_to_rewrap():
    both = contract.storage_abilities(contract.with_proxy(REWRAP, PROXY_REWRAP))
    assert contract.REKEY_REWRAP in both and "rekey_undo" in both
    # An older proxy (6.0.0.12 or before): the client would refuse, exit 2.
    old_proxy = contract.storage_abilities(contract.with_proxy(REWRAP, PROXY))
    assert contract.REKEY_REWRAP not in old_proxy and "rekey_undo" in old_proxy
    old_restate = contract.storage_abilities(contract.with_proxy(NEW, PROXY_REWRAP))
    assert contract.REKEY_REWRAP not in old_restate
    assert contract.REKEY_REWRAP not in contract.storage_abilities(
        contract.with_proxy(REWRAP, None)
    )


# --- the job ----------------------------------------------------------------


def _job(params, decrypt_with=None):
    return rekey.build_rekey_job(
        params, repository="https://p/v1/h", state_dir="/s", group="g",
        encrypt_to="/tenant.pub", decrypt_with=decrypt_with,
    )  # fmt: skip


def test_a_rewrap_preview_needs_no_key():
    job = _job({"policy_id": PID, "dry_run": True, "rewrap": True})
    assert job["rewrap"] is True and job["dry_run"] is True
    assert "decrypt_with" not in job
    assert "rewrap = true" in contract.render_job(job)


def test_a_rewrap_run_takes_the_old_post_quantum_secret():
    job = _job({"policy_id": PID, "rewrap": True}, decrypt_with=["/old.sec"])
    assert job["rewrap"] is True and job["decrypt_with"] == ["/old.sec"]
    assert job["encrypt_to"] == "/tenant.pub"


def test_a_rewrap_run_without_decrypt_with_is_refused_like_restates_exit_2():
    with pytest.raises(v.PolicyError) as refused:
        _job({"policy_id": PID, "rewrap": True})
    assert "secret key" in str(refused.value)


def test_without_rewrap_a_rekey_is_unchanged():
    job = _job({"policy_id": PID}, decrypt_with=["/old"])
    assert "rewrap" not in job
    with pytest.raises(v.PolicyError):
        _job({"policy_id": PID, "rewrap": "yes"}, decrypt_with=["/old"])


# --- driving it -------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_host_rewraps_with_the_old_pq_secret_released_for_the_run(
    rekey_ops, monkeypatch
):
    ops = rekey_ops
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: REWRAP))
    ops.answers["keys"] = [PQ_OLD, OLD]
    ops.answers["sign_keys"] = []
    await ops.backup_configure(_host_policy())
    (ops.keys_dir / f"{PID}.asc").write_text(KEM_PUBLIC)
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "rekey",
                                   "needs_key": True, "rewrap": True})  # fmt: skip
    assert answer["status"] == "started", answer
    job = ops.rendered[-1]
    assert job["rewrap"] is True
    assert job["decrypt_with"] == [
        key_files.key_path(RID, 0),
        key_files.key_path(RID, 1),
    ]
    assert PQ_OLD not in contract.render_job(job)  # paths only, never the key
    _cancel(ops)


@pytest.mark.asyncio
async def test_an_older_restate_refuses_a_rewrap_before_anything_is_fetched(
    rekey_ops, monkeypatch
):
    ops = rekey_ops

    async def never(*_a):
        raise AssertionError("a refused rewrap fetched a key")

    monkeypatch.setattr(key_files, "fetch_answer", never)
    await ops.backup_configure(_host_policy())
    (ops.keys_dir / f"{PID}.asc").write_text(KEM_PUBLIC)
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "rekey",
                                   "needs_key": True, "rewrap": True})  # fmt: skip
    assert answer["success"] is False and answer["reason"] == "tool_outdated"
    assert rekey.RESTATE_REWRAP_VERSION in answer["error"]
    bad = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "rekey",
                                "rewrap": 1})  # fmt: skip
    assert bad["success"] is False and bad["reason"] == "invalid_request"


# --- restate's answers, as the agent reads them -----------------------------

OK = {"schema": 1, "exit": 0, "status": "ok", "files": 12, "bytes": 49152, "already_post_quantum": 3,
      "failed": 0, "failures": [], "staged": 0, "signed_snapshots": 0,
      "resigned": 0, "sums_rewritten": 0, "stopped": False,
      "rewrap": True, "rewrapped": 9}  # fmt: skip


def test_a_good_rewrap_reports_its_rewrapped_count():
    result = contract.parse_result(json.dumps(OK))
    assert contract.outcome(result, 0) == ("ok", 0)
    assert result["rewrapped"] == 9 and result["rewrap"] is True


def test_the_wrong_key_fails_each_file_exit_3():
    wrong = dict(OK, exit=3, status="incomplete", files=0, rewrapped=0, failed=12, failures=[
        {"file": "packs/ab/abcd", "error": "sealed to 8899AABBCCDDEEFF, and no secret "
                                           "key for it was given"}])  # fmt: skip
    status, code = contract.outcome(contract.parse_result(json.dumps(wrong)), 3)
    assert (status, code) == ("incomplete", 3)


def test_missing_decrypt_with_or_an_old_proxy_is_exit_2():
    assert contract.status_for_exit(2) == "failed"
    # No result file at all (restate refused before it wrote one).
    assert contract.outcome(None, 2) == ("failed", 2)


def test_a_rerun_after_success_finds_everything_already_moved():
    again = dict(OK, files=0, rewrapped=0, already_post_quantum=15)
    result = contract.parse_result(json.dumps(again))
    assert contract.outcome(result, 0) == ("ok", 0) and result["files"] == 0

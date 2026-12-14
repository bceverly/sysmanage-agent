# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backups of hosts that are gone, on an agent that elevates through sudo:
every privileged step goes to the root helper (repo_* and proxy_reload) with
the server's signed command, and nothing runs through sudo; without the
helper such an agent refuses at once (there are no sudoers rules for it)."""

# pylint: disable=protected-access,redefined-outer-name

import json
import sys

import pytest

from src.sysmanage_agent.backup import gone_repos as gone
from src.sysmanage_agent.backup import gone_repos_mixin
from src.sysmanage_agent.backup import restate_probe
from src.sysmanage_agent.core import agent_privileges, root_helper
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401  pylint: disable=unused-import
    PROXY_FEATURES,
    RID,
    _drain,
    _sent,
    agent,
    job_files,
    ops,
)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="storage host only")

ROOT = "/srv/backups/restate"
REPO = ROOT + "/web1.example.com-02dc027d"
RID_HEX = "0123456789abcdef0123456789abcdef"
STAGED = ROOT + "/.restate-destroying-" + RID_HEX
GONE_FEATURES = {**PROXY_FEATURES, "repos": True, "destroy": True}
ENVELOPE = {"message_type": "command", "signature": {"v": 1}}
DOCUMENT = {"smcmd": "command_keys"}


def _repo(**over):
    entry = {"path": REPO, "id": RID_HEX, "protected": False, "append_only": False,
             "snapshots": 3, "bytes": 4096}  # fmt: skip
    entry.update(over)
    return entry


def _listing(repos=None, leftovers=None):
    return json.dumps({"root": ROOT, "repositories": [_repo()] if repos is None else repos,
                       "leftovers": leftovers or [], "unreadable": []})  # fmt: skip


def _restate(code=0, out="", err=""):
    return {"ok": True, "exit_code": code, "stdout": out, "stderr": err}


DESTROYED = json.dumps({"id": RID_HEX, "snapshots": 3, "files": 12, "bytes": 4096})


class Helper:
    """The root helper: payloads recorded, answers scripted per op."""

    def __init__(self):
        self.payloads = []
        self.answers = {
            "repo_list": [_restate(out=_listing())],
            "repo_grants_remove": [{"ok": True, "removed": []}],
            "repo_destroy": [{**_restate(out=DESTROYED), "kind": "plain"}],
            "repo_btrfs_cleanup": [{"ok": True}],
            "proxy_reload": [{"ok": True, "reloaded": True}],
        }

    async def __call__(self, payload, timeout=None):
        assert timeout == gone_repos_mixin.HELPER_TIMEOUT
        self.payloads.append(payload)
        queue = self.answers[payload["op"]]
        return queue.pop(0) if len(queue) > 1 else queue[0]

    def ops(self):
        return [p["op"] for p in self.payloads]


@pytest.fixture
def storage(ops, monkeypatch):
    monkeypatch.setattr(
        BackupOperations, "_features", staticmethod(lambda: GONE_FEATURES)
    )
    monkeypatch.setattr(restate_probe, "locate", lambda *a, **k: "/usr/sbin/restate")
    monkeypatch.setattr(gone_repos_mixin, "GRANT_SETTLE_SECONDS", 0)
    monkeypatch.setattr(root_helper, "available", lambda *a: True)
    monkeypatch.setattr(root_helper, "current_message", lambda: ENVELOPE)
    monkeypatch.setattr(gone_repos_mixin.command_guard, "signed_document",
                        lambda agent: DOCUMENT)  # fmt: skip
    helper = Helper()
    monkeypatch.setattr(root_helper, "request", helper)
    ops.helper = helper
    return ops


def _destroy_req(**over):
    params = {"run_id": RID, "action": gone.DESTROY_ACTION, "repository": REPO,
              "repo_id": RID_HEX, "target_path": ROOT, "policy_id": None}  # fmt: skip
    params.update(over)
    return params


def _no_sudo(storage):
    assert not [c for c in storage.fake.calls
                if any(w.endswith(("restate", "zfs", "btrfs", "rm", "systemctl"))
                       for w in c)]  # fmt: skip


# --- the route --------------------------------------------------------------


@pytest.mark.parametrize("available, mode, route", [
    (True, agent_privileges.PRIV_SUDO, "helper"),
    (False, agent_privileges.PRIV_SUDO, "refuse"),
    (False, agent_privileges.PRIV_ROOT, "direct"),
])  # fmt: skip
def test_the_route(monkeypatch, available, mode, route):
    monkeypatch.setattr(root_helper, "available", lambda *a: available)
    monkeypatch.setattr(agent_privileges, "privilege_mode", lambda: mode)
    assert gone_repos_mixin._route() == route


@pytest.mark.asyncio
async def test_a_sudo_agent_without_the_helper_refuses_at_once(storage, monkeypatch):
    monkeypatch.setattr(gone_repos_mixin, "_route", lambda: "refuse")
    for params in (_destroy_req(), {"run_id": RID, "action": gone.LIST_ACTION,
                                    "path": ROOT}):  # fmt: skip
        answer = await storage.backup_run(params)
        assert answer["success"] is False and answer["reason"] == "no_helper"
    assert not storage._tasks and not storage.helper.payloads


# --- the listing ------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_listing_goes_to_the_helper_with_the_signed_command(storage, agent):
    answer = await storage.backup_run({"run_id": RID, "action": gone.LIST_ACTION,
                                       "path": ROOT})  # fmt: skip
    assert answer["status"] == "started"
    await _drain(storage)
    assert storage.helper.payloads == [{"op": "repo_list", "path": ROOT,
                                        "envelope": ENVELOPE,
                                        "announcement": DOCUMENT}]  # fmt: skip
    report = _sent(agent, "backup_result")[-1]
    assert (report["action"], report["status"]) == (gone.LIST_ACTION, "ok")
    assert report["result"]["repositories"][0]["path"] == REPO
    _no_sudo(storage)


@pytest.mark.asyncio
async def test_a_helper_refusal_is_reported(storage, agent):
    storage.helper.answers["repo_list"] = [{"ok": False, "code": "not_signed_path",
                                            "detail": "not the path"}]  # fmt: skip
    await storage.backup_run({"run_id": RID, "action": gone.LIST_ACTION, "path": ROOT})
    await _drain(storage)
    report = _sent(agent, "backup_result")[-1]
    assert report["status"] == "failed"
    assert report["result"]["reason"] == "helper_refused"
    assert "not the path" in report["result"]["errors"][0]


# --- the removal ------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_removal_goes_step_by_step_through_the_helper(storage, agent):
    storage.helper.answers["repo_grants_remove"] = [
        {"ok": True, "removed": ["/etc/restate/proxy.d/web1.conf"]}
    ]
    answer = await storage.backup_run(_destroy_req(even_protected=True))
    assert answer["status"] == "started"
    await _drain(storage)
    assert storage.helper.ops() == ["repo_list", "repo_grants_remove", "proxy_reload",
                                    "repo_destroy"]  # fmt: skip
    destroy = storage.helper.payloads[-1]
    assert destroy == {"op": "repo_destroy", "repository": REPO, "repo_id": RID_HEX,
                       "staged": False, "envelope": ENVELOPE,
                       "announcement": DOCUMENT}  # fmt: skip
    # even_protected is the server's word, read by the helper from the signed
    # command: the agent does not pass it.
    assert "even_protected" not in destroy
    assert "envelope" not in storage.helper.payloads[2]  # proxy_reload
    report = _sent(agent, "backup_result")[-1]
    assert (report["action"], report["status"]) == (gone.DESTROY_ACTION, "ok")
    assert report["result"]["grants_removed"] == 1
    assert report["result"]["bytes_freed"] == 4096
    assert report["result"]["kind"] == "plain"
    _no_sudo(storage)


@pytest.mark.asyncio
async def test_no_grants_no_reload(storage, agent):
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    assert "proxy_reload" not in storage.helper.ops()
    assert _sent(agent, "backup_result")[-1]["status"] == "ok"


@pytest.mark.asyncio
async def test_a_leftover_is_finished_at_its_staging_name(storage, agent):
    storage.helper.answers["repo_list"] = [
        _restate(out=_listing(repos=[], leftovers=[{"path": STAGED, "id": RID_HEX}]))
    ]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    assert storage.helper.payloads[-1]["staged"] is True
    assert _sent(agent, "backup_result")[-1]["status"] == "ok"


@pytest.mark.asyncio
async def test_a_zfs_removal_reports_the_helpers_zfs_failure(storage, agent):
    storage.helper.answers["repo_destroy"] = [
        {**_restate(out=DESTROYED), "kind": "zfs", "zfs_exit": 1,
         "zfs_stderr": "dataset is busy"}
    ]  # fmt: skip
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    report = _sent(agent, "backup_result")[-1]
    assert report["status"] == "failed"
    assert report["result"]["reason"] == "command_failed"
    assert "dataset is busy" in report["result"]["errors"][0]


@pytest.mark.asyncio
async def test_a_busy_zfs_repository_is_retryable(storage, agent):
    storage.helper.answers["repo_destroy"] = [
        {**_restate(5, err="busy"), "kind": "zfs"}
    ]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    report = _sent(agent, "backup_result")[-1]
    assert report["result"]["reason"] == "busy" and report["result"]["retryable"]


@pytest.mark.asyncio
async def test_an_emptied_btrfs_subvolume_goes_through_the_helper(storage, agent):
    storage.helper.answers["repo_destroy"] = [
        {**_restate(2, err="cut off"), "kind": "btrfs"}
    ]
    storage.helper.answers["repo_list"] = [
        _restate(out=_listing()),
        _restate(out=_listing(repos=[], leftovers=[{"path": STAGED, "id": RID_HEX}])),
    ]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    assert storage.helper.ops()[-1] == "repo_btrfs_cleanup"
    assert storage.helper.payloads[-1]["repository"] == REPO
    report = _sent(agent, "backup_result")[-1]
    assert report["status"] == "ok" and report["result"]["resumed"] is True
    _no_sudo(storage)


@pytest.mark.asyncio
async def test_a_refused_btrfs_cleanup_is_reported_as_partly_removed(storage, agent):
    storage.helper.answers["repo_destroy"] = [
        {**_restate(2, err="cut off"), "kind": "btrfs"}
    ]
    storage.helper.answers["repo_list"] = [
        _restate(out=_listing()),
        _restate(out=_listing(repos=[], leftovers=[{"path": STAGED, "id": RID_HEX}])),
    ]
    storage.helper.answers["repo_btrfs_cleanup"] = [
        {"ok": False, "code": "not_empty", "detail": "still holds files"}
    ]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    report = _sent(agent, "backup_result")[-1]
    assert report["result"]["reason"] == "partly_removed"
    assert report["result"]["left_at"] == STAGED


@pytest.mark.asyncio
async def test_a_leftover_elsewhere_is_never_handed_to_the_cleanup(storage, agent):
    storage.helper.answers["repo_destroy"] = [
        {**_restate(2, err="cut off"), "kind": "btrfs"}
    ]
    storage.helper.answers["repo_list"] = [
        _restate(out=_listing()),
        _restate(
            out=_listing(repos=[], leftovers=[{"path": ROOT + "/x", "id": RID_HEX}])
        ),
    ]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    assert "repo_btrfs_cleanup" not in storage.helper.ops()
    assert _sent(agent, "backup_result")[-1]["result"]["reason"] == "partly_removed"


@pytest.mark.asyncio
async def test_a_refused_proxy_reload_does_not_stop_the_removal(storage, agent):
    storage.helper.answers["repo_grants_remove"] = [{"ok": True, "removed": ["/g"]}]
    storage.helper.answers["proxy_reload"] = [{"ok": False, "code": "op_disabled"}]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    assert storage.helper.ops()[-1] == "repo_destroy"
    assert _sent(agent, "backup_result")[-1]["status"] == "ok"

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backups of hosts that are gone (server ROADMAP 28.24): a storage path's
repositories listed with restate repos, and one removed whole with restate
destroy -- grants first, identity confirmed, protected only when SysManage
protected it, ZFS datasets and btrfs subvolumes handled, cut-off removals
finished, busy reported as retryable."""

# pylint: disable=protected-access,redefined-outer-name

import json
import os
import sys
from unittest.mock import AsyncMock

import pytest

from src.sysmanage_agent.backup import gone_repos as gone
from src.sysmanage_agent.backup import gone_repos_mixin
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import restate_probe
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401  pylint: disable=unused-import
    PID,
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
OTHER_HEX = "fedcba9876543210fedcba9876543210"
RESTATE = "/usr/sbin/restate"
GONE_FEATURES = {**PROXY_FEATURES, "repos": True, "destroy": True}


def _repo(path=REPO, rid=RID_HEX, **over):
    entry = {"path": path, "id": rid, "format": 2, "encrypted": True,
             "post_quantum": False, "snapshots": 3, "oldest": "20261201T000000Z",
             "oldest_time": "2026-12-01T00:00:00Z", "newest": "20261203T000000Z",
             "newest_time": "2026-12-03T00:00:00Z", "bytes": 4096, "files": 12,
             "protected": False, "protected_snapshots": 0, "append_only": False,
             "hosts": [], "newest_host": None, "summaries_unread": 3,
             "grants": ["web1"]}  # fmt: skip
    entry.update(over)
    return entry


def _listing(repos=None, leftovers=None, unreadable=None):
    return json.dumps({"root": ROOT, "grants": "/etc/restate/proxy.d",
                       "repositories": repos if repos is not None else [_repo()],
                       "leftovers": leftovers or [], "unreadable": unreadable or []})  # fmt: skip


class Script:
    """Answers restate's repos / destroy (by argv) and records every call."""

    def __init__(self, fake):
        self.fake = fake
        self.listings = [(0, _listing(), "")]
        self.destroys = [(0, json.dumps({"repository": REPO, "id": RID_HEX,
                                         "dry_run": False, "resumed": False,
                                         "snapshots": 3, "files": 12, "bytes": 4096,
                                         "protected_snapshots": 0, "removed": True,
                                         "left_at": None}), "")]  # fmt: skip

    async def __call__(self, argv, input_data=None):
        del input_data
        bare = argv[2:] if argv[:2] == ["sudo", "-n"] else argv
        if bare[:1] == [RESTATE] and "repos" in bare:
            self.fake.calls.append(list(argv))
            return self.listings.pop(0) if len(self.listings) > 1 else self.listings[0]
        if bare[:1] == [RESTATE] and "destroy" in bare:
            self.fake.calls.append(list(argv))
            return self.destroys.pop(0) if len(self.destroys) > 1 else self.destroys[0]
        return await self.fake(argv)


@pytest.fixture
def storage(ops, monkeypatch, tmp_path):
    monkeypatch.setattr(
        BackupOperations, "_features", staticmethod(lambda: GONE_FEATURES)
    )
    monkeypatch.setattr(restate_probe, "locate", lambda *a, **k: RESTATE)
    monkeypatch.setattr(gone_repos_mixin, "GRANT_SETTLE_SECONDS", 0)
    # A root agent's own commands (test_backup_gone_repos_helper.py has the
    # root helper's path, which every sudo agent takes).
    monkeypatch.setattr(gone_repos_mixin, "_route", lambda: "direct")
    monkeypatch.setattr(ops, "_zfs_datasets", AsyncMock(return_value={}))
    monkeypatch.setattr(ops, "_is_subvolume", lambda path: False)
    script = Script(ops.fake)
    monkeypatch.setattr(ops, "_run", script)
    ops.script = script
    ops.grants = tmp_path / "proxy-grants_dir"
    return ops


def _bare(ops):
    return [c[2:] if c[:2] == ["sudo", "-n"] else c for c in ops.fake.calls]


def _destroy_req(**over):
    params = {"run_id": RID, "action": gone.DESTROY_ACTION, "repository": REPO,
              "repo_id": RID_HEX, "target_path": ROOT, "policy_id": None}  # fmt: skip
    params.update(over)
    return params


# --- the contract ------------------------------------------------------------


def test_abilities_follow_restate_features():
    assert contract.REPO_LIST in contract.storage_abilities(GONE_FEATURES)
    assert contract.REPO_DESTROY in contract.storage_abilities(GONE_FEATURES)
    older = contract.storage_abilities(PROXY_FEATURES)
    assert contract.REPO_LIST not in older and contract.REPO_DESTROY not in older
    only_list = contract.storage_abilities({**PROXY_FEATURES, "repos": True})
    assert contract.REPO_LIST in only_list and contract.REPO_DESTROY not in only_list


def test_requests_are_checked():
    assert gone.check_list({"path": ROOT}) == {"path": ROOT}
    for path in ("relative", "/", "/srv/../etc", "//srv", "/srv/x/", 5, None):
        with pytest.raises(gone.GoneRefused):
            gone.check_list({"path": path})
    assert gone.check_destroy(_destroy_req())["even_protected"] is False
    assert gone.check_destroy(_destroy_req(even_protected=True))["even_protected"]
    bad = (
        {"repository": "/srv"},
        {"repository": "/elsewhere/x", "target_path": ROOT},
        {"repo_id": "NOT-HEX"},
        {"repo_id": RID_HEX[:-1]},
        {"policy_id": "x"},
        {"repository": ROOT + "/.."},
    )
    for over in bad:
        with pytest.raises(gone.GoneRefused) as refused:
            gone.check_destroy(_destroy_req(**over))
        assert refused.value.code == "invalid_request", over
    # A leftover's own path may be named.
    left = gone.staged_path(REPO, RID_HEX)
    assert gone.check_destroy(_destroy_req(repository=left))["repository"] == left


def test_the_argv_forms_are_fixed():
    assert gone.repos_argv(RESTATE, ROOT) == [RESTATE, "--json", "repos", ROOT]
    assert gone.destroy_argv(RESTATE, REPO, RID_HEX) == [
        RESTATE, "--json", "destroy", REPO, "--confirm", RID_HEX]  # fmt: skip
    assert gone.destroy_argv(RESTATE, REPO, RID_HEX, True, True) == [
        RESTATE, "--json", "--dry-run", "--even-protected", "destroy", REPO,
        "--confirm", RID_HEX]  # fmt: skip


def test_a_listing_is_parsed_and_partial_flagged():
    listing = gone.parse_listing(
        3, _listing(unreadable=[{"path": ROOT + "/x", "error": "Permission denied"}]),
        "",
    )  # fmt: skip
    assert listing["partial"] is True
    assert listing["repositories"][0]["id"] == RID_HEX
    assert listing["repositories"][0]["grants"] == ["web1"]
    assert listing["unreadable"] == [
        {"path": ROOT + "/x", "error": "Permission denied"}
    ]
    with pytest.raises(gone.GoneRefused):
        gone.parse_listing(2, "", "not a directory")
    with pytest.raises(OSError):
        gone.parse_listing(0, "not json", "")
    with pytest.raises(OSError):
        gone.parse_listing(1, "", "boom")


def test_deciding_what_goes():
    listing = gone.parse_listing(0, _listing(), "")
    request = gone.check_destroy(_destroy_req())
    assert gone.decide(listing, request)["path"] == REPO
    with pytest.raises(gone.GoneRefused) as refused:
        gone.decide(listing, {**request, "repo_id": OTHER_HEX})
    assert refused.value.code == "not_that_repository"
    protected = gone.parse_listing(0, _listing([_repo(protected=True)]), "")
    with pytest.raises(gone.GoneRefused) as refused:
        gone.decide(protected, request)
    assert refused.value.code == "protected"
    assert gone.decide(protected, {**request, "even_protected": True})["path"] == REPO
    empty = gone.parse_listing(0, _listing([]), "")
    assert gone.decide(empty, request)["gone"] is True
    unread = gone.parse_listing(
        3, _listing([], unreadable=[{"path": REPO, "error": "denied"}]), ""
    )
    with pytest.raises(gone.GoneRefused) as refused:
        gone.decide(unread, request)
    assert refused.value.code == "unreadable"
    left = gone.staged_path(REPO, RID_HEX)
    cut = gone.parse_listing(
        0, _listing([], leftovers=[{"path": left, "id": RID_HEX}]), ""
    )
    plan = gone.decide(cut, request)
    assert plan["path"] == left and plan["resumed"] is True


def test_policies_using_the_repository():
    policies = {PID: {"role": "storage", "repository": REPO},
                "x": {"role": "storage", "repository": REPO + "/inner"}}  # fmt: skip
    assert gone.in_use(policies, REPO) == REPO + "/inner"
    del policies["x"]
    assert gone.in_use(policies, REPO) is None
    assert gone.naming(policies, REPO) == [PID]


# --- the agent runs them ----------------------------------------------------------


@pytest.mark.asyncio
async def test_listing_is_reported(storage, agent):
    storage.script.listings = [(3, _listing(unreadable=[{"path": ROOT + "/q",
                                                         "error": "denied"}]), "")]  # fmt: skip
    answer = await storage.backup_run({"run_id": RID, "action": gone.LIST_ACTION,
                                       "path": ROOT})  # fmt: skip
    assert answer["status"] == "started"
    await _drain(storage)
    assert ["sudo", "-n", RESTATE, "--json", "repos", ROOT] in storage.fake.calls
    report = _sent(agent, "backup_result")[-1]
    assert (report["action"], report["status"]) == (gone.LIST_ACTION, "ok")
    assert report["result"]["partial"] is True
    assert report["result"]["repositories"][0]["path"] == REPO


@pytest.mark.asyncio
async def test_an_older_restate_is_refused_at_once(storage, monkeypatch):
    monkeypatch.setattr(
        BackupOperations, "_features", staticmethod(lambda: PROXY_FEATURES)
    )
    answer = await storage.backup_run({"run_id": RID, "action": gone.LIST_ACTION,
                                       "path": ROOT})  # fmt: skip
    assert answer["success"] is False and answer["reason"] == "tool_outdated"
    assert not storage._tasks


@pytest.mark.asyncio
async def test_a_removal_takes_the_grant_away_first(storage, agent):
    grant = storage.grants / "web1.conf"
    grant.write_text(f"repository = {REPO}\noperations = append, read\n")
    other = storage.grants / "web2.conf"
    other.write_text(f"repository = {ROOT}/web2\n")
    answer = await storage.backup_run(_destroy_req())
    assert answer["status"] == "started"
    await _drain(storage)
    bare = _bare(storage)
    removed = ["rm", "-f", "--", str(grant)]
    destroy = [RESTATE, "--json", "destroy", REPO, "--confirm", RID_HEX]
    assert bare.index(removed) < bare.index(destroy)
    assert ["rm", "-f", "--", str(other)] not in bare
    report = _sent(agent, "backup_result")[-1]
    assert (report["action"], report["status"]) == (gone.DESTROY_ACTION, "ok")
    assert report["result"]["bytes_freed"] == 4096
    assert report["result"]["grants_removed"] == 1
    assert report["result"]["repo_id"] == RID_HEX


@pytest.mark.asyncio
async def test_systemd_reloads_the_proxy(storage, monkeypatch):
    monkeypatch.setattr(storage, "_proxy_systemd", lambda: True)
    (storage.grants / "web1.conf").write_text(f"repository = {REPO}\n")
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    bare = _bare(storage)
    reload_at = bare.index(["systemctl", "reload", "restate-proxy.service"])
    assert reload_at < bare.index(
        [RESTATE, "--json", "destroy", REPO, "--confirm", RID_HEX]
    )


@pytest.mark.asyncio
async def test_a_protected_repository_needs_the_servers_word(storage, agent):
    storage.script.listings = [
        (0, _listing([_repo(protected=True, append_only=True)]), "")
    ]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    report = _sent(agent, "backup_result")[-1]
    assert report["status"] == "failed" and report["result"]["reason"] == "protected"
    assert not any("destroy" in c for c in _bare(storage))
    await storage.backup_run(_destroy_req(even_protected=True))
    await _drain(storage)
    assert [RESTATE, "--json", "--even-protected", "destroy", REPO, "--confirm",
            RID_HEX] in _bare(storage)  # fmt: skip
    assert _sent(agent, "backup_result")[-1]["status"] == "ok"


@pytest.mark.asyncio
async def test_busy_is_retryable(storage, agent):
    storage.script.destroys = [(5, "", "a capture holds its lock; nothing was removed")]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    report = _sent(agent, "backup_result")[-1]
    assert report["status"] == "failed"
    assert (
        report["result"]["reason"] == "busy" and report["result"]["retryable"] is True
    )
    assert report["exit"] == gone.EXIT_BUSY


@pytest.mark.asyncio
async def test_a_zfs_dataset_is_checked_then_destroyed_whole(
    storage, agent, monkeypatch
):
    monkeypatch.setattr(storage, "_zfs_datasets",
                        AsyncMock(return_value={REPO: "tank/backups/web1"}))  # fmt: skip
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    bare = [[os.path.basename(c[0])] + c[1:] for c in _bare(storage)]
    dry = ["restate", "--json", "--dry-run", "destroy", REPO, "--confirm", RID_HEX]
    assert bare.index(dry) < bare.index(["zfs", "destroy", "-r", "tank/backups/web1"])
    assert ["restate", "--json", "destroy", REPO, "--confirm", RID_HEX] not in bare
    report = _sent(agent, "backup_result")[-1]
    assert report["status"] == "ok" and report["result"]["kind"] == "zfs"


@pytest.mark.asyncio
async def test_a_btrfs_subvolume_left_behind_is_deleted(storage, agent, monkeypatch):
    left = gone.staged_path(REPO, RID_HEX)
    monkeypatch.setattr(storage, "_is_subvolume", lambda path: path in (REPO, left))
    storage.script.listings = [
        (0, _listing(), ""),
        (0, _listing([], leftovers=[{"path": left, "id": RID_HEX}]), ""),
    ]
    storage.script.destroys = [(2, "", f"{left}: Operation not permitted")]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    bare = [[os.path.basename(c[0])] + c[1:] for c in _bare(storage)]
    assert ["btrfs", "subvolume", "delete", left] in bare
    report = _sent(agent, "backup_result")[-1]
    assert report["status"] == "ok" and report["result"]["kind"] == "btrfs"


@pytest.mark.asyncio
async def test_a_cut_off_removal_is_reported_then_finished(storage, agent):
    left = gone.staged_path(REPO, RID_HEX)
    storage.script.listings = [
        (0, _listing(), ""),
        (0, _listing([], leftovers=[{"path": left, "id": RID_HEX}]), ""),
    ]
    storage.script.destroys = [(2, "", "No space left; what is left is " + left)]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    report = _sent(agent, "backup_result")[-1]
    assert report["result"]["reason"] == "partly_removed"
    assert report["result"]["left_at"] == left
    # Asked again: restate finishes it from where it stopped.
    storage.script.listings = [(0, _listing([], leftovers=[{"path": left,
                                                            "id": RID_HEX}]), "")]  # fmt: skip
    storage.script.destroys = [(0, json.dumps({"resumed": True, "bytes": 10}), "")]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    assert [RESTATE, "--json", "destroy", left, "--confirm", RID_HEX] in _bare(storage)
    report = _sent(agent, "backup_result")[-1]
    assert report["status"] == "ok" and report["result"]["resumed"] is True


@pytest.mark.asyncio
async def test_already_gone_is_done_and_the_policy_forgotten(storage, agent):
    policies = {PID: {"role": "storage", "repository": REPO, "actions": ["check"]}}
    storage._save("policies.json", policies)
    storage.script.listings = [(0, _listing([]), "")]
    await storage.backup_run(_destroy_req(policy_id=PID))
    await _drain(storage)
    report = _sent(agent, "backup_result")[-1]
    assert report["status"] == "ok" and report["result"]["already_gone"] is True
    assert report["result"]["forgot"] == [PID]
    assert storage._policy(PID) is None
    assert not any("destroy" in c for c in _bare(storage))


@pytest.mark.asyncio
async def test_a_repository_still_in_use_here_is_refused_at_once(storage):
    storage._save("policies.json",
                  {PID: {"role": "storage", "repository": REPO + "/inner"}})  # fmt: skip
    answer = await storage.backup_run(_destroy_req())
    assert answer["success"] is False and answer["reason"] == "in_use"
    answer = await storage.backup_run(_destroy_req(repo_id="bad"))
    assert answer["reason"] == "invalid_request"
    assert not storage._tasks


@pytest.mark.asyncio
async def test_a_failing_restate_is_reported(storage, agent):
    storage.script.listings = [(1, "", "restate: crashed")]
    await storage.backup_run(_destroy_req())
    await _drain(storage)
    report = _sent(agent, "backup_result")[-1]
    assert (
        report["status"] == "failed" and report["result"]["reason"] == "command_failed"
    )
    storage.script.listings = [(2, "", "not a directory")]
    await storage.backup_run({"run_id": RID, "action": gone.LIST_ACTION, "path": ROOT})
    await _drain(storage)
    report = _sent(agent, "backup_result")[-1]
    assert report["status"] == "failed" and report["result"]["reason"] == "refused"
    assert proxy_access.GRANTS_DIR == str(storage.grants)

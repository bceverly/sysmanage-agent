# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Each caller that used to remove as root through sudo now asks the root
helper (server ROADMAP 28.24) when the agent elevates and the helper is
installed -- and keeps its direct path otherwise.  The helper itself is a
recording fake; its checks are tests/test_agent_helper_files.py's."""

# pylint: disable=protected-access,redefined-outer-name

import json
from types import SimpleNamespace

import pytest

from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.backup import storage_retire as retire
from src.sysmanage_agent.collection import package_manager_health as pmh
from src.sysmanage_agent.core import root_files, root_helper
from src.sysmanage_agent.offsite_cloud import upload
from src.sysmanage_agent.operations import plan_removal, repository_files
from src.sysmanage_agent.operations import swap_cow, swap_file
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from src.sysmanage_agent.operations.linux_repository_operations import (
    LinuxRepositoryOperations,
)

RUN = "5f0c2b1e-8d4a-4c3b-9e2f-1a2b3c4d5e6f"


class FakeHelper:
    """root_helper.request / request_sync: requests recorded, one answer."""

    def __init__(self):
        self.requests = []
        self.answer = {"ok": True}

    def sync(self, payload, timeout=0):
        del timeout
        self.requests.append(payload)
        return dict(self.answer)

    async def __call__(self, payload, timeout=0):
        return self.sync(payload, timeout)

    def ops(self):
        return [r["op"] for r in self.requests]


@pytest.fixture
def helper(monkeypatch):
    fake = FakeHelper()
    monkeypatch.setattr(root_helper, "available", lambda exists=None: True)
    monkeypatch.setattr(root_helper, "request", fake)
    monkeypatch.setattr(root_helper, "request_sync", fake.sync)
    monkeypatch.setattr(root_helper, "signed_fields",
                        lambda agent=None: {"envelope": {"m": 1}, "announcement": "doc"})  # fmt: skip
    monkeypatch.setattr(root_files, "_own_directory", lambda path: False)
    return fake


def _no_subprocess(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError(f"ran a process: {args}")

    monkeypatch.setattr("subprocess.run", boom)


# ----------------------------------------------------------- root_files


@pytest.mark.asyncio
async def test_a_file_goes_through_the_helper(helper):
    assert await root_files.remove_file("/etc/restate/keys/x.asc") is None
    assert helper.requests == [{"op": "file_remove", "path": "/etc/restate/keys/x.asc"}]


@pytest.mark.asyncio
async def test_a_refusal_is_the_reason(helper):
    helper.answer = {"ok": False, "code": "wrong_family", "detail": "not one of ours"}
    assert await root_files.remove_file("/etc/passwd") == "not one of ours"
    assert await root_files.remove_files(["/a/b"]) == ["/a/b: not one of ours"]


@pytest.mark.asyncio
async def test_a_file_in_the_agents_own_directory_is_its_own(
    helper, tmp_path, monkeypatch
):
    monkeypatch.undo()
    path = tmp_path / "mine"
    path.write_text("x")
    assert await root_files.remove_file(str(path)) is None
    assert not path.exists() and not helper.requests
    assert root_files.remove_file_sync(str(path)) is None


@pytest.mark.asyncio
async def test_the_signed_ops_carry_the_servers_message(helper):
    assert root_files.remove_repository_file("/etc/yum.repos.d/x.repo") is None
    await root_files.plan_remove(["rm", "-f", "/srv/x"])
    await root_files.storage_retire("/srv/b/h-1", {"envelope": {}, "announcement": "d"})
    for request in helper.requests[:2]:
        assert request["envelope"] == {"m": 1} and request["announcement"] == "doc"
    assert helper.ops() == ["repo_file_remove", "plan_remove", "storage_retire"]


@pytest.mark.asyncio
async def test_a_seal_names_its_dataset_or_directory(helper):
    await root_files.seal_remove({"mode": "zfs_snapshot", "dataset": "t/b"}, RUN, {})
    await root_files.seal_remove(
        {"mode": "btrfs_snapshot", "snapshot_dir": "/s"}, RUN, {}
    )
    assert helper.requests[0]["dataset"] == "t/b"
    assert helper.requests[1]["snapshot_dir"] == "/s"


# ----------------------------------------------------- deployment plans


def test_only_an_rm_run_as_root_goes_to_the_helper(helper, monkeypatch):
    monkeypatch.setattr(plan_removal, "is_root", lambda: False)
    assert plan_removal.through_helper(["rm", "-f", "/x"], {"sudo": True})
    assert plan_removal.through_helper(["sudo", "rm", "-f", "/x"], {})
    assert plan_removal.through_helper(["sudo", "-n", "/bin/rm", "-rf", "/x"], {})
    assert not plan_removal.through_helper(["rm", "-f", "/x"], {})
    assert not plan_removal.through_helper(["cp", "/a", "/b"], {"sudo": True})
    monkeypatch.setattr(plan_removal, "is_root", lambda: True)
    assert not plan_removal.through_helper(["rm", "-f", "/x"], {"sudo": True})
    del helper


def test_without_the_helper_a_plan_keeps_its_own_path(monkeypatch):
    monkeypatch.setattr(plan_removal, "is_root", lambda: False)
    monkeypatch.setattr(root_helper, "available", lambda exists=None: False)
    assert not plan_removal.through_helper(["rm", "-f", "/x"], {"sudo": True})


@pytest.mark.asyncio
async def test_a_plan_rm_reports_like_any_step(helper):
    helper.answer = {"ok": True, "exit_code": 0, "stderr": ""}
    result, error, hard = await plan_removal.run(
        ["rm", "-f", "/x"], "drop", False, {"a": 1}
    )
    assert result["success"] and result["a"] == 1 and error is None and not hard
    helper.answer = {"ok": False, "code": "not_signed", "detail": "not in the plan"}
    result, error, hard = await plan_removal.run(["rm", "-f", "/x"], "drop", False, {})
    assert not result["success"] and "not in the plan" in error and hard
    _r, _e, hard = await plan_removal.run(["rm", "-f", "/x"], "drop", True, {})
    assert not hard


# ------------------------------------------------------------- backups


@pytest.mark.asyncio
async def test_a_backup_root_file_and_run_dir_go_through_the_helper(
    helper, monkeypatch
):
    ops = SimpleNamespace(logger=SimpleNamespace(warning=lambda *a: None))
    monkeypatch.setattr("platform.system", lambda: "Linux")

    async def no_run(argv):
        raise AssertionError(argv)

    ops._run = no_run
    await BackupOperations._remove_root_file(ops, "/etc/restate/jobs.d/x.conf")
    await BackupOperations._remove_run_dir(
        ops, "clone", RUN, "/etc/restate/clone/" + RUN
    )
    assert helper.ops() == ["file_remove", "run_dir_remove"]
    assert helper.requests[1] == {
        "op": "run_dir_remove",
        "kind": "clone",
        "run_id": RUN,
    }


@pytest.mark.asyncio
async def test_key_files_go_through_the_helper(helper, monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "Linux")

    async def no_run(argv):
        raise AssertionError(argv)

    await key_files.remove(["/run/sysmanage-backup-keys/a.key"], no_run, list)
    assert helper.requests == [
        {"op": "file_remove", "path": "/run/sysmanage-backup-keys/a.key"}
    ]


@pytest.mark.asyncio
async def test_a_seal_goes_through_the_helper_with_its_run_id(helper):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.backup.storage_actions_mixin import (
        BackupStorageActionsMixin as StorageActionsMixin,
    )

    seal = {"mode": "zfs_snapshot", "dataset": "tank/b"}
    owner = SimpleNamespace(agent=None)
    code, err = await StorageActionsMixin._remove_seal(
        owner, "zfs_snapshot", "zfs", f"tank/b@sysmanage-{RUN}", seal
    )
    assert (code, err) == (0, "")
    assert (
        helper.requests[0]["run_id"] == RUN
        and helper.requests[0]["dataset"] == "tank/b"
    )
    helper.answer = {"ok": False, "code": "newest", "detail": "the newest seal"}
    assert await StorageActionsMixin._remove_seal(
        owner, "zfs_snapshot", "zfs", f"tank/b@sysmanage-{RUN}", seal
    ) == (1, "the newest seal")


@pytest.mark.asyncio
async def test_a_retired_repository_goes_through_the_helper(helper):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.backup.retire_mixin import BackupRetireMixin as RetireMixin

    owner = SimpleNamespace(agent=None)
    helper.answer = {"ok": True, "kind": "zfs"}
    assert await RetireMixin._remove_retired(owner, "/srv/b/h-1") == {"kind": "zfs"}
    helper.answer = {"ok": False, "code": "not_a_repository", "detail": "no marker"}
    with pytest.raises(retire.RetireRefused):
        await RetireMixin._remove_retired(owner, "/srv/b/h-1")


def test_an_offsite_snapshot_goes_through_the_helper(helper, monkeypatch):
    _no_subprocess(monkeypatch)
    upload.Zfs(sudo=True).destroy("tank/b/h", "sysmanage-offsite-20261201T000000Z")
    assert helper.requests == [{"op": "offsite_prune", "dataset": "tank/b/h",
                                "snapshot": "sysmanage-offsite-20261201T000000Z"}]  # fmt: skip
    helper.answer = {"ok": False, "code": "newest"}
    with pytest.raises(upload.ZfsError):
        upload.Zfs(sudo=True).destroy("tank/b/h", "sysmanage-offsite-20261201T000000Z")


def test_a_root_offsite_run_destroys_itself(helper, monkeypatch):
    ran = []
    monkeypatch.setattr(
        upload.Zfs, "run", lambda self, argv, privileged=True: ran.append(argv)
    )
    upload.Zfs(sudo=False).destroy("tank/b/h", "sysmanage-offsite-20261201T000000Z")
    assert ran and not helper.requests


# ----------------------------------------------------- swap, repositories, pacman


def test_swap_goes_through_the_helper(helper):
    assert swap_cow._delete(None, ["zfs", "destroy", "rpool/sysmanage-swap"], "zvol",
                            pool="rpool") == (0, "")  # fmt: skip
    assert helper.requests == [{"op": "swap_remove", "kind": "zvol", "pool": "rpool"}]


def test_swap_without_the_helper_runs_its_argv(monkeypatch):
    monkeypatch.setattr(root_helper, "available", lambda exists=None: False)
    ran = []
    assert swap_cow._delete(lambda argv: ran.append(argv) or (0, ""), ["zfs", "x"], "zvol",
                            pool="p") == (0, "")  # fmt: skip
    assert ran == [["zfs", "x"]]


def test_the_swap_file_goes_through_the_helper(helper, monkeypatch):
    ran = []
    monkeypatch.setattr(swap_file.platform, "system", lambda: "Linux")
    monkeypatch.setattr(swap_file, "_existing_file", lambda: "/var/sysmanage.swap")
    monkeypatch.setattr(
        swap_file, "_run", lambda argv, *a, **k: ran.append(argv) or (0, "")
    )
    monkeypatch.setattr(swap_file, "_drop_from_fstab", lambda path: None)
    answer = swap_file.remove_swap()
    assert answer["success"] and ran == [["swapoff", "/var/sysmanage.swap"]]
    assert helper.requests == [{"op": "swap_remove", "kind": "file", "mount": "/var"}]


def test_a_repository_file_goes_through_the_helper(helper, monkeypatch):
    _no_subprocess(monkeypatch)
    assert repository_files.remove_root_file("/etc/apt/sources.list.d/x.list") is None
    assert helper.ops() == ["repo_file_remove"]
    helper.answer = {"ok": False, "code": "not_signed", "detail": "not named"}
    assert (
        repository_files.remove_root_file("/etc/apt/sources.list.d/x.list")
        == "not named"
    )


@pytest.mark.asyncio
async def test_a_linux_repository_file_never_goes_through_a_shell(helper, monkeypatch):
    _no_subprocess(monkeypatch)
    odd = "/etc/yum.repos.d/x'; rm -rf / #.repo"
    answer = await LinuxRepositoryOperations._remove_repository_file(odd)
    assert answer["success"] and helper.requests[0]["path"] == odd


def test_the_pacman_lock_goes_through_the_helper(helper):
    def no_run(argv, seconds):
        raise AssertionError(argv)

    assert pmh._repair_step(no_run, ["rm", "-f", pmh.PACMAN_LOCK]) == (0, "")
    assert helper.requests == [{"op": "file_remove", "path": pmh.PACMAN_LOCK}]


def test_other_repair_steps_keep_sudo(helper):
    ran = []
    pmh._repair_step(lambda argv, seconds: ran.append(argv) or (0, ""), ["apk", "fix"])
    assert ran and not helper.requests


# ------------------------------------------------- the missing-section refusal


def test_a_missing_section_is_explained_with_what_to_add():
    answer = {"ok": False, "code": "rules_section_missing", "section": "swap",
              "rules_file": "/etc/sysmanage-agent-helper.json",
              "example": {"swap": {"enabled": True}}, "detail": "raw"}  # fmt: skip
    detail = root_helper.explain(answer)["detail"]
    assert "/etc/sysmanage-agent-helper.json" in detail and '"swap"' in detail
    assert '"swap": {"enabled": true}' in detail
    assert root_helper.reason(root_helper.explain(answer)) == detail


def test_other_refusals_pass_unchanged():
    answer = {"ok": False, "code": "wrong_family", "detail": "x"}
    assert root_helper.explain(answer) is answer
    assert root_helper.parse_answer(json.dumps(answer).encode(), 64) == answer
    assert root_helper.parse_answer(b"", 1)["code"] == root_helper.CODE_NO_ANSWER


def test_request_sync_runs_the_helper_with_the_request_on_stdin(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"], seen["input"] = argv, kwargs["input"]
        return SimpleNamespace(returncode=64, stderr=b"", stdout=json.dumps(
            {"ok": False, "code": "rules_section_missing", "section": "agent_files",
             "rules_file": "/r.json", "example": {"agent_files": {"enabled": True}}}
        ).encode())  # fmt: skip

    monkeypatch.setattr(root_helper, "find_helper", lambda exists=None: "/usr/sbin/h")
    monkeypatch.setattr(root_helper.subprocess, "run", fake_run)
    answer = root_helper.request_sync({"op": "file_remove", "path": "/x"})
    assert seen["argv"][-2:] == ["/usr/sbin/h", "request"]
    assert json.loads(seen["input"]) == {"op": "file_remove", "path": "/x"}
    assert "/r.json" in answer["detail"] and "agent_files" in answer["detail"]


def test_request_sync_without_a_helper_says_so(monkeypatch):
    monkeypatch.setattr(root_helper, "find_helper", lambda exists=None: None)
    assert root_helper.request_sync({"op": "x"})["code"] == root_helper.CODE_NO_ANSWER


def test_the_current_message_and_agent_reset(monkeypatch):
    token = root_helper.set_current_message({"m": 2}, "agent")
    assert root_helper.current_message() == {"m": 2}
    root_helper.reset_current_message(token)
    assert root_helper.current_message() is None
    del monkeypatch

# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The restate driver: prepare storage, the refusal of NFS-era policies
(28.10), seal retention, browse and what changed (Phase 24)."""

# pylint: disable=protected-access,redefined-outer-name

import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from src.sysmanage_agent.backup import host_mount
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import restate_probe
from src.sysmanage_agent.backup import storage_actions_mixin
from src.sysmanage_agent.operations import backup_operations as ops_module
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401  pylint: disable=unused-import
    FEATURES,
    PID,
    PROXY_FEATURES,
    RID,
    STORAGE_TARGET,
    FakeRun,
    _drain,
    _fake_target,
    _host_policy,
    _sent,
    _touch_jobs,
    _write,
    agent,
    job_files,
    ops,
)

# restate is Linux-only; the driver uses POSIX paths and modes throughout.
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Linux-only feature")

# A storage target on restate-proxy: the only kind a storage host takes (28.10).
PROXY_STORAGE = {"target_id": "9a000000-0000-4000-8000-0000000000d1",
                 "enabled": True, "grants": [], "clients": []}  # fmt: skip
RESTATE = "/usr/sbin/restate"


def _storage_policy(seal):
    return {"policy_id": PID, "role": "storage",
            "target": dict(STORAGE_TARGET, proxy=PROXY_STORAGE),
            "jobs": {"check": {"read_all": True}, "seal": seal}}  # fmt: skip


def _bare(calls):
    return [c[2:] if c[:2] == ["sudo", "-n"] else c for c in calls]


# --- prepare: one host's own filesystem and repository -----------------------


@pytest.fixture
def prepare_env(ops, monkeypatch):
    prep = ops_module.storage_prepare
    monkeypatch.setattr(prep.pwd, "getpwnam", lambda n: SimpleNamespace(pw_uid=1002))
    monkeypatch.setattr(prep.grp, "getgrnam", lambda n: SimpleNamespace(gr_gid=1003))
    monkeypatch.setattr(ops_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ops_module.storage_fs, "describe",
                        lambda *a, **k: {"type": "btrfs"})  # fmt: skip
    monkeypatch.setattr(ops, "_zfs_datasets", AsyncMock(return_value={}))
    monkeypatch.setattr(ops, "_audit", lambda policy: [{"code": "repository_made",
                        "level": "ok", "params": {}}])  # fmt: skip
    monkeypatch.setattr(restate_probe, "locate", lambda *a, **k: RESTATE)
    return ops


def _prepare_policy():
    target = dict(STORAGE_TARGET, proxy=PROXY_STORAGE)
    return {"policy_id": PID, "role": "storage", "target": target,
            "jobs": {"check": {"read_all": True}}}  # fmt: skip


@pytest.mark.asyncio
async def test_prepare_creates_inits_and_protects_in_order(prepare_env, agent):
    ops = prepare_env
    await ops.backup_configure(_prepare_policy())
    ops.fake.calls.clear()
    answer = await ops.backup_run(
        {"run_id": RID, "policy_id": PID, "action": "prepare"}
    )
    assert answer["status"] == "started"
    await _drain(ops)
    bare = _bare(ops.fake.calls)
    repo = "/srv/backups/restate/h-1"
    create = next(
        i for i, c in enumerate(bare) if c[1:] == ["subvolume", "create", repo]
    )
    init = bare.index([RESTATE, "init", repo])
    chown = bare.index(["chown", "root:restate", repo])
    chmod = bare.index(["chmod", "0770", repo])
    assert create < init < chown < chmod < bare.index(["chattr", "+a", repo])
    # Nothing is exported over NFS any more (28.10).
    assert not ops.fake.ran("exportfs")
    assert not [c for c in bare if c[0] == "install" and "exports" in c[-1]]
    report = _sent(agent, "backup_result")[0]
    assert (report["action"], report["status"]) == ("prepare", "ok")
    assert report["storage_audit"][0]["code"] == "repository_made"  # re-audited


# The zfs the agent runs: /usr/sbin/zfs on Linux, /sbin/zfs on the BSDs
# (where these tests also run, faking Linux).
ZFS = ops_module._first(ops_module.ZFS_PATHS)


def _zfs_prepare(prepare_env, monkeypatch):
    """Linux ZFS under systemd."""
    monkeypatch.setattr(ops_module.storage_fs, "describe",
                        lambda *a, **k: {"type": "zfs"})  # fmt: skip
    monkeypatch.setattr(prepare_env, "_zfs_datasets",
                        AsyncMock(return_value={"/srv/backups/restate": "tank/b"}))  # fmt: skip
    monkeypatch.setattr(host_mount, "systemd_running", lambda: True)
    return "/srv/backups/restate/h-1"


@pytest.mark.asyncio
async def test_linux_zfs_is_created_in_the_hosts_namespace(
    prepare_env, agent, monkeypatch
):
    repo = _zfs_prepare(prepare_env, monkeypatch)
    await prepare_env.backup_configure(_prepare_policy())
    await prepare_env.backup_run({"run_id": RID, "policy_id": PID, "action": "prepare"})
    await _drain(prepare_env)
    bare = _bare(prepare_env.fake.calls)
    host_ns = ["nsenter", "--mount=/proc/1/ns/mnt", "--"]
    create = bare.index([*host_ns, ZFS, "create", "tank/b/h-1"])
    assert create < bare.index([RESTATE, "init", repo]) < bare.index(
        ["chown", "root:restate", repo])  # fmt: skip
    assert not [c for c in bare if "mount" in c[3:5]]  # no zfs mount any more
    assert not prepare_env.fake.ran("exportfs")
    assert _sent(agent, "backup_result")[0]["status"] == "ok"


@pytest.mark.asyncio
async def test_a_refused_prepare_reports_why(prepare_env, agent, monkeypatch):
    monkeypatch.setattr(ops_module.platform, "system", lambda: "FreeBSD")
    monkeypatch.setattr(ops_module.storage_fs, "describe",
                        lambda *a, **k: {"type": "ufs"})  # fmt: skip
    await prepare_env.backup_configure(_prepare_policy())
    await prepare_env.backup_run({"run_id": RID, "policy_id": PID, "action": "prepare"})
    await _drain(prepare_env)
    report = _sent(agent, "backup_result")[0]
    assert report["status"] == "failed"
    assert report["result"]["reason"] == "zfs_required" and report["result"]["errors"]


@pytest.mark.asyncio
async def test_a_failed_prepare_command_is_reported(prepare_env, agent):
    await prepare_env.backup_configure(_prepare_policy())
    for path in ops_module.BTRFS_PATHS:
        prepare_env.fake.fail[(path,)] = (1, "ERROR: cannot create")
    await prepare_env.backup_run({"run_id": RID, "policy_id": PID, "action": "prepare"})
    await _drain(prepare_env)
    report = _sent(agent, "backup_result")[0]
    assert report["status"] == "failed"
    assert report["result"]["reason"] == "command_failed"
    assert not prepare_env.fake.ran("init")  # stopped at the first failure


@pytest.mark.asyncio
async def test_a_storage_policy_saved_on_nfs_is_not_prepared(
    prepare_env, agent, caplog
):
    """A storage policy saved while its target was on NFS (28.10) is refused
    with the plain reason, logged once, and nothing runs."""
    await prepare_env.backup_configure(_prepare_policy())
    policies = prepare_env._load("policies.json")
    policies[PID]["proxy"] = dict(PROXY_STORAGE, enabled=False)
    prepare_env._save("policies.json", policies)
    prepare_env.fake.calls.clear()
    for run_id in (RID, "7b1c0000-0000-4000-8000-0000000000ab"):
        await prepare_env.backup_run(
            {"run_id": run_id, "policy_id": PID, "action": "prepare"}
        )
        await _drain(prepare_env)
    reports = _sent(agent, "backup_result")
    assert [r["status"] for r in reports] == ["failed", "failed"]
    assert reports[0]["result"]["reason"] == "nfs_removed"
    assert "restate-proxy" in reports[0]["result"]["errors"][0]
    assert not [c for c in _bare(prepare_env.fake.calls) if c[0] != "systemctl"]
    assert caplog.text.count("no longer supports") == 1


@pytest.mark.asyncio
async def test_a_host_policy_cannot_prepare(ops):
    await ops.backup_configure(_host_policy())
    answer = await ops.backup_run(
        {"run_id": RID, "policy_id": PID, "action": "prepare"}
    )
    assert answer["success"] is False and answer["reason"] == "not_configured"


# --- a host never mounts its repository (28.10) ------------------------------


async def _capture(ops):
    return await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "capture"})


@pytest.mark.asyncio
async def test_a_capture_goes_through_the_proxy_and_mounts_nothing(ops, job_files):
    await ops.backup_configure(_host_policy())
    _touch_jobs(job_files, "capture")
    answer = await _capture(ops)
    assert answer["status"] == "started", answer
    assert not ops.fake.ran("mount") and not ops.fake.ran("systemd-mount")
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "saved",
    [{"proxy": None}, {"nfs": {"server": "192.168.4.10", "path": "/restate/nas-1"}}],
    ids=["no-proxy", "nfs-source"],
)
async def test_a_host_policy_saved_on_nfs_is_refused_plainly(
    ops, job_files, caplog, saved
):
    """A policy an older agent saved for an NFS target never runs against
    the host's own disk: the run is refused with the plain reason, logged
    once however often it is asked."""
    await ops.backup_configure(_host_policy())
    policies = ops._load("policies.json")
    # An older agent mounted its NFS export for these: none goes through
    # the proxy.
    policies[PID].update(saved, remote_jobs=[])
    ops._save("policies.json", policies)
    _touch_jobs(job_files, "capture")
    ops.fake.calls.clear()
    for _ in range(2):
        answer = await _capture(ops)
        assert answer["success"] is False and answer["reason"] == "invalid_policy"
        assert "restate-proxy on the server" in answer["error"]
    assert not ops.fake.ran("--no-block", "start") and not ops.fake.ran("mount")
    assert caplog.text.count("no longer supports") == 1


@pytest.mark.asyncio
async def test_a_host_job_that_cannot_go_through_the_proxy_is_refused(ops, job_files):
    await ops.backup_configure(_host_policy())
    policies = ops._load("policies.json")
    policies[PID]["remote_jobs"] = []  # this restate could not go through it
    ops._save("policies.json", policies)
    _touch_jobs(job_files, "capture")
    answer = await _capture(ops)
    assert answer["success"] is False and answer["reason"] == "tool_outdated"
    assert "Upgrade restate" in answer["error"]
    assert not ops.fake.ran("--no-block", "start")


@pytest.mark.asyncio
async def test_a_host_reports_the_quiesce_hooks_its_restate_finds(ops, monkeypatch):
    features = dict(PROXY_FEATURES, hooks=["lxd", "docker", "Bad Name", 7])
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: features))
    answer = await ops.backup_configure(_host_policy())
    assert answer["success"] and answer["hooks"] == ["docker", "lxd"]


# --- seal retention -----------------------------------------------------------

DS = "tank/b"


@pytest.mark.asyncio
async def test_a_seal_removes_its_own_seals_past_the_age(ops, agent, monkeypatch):
    now = 1_800_000_000.0
    monkeypatch.setattr(storage_actions_mixin.time, "time", lambda: now)
    old = f"{DS}@sysmanage-6ed601a3-f093-4506-bc52-7a8ae504f03b"
    recent = f"{DS}@sysmanage-b4f0e030-409e-4861-b743-2e640a04e304"
    real = ops.fake.__call__

    async def run(argv):
        bare = argv[2:] if argv[:2] == ["sudo", "-n"] else argv
        if "list" in bare and "snapshot" in bare:
            ops.fake.calls.append(list(argv))
            return (
                0,
                f"{old}\t{int(now - 30 * 86400)}\n{recent}\t{int(now - 3600)}\n",
                "",
            )
        return await real(argv)

    monkeypatch.setattr(ops, "_run", run)
    await ops.backup_configure(
        _storage_policy({"mode": "zfs_snapshot", "dataset": DS, "keep_days": 14})
    )
    await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "seal"})
    await _drain(ops)
    destroyed = [c for c in ops.fake.calls if "destroy" in c]
    assert [c[-1] for c in destroyed] == [old]  # never the recent one, nor the new seal
    assert destroyed[0][-2:] == ["-r", old]
    report = _sent(agent, "backup_result")[0]
    assert report["status"] == "ok" and report["result"]["seals_removed"] == 1


@pytest.mark.asyncio
async def test_a_failed_removal_never_fails_the_seal(ops, agent, monkeypatch):
    now = 1_800_000_000.0
    monkeypatch.setattr(storage_actions_mixin.time, "time", lambda: now)
    old = f"{DS}@sysmanage-6ed601a3-f093-4506-bc52-7a8ae504f03b"
    real = ops.fake.__call__

    async def run(argv):
        bare = argv[2:] if argv[:2] == ["sudo", "-n"] else argv
        if "list" in bare and "snapshot" in bare:
            return (
                0,
                f"{old}\t{int(now - 30 * 86400)}\n{DS}@sysmanage-{RID}\t{int(now)}\n",
                "",
            )
        if "destroy" in bare:
            return 1, "", "dataset is busy"
        return await real(argv)

    monkeypatch.setattr(ops, "_run", run)
    await ops.backup_configure(
        _storage_policy({"mode": "zfs_snapshot", "dataset": DS, "keep_days": 14})
    )
    await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "seal"})
    await _drain(ops)
    report = _sent(agent, "backup_result")[0]
    assert report["status"] == "ok"
    assert "dataset is busy" in report["result"]["message"]


@pytest.mark.asyncio
async def test_btrfs_seals_are_recorded_and_only_recorded_ones_expire(ops, monkeypatch):
    clock = {"t": 1_800_000_000.0}
    monkeypatch.setattr(storage_actions_mixin.time, "time", lambda: clock["t"])
    seal = {"mode": "btrfs_snapshot", "subvolume": "/srv/backups/restate",
            "snapshot_dir": "/srv/backups/.snapshots", "keep_days": 1}  # fmt: skip
    await ops.backup_configure(_storage_policy(seal))
    first = "11111111-1111-4111-8111-111111111111"
    await ops.backup_run({"run_id": first, "policy_id": PID, "action": "seal"})
    await _drain(ops)
    assert f"/srv/backups/.snapshots/sysmanage-{first}" in ops._load("seals.json")
    clock["t"] += 3 * 86400
    await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "seal"})
    await _drain(ops)
    deleted = [c for c in ops.fake.calls if "delete" in c]
    # The seal directory was not there to list (no real btrfs in the test):
    # gone already, nothing to remove -- and the ledger forgets it.
    assert deleted == []
    assert list(ops._load("seals.json")) == [f"/srv/backups/.snapshots/sysmanage-{RID}"]


@pytest.mark.asyncio
async def test_an_expired_btrfs_seal_directory_loses_its_snapshots_then_itself(
    ops, monkeypatch
):
    clock = {"t": 1_800_000_000.0}
    monkeypatch.setattr(storage_actions_mixin.time, "time", lambda: clock["t"])
    seal = {"mode": "btrfs_snapshot", "subvolume": "/srv/backups/restate",
            "snapshot_dir": "/srv/backups/.snapshots", "keep_days": 1}  # fmt: skip
    await ops.backup_configure(_storage_policy(seal))
    first = "11111111-1111-4111-8111-111111111111"
    old = f"/srv/backups/.snapshots/sysmanage-{first}"
    ops._save("seals.json", {old: clock["t"]})
    clock["t"] += 3 * 86400
    monkeypatch.setattr(
        storage_actions_mixin.os, "listdir", lambda path: ["target", "web-1"]
    )
    monkeypatch.setattr(ops, "_is_subvolume", lambda path: False)
    await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "seal"})
    await _drain(ops)
    bare = [c[2:] if c[:2] == ["sudo", "-n"] else c for c in ops.fake.calls]
    gone = [c[-1] for c in bare if "delete" in c] + [
        c[-1] for c in bare if c[:2] == ["rm", "-r"]
    ]
    assert gone == [f"{old}/target", f"{old}/web-1", old]


@pytest.mark.asyncio
async def test_a_seal_made_as_one_snapshot_is_still_removed_as_one(ops, monkeypatch):
    clock = {"t": 1_800_000_000.0}
    monkeypatch.setattr(storage_actions_mixin.time, "time", lambda: clock["t"])
    seal = {"mode": "btrfs_snapshot", "subvolume": "/srv/backups/restate",
            "snapshot_dir": "/srv/backups/.snapshots", "keep_days": 1}  # fmt: skip
    await ops.backup_configure(_storage_policy(seal))
    old = "/srv/backups/.snapshots/sysmanage-11111111-1111-4111-8111-111111111111"
    ops._save("seals.json", {old: clock["t"]})
    clock["t"] += 3 * 86400
    monkeypatch.setattr(ops, "_is_subvolume", lambda path: path == old)
    await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "seal"})
    await _drain(ops)
    deleted = [c[-1] for c in ops.fake.calls if "delete" in c]
    assert deleted == [old]
    assert not [c for c in ops.fake.calls if "rm" in c and old in c]


# --- browse / what changed (restate 2.1.0.4) -----------------------------------


@pytest.mark.asyncio
async def test_a_listing_installs_its_job_and_starts_it(ops, monkeypatch):
    features = dict(PROXY_FEATURES, job_commands=["capture", "list", "status"])
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: features))
    rendered = []
    real = contract.render_job
    monkeypatch.setattr(
        contract, "render_job", lambda job: rendered.append(job) or real(job)
    )
    await ops.backup_configure(_host_policy())
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "list",
                                   "snapshot": "20261023T161149Z", "path": "/etc"})  # fmt: skip
    assert answer["status"] == "started", answer
    job = [j for j in rendered if j["command"] == "list"][0]
    assert job["snapshot"].endswith("::20261023T161149Z") and job["path"] == "/etc"
    assert ops.fake.ran(
        "systemctl", "--no-block", "start", contract.unit_name(PID, "list")
    )


@pytest.mark.asyncio
async def test_a_status_job_leaves_classification_to_restate(ops, monkeypatch):
    """Lab 2026-10-24: restate 2.2.0.1 exits 2 on `rules` in a status job;
    2.2.0.2 uses the capture's recorded rules, which `rules` would replace."""
    features = dict(PROXY_FEATURES, job_commands=["capture", "list", "status"])
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: features))
    rendered = []
    real = contract.render_job
    monkeypatch.setattr(
        contract, "render_job", lambda job: rendered.append(job) or real(job)
    )
    policy = _host_policy()
    policy["jobs"]["capture"]["skip_paths"] = ["/home/*/Nextcloud"]
    await ops.backup_configure(policy)
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "status"})
    assert answer["status"] == "started", answer
    status = [j for j in rendered if j["command"] == "status"][0]
    assert "rules" not in status and "all" not in status


@pytest.mark.asyncio
async def test_an_older_restate_cannot_list(ops):
    await ops.backup_configure(_host_policy())
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "list",
                                   "snapshot": "s1"})  # fmt: skip
    assert answer["reason"] == "tool_outdated"


@pytest.mark.asyncio
async def test_a_storage_policy_cannot_list(ops, monkeypatch):
    features = dict(PROXY_FEATURES, job_commands=["list"])
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: features))
    await ops.backup_configure(_storage_policy({"mode": "none"}))
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "list",
                                   "snapshot": "s1"})  # fmt: skip
    assert answer["reason"] == "not_configured"


def test_systemd_is_found_by_its_run_directory():
    assert host_mount.systemd_running(isdir=lambda p: p == "/run/systemd/system")
    assert not host_mount.systemd_running(isdir=lambda p: False)


@pytest.mark.asyncio
async def test_storage_configure_sweeps_stale_preflight_markers(ops):
    """An older agent's pre-flight check left empty marker files in a host's
    repository directory; the host cannot delete them (append-only) and
    restate will not create a repository there (production, 2026-10-29)."""
    await ops.backup_configure(_storage_policy({"mode": "none"}))
    sweep = ops.fake.ran("find")
    assert sweep, "no sweep ran"
    argv = sweep[0]
    assert argv[argv.index("find") + 2 :] == [
        "-maxdepth",
        "1",
        "-type",
        "f",
        "-name",
        ".sysmanage-preflight-*",
        "-size",
        "0",
        "-delete",
    ]

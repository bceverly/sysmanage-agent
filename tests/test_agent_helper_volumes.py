# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's dataset and subvolume removals (installer/common/
agent-helper-files, server ROADMAP 28.24): SysManage's swap, a seal (never
the newest, only inside the server's signed seal), an off-site snapshot
(never one of the two newest), a moved host's repository (only inside the
server's signed retire naming it).  zfs, btrfs and chattr are a recording
stub; nothing runs."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import os
import time

import pytest

from src.security import pq_channel
from tests.agent_helper_support import _helper  # noqa: F401
from tests.agent_helper_files_support import (  # noqa: F401
    PID,
    RUN,
    env,
    server,
    touch,
)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytest.skip("no ML-DSA here to sign with", allow_module_level=True)

OLD = "11111111-2222-4333-8444-555555555555"
NEW = "99999999-8888-4777-8666-555555555555"
DAY = 86400


# ------------------------------------------------------------------- swap


def test_the_swap_file_goes(env):
    env.part["SWAP_MOUNTS"] = (str(env.base),)
    path = touch(env.base / "sysmanage.swap")
    answer = env.call({"op": "swap_remove", "kind": "file", "mount": str(env.base)})
    assert answer["removed"] and not os.path.exists(path)


def test_a_swap_file_in_use_or_out_of_place_is_refused(env):
    env.part["SWAP_MOUNTS"] = (str(env.base),)
    path = touch(env.base / "sysmanage.swap")
    env.part["active_swaps"] = lambda: {path}
    request = {"op": "swap_remove", "kind": "file", "mount": str(env.base)}
    assert env.refused(request) == "in_use"
    assert env.refused({**request, "mount": "/etc"}) == "bad_kind"
    assert env.refused({**request, "kind": "dir"}) == "bad_kind"
    assert os.path.exists(path)


def test_a_symlink_at_the_swap_files_name_is_refused(env):
    env.part["SWAP_MOUNTS"] = (str(env.base),)
    os.symlink(touch(env.tmp / "precious"), env.base / "sysmanage.swap")
    request = {"op": "swap_remove", "kind": "file", "mount": str(env.base)}
    assert env.refused(request) == "not_a_file"


def test_the_btrfs_swap_subvolume_is_deleted_exactly(env):
    env.part["SWAP_MOUNTS"] = (str(env.base),)
    subvolume = env.base / "sysmanage-swap"
    subvolume.mkdir()
    env.part["is_subvolume"] = lambda p: p == str(subvolume)
    assert env.call({"op": "swap_remove", "kind": "btrfs", "mount": str(env.base)})[
        "ok"
    ]
    assert env.stub.calls == [["/fake/btrfs", "subvolume", "delete", str(subvolume)]]


def test_a_swap_directory_that_is_no_subvolume_is_refused(env):
    env.part["SWAP_MOUNTS"] = (str(env.base),)
    (env.base / "sysmanage-swap").mkdir()
    env.part["is_subvolume"] = lambda p: False
    request = {"op": "swap_remove", "kind": "btrfs", "mount": str(env.base)}
    assert env.refused(request) == "not_subvolume" and not env.stub.calls


def test_the_zvol_is_destroyed_by_its_fixed_name(env):
    assert env.call({"op": "swap_remove", "kind": "zvol", "pool": "rpool"})["ok"]
    assert env.stub.calls == [["/fake/zfs", "destroy", "rpool/sysmanage-swap"]]


@pytest.mark.parametrize("pool", ["rpool/ROOT", "-r", "rpool -r", "", None, "a" * 300])
def test_a_pool_out_of_shape_is_refused(env, pool):
    assert (
        env.refused({"op": "swap_remove", "kind": "zvol", "pool": pool}) == "bad_name"
    )
    assert not env.stub.calls


def test_a_zvol_in_use_is_refused(env):
    env.part["active_swaps"] = lambda: {"/dev/zvol/rpool/sysmanage-swap"}
    assert (
        env.refused({"op": "swap_remove", "kind": "zvol", "pool": "rpool"}) == "in_use"
    )


# ------------------------------------------------------------------ seals


def _seal(env, mode="zfs_snapshot", run_id=OLD, action="seal", **fields):
    params = {"run_id": RUN, "policy_id": PID, "action": action}
    request = env.signed("seal_remove", params, "backup_run", mode=mode, run_id=run_id)
    request.update(fields)
    return request


def _zfs_seals(env, *ages):
    now = int(time.time())
    env.stub.listing["snapshot"] = "".join(
        f"tank/b@sysmanage-{uid}\t{now - age}\n" for uid, age in ages
    )


def test_an_old_zfs_seal_is_destroyed_recursively(env):
    _zfs_seals(env, (OLD, 10 * DAY), (NEW, DAY // 2))
    answer = env.call(_seal(env, dataset="tank/b"))
    assert answer["removed"]
    assert env.stub.calls[-1] == [
        "/fake/zfs",
        "destroy",
        "-r",
        f"tank/b@sysmanage-{OLD}",
    ]


def test_the_newest_seal_is_always_kept(env):
    _zfs_seals(env, (OLD, 10 * DAY), (NEW, 5 * DAY))
    assert env.refused(_seal(env, run_id=NEW, dataset="tank/b")) == "newest"


def test_a_young_seal_is_kept(env):
    env.rules["backup_storage"]["seal_min_age_days"] = 7
    _zfs_seals(env, (OLD, 3 * DAY), (NEW, DAY))
    assert env.refused(_seal(env, dataset="tank/b")) == "too_young"


def test_a_seal_that_is_gone_is_done(env):
    _zfs_seals(env, (NEW, DAY))
    assert env.call(_seal(env, dataset="tank/b")) == {"ok": True, "removed": False}


def test_a_seal_removal_needs_the_servers_signed_seal(env):
    _zfs_seals(env, (OLD, 10 * DAY), (NEW, DAY))
    unsigned = {"op": "seal_remove", "mode": "zfs_snapshot", "dataset": "tank/b",
                "run_id": OLD}  # fmt: skip
    assert env.refused(unsigned) == "unsigned"
    assert (
        env.refused(_seal(env, action="capture", dataset="tank/b")) == "wrong_command"
    )
    assert not any("destroy" in c for c in env.stub.calls)


def test_a_seal_removal_runs_once(env):
    _zfs_seals(env, (OLD, 10 * DAY), (NEW, DAY))
    request = _seal(env, dataset="tank/b")
    env.call(request)
    assert env.refused(request) == "replayed"


@pytest.mark.parametrize("dataset, run_id", [
    ("tank/b -r", OLD), ("tank/b@x", OLD), ("-r", OLD), ("tank/b", "x"),
    ("tank/b", OLD + " tank"), (None, OLD),
])  # fmt: skip
def test_a_seal_out_of_shape_is_refused(env, dataset, run_id):
    assert env.refused(_seal(env, run_id=run_id, dataset=dataset)) == "bad_name"
    assert not env.stub.calls


def _btrfs_seals(env, *ages):
    directory = env.base / "seals"
    for uid, age in ages:
        seal = directory / f"sysmanage-{uid}"
        (seal / "target").mkdir(parents=True)
        (seal / "host-a").mkdir()
        os.utime(seal, (time.time() - age, time.time() - age))
    return directory


def test_an_old_btrfs_seal_is_its_snapshots_then_the_directory(env):
    directory = _btrfs_seals(env, (OLD, 10 * DAY), (NEW, DAY))
    seal = directory / f"sysmanage-{OLD}"
    env.part["is_subvolume"] = lambda p: os.path.dirname(p) == str(seal)
    original = env.stub.__call__

    def delete(argv, seconds=600):
        if argv[1:3] == ["subvolume", "delete"]:
            os.rmdir(argv[3])
        return original(argv, seconds)

    env.part["run"] = delete
    answer = env.call(_seal(env, mode="btrfs_snapshot", snapshot_dir=str(directory)))
    assert answer["removed"] and not seal.exists()
    assert [c[3] for c in env.stub.calls] == [
        str(seal / "host-a"),
        str(seal / "target"),
    ]


def test_a_btrfs_seal_holding_anything_but_snapshots_is_refused(env):
    directory = _btrfs_seals(env, (OLD, 10 * DAY), (NEW, DAY))
    seal = directory / f"sysmanage-{OLD}"
    touch(seal / "not-a-snapshot")
    os.utime(seal, (time.time() - 10 * DAY, time.time() - 10 * DAY))
    env.part["is_subvolume"] = lambda p: os.path.dirname(p) == str(
        seal
    ) and not p.endswith("not-a-snapshot")
    request = _seal(env, mode="btrfs_snapshot", snapshot_dir=str(directory))
    assert env.refused(request) == "not_subvolume"
    assert not env.stub.calls


def test_the_newest_btrfs_seal_is_kept(env):
    directory = _btrfs_seals(env, (OLD, 10 * DAY), (NEW, 2 * DAY))
    request = _seal(env, mode="btrfs_snapshot", run_id=NEW, snapshot_dir=str(directory))
    assert env.refused(request) == "newest"


def test_a_btrfs_seal_directory_outside_the_roots_is_refused(env):
    directory = _btrfs_seals(env, (OLD, 10 * DAY), (NEW, DAY))
    env.rules["backup_storage"]["roots"] = [str(env.tmp / "elsewhere")]
    request = _seal(env, mode="btrfs_snapshot", snapshot_dir=str(directory))
    assert env.refused(request) == "not_under_root"


# ------------------------------------------------------- off-site snapshots

SNAPS = ["sysmanage-offsite-20261201T000000Z", "sysmanage-offsite-20261205T000000Z",
         "sysmanage-offsite-20261210T000000Z"]  # fmt: skip


def _offsite(env, snapshot, dataset="tank/b/h"):
    env.stub.listing["snapshot"] = "".join(f"tank/b/h@{s}\n" for s in SNAPS)
    return {"op": "offsite_prune", "dataset": dataset, "snapshot": snapshot}


def test_an_old_offsite_snapshot_goes(env):
    assert env.call(_offsite(env, SNAPS[0]))["ok"]
    assert env.stub.calls[-1] == ["/fake/zfs", "destroy", f"tank/b/h@{SNAPS[0]}"]


@pytest.mark.parametrize("snapshot", SNAPS[1:])
def test_the_two_newest_offsite_snapshots_stay(env, snapshot):
    assert env.refused(_offsite(env, snapshot)) == "newest"


@pytest.mark.parametrize("snapshot, dataset", [
    ("sysmanage-20261201", "tank/b/h"), ("sysmanage-offsite-20261201T000000Z -r", "tank/b/h"),
    (SNAPS[0], "tank/b/h -r"), (SNAPS[0], "tank b"), (None, "tank/b/h"),
])  # fmt: skip
def test_an_offsite_name_out_of_shape_is_refused(env, snapshot, dataset):
    assert env.refused(_offsite(env, snapshot, dataset)) == "bad_name"
    assert not env.stub.calls


def test_an_offsite_snapshot_that_is_gone_is_done(env):
    request = _offsite(env, "sysmanage-offsite-20251201T000000Z")
    assert env.call(request) == {"ok": True, "removed": False}


# ------------------------------------------------------------- retirement


def _repository(env, marker=True):
    repository = env.base / "store" / "web1-02dc027d"
    repository.mkdir(parents=True)
    if marker:
        touch(repository / "restate-repository", "")
    touch(repository / "data" / "pack")
    return str(repository)


def _retire(env, repository, named=None, action="retire"):
    params = {"run_id": RUN, "policy_id": PID, "action": action,
              "repository": named or repository, "forget": True}  # fmt: skip
    return env.signed("storage_retire", params, "backup_run", repository=repository)


def test_a_plain_repository_goes_after_its_flags(env, monkeypatch):
    monkeypatch.setattr(env.part["sys"], "platform", "linux")
    repository = _repository(env)
    answer = env.call(_retire(env, repository))
    assert answer == {"ok": True, "kind": "plain"} and not os.path.exists(repository)
    assert env.stub.calls[-1] == ["/fake/chattr", "-a", "-i", "-R", repository]


def test_a_zfs_repository_is_its_own_dataset_destroyed(env):
    repository = _repository(env)
    env.stub.listing["filesystem"] = (
        f"tank/store\t{env.base}/store\ntank/store/w\t{repository}\n"
    )
    answer = env.call(_retire(env, repository))
    assert answer["kind"] == "zfs"
    assert env.stub.calls[-1] == ["/fake/zfs", "destroy", "-r", "tank/store/w"]


def test_a_pool_root_is_never_destroyed(env, monkeypatch):
    monkeypatch.setattr(env.part["sys"], "platform", "freebsd14")
    repository = _repository(env)
    env.stub.listing["filesystem"] = f"tank\t{repository}\n"
    assert env.call(_retire(env, repository))["kind"] == "plain"
    assert not any("destroy" in c for c in env.stub.calls)


def test_a_btrfs_repository_is_its_subvolume_deleted(env, monkeypatch):
    monkeypatch.setattr(env.part["sys"], "platform", "linux")
    repository = _repository(env)
    env.part["is_subvolume"] = lambda p: p == repository
    assert env.call(_retire(env, repository))["kind"] == "btrfs"
    assert env.stub.calls[-1] == ["/fake/btrfs", "subvolume", "delete", repository]


def test_a_directory_without_restates_marker_is_left_alone(env):
    repository = _repository(env, marker=False)
    assert env.refused(_retire(env, repository)) == "not_a_repository"
    assert os.path.exists(repository)


def test_a_symlinked_repository_is_refused(env):
    target = _repository(env)
    link = str(env.base / "store" / "evil-02dc027d")
    os.symlink(target, link)
    assert env.refused(_retire(env, link)) == "symlink"
    assert os.path.exists(target)


def test_a_repository_that_is_gone_is_done(env):
    missing = str(env.base / "store" / "gone-02dc027d")
    assert env.call(_retire(env, missing)) == {"ok": True, "kind": "gone"}


def test_retirement_needs_the_servers_signed_retire_naming_it(env):
    repository = _repository(env)
    unsigned = {"op": "storage_retire", "repository": repository}
    assert env.refused(unsigned) == "unsigned"
    assert env.refused(_retire(env, repository, named="/srv/other/x")) == "mismatch"
    assert env.refused(_retire(env, repository, action="seal")) == "wrong_command"
    assert os.path.exists(repository)


def test_retirement_runs_once(env):
    repository = _repository(env)
    request = _retire(env, repository)
    env.call(request)
    _repository(env)
    assert env.refused(request) == "replayed"


def test_a_repository_outside_the_roots_is_refused(env):
    repository = _repository(env)
    env.rules["backup_storage"]["roots"] = [str(env.tmp / "elsewhere")]
    assert env.refused(_retire(env, repository)) == "not_under_root"


@pytest.mark.parametrize(
    "repository", ["/srv", "relative/x", "/srv/../etc/x", "--force"]
)
def test_a_repository_path_out_of_shape_is_refused(env, repository):
    assert env.refused(_retire(env, repository)) == "bad_path"

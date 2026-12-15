# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Each backup caller that used ``install``, ``chown``, ``chmod``, ``find``
or ``tee`` through sudo now asks the root helper (server ROADMAP 28.24) when
the agent elevates and the helper is installed -- and keeps its direct path
otherwise (the existing tests of each caller run that one).  The helper is a
recording fake; its checks are tests/test_agent_helper_backup*.py's."""

# pylint: disable=protected-access,redefined-outer-name

import os
from types import SimpleNamespace

import pytest

from src.sysmanage_agent.backup import key_files, proxy_service, restate_probe
from src.sysmanage_agent.backup import storage_prepare
from src.sysmanage_agent.backup.proxy_mixin import BackupProxyMixin
from src.sysmanage_agent.backup.storage_actions_mixin import BackupStorageActionsMixin
from src.sysmanage_agent.cloud_backup.operations import CloudBackupOperations
from src.sysmanage_agent.core import root_backup, root_files, root_helper
from src.sysmanage_agent.operations.backup_operations import BackupOperations

RUN = "5f0c2b1e-8d4a-4c3b-9e2f-1a2b3c4d5e6f"
PID = "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
SIGNED = {"envelope": {"m": 1}, "announcement": "doc"}


class FakeHelper:
    """root_helper.request: requests recorded, one answer."""

    def __init__(self):
        self.requests = []
        self.answer = {"ok": True}

    async def __call__(self, payload, timeout=0):
        del timeout
        self.requests.append(payload)
        return dict(self.answer)

    def ops(self):
        return [r["op"] for r in self.requests]


@pytest.fixture
def helper(monkeypatch):
    fake = FakeHelper()
    monkeypatch.setattr(root_helper, "available", lambda exists=None: True)
    monkeypatch.setattr(root_helper, "request", fake)
    monkeypatch.setattr(root_helper, "signed_fields", lambda agent=None: dict(SIGNED))
    return fake


async def _no_run(argv, input_data=None):
    raise AssertionError(f"ran {argv} {input_data!r}")


# ------------------------------------------------------------ root_backup


@pytest.mark.asyncio
async def test_each_op_sends_its_fields(helper):
    assert await root_backup.put_file("/etc/restate/keys/a.asc", "KEY") is None
    await root_backup.proxy_unit_user("restate")
    await root_backup.proxy_key_owner("restate")
    await root_backup.key_dir()
    await root_backup.storage_sweep("/srv/b/h")
    await root_backup.storage_init_owner("/srv/b/h", "restate", SIGNED)
    await root_backup.storage_protect("/srv/b/h", "restate", SIGNED)
    await root_backup.cloud_account_dir("/srv/b/cloud-photos")
    assert helper.requests[0] == {"op": "file_put", "path": "/etc/restate/keys/a.asc",
                                  "content": "KEY"}  # fmt: skip
    assert helper.ops() == ["file_put", "proxy_unit_user", "proxy_key_owner",
                            "key_dir_mode", "storage_sweep", "storage_init_owner",
                            "storage_protect", "cloud_account_file"]  # fmt: skip
    for request in helper.requests[5:7]:
        assert request["envelope"] == {"m": 1} and request["account"] == "restate"


@pytest.mark.asyncio
async def test_a_refusal_is_the_reason(helper):
    helper.answer = {"ok": False, "code": "wrong_family", "detail": "not ours"}
    assert await root_backup.put_file("/etc/passwd", "x") == "not ours"


@pytest.mark.asyncio
@pytest.mark.parametrize("answer, expected", [
    ({"ok": True, "exists": False, "empty": True}, (1, "", "/r: No such file or directory")),
    ({"ok": True, "exists": True, "empty": True}, (0, "", "")),
    ({"ok": True, "exists": True, "empty": False}, (0, "entry\n", "")),
    ({"ok": False, "code": "not_under_root", "detail": "no"}, (1, "", "no")),
])  # fmt: skip
async def test_a_peek_answers_as_find_did(helper, answer, expected):
    helper.answer = answer
    result = await root_backup.storage_peek("/r")
    assert result == expected
    listdir = storage_prepare.peeked_listdir("/r", result)
    if expected[1]:
        assert listdir("/r")
    elif expected[0] == 0:
        assert listdir("/r") == []
    elif "No such file" in expected[2]:
        with pytest.raises(FileNotFoundError):
            listdir("/r")
    else:
        with pytest.raises(PermissionError):
            listdir("/r")


# ------------------------------------------------------- root-owned files


@pytest.mark.asyncio
async def test_a_root_file_goes_through_the_helper(helper, monkeypatch):
    monkeypatch.setattr("platform.system", lambda: "Linux")
    ops = SimpleNamespace(_ensure_dirs=lambda: None, _run=_no_run)
    await BackupOperations._install_root_file(ops, "TOKEN", "/etc/restate/tokens/x.token",
                                              mode="600")  # fmt: skip
    assert helper.requests == [{"op": "file_put", "path": "/etc/restate/tokens/x.token",
                                "content": "TOKEN"}]  # fmt: skip
    helper.answer = {"ok": False, "code": "wrong_family", "detail": "not ours"}
    with pytest.raises(PermissionError, match="not ours"):
        await BackupOperations._install_root_file(ops, "x", "/etc/passwd")


class Proxy(BackupProxyMixin):
    """The proxy mixin with recording runners."""

    def __init__(self):
        self.ran = []
        self.installed = []

    async def _run(self, argv, input_data=None):
        self.ran.append(argv)
        return 0, "", ""

    @staticmethod
    def _privileged(argv):
        return argv

    async def _install_root_file(self, content, dest, mode="644"):
        self.installed.append((dest, mode))


@pytest.mark.asyncio
async def test_the_proxy_key_and_drop_in_go_through_the_helper(helper):
    proxy = Proxy()
    await proxy._own_proxy_key("restate")
    await proxy._install_drop_in("restate", proxy_service.drop_in("restate"))
    assert helper.requests == [{"op": "proxy_key_owner", "account": "restate"},
                               {"op": "proxy_unit_user", "account": "restate"}]  # fmt: skip
    assert not proxy.ran and not proxy.installed
    helper.answer = {"ok": False, "code": "bad_account", "detail": "root's"}
    await proxy._own_proxy_key("root")  # logged, as a failed chown was
    with pytest.raises(PermissionError):
        await proxy._install_drop_in("root", "x")


@pytest.mark.asyncio
async def test_a_root_agent_keeps_its_chown_and_install():
    proxy = Proxy()
    await proxy._own_proxy_key("restate")
    await proxy._install_drop_in("restate", "text")
    assert proxy.ran == [["chown", "restate:restate", "/etc/restate/proxy.key"]]
    assert proxy.installed == [(proxy_service.DROP_IN, "644")]


# ------------------------------------------------------------- run keys


@pytest.mark.asyncio
async def test_a_linux_run_key_goes_through_the_helper(helper, monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "Linux")
    paths = await key_files.install(["K0", "K1"], RUN, _no_run, list)
    assert paths == [key_files.key_path(RUN, 0), key_files.key_path(RUN, 1)]
    assert helper.requests == [
        {"op": "file_put", "path": paths[0], "content": "K0"},
        {"op": "file_put", "path": paths[1], "content": "K1"},
    ]


@pytest.mark.asyncio
async def test_a_refused_key_removes_what_was_installed(helper, monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "Linux")
    # The key directory is root's (Linux): the helper removes the key.  On a
    # Windows runner, with no euid, the agent would unlink it itself.
    monkeypatch.setattr(root_files, "_own_directory", lambda path: False)
    answers = iter([{"ok": True}, {"ok": False, "code": "x", "detail": "refused"},
                    {"ok": True}])  # fmt: skip

    async def request(payload, timeout=0):
        del timeout
        helper.requests.append(payload)
        return next(answers)

    monkeypatch.setattr(root_helper, "request", request)
    with pytest.raises(key_files.KeyFetchError, match="refused"):
        await key_files.install(["K0", "K1"], RUN, _no_run, list)
    assert helper.requests[-1] == {
        "op": "file_remove",
        "path": key_files.key_path(RUN, 0),
    }


@pytest.mark.asyncio
async def test_a_bsd_run_key_goes_through_the_helper_not_tee(helper, monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "FreeBSD")
    mounted = f"tmpfs on {key_files.BSD_KEY_DIR} (tmpfs, local)\n"

    async def run(argv, input_data=None):
        assert argv == ["mount"] and input_data is None
        return 0, mounted, ""

    paths = await key_files.install(["K0"], RUN, run, list)
    assert helper.requests == [{"op": "file_put", "path": paths[0], "content": "K0"}]


@pytest.mark.asyncio
async def test_the_bsd_key_directory_goes_through_the_helper(helper, monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "OpenBSD")
    ran = []

    async def run(argv, input_data=None):
        ran.append(argv)
        return 0, "", ""

    await key_files._ensure_ramfs(run, list)
    assert helper.ops() == ["key_dir_mode", "key_dir_mode"]  # mkdir, then chmod
    assert ran == [
        ["mount"],
        ["mount_mfs", "-s", "16384", "swap", key_files.BSD_KEY_DIR],
    ]


# ---------------------------------------------------------------- storage


class Storage(BackupStorageActionsMixin):
    """The storage mixin with recording runners."""

    def __init__(self):
        self.agent = None
        self.checked = []
        self.ran = []
        self.logger = SimpleNamespace(info=lambda *a: None, warning=lambda *a: None)

    async def _checked(self, argv):
        self.checked.append(argv)

    async def _run(self, argv, input_data=None):
        self.ran.append(argv)
        return 0, "", ""

    @staticmethod
    def _privileged(argv):
        return argv


@pytest.mark.asyncio
async def test_a_prepare_owns_and_protects_through_the_signed_helper(
    helper, monkeypatch
):
    monkeypatch.setattr(restate_probe, "locate", lambda *a: "/usr/sbin/restate")
    monkeypatch.setattr(
        "src.sysmanage_agent.backup.host_mount.systemd_running", lambda: False
    )
    storage = Storage()
    steps = {"kind": storage_prepare.PLAIN, "commands": [["mkdir", "-m", "700", "/srv/b/h"]],
             "protect": [["chown", "root:backup", "/srv/b/h"]],
             "init": {"repository": "/srv/b/h", "owner": "backup:backup"}}  # fmt: skip
    policy = {"repository": "/srv/b/h/", "service_account": "backup"}
    await storage._prepare_steps(PID, steps, policy)
    assert storage.checked == [["mkdir", "-m", "700", "/srv/b/h"]]  # no chown / chmod
    assert storage.ran == [["/usr/sbin/restate", "init", "/srv/b/h"]]
    assert helper.requests == [
        {
            "op": "storage_init_owner",
            "repository": "/srv/b/h",
            "account": "backup",
            **SIGNED,
        },
        {
            "op": "storage_protect",
            "repository": "/srv/b/h",
            "account": "backup",
            **SIGNED,
        },
    ]


@pytest.mark.asyncio
async def test_a_refused_protect_fails_the_prepare(helper, monkeypatch):
    monkeypatch.setattr(
        "src.sysmanage_agent.backup.host_mount.systemd_running", lambda: False
    )
    helper.answer = {
        "ok": False,
        "code": "not_under_root",
        "detail": "not a storage path",
    }
    steps = {"kind": storage_prepare.PLAIN, "commands": [], "protect": [], "init": None}
    with pytest.raises(PermissionError, match="not a storage path"):
        await Storage()._prepare_steps(PID, steps, {"repository": "/etc/x"})
    assert helper.requests[0]["account"] == "restate"


@pytest.mark.asyncio
async def test_a_refused_owner_change_fails_the_init(helper, monkeypatch):
    monkeypatch.setattr(restate_probe, "locate", lambda *a: "/usr/sbin/restate")
    helper.answer = {"ok": False, "code": "hard_linked", "detail": "other names"}
    with pytest.raises(PermissionError, match="other names"):
        await Storage()._init_repository("/srv/x", "restate:restate", signed=SIGNED)


@pytest.mark.asyncio
async def test_a_root_prepare_keeps_its_own_steps(monkeypatch):
    monkeypatch.setattr(root_helper, "available", lambda exists=None: False)
    monkeypatch.setattr(
        "src.sysmanage_agent.backup.host_mount.systemd_running", lambda: False
    )
    storage = Storage()
    steps = {"kind": storage_prepare.PLAIN, "commands": [], "init": None,
             "protect": [["chown", "root:restate", "/srv/x"], ["chmod", "0770", "/srv/x"]]}  # fmt: skip
    await storage._prepare_steps(PID, steps, {"repository": "/srv/x"})
    assert storage.checked == steps["protect"]


@pytest.mark.asyncio
async def test_a_peek_and_a_sweep_go_through_the_helper(helper, monkeypatch, tmp_path):
    repo = str(tmp_path / "web01")

    def listdir(path):
        if path == repo:
            raise PermissionError(path)
        return []

    monkeypatch.setattr(os, "listdir", listdir)
    helper.answer = {"ok": True, "exists": True, "empty": False}
    storage = Storage()
    lister = await storage._repository_lister(repo)
    assert lister(repo) == ["entry"]
    await storage._sweep_markers(repo)
    assert helper.ops() == ["storage_peek", "storage_sweep"] and not storage.ran


# ------------------------------------------------------------ cloud backup


@pytest.mark.asyncio
async def test_a_cloud_place_is_made_and_owned_by_the_helper(
    helper, monkeypatch, tmp_path
):
    cloud = CloudBackupOperations(SimpleNamespace(), str(tmp_path / "state"))
    path = str(tmp_path / "cloud-photos")

    async def no_datasets():
        return {}

    async def request(payload, timeout=0):
        del timeout
        helper.requests.append(payload)
        os.makedirs(payload["path"], exist_ok=True)
        return {"ok": True}

    monkeypatch.setattr(cloud, "_zfs_datasets", no_datasets)
    monkeypatch.setattr(cloud, "_run", _no_run)
    monkeypatch.setattr(root_helper, "request", request)
    assert await cloud._make(path, str(tmp_path)) == "directory"
    assert helper.requests == [{"op": "cloud_account_file", "path": path}] * 2
    helper.requests.clear()

    async def refuse(payload, timeout=0):
        del timeout, payload
        return {"ok": False, "code": "not_under_root", "detail": "no"}

    monkeypatch.setattr(root_helper, "request", refuse)
    with pytest.raises(PermissionError, match="no"):
        await cloud._owned(path)

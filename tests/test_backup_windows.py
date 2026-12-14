# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backups on Windows (2026-11-30): restate.exe driven by the agent as SYSTEM.

Paths, the protected ACL, the job as restate runs it there, the detached
start watched by pid and creation time, finding restate.exe, Equip's MSI.
Everything Windows-only is faked, so these run on every CI leg.
"""

# pylint: disable=protected-access,redefined-outer-name,unused-import

import asyncio
import ntpath
import os
import platform
from types import SimpleNamespace

import pytest

from src.sysmanage_agent.backup import equip
from src.sysmanage_agent.backup import equip_release as release
from src.sysmanage_agent.backup import job_runner
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import restate_paths
from src.sysmanage_agent.backup import restate_probe as probe
from src.sysmanage_agent.backup import windows_backup as win
from src.sysmanage_agent.operations import backup_operations as ops_module
from tests.backup_ops_support import (  # noqa: F401  # fixtures
    PID,
    RID,
    agent,
    ops,
)

ENV = {"ProgramData": "C:\\ProgramData", "SystemDrive": "C:",
       "ProgramFiles": "C:\\Program Files"}  # fmt: skip


# --- paths ------------------------------------------------------------------


def test_restate_lives_under_programdata_on_windows():
    assert restate_paths.root("Linux") == "/etc/restate"
    assert restate_paths.root("Windows", ENV) == "C:\\ProgramData\\restate"
    base = restate_paths.root("Windows", ENV)
    assert restate_paths.etc("jobs.d", base) == "C:\\ProgramData\\restate\\jobs.d"
    unix = restate_paths.UNIX_ROOT
    assert restate_paths.etc("jobs.d", unix) == "/etc/restate/jobs.d"
    assert win.state_dir(ENV) == "C:\\ProgramData\\sysmanage-agent"


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix paths, Unix host")
def test_unix_paths_are_unchanged():
    assert contract.JOBS_DIR == "/etc/restate/jobs.d"
    assert (
        contract.job_path(PID, "capture") == f"/etc/restate/jobs.d/{PID}.capture.conf"
    )


def test_restate_form_of_a_drive_path():
    assert win.restate_form("C:\\ProgramData\\restate\\tokens/x.token", ENV) == (
        "/ProgramData/restate/tokens/x.token"
    )
    assert win.restate_form("D:\\data\\x", ENV) == "/D:/data/x"
    assert win.restate_form("c:/Users", ENV) == "/Users"
    for kept in ("/", "/Users/me", "https://nas:8443/v1/c", True, 30):
        assert win.restate_form(kept, ENV) == kept


# --- the job as restate runs it on Windows ----------------------------------


def test_a_capture_job_on_windows():
    job = {
        "command": "capture",
        "repository": "https://backup.lab:8443/v1/c1",
        "repository_token_file": "C:\\ProgramData\\restate\\tokens/p.token",
        "rules": ["C:\\ProgramData\\restate\\rules.d/p.rules"],
        "result": "C:\\ProgramData\\sysmanage-agent/backup/p.capture.result.json",
        "report_group": "",
        "quiesce": True,
        "quiesce_with": ["postgresql"],
        "hook_option": ["postgresql.stop=never"],
    }
    out = win.adapt_job(job, vss=True, environ=ENV)
    assert out["from_snapshot"] is True
    assert not {"report_group", "quiesce", "quiesce_with", "hook_option"} & set(out)
    assert out["repository_token_file"] == "/ProgramData/restate/tokens/p.token"
    assert out["rules"] == ["/ProgramData/restate/rules.d/p.rules"]
    assert out["result"] == "/ProgramData/sysmanage-agent/backup/p.capture.result.json"
    assert out["repository"] == job["repository"]
    assert "from_snapshot" not in win.adapt_job(job, vss=False, environ=ENV)


def test_an_in_place_restore_leaves_the_registry_hives_alone():
    job = {"command": "restore", "restore_root": "/", "include": ["/Users/me"]}
    out = win.adapt_job(job, vss=True, environ=ENV)
    assert out["exclude"] == [win.REGISTRY_HIVES]
    assert "from_snapshot" not in out
    staged = {"command": "restore",
              "restore_root": "C:\\ProgramData\\sysmanage-agent/restore/r"}  # fmt: skip
    out = win.adapt_job(staged, vss=True, environ=ENV)
    assert out["restore_root"] == "/ProgramData/sysmanage-agent/restore/r"
    assert "exclude" not in out


def test_vss_is_what_restate_says():
    assert win.vss_available({"windows": {"vss": True}})
    assert not win.vss_available({"windows": {"vss": False}})
    assert not win.vss_available({"system": "linux"})
    assert not win.vss_available(None)


# --- the protected ACL --------------------------------------------------------


def test_protect_grants_system_and_administrators_alone():
    argv = win.protect_argv("C:\\ProgramData\\restate\\jobs.d", directory=True)
    assert argv[0] == "icacls" and "/inheritance:r" in argv and "/grant:r" in argv
    assert argv[-2:] == ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"]
    assert win.protect_argv("x")[-2:] == ["*S-1-5-18:F", "*S-1-5-32-544:F"]


def _icacls(code=0):
    calls = []

    def run(argv, **_kw):
        calls.append(argv)
        return SimpleNamespace(returncode=code, stdout="", stderr="denied")

    return calls, run


def test_write_file_protects_a_new_directory_then_the_file(tmp_path):
    calls, run = _icacls()
    dest = tmp_path / "tokens" / "p.token"
    win.write_file("secret", str(dest), run=run)
    assert dest.read_text(encoding="utf-8") == "secret"
    assert [c[1] for c in calls] == [str(dest.parent), str(dest)]
    assert not [p for p in os.listdir(dest.parent) if p.startswith(".sysmanage-")]
    win.remove_file(str(dest))
    win.remove_file(str(dest))  # already gone: fine
    assert not dest.exists()


def test_a_failed_acl_is_an_error(tmp_path):
    _calls, run = _icacls(code=5)
    with pytest.raises(PermissionError):
        win.write_file("secret", str(tmp_path / "p.token"), run=run)


# --- the detached start and the watch ---------------------------------------


def test_spawn_is_detached_and_breaks_away(tmp_path):
    seen = []

    def popen(argv, creationflags, **kwargs):
        seen.append((argv, creationflags, kwargs))
        return SimpleNamespace(pid=4242)

    pid, created = win.spawn(["restate.exe", "run", "J"], str(tmp_path / "r.log"),
                             popen=popen, create_time=lambda p: 123.5)  # fmt: skip
    assert (pid, created) == (4242, 123.5)
    flags = seen[0][1]
    assert flags & win.CREATE_BREAKAWAY_FROM_JOB and flags & win.DETACHED_PROCESS
    assert seen[0][2]["stdin"] is not None


def test_spawn_without_breakaway_where_the_job_forbids_it(tmp_path):
    seen = []

    def popen(argv, creationflags, **_kwargs):
        seen.append(creationflags)
        if creationflags & win.CREATE_BREAKAWAY_FROM_JOB:
            raise PermissionError("access denied")
        return SimpleNamespace(pid=7)

    win.spawn(["restate.exe"], str(tmp_path / "r.log"), popen=popen,
              create_time=lambda p: 1.0)  # fmt: skip
    assert len(seen) == 2 and not seen[1] & win.CREATE_BREAKAWAY_FROM_JOB


class FakePsutil:
    """psutil's few names the watch uses."""

    STATUS_ZOMBIE = "zombie"

    class NoSuchProcess(Exception):
        pass

    class AccessDenied(Exception):
        pass

    def __init__(self, processes):
        self.processes = processes

    def Process(self, pid):  # pylint: disable=invalid-name
        if pid not in self.processes:
            raise self.NoSuchProcess(pid)
        created, status = self.processes[pid]
        return SimpleNamespace(create_time=lambda: created, status=lambda: status)


def test_a_run_is_its_pid_and_creation_time():
    fake = FakePsutil({10: (100.0, "running"), 11: (100.0, "zombie")})
    assert win.process_running(10, 100.0, fake)
    assert not win.process_running(10, 250.0, fake)  # the pid was reused
    assert not win.process_running(11, 100.0, fake)
    assert not win.process_running(12, 100.0, fake)
    assert not win.process_running(None, 100.0, fake)


# --- finding restate.exe ----------------------------------------------------


def test_restate_is_found_where_its_installer_says_first():
    found = {"D:\\Tools\\restate\\restate.exe",
             "C:\\Program Files\\restate\\restate.exe"}  # fmt: skip
    path = win.locate_restate(lambda _n: "C:\\on\\path\\restate.exe", found.__contains__,
                              lambda: "D:\\Tools\\restate", ENV)  # fmt: skip
    assert path == "D:\\Tools\\restate\\restate.exe"
    path = win.locate_restate(lambda _n: None, found.__contains__, lambda: None, ENV)
    assert path == "C:\\Program Files\\restate\\restate.exe"
    path = win.locate_restate(lambda _n: "C:\\bin\\restate.exe", set().__contains__,
                              lambda: None, ENV)  # fmt: skip
    assert path == "C:\\bin\\restate.exe"


def _reason(monkeypatch, found, features):
    monkeypatch.setattr(win, "registry_install_path", lambda: None)
    monkeypatch.setattr(probe, "features", lambda e, ask=None: features)
    return probe.unavailable_reason(
        lambda name: found if name == "restate" else None, "Windows",
        exists=lambda _p: False,
    )  # fmt: skip


def test_windows_backs_up_through_the_proxy(monkeypatch):
    probe.forget()
    remote = {"version": "3.5.0.3", "job_keys": ["command", "repository",
              "repository_token_file"], "remote_capture": True}  # fmt: skip
    assert _reason(monkeypatch, None, remote) == probe.REASON_MISSING_TOOL
    monkeypatch.setattr(probe.contract, "captures_remote", lambda f: True)
    monkeypatch.setattr(probe.contract, "features_usable", lambda f: True)
    assert _reason(monkeypatch, "C:\\x\\restate.exe", remote) is None
    monkeypatch.setattr(probe.contract, "captures_remote", lambda f: False)
    # A restate that cannot capture through the proxy is too old (28.10).
    assert (
        _reason(monkeypatch, "C:\\x\\restate.exe", remote) == probe.REASON_TOOL_OUTDATED
    )


# --- Equip: the release's MSI -------------------------------------------------


def test_the_msi_for_this_processor():
    assert equip.target("Windows", machine="ARM64") == equip.Target(
        release.WINDOWS, "", "aarch64"
    )
    assert equip.target("Windows", machine="AMD64").arch == "x86_64"
    listed = {"restate-3.6.0.0-windows-aarch64.msi": "0" * 64}
    assert release.asset_names(release.WINDOWS, "3.6.0.0", "", "aarch64", listed) == [
        "restate-3.6.0.0-windows-aarch64.msi"
    ]
    assert release.asset_names(release.WINDOWS, "3.6.0.0", "", "x86_64", listed) is None
    assert (
        release.offered(release.WINDOWS, listed)
        == "restate-3.6.0.0-windows-aarch64.msi"
    )
    step = release.install_steps(release.WINDOWS, ["C:/x/equip/r.msi"])[0]
    assert step[:2] == ["msiexec", "/i"] and step[-2:] == ["/qn", "/norestart"]
    assert step[2] == ntpath.normpath("C:/x/equip/r.msi")
    assert equip._privileged(["msiexec"], "Windows") == ["msiexec"]


@pytest.mark.parametrize(
    "code,ok", [(0, True), (3010, True), (1641, True), (1603, False)]
)
def test_msiexec_codes(tmp_path, code, ok):
    import hashlib  # pylint: disable=import-outside-toplevel

    body = b"msi"
    name = "restate-3.6.0.0-windows-x86_64.msi"
    sums = f"{hashlib.sha256(body).hexdigest()}  ./{name}\n".encode()

    def get(url, _limit):
        if url.endswith("/latest"):
            return release.RELEASES_URL + "/tag/v3.6.0.0", b""
        return url, sums if url.endswith("SHA256SUMS") else body

    async def run(argv):
        return code, "msiexec said so"

    result = asyncio.run(release.install(
        release.WINDOWS, "", "x86_64", str(tmp_path), run, get, lambda a: a
    ))  # fmt: skip
    assert result["success"] is ok


# --- the driver on Windows ------------------------------------------------------


def test_the_driver_writes_its_own_files_on_windows(ops, monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    written, protected = [], []
    monkeypatch.setattr(win, "write_file", lambda c, d: written.append((c, d)))
    monkeypatch.setattr(win, "protect", lambda p, directory=False: protected.append(p))
    removed = []
    monkeypatch.setattr(win, "remove_file", removed.append)
    asyncio.run(ops._install_root_file("text", "C:\\ProgramData\\restate\\jobs.d\\j"))
    asyncio.run(ops._remove_root_file("C:\\ProgramData\\restate\\jobs.d\\j"))
    assert written == [("text", "C:\\ProgramData\\restate\\jobs.d\\j")]
    assert removed == ["C:\\ProgramData\\restate\\jobs.d\\j"]
    assert protected == [ops.state_dir]  # the state, once
    assert ops.fake.calls == []  # no sudo, no install(1)


def test_the_driver_renders_jobs_as_restate_runs_them_on_windows(ops, monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(ops_module.BackupOperations, "_features",
                        staticmethod(lambda: {"windows": {"vss": True}}))  # fmt: skip
    text = ops._render_job({"command": "capture", "quiesce": True, "report_group": ""})
    assert "from_snapshot = true" in text and "quiesce" not in text
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    assert "quiesce = true" in ops._render_job({"command": "capture", "quiesce": True})


def test_no_sudo_where_there_is_no_geteuid(monkeypatch):
    monkeypatch.delattr(os, "geteuid", raising=False)
    assert ops_module.BackupOperations._privileged(["icacls"]) == ["icacls"]


def test_state_lives_in_programdata_on_windows(monkeypatch):
    monkeypatch.delenv("SYSMANAGE_BACKUP_STATE_DIR", raising=False)
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(win, "state_dir", lambda: "C:\\ProgramData\\sysmanage-agent")
    assert ops_module.default_state_dir() == "C:\\ProgramData\\sysmanage-agent"
    assert ops_module._agent_group() == ""


def test_a_windows_run_is_started_and_watched_by_its_process(ops, monkeypatch):
    ops.runner = job_runner.WINDOWS
    record = ops._new_record(PID, "capture")
    assert record["process"] is True and "pidfile" not in record
    monkeypatch.setattr(probe, "locate", lambda lookup: "C:\\restate\\restate.exe")
    started = []

    def spawn(argv, log):
        started.append((argv, log))
        return 77, 500.0

    monkeypatch.setattr(win, "spawn", spawn)
    assert asyncio.run(ops._launch(record)) == (0, "")
    assert started[0][0][:2] == ["C:\\restate\\restate.exe", "run"]
    assert (record["pid"], record["created"]) == (77, 500.0)
    alive = {77}
    monkeypatch.setattr(win, "process_running", lambda pid, created: pid in alive)
    assert asyncio.run(ops._job_state(record)) == (True, None)
    # A second start of the same job finds the first still going (busy).
    ops._save(ops_module.INFLIGHT_FILE, {RID: record})
    assert asyncio.run(ops._job_state(ops._new_record(PID, "capture")))[0] is True
    alive.clear()
    assert asyncio.run(ops._job_state(record)) == (False, None)
    assert asyncio.run(ops._job_state(ops._new_record(PID, "capture")))[0] is False


def test_a_windows_start_that_fails_says_why(ops, monkeypatch):
    ops.runner = job_runner.WINDOWS
    record = ops._new_record(PID, "capture")
    monkeypatch.setattr(probe, "locate", lambda lookup: None)
    code, err = asyncio.run(ops._launch(record))
    assert code == 1 and err
    monkeypatch.setattr(probe, "locate", lambda lookup: "C:\\restate.exe")

    def refuse(argv, log):
        raise OSError("no")

    monkeypatch.setattr(win, "spawn", refuse)
    assert asyncio.run(ops._launch(record)) == (1, "no")
